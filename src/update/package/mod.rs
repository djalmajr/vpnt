//! Brings the app of a new version beside the installed one, proves that it is
//! ours, and swaps the two in one operation that can be undone. It blocks for
//! seconds to minutes, so it belongs on a thread of its own.
//!
//! Other processes of the same user can write wherever this module does, so
//! every check may be stale a moment later. The one that counts is the last:
//! [`Prepared::install`] checks the whole copy right before the swap. A change
//! after that check is not detected here.

mod bundle;
mod download;
mod image;
mod plist;
mod process;
#[cfg(test)]
mod tests;

use super::{Package, Version};
use crate::{
    identifiers,
    install::bundle::{
        signed::{self, Update},
        signed_policy,
    },
};
use bundle::{Identity, Rule};
use download::Source;
use image::Image;
use process::halt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    ffi::{CString, OsStr},
    fs::{self, DirBuilder, File},
    io::{self, Read},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

/// The app in the image, and the name of its copy.
const APP: &str = "VPN Tray.app";
const FOLDER: &str = "update";
const MOUNT: &str = "mount";
const PARTIAL: &str = ".partial";
const COPY_LIMIT: Duration = Duration::from_secs(5 * 60);

/// Why an update stopped. It carries no text from outside.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Download,
    /// Another size or digest than the announced ones.
    Damaged,
    /// The signature, the team, the notarization, the identifier or the version.
    Untrusted,
    /// It needs a newer macOS.
    System,
    /// This app cannot be replaced where it is.
    Location,
    Space,
    /// It was asked to stop: the only one that is not a failure.
    Stopped,
    /// The copy or the swap failed.
    Install,
}

/// What the system says about the origin of a file.
trait Signature: Send + Sync {
    /// Whether this build knows its team. Without it nothing can be accepted.
    fn has_team(&self) -> bool;
    fn image(&self, file: &Path) -> bool;
    fn app(&self, app: &Path) -> bool;
}

struct Native(Option<&'static str>);

impl Signature for Native {
    fn has_team(&self) -> bool {
        self.0.is_some()
    }

    fn image(&self, file: &Path) -> bool {
        self.0
            .is_some_and(|team| signed::verify_update(Update::Image, file, team).is_ok())
    }

    fn app(&self, app: &Path) -> bool {
        self.0
            .is_some_and(|team| signed::verify_update(Update::App, app, team).is_ok())
    }
}

/// Replaces the running app. It remembers which app was installed when it was
/// made, and works on one update at a time.
pub struct Installer {
    app: PathBuf,
    identity: Identity,
    /// The version of the running app: only a newer one replaces it.
    running: Version,
    /// Who must own the app and the folder of the downloads.
    user: u32,
    /// The hidden folder beside the app, on the same volume.
    hidden: PathBuf,
    /// The user's cache folder.
    caches: PathBuf,
    rule: Rule,
    source: Source,
    hdiutil: PathBuf,
    ditto: PathBuf,
}

impl Installer {
    /// For the running app, or [`Reason::Location`] where it cannot be replaced.
    pub fn current() -> Result<Self, Reason> {
        let executable = std::env::current_exe()
            .and_then(fs::canonicalize)
            .map_err(|_| Reason::Location)?;
        let home = std::env::home_dir().ok_or(Reason::Location)?;
        Self::running(&executable, &home, Arc::new(Native(signed_policy())))
    }

    /// For the app of this build that runs from `executable`, a real path.
    fn running(
        executable: &Path,
        home: &Path,
        signature: Arc<dyn Signature>,
    ) -> Result<Self, Reason> {
        // SAFETY: it has no preconditions.
        let user = unsafe { libc::geteuid() };
        Self::at(
            app_of(executable).ok_or(Reason::Location)?,
            &home.join("Library/Caches"),
            user,
            Version::current(),
            signature,
        )
    }

    /// `app` is a real path, without links.
    fn at(
        app: &Path,
        caches: &Path,
        user: u32,
        running: Version,
        signature: Arc<dyn Signature>,
    ) -> Result<Self, Reason> {
        let folder = app.parent().ok_or(Reason::Location)?;
        if is_translocated(app)
            || !bundle::is_folder(app)
            || !bundle::info(app).is_some_and(|info| bundle::is_ours(&info))
            || !can_write(folder)
            || !is_owned_by(app, user)
        {
            return Err(Reason::Location);
        }
        Ok(Self {
            app: app.to_owned(),
            identity: Identity::of(app).ok_or(Reason::Location)?,
            running,
            user,
            hidden: folder.join(format!(".{}.update", identifiers::APP)),
            // hdiutil names an image by its real path.
            caches: fs::canonicalize(caches).map_err(|_| Reason::Location)?,
            rule: Rule {
                signature,
                system: bundle::running_system().ok_or(Reason::System)?,
            },
            source: Source::default(),
            hdiutil: "/usr/bin/hdiutil".into(),
            ditto: "/usr/bin/ditto".into(),
        })
    }

    /// Brings the app of `package` beside the installed one and checks it. The
    /// installed app is not touched. `progress` gets the bytes that arrived; a
    /// package kept from a former attempt reports all of them at once. A
    /// version that is not newer than the running app is refused before
    /// anything else.
    pub fn prepare(
        &self,
        package: &Package,
        progress: &mut dyn FnMut(u64),
        stop: &AtomicBool,
    ) -> Result<Prepared, Reason> {
        if !self.rule.signature.has_team() || package.version() <= self.running {
            return Err(Reason::Untrusted);
        }
        halt(stop)?;
        let folder = self.private_folder()?;
        let file = self.package(&folder, package, progress, stop)?;
        progress(package.size());
        halt(stop)?;
        let version = package.version();
        let hidden = self.copy(&folder, &file, version, stop)?;
        self.rule.check(&hidden.app(), version)?;
        halt(stop)?;
        Ok(Prepared {
            app: self.app.clone(),
            identity: self.identity.clone(),
            hidden,
            rule: self.rule.clone(),
            version,
        })
    }

    /// Removes what former runs left: the hidden folder, partial downloads and
    /// every package but the one of `keep`. While one of our images cannot be
    /// detached, the packages stay for the next cleaning. For the start of the
    /// app, before any [`Self::prepare`].
    pub fn clean(&self, keep: Option<Version>) {
        let _ = discard(&self.hidden);
        let parent = self.caches.join(identifiers::APP);
        let folder = parent.join(FOLDER);
        if !bundle::is_folder(&parent) || !bundle::is_folder(&folder) {
            return;
        }
        if !image::close(&self.hdiutil, &folder, &AtomicBool::new(false)) {
            return;
        }
        for entry in fs::read_dir(&folder).into_iter().flatten().flatten() {
            let Some((version, partial)) = package_name(&entry.file_name()) else {
                continue;
            };
            if partial || Some(version) != keep {
                let _ = discard(&entry.path());
            }
        }
        // Only when empty: never into a volume that is still there.
        let _ = fs::remove_dir(folder.join(MOUNT));
    }

    /// The folder of the downloads, closed to other users.
    pub(in crate::update) fn private_folder(&self) -> Result<PathBuf, Reason> {
        let parent = self.caches.join(identifiers::APP);
        let folder = parent.join(FOLDER);
        for path in [&parent, &folder] {
            match DirBuilder::new().mode(0o700).create(path) {
                Err(error) if error.kind() != io::ErrorKind::AlreadyExists => {
                    return Err(io_reason(&error, Reason::Download));
                }
                _ => {}
            }
            let metadata = fs::symlink_metadata(path).map_err(|_| Reason::Download)?;
            if !metadata.is_dir() || !is_owned_by(path, self.user) {
                return Err(Reason::Download);
            }
        }
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o700))
            .map_err(|_| Reason::Download)?;
        Ok(folder)
    }

    /// The checked image: the one kept from before or a new download.
    fn package(
        &self,
        folder: &Path,
        package: &Package,
        progress: &mut dyn FnMut(u64),
        stop: &AtomicBool,
    ) -> Result<PathBuf, Reason> {
        let name = Package::file_name(package.version());
        let file = folder.join(&name);
        // The right bytes with a refused signature would arrive the same again.
        match self.check_image(&file, package, stop) {
            Err(Reason::Damaged) => {}
            checked => return checked.map(|()| file),
        }
        let partial = folder.join(name + PARTIAL);
        let fetched = discard(&partial)
            .map_err(|_| Reason::Download)
            .and_then(|()| {
                self.source.fetch(
                    package.version(),
                    &Package::file_name(package.version()),
                    package.size(),
                    &partial,
                    progress,
                    stop,
                )
            })
            .and_then(|()| self.check_image(&partial, package, stop))
            .and_then(|()| fs::rename(&partial, &file).map_err(|_| Reason::Download));
        if let Err(reason) = fetched {
            let _ = discard(&partial);
            return Err(reason);
        }
        Ok(file)
    }

    /// Size, digest and signature, in this order.
    fn check_image(&self, file: &Path, package: &Package, stop: &AtomicBool) -> Result<(), Reason> {
        let mut bytes = bundle::open(file).map_err(|_| Reason::Damaged)?;
        if bytes.metadata().map_err(|_| Reason::Damaged)?.len() != package.size() {
            return Err(Reason::Damaged);
        }
        let mut digest = Sha256::new();
        let mut buffer = vec![0; 1024 * 1024];
        loop {
            halt(stop)?;
            match bytes.read(&mut buffer).map_err(|_| Reason::Damaged)? {
                0 => break,
                length => digest.update(&buffer[..length]),
            }
        }
        if digest.finalize().as_slice() != package.sha256() {
            return Err(Reason::Damaged);
        }
        if !self.rule.signature.image(file) {
            return Err(Reason::Untrusted);
        }
        Ok(())
    }

    /// Copies the app out of the image, after checking it there. The image is
    /// detached on every way out.
    fn copy(
        &self,
        folder: &Path,
        file: &Path,
        version: Version,
        stop: &AtomicBool,
    ) -> Result<Hidden, Reason> {
        let image = Image::open(&self.hdiutil, folder, file, stop)?;
        let app = image.mount().join(APP);
        self.rule.check(&app, version)?;
        halt(stop)?;
        let hidden = Hidden::new(&self.hidden)?;
        let mut ditto = Command::new(&self.ditto);
        ditto.arg(&app).arg(hidden.app());
        process::run(&mut ditto, COPY_LIMIT, stop, Reason::Install).map_err(|reason| {
            // ditto does not say why it failed.
            let full = free_space(&hidden.0).is_some_and(|free| free < tree_size(&app));
            match reason {
                Reason::Install if full => Reason::Space,
                reason => reason,
            }
        })?;
        // After a power cut the swap must not be there without the files.
        sync(&hidden.app()).map_err(|error| io_reason(&error, Reason::Install))?;
        Ok(hidden)
    }
}

/// A checked copy beside the installed app. Dropping it removes the copy.
pub struct Prepared {
    app: PathBuf,
    identity: Identity,
    hidden: Hidden,
    rule: Rule,
    version: Version,
}

impl Prepared {
    pub fn version(&self) -> Version {
        self.version
    }

    /// Whether the copy brings another administrator component than the
    /// installed app. True when one of the two cannot be read.
    pub fn changes_component(&self) -> bool {
        let new = bundle::component(&self.hidden.app());
        new.is_none() || new != bundle::component(&self.app)
    }

    /// Checks the copy again and swaps it with the installed app. A failure
    /// changes nothing.
    pub fn install(self) -> Result<Installed, Reason> {
        let copy = self.hidden.app();
        self.rule.check(&copy, self.version)?;
        let new = Identity::of(&copy).ok_or(Reason::Install)?;
        // The last one, because the check above takes a while.
        if Identity::of(&self.app).as_ref() != Some(&self.identity) {
            return Err(Reason::Install);
        }
        swap(&copy, &self.app)?;
        Ok(Installed {
            app: self.app,
            old: self.identity,
            new,
            hidden: self.hidden.keep(),
        })
    }
}

/// The new app is in place and the old one is in the hidden folder. Dropping it
/// keeps both, for [`Installer::clean`] at the next start.
#[must_use = "undo it or finish it"]
pub struct Installed {
    app: PathBuf,
    old: Identity,
    new: Identity,
    hidden: PathBuf,
}

impl Installed {
    /// Puts the old app back and removes the new one. It changes nothing when
    /// the old app is no longer whole, or when the user has put another app in
    /// the place of the new one.
    pub fn undo(self) -> Result<(), Reason> {
        let old = self.hidden.join(APP);
        if Identity::of(&old).as_ref() != Some(&self.old)
            || Identity::of(&self.app).as_ref() != Some(&self.new)
        {
            return Err(Reason::Install);
        }
        swap(&old, &self.app)?;
        // The old app is back: what cannot be removed now goes at the next start.
        let _ = discard(&self.hidden);
        Ok(())
    }

    /// Removes the old app. The new one stays also when this fails.
    pub fn finish(self) -> Result<(), Reason> {
        discard(&self.hidden).map_err(|_| Reason::Install)
    }
}

/// The private folder beside the installed app, removed when dropped.
struct Hidden(PathBuf);

impl Hidden {
    fn new(path: &Path) -> Result<Self, Reason> {
        discard(path)
            .and_then(|()| DirBuilder::new().mode(0o700).create(path))
            .map_err(|error| io_reason(&error, Reason::Install))?;
        Ok(Self(path.to_owned()))
    }

    fn app(&self) -> PathBuf {
        self.0.join(APP)
    }

    fn keep(mut self) -> PathBuf {
        std::mem::take(&mut self.0)
    }
}

impl Drop for Hidden {
    fn drop(&mut self) {
        // Empty after `keep`.
        if !self.0.as_os_str().is_empty() {
            let _ = discard(&self.0);
        }
    }
}

/// The bundle around `<name>.app/Contents/MacOS/<executable>`.
fn app_of(executable: &Path) -> Option<&Path> {
    let macos = executable.parent()?;
    let contents = macos.parent()?;
    let app = contents.parent()?;
    let named = |path: &Path, name: &str| path.file_name().is_some_and(|found| found == name);
    (named(macos, "MacOS")
        && named(contents, "Contents")
        && app.extension().is_some_and(|extension| extension == "app"))
    .then_some(app)
}

/// macOS opens a quarantined app from a random read-only place, and what is
/// there is not the app the user has.
fn is_translocated(app: &Path) -> bool {
    app.components()
        .any(|part| part.as_os_str() == "AppTranslocation")
}

/// The version of a file that this module names, and whether it is partial.
fn package_name(name: &OsStr) -> Option<(Version, bool)> {
    let name = name.to_str()?;
    let whole = name.strip_suffix(PARTIAL);
    let version = whole
        .unwrap_or(name)
        .strip_prefix("VPN-Tray-v")?
        .strip_suffix(".dmg")?;
    Some((Version::parse(version)?, whole.is_some()))
}

fn io_reason(error: &io::Error, other: Reason) -> Reason {
    match error.raw_os_error() {
        Some(libc::ENOSPC | libc::EDQUOT) => Reason::Space,
        _ => other,
    }
}

/// Removes a file, a link itself or a folder with everything in it. No link is
/// followed, at the top or inside. Something absent is already removed.
fn discard(path: &Path) -> io::Result<()> {
    let removed = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(error) => Err(error),
    };
    match removed {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

fn c_path(path: &Path) -> Option<CString> {
    CString::new(path.as_os_str().as_bytes()).ok()
}

/// Whether this user can add and remove names here. False on a volume that is
/// read only.
fn can_write(folder: &Path) -> bool {
    // SAFETY: the path is live and ends in NUL.
    c_path(folder).is_some_and(|path| unsafe { libc::access(path.as_ptr(), libc::W_OK) } == 0)
}

/// The app of another user could be swapped but not removed afterwards.
fn is_owned_by(path: &Path, user: u32) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.uid() == user)
}

/// Exchanges two folders of the same volume in one step.
fn swap(one: &Path, other: &Path) -> Result<(), Reason> {
    let (one, other) = c_path(one).zip(c_path(other)).ok_or(Reason::Install)?;
    // SAFETY: both paths are live and end in NUL.
    match unsafe { libc::renamex_np(one.as_ptr(), other.as_ptr(), libc::RENAME_SWAP) } {
        0 => Ok(()),
        _ => Err(Reason::Install),
    }
}

fn free_space(path: &Path) -> Option<u64> {
    let path = c_path(path)?;
    // SAFETY: an all-zero statfs is a valid value to be written over.
    let mut volume: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: the path ends in NUL and the output is a live structure.
    (unsafe { libc::statfs(path.as_ptr(), &mut volume) } == 0)
        .then(|| volume.f_bavail.saturating_mul(volume.f_bsize.into()))
}

/// The bytes in the files of a folder.
fn tree_size(path: &Path) -> u64 {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => fs::read_dir(path)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| tree_size(&entry.path()))
            .sum(),
        Ok(metadata) => metadata.len(),
        Err(_) => 0,
    }
}

/// Sends a folder to the disk, with everything in it.
fn sync(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.is_dir() {
        for entry in fs::read_dir(path)? {
            sync(&entry?.path())?;
        }
    } else if !metadata.is_file() {
        return Ok(());
    }
    File::open(path)?.sync_all()
}
