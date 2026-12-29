//! The Linux equivalent of `package/mod.rs`: downloads the package, its
//! manifest and the signature, checks everything without a password and
//! without touching the system, and hands the checked bytes to the
//! administrator program through `pkexec`. Other processes of the same user
//! can write wherever this module does, so the folder stays open while it is
//! used, and the checked bytes stay in memory that nobody can change:
//! [`Prepared::install`] sends those, never a file.

#[path = "../package/download.rs"]
mod download;
#[allow(dead_code)]
#[path = "../package/process.rs"]
mod process;

use super::{
    manifest::{self, MANIFEST_LIMIT, SIGNATURE_SIZE},
    program::{self, ExitCode},
};
use crate::{
    identifiers,
    update::{Package, Version},
};
use download::Source;
use process::halt;
use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::AtomicBool,
    time::Duration,
};

const FOLDER: &str = "update";
const PARTIAL: &str = ".partial";
const PKGINFO_LIMIT: usize = 64 * 1024;
const QUERY_LIMIT: Duration = Duration::from_secs(10);

/// Why an update stopped. It carries no text from outside.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    Download,
    /// Another size or digest than the announced ones.
    Damaged,
    /// The signature, the manifest or the package does not match.
    Untrusted,
    /// This app cannot be replaced where it is.
    Location,
    Space,
    /// It was asked to stop: the only one that is not a failure.
    Stopped,
    /// The administrator program or the install failed.
    Install,
    /// The person canceled the password prompt.
    Canceled,
    /// The password was refused.
    Denied,
    /// A dependency of the new version is missing.
    Dependency,
    /// Another update is already running.
    Busy,
}

fn io_reason(error: &io::Error, other: Reason) -> Reason {
    match error.raw_os_error() {
        Some(libc::ENOSPC | libc::EDQUOT) => Reason::Space,
        _ => other,
    }
}

/// A failure of the system itself, in the sealed memory or through
/// `/proc/self/fd`: the install, not the download. No space stays `Space`.
fn system_reason(error: &io::Error) -> Reason {
    io_reason(error, Reason::Install)
}

struct Tools {
    pacman: PathBuf,
    bsdtar: PathBuf,
    pkexec: PathBuf,
    helper: PathBuf,
    keys: Vec<[u8; 32]>,
    source: Source,
    query_timeout: Duration,
}

fn production_tools() -> Tools {
    Tools {
        pacman: "/usr/bin/pacman".into(),
        bsdtar: "/usr/bin/bsdtar".into(),
        pkexec: "/usr/bin/pkexec".into(),
        helper: "/usr/lib/vpnt/vpnt-update".into(),
        keys: manifest::KEYS.to_vec(),
        source: Source::default(),
        query_timeout: QUERY_LIMIT,
    }
}

/// Brings the package of a new version beside the installed one and checks it.
/// The installed app is not touched, and no password is asked.
pub struct Installer {
    /// The version of the running app: only a newer one replaces it.
    running: Version,
    /// Who must own the folder of the downloads.
    user: u32,
    /// The user's cache folder.
    caches: PathBuf,
    tools: Tools,
}

impl Installer {
    /// For the running app, or [`Reason::Location`] where it cannot be
    /// replaced. Looks at files only: it runs nothing.
    pub fn current() -> Result<Self, Reason> {
        let executable = std::env::current_exe()
            .and_then(fs::canonicalize)
            .map_err(|_| Reason::Location)?;
        if executable != Path::new("/usr/bin/vpnt") {
            return Err(Reason::Location);
        }
        if !root_file(Path::new("/usr/bin/pkexec"))
            || !root_file(Path::new("/usr/lib/vpnt/vpnt-update"))
        {
            return Err(Reason::Location);
        }
        let caches = cache_home().ok_or(Reason::Location)?;
        // SAFETY: it has no preconditions.
        let user = unsafe { libc::geteuid() };
        Ok(Self::at(
            Version::current(),
            user,
            caches,
            production_tools(),
        ))
    }

    fn at(running: Version, user: u32, caches: PathBuf, tools: Tools) -> Self {
        Self {
            running,
            user,
            caches,
            tools,
        }
    }

    /// A test installer over fake tools, built inside this module so the
    /// download `Source` never has to leave it.
    #[cfg(test)]
    #[allow(
        clippy::too_many_arguments,
        reason = "the fake-tools installer mirrors the production fields"
    )]
    pub(in crate::update) fn for_test(
        running: Version,
        user: u32,
        caches: PathBuf,
        pacman: PathBuf,
        bsdtar: PathBuf,
        pkexec: PathBuf,
        helper: PathBuf,
        keys: Vec<[u8; 32]>,
        curl: PathBuf,
        address: Option<String>,
        query_timeout: Duration,
    ) -> Self {
        Self::at(
            running,
            user,
            caches,
            Tools {
                pacman,
                bsdtar,
                pkexec,
                helper,
                keys,
                source: Source {
                    program: curl,
                    address,
                    ..Source::default()
                },
                query_timeout,
            },
        )
    }

    /// Brings the package of `package` and checks it. The installed app is
    /// not touched. `progress` gets only the bytes of the package; a package
    /// kept from a former attempt reports all of them at once. A version
    /// that is not newer than the running app is refused before anything
    /// else.
    pub fn prepare(
        &self,
        package: &Package,
        progress: &mut dyn FnMut(u64),
        stop: &AtomicBool,
    ) -> Result<Prepared, Reason> {
        if package.version() <= self.running {
            return Err(Reason::Untrusted);
        }
        halt(stop)?;
        self.require_pacman(stop)?;
        halt(stop)?;
        let folder = self.private_folder()?;
        let name = Package::file_name(package.version());
        let (text, signature) = self.fetch_manifest(&folder, &name, package.version(), stop)?;
        let manifest =
            manifest::open(&text, &signature, &self.tools.keys).map_err(|_| Reason::Untrusted)?;
        halt(stop)?;
        if manifest.file() != name
            || manifest.size() != package.size()
            || manifest.sha256() != package.sha256()
        {
            return if manifest.file() != name {
                Err(Reason::Untrusted)
            } else {
                Err(Reason::Damaged)
            };
        }
        halt(stop)?;
        let checked = self.package(&folder, package, &name, progress, stop)?;
        progress(package.size());
        halt(stop)?;
        self.check_package(&checked, &manifest, stop)?;
        Ok(Prepared {
            signature,
            text,
            checked,
            version: package.version(),
            pkexec: self.tools.pkexec.clone(),
            helper: self.tools.helper.clone(),
            pacman: self.tools.pacman.clone(),
        })
    }

    /// Removes the packages, manifests, signatures and partial downloads of
    /// every version but `keep`. Only names this app creates go, and no link
    /// is followed. For the start of the app, before any [`Self::prepare`].
    pub fn clean(&self, keep: Option<Version>) {
        let Ok(folder) =
            Folder::open(&self.caches.join(identifiers::APP)).and_then(|app| app.folder(FOLDER))
        else {
            return;
        };
        let Ok(entries) = fs::read_dir(folder.path()) else {
            return;
        };
        for entry in entries.flatten() {
            let Some(version) = owned_version(&entry.file_name()) else {
                continue;
            };
            if Some(version) != keep {
                let _ = discard_file(&entry.path());
            }
        }
    }

    /// The folder of the downloads, closed to other users.
    pub(in crate::update) fn private_folder(&self) -> Result<Folder, Reason> {
        let failed = |error: io::Error| io_reason(&error, Reason::Download);
        // Opening a folder through `/proc/self/fd`: a link is still a
        // download refusal, any other system failure is an install one.
        let proc_failed = |error: io::Error| {
            // Through `/proc/self/fd`, a link in the last part answers
            // `ENOTDIR` (and a real path `ELOOP`): still a refusal.
            if matches!(error.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
                Reason::Download
            } else {
                system_reason(&error)
            }
        };
        let app = self.caches.join(identifiers::APP);
        create_dir(&app).map_err(failed)?;
        let app = Folder::open(&app).map_err(proc_failed)?;
        create_dir(&app.join(FOLDER)).map_err(failed)?;
        let folder = app.folder(FOLDER).map_err(proc_failed)?;
        if !app.is_owned_by(self.user) || !folder.is_owned_by(self.user) {
            return Err(Reason::Download);
        }
        folder
            .dir
            .set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(failed)?;
        Ok(folder)
    }

    /// The private folder, held open, without creating it. `None` when it
    /// is not there yet.
    pub(in crate::update) fn open_private_folder(&self) -> Option<Folder> {
        open_private_folder_in(&self.caches)
    }

    /// `/usr/bin/vpnt` must be installed by pacman itself.
    fn require_pacman(&self, stop: &AtomicBool) -> Result<(), Reason> {
        let output = self.query(
            &self.tools.pacman,
            &["-Qoq", "/usr/bin/vpnt"],
            4096,
            stop,
            Reason::Location,
        )?;
        (output.trim_ascii() == b"vpnt")
            .then_some(())
            .ok_or(Reason::Location)
    }

    /// Downloads the manifest and its signature into the folder and reads
    /// them back. The address is the one of the download, with the name of
    /// each sidecar.
    fn fetch_manifest(
        &self,
        folder: &Folder,
        name: &str,
        version: Version,
        stop: &AtomicBool,
    ) -> Result<(Vec<u8>, Vec<u8>), Reason> {
        let manifest_name = format!("{name}.manifest");
        let signature_name = format!("{name}.manifest.sig");
        let manifest_path = folder.join(&manifest_name);
        let signature_path = folder.join(&signature_name);
        discard_file(&manifest_path).map_err(|error| io_reason(&error, Reason::Download))?;
        discard_file(&signature_path).map_err(|error| io_reason(&error, Reason::Download))?;
        let mut ignore = |_: u64| {};
        self.tools.source.fetch(
            version,
            &manifest_name,
            MANIFEST_LIMIT as u64,
            &manifest_path,
            &mut ignore,
            stop,
        )?;
        halt(stop)?;
        self.tools.source.fetch(
            version,
            &signature_name,
            SIGNATURE_SIZE as u64,
            &signature_path,
            &mut ignore,
            stop,
        )?;
        let text = read_bounded(&manifest_path, MANIFEST_LIMIT)?;
        let signature = read_bounded(&signature_path, SIGNATURE_SIZE)?;
        Ok((text, signature))
    }

    /// The checked bytes: of the package kept from before, or of a new
    /// download in `.partial` that is then renamed into place.
    fn package(
        &self,
        folder: &Folder,
        package: &Package,
        name: &str,
        progress: &mut dyn FnMut(u64),
        stop: &AtomicBool,
    ) -> Result<File, Reason> {
        let path = folder.join(name);
        if let Ok(mut file) = open_checked(&path) {
            match verify(&mut file, package.size(), package.sha256(), stop) {
                Ok(checked) => return Ok(checked),
                Err(Reason::Stopped) => return Err(Reason::Stopped),
                Err(_) => {}
            }
        }
        let partial = folder.join(format!("{name}{PARTIAL}"));
        discard_file(&partial).map_err(|error| io_reason(&error, Reason::Download))?;
        let result = self
            .tools
            .source
            .fetch(
                package.version(),
                name,
                package.size(),
                &partial,
                progress,
                stop,
            )
            .and_then(|()| {
                let mut file = open_checked(&partial).map_err(|_| Reason::Damaged)?;
                let checked = verify(&mut file, package.size(), package.sha256(), stop)?;
                fs::rename(&partial, &path).map_err(|error| io_reason(&error, Reason::Download))?;
                Ok(checked)
            });
        if let Err(reason) = result {
            let _ = discard_file(&partial);
            return Err(reason);
        }
        result
    }

    /// `.PKGINFO` out of the package, with the same strict reading as the
    /// administrator program, and `pacman -T` for every dependency.
    fn check_package(
        &self,
        checked: &File,
        manifest: &manifest::Manifest,
        stop: &AtomicBool,
    ) -> Result<(), Reason> {
        let path = format!("/proc/{}/fd/{}", std::process::id(), checked.as_raw_fd());
        let output = self.query(
            &self.tools.bsdtar,
            &["-xOf", &path, ".PKGINFO"],
            PKGINFO_LIMIT,
            stop,
            Reason::Untrusted,
        )?;
        let pkginfo =
            program::parse_pkginfo(&output, manifest.version()).map_err(|_| Reason::Untrusted)?;
        halt(stop)?;
        for depend in &pkginfo.depends {
            match self.query(
                &self.tools.pacman,
                &["-T", depend],
                4096,
                stop,
                Reason::Dependency,
            ) {
                Ok(output) if output.is_empty() => {}
                Ok(_) => return Err(Reason::Dependency),
                Err(Reason::Stopped) => return Err(Reason::Stopped),
                Err(_) => return Err(Reason::Dependency),
            }
        }
        Ok(())
    }

    /// Runs one tool with fixed arguments, an empty environment and the
    /// query deadline, collecting at most `limit` bytes of its output.
    fn query(
        &self,
        program: &Path,
        args: &[&str],
        limit: usize,
        stop: &AtomicBool,
        failure: Reason,
    ) -> Result<Vec<u8>, Reason> {
        let mut command = Command::new(program);
        command.args(args);
        let mut output = Vec::new();
        process::read(
            &mut command,
            self.tools.query_timeout,
            stop,
            failure,
            |bytes| {
                if output.len() + bytes.len() > limit {
                    return Err(failure);
                }
                output.extend_from_slice(bytes);
                Ok(())
            },
        )
        .map(|()| output)
    }
}

/// A checked package, not yet installed. Dropping it frees the bytes; the file
/// in the folder stays for the next cleaning.
pub struct Prepared {
    signature: Vec<u8>,
    text: Vec<u8>,
    checked: File,
    version: Version,
    pkexec: PathBuf,
    helper: PathBuf,
    pacman: PathBuf,
}

impl Prepared {
    pub fn version(&self) -> Version {
        self.version
    }

    pub fn changes_component(&self) -> bool {
        false
    }

    /// Sends the signature, the manifest and the checked package to the
    /// administrator program through `pkexec`. No deadline: the person is
    /// typing the password. A write that ends early is not the result; the
    /// exit code decides, and the process is always reaped.
    pub fn install(mut self) -> Result<Installed, Reason> {
        self.checked
            .seek(SeekFrom::Start(0))
            .map_err(|_| Reason::Install)?;
        let mut command = Command::new(&self.pkexec);
        command
            .arg("--disable-internal-agent")
            .arg(&self.helper)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(_) => return self.fallback(),
        };
        let mut stdin = child.stdin.take();
        if let Some(stdin) = stdin.as_mut() {
            let _ = stdin.write_all(&self.signature);
            let _ = stdin.write_all(&(self.text.len() as u16).to_be_bytes());
            let _ = stdin.write_all(&self.text);
            let _ = io::copy(&mut self.checked, stdin);
        }
        drop(stdin);
        let status = child.wait();
        let Some(code) = status.ok().and_then(|status| status.code()) else {
            return self.fallback();
        };
        match code {
            126 => Err(Reason::Canceled),
            127 => Err(Reason::Denied),
            _ => match ExitCode::from_code(code) {
                Some(ExitCode::Installed) => Ok(Installed {
                    version: self.version,
                }),
                Some(
                    ExitCode::Signature | ExitCode::Format | ExitCode::PkgInfo | ExitCode::NotNewer,
                ) => Err(Reason::Untrusted),
                Some(ExitCode::Package) => Err(Reason::Damaged),
                Some(ExitCode::NotInstalled) => Err(Reason::Location),
                Some(ExitCode::Dependency) => Err(Reason::Dependency),
                Some(ExitCode::Busy) => Err(Reason::Busy),
                _ => self.fallback(),
            },
        }
    }

    /// Any other outcome, including a signal: `pacman -Q vpnt` decides.
    fn fallback(&self) -> Result<Installed, Reason> {
        let mut command = Command::new(&self.pacman);
        command.args(["-Q", "vpnt"]);
        let mut output = Vec::new();
        process::read(
            &mut command,
            QUERY_LIMIT,
            &AtomicBool::new(false),
            Reason::Install,
            |bytes| {
                if output.len() + bytes.len() > 4096 {
                    return Err(Reason::Install);
                }
                output.extend_from_slice(bytes);
                Ok(())
            },
        )
        .map_err(|_| Reason::Install)?;
        let text = std::str::from_utf8(&output).map_err(|_| Reason::Install)?;
        let mut parts = text.split_whitespace();
        let Some(name) = parts.next() else {
            return Err(Reason::Install);
        };
        let Some(pkgver) = parts.next() else {
            return Err(Reason::Install);
        };
        if name != "vpnt" || parts.next().is_some() {
            return Err(Reason::Install);
        }
        (pkgver_version(pkgver) == Some(self.version))
            .then_some(Installed {
                version: self.version,
            })
            .ok_or(Reason::Install)
    }
}

/// The new version is in place.
pub struct Installed {
    version: Version,
}

impl Installed {
    pub fn version(&self) -> Version {
        self.version
    }
}

/// The version part of a `pkgver`, when it is well formed.
fn pkgver_version(text: &str) -> Option<Version> {
    let (version, revision) = text.split_once('-')?;
    if revision.is_empty()
        || !revision.bytes().all(|byte| byte.is_ascii_digit())
        || (revision.len() > 1 && revision.starts_with('0'))
    {
        return None;
    }
    let revision = revision.parse::<u32>().ok()?;
    (1..=65535)
        .contains(&revision)
        .then(|| Version::parse(version))?
}

fn cache_home() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("XDG_CACHE_HOME") {
        let path = PathBuf::from(home);
        if path.is_absolute() {
            return Some(path);
        }
    }
    std::env::home_dir().map(|home| home.join(".cache"))
}

/// A regular file owned by root, with no group or other write.
fn root_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| {
        metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0
    })
}

/// An open folder. What is done through its path happens in this folder, even
/// when another one takes its name meanwhile.
pub(in crate::update) struct Folder {
    dir: File,
    path: PathBuf,
}

/// The private folder of the downloads under `caches`, held open, without
/// creating it. `None` when it is not there yet.
pub(in crate::update) fn open_private_folder_in(caches: &Path) -> Option<Folder> {
    let app = Folder::open(&caches.join(identifiers::APP)).ok()?;
    app.folder(FOLDER).ok()
}

/// The cache folder of the running app, as the installer decides it.
pub(in crate::update) fn cache_home_path() -> Option<PathBuf> {
    cache_home()
}

impl Folder {
    /// A real folder, not a link to one.
    pub(in crate::update) fn open(path: &Path) -> io::Result<Self> {
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)?;
        let path = format!("/proc/self/fd/{}", dir.as_raw_fd()).into();
        Ok(Self { dir, path })
    }

    pub(in crate::update) fn folder(&self, name: &str) -> io::Result<Self> {
        Self::open(&self.join(name))
    }

    /// Good only while this value lives, and only in this process.
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn join(&self, name: impl AsRef<Path>) -> PathBuf {
        self.path.join(name)
    }

    fn is_owned_by(&self, user: u32) -> bool {
        self.dir
            .metadata()
            .is_ok_and(|metadata| metadata.uid() == user)
    }
}

fn create_dir(path: &Path) -> io::Result<()> {
    match DirBuilder::new().mode(0o700).create(path) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        created => created,
    }
}

/// The version of a name this app creates, or `None` for any other name.
fn owned_version(name: &OsStr) -> Option<Version> {
    let name = name.to_str()?;
    let stem = if let Some(stripped) = name.strip_suffix(".manifest.sig") {
        stripped
    } else if let Some(stripped) = name.strip_suffix(".manifest") {
        stripped
    } else if let Some(stripped) = name.strip_suffix(PARTIAL) {
        stripped
    } else {
        name
    };
    let version = stem
        .strip_prefix("vpnt-")?
        .strip_suffix("-1-x86_64.pkg.tar.zst")?;
    let parsed = Version::parse(version)?;
    (parsed.to_string() == version).then_some(parsed)
}

/// A regular file, never through a link in its last part.
fn open_checked(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(file)
}

/// The bytes of the open file, read once from the start, when they have this
/// size and digest. They are in memory that nobody can change any more.
fn verify(file: &mut File, size: u64, sha: &[u8; 32], stop: &AtomicBool) -> Result<File, Reason> {
    verify_with(file, size, sha, stop, memory, seal)
}

/// As [`verify`], with the memory and its seal injected, so a test can
/// fail the system at each of them.
fn verify_with(
    file: &mut File,
    size: u64,
    sha: &[u8; 32],
    stop: &AtomicBool,
    make_memory: impl FnOnce() -> io::Result<File>,
    seal_it: impl Fn(&File) -> io::Result<()>,
) -> Result<File, Reason> {
    let failed = |error: io::Error| io_reason(&error, Reason::Download);
    file.seek(SeekFrom::Start(0)).map_err(|_| Reason::Damaged)?;
    let mut checked = make_memory().map_err(|error| system_reason(&error))?;
    let mut hasher = Sha256::new();
    let mut read: u64 = 0;
    let mut buffer = vec![0; 1024 * 1024];
    loop {
        halt(stop)?;
        match file.read(&mut buffer).map_err(|_| Reason::Damaged)? {
            0 => break,
            length => {
                read += length as u64;
                if read > size {
                    return Err(Reason::Damaged);
                }
                hasher.update(&buffer[..length]);
                checked.write_all(&buffer[..length]).map_err(failed)?;
            }
        }
    }
    if read != size || hasher.finalize().as_slice() != sha {
        return Err(Reason::Damaged);
    }
    seal_it(&checked).map_err(|error| system_reason(&error))?;
    Ok(checked)
}

/// A file without a name, which lives in memory.
fn memory() -> io::Result<File> {
    let flags = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
    // SAFETY: the name is a live string that ends in zero.
    let file = unsafe { libc::memfd_create(c"vpnt-update".as_ptr(), flags) };
    if file < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor is new and has no other owner.
    Ok(unsafe { File::from_raw_fd(file) })
}

/// Another process of the person can open the file through `/proc`, but not
/// change it.
fn seal(file: &File) -> io::Result<()> {
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    // SAFETY: a live descriptor and a plain number.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The bytes of a file, up to `limit + 1`, never through a link.
fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>, Reason> {
    let file = open_checked(path).map_err(|_| Reason::Download)?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Reason::Download)?;
    Ok(bytes)
}

/// Removes a file or a link itself. Something absent is already removed.
fn discard_file(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

#[cfg(test)]
mod tests;
