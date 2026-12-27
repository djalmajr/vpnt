//! Opens a checked disk image on a private folder, and always detaches it.
use super::{MOUNT, Reason, package_name, plist::Dictionary, process, process::halt};
use std::{
    fs::{self, DirBuilder},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::AtomicBool,
    time::Duration,
};

const OPEN_LIMIT: Duration = Duration::from_secs(120);
const CLOSE_LIMIT: Duration = Duration::from_secs(30);
const INFO_LIMIT: usize = 4 * 1024 * 1024;
/// Another program may be reading the volume at the first attempt.
const CLOSE_ATTEMPTS: usize = 3;

pub(super) struct Image<'a> {
    hdiutil: &'a Path,
    folder: &'a Path,
    mount: PathBuf,
}

impl<'a> Image<'a> {
    /// Opens `file`, which is in `folder`, the real path of the downloads.
    pub fn open(
        hdiutil: &'a Path,
        folder: &'a Path,
        file: &Path,
        stop: &AtomicBool,
    ) -> Result<Self, Reason> {
        // A former run may have left an image of any version, even one that
        // appeared after the cleaning: hdiutil outlives an app that ends.
        if !close(hdiutil, folder, stop) {
            halt(stop)?;
            return Err(Reason::Install);
        }
        let mount = folder.join(MOUNT);
        let _ = fs::remove_dir(&mount);
        DirBuilder::new()
            .mode(0o700)
            .create(&mount)
            .map_err(|_| Reason::Install)?;
        // Before the attempt: one that fails or takes too long is detached too.
        let image = Self {
            hdiutil,
            folder,
            mount,
        };
        let mut attach = Command::new(hdiutil);
        attach
            .args(["attach", "-readonly", "-nobrowse", "-noautoopen"])
            .arg("-mountpoint")
            .arg(&image.mount)
            .arg(file);
        // It is not stopped halfway: it takes about a second.
        let never = AtomicBool::new(false);
        process::run(&mut attach, OPEN_LIMIT, &never, Reason::Install)?;
        Ok(image)
    }

    pub fn mount(&self) -> &Path {
        &self.mount
    }
}

impl Drop for Image<'_> {
    fn drop(&mut self) {
        close(self.hdiutil, self.folder, &AtomicBool::new(false));
        let _ = fs::remove_dir(&self.mount);
    }
}

/// Detaches every image of ours, and says whether none is attached any more.
/// `folder` is the real path of the downloads: hdiutil lists images that way.
pub(super) fn close(hdiutil: &Path, folder: &Path, stop: &AtomicBool) -> bool {
    let mut seen = Vec::new();
    let mut attempts = 0;
    let mut clear = false;
    while halt(stop).is_ok() {
        // The devices of the answer right before this one.
        let waited = std::mem::take(&mut seen);
        let images = attached(hdiutil, folder, stop);
        // While it works for another program, hdiutil can leave an attached
        // image out of one answer: only two in a row are believed.
        if images.as_ref().is_some_and(Vec::is_empty) {
            if clear {
                return true;
            }
            clear = true;
            pause();
            continue;
        }
        clear = false;
        if attempts == CLOSE_ATTEMPTS {
            break;
        }
        attempts += 1;
        // Without an answer one may still be attached, so it asks again.
        let Some(images) = images else {
            pause();
            continue;
        };
        let mut detached = true;
        for place in images {
            let place = match place {
                Place::Mount(folder) => folder,
                // Also listed like this halfway into an attach or a detach.
                // The number of a device that goes is soon the one of another
                // image, so it must still be there at the next answer.
                Place::Device(device) if waited.contains(&device) => device,
                Place::Device(device) => {
                    seen.push(device);
                    detached = false;
                    continue;
                }
                Place::None => {
                    detached = false;
                    continue;
                }
            };
            let mut detach = Command::new(hdiutil);
            // Forced: the volume is read only, so nothing can be lost.
            detach.args(["detach", "-force"]).arg(place);
            detached &= process::run(&mut detach, CLOSE_LIMIT, stop, Reason::Install).is_ok();
        }
        if !detached {
            pause();
        }
    }
    false
}

/// Between two questions about the same thing.
fn pause() {
    #[cfg(test)]
    super::tests::PAUSES.set(super::tests::PAUSES.get() + 1);
    std::thread::sleep(Duration::from_millis(300));
}

/// Where an image is attached.
enum Place {
    Mount(String),
    Device(String),
    None,
}

/// The images of ours that hdiutil lists: one with a name of this module in
/// `folder`, also after the file was removed, or anything on our mount folder,
/// which is asked to the system too.
fn attached(hdiutil: &Path, folder: &Path, stop: &AtomicBool) -> Option<Vec<Place>> {
    let mut output = Vec::new();
    let mut info = Command::new(hdiutil);
    info.args(["info", "-plist"]);
    let read = process::read(&mut info, CLOSE_LIMIT, stop, Reason::Install, |bytes| {
        output.extend_from_slice(bytes);
        if output.len() > INFO_LIMIT {
            return Err(Reason::Install);
        }
        Ok(())
    });
    read.ok()?;
    let mount = folder.join(MOUNT);
    let mut listed = false;
    let mut images: Vec<_> = Dictionary::parse(&output)?
        .list("images")
        .iter()
        .filter_map(|image| {
            let entities = image.list("system-entities");
            let named = image.text("image-path").is_some_and(|path| {
                let path = Path::new(&path);
                path.parent() == Some(folder) && path.file_name().and_then(package_name).is_some()
            });
            let mounted = entities.iter().any(|entity| {
                let place = entity.text("mount-point");
                place.is_some_and(|place| Path::new(&place) == mount)
            });
            listed |= mounted;
            let first = |key| entities.iter().find_map(|entity| entity.text(key));
            (named || mounted).then(|| {
                first("mount-point")
                    .map(Place::Mount)
                    .or_else(|| first("dev-entry").map(Place::Device))
                    .unwrap_or(Place::None)
            })
        })
        .collect();
    if !listed && is_volume(&mount, folder) {
        images.push(Place::Mount(mount.to_str()?.to_owned()));
    }
    Some(images)
}

/// Whether `mount`, inside `folder`, is where another volume begins.
fn is_volume(mount: &Path, folder: &Path) -> bool {
    let device = |path| fs::symlink_metadata(path).map(|metadata| metadata.dev());
    match (device(mount), device(folder)) {
        (Ok(mount), Ok(folder)) => mount != folder,
        _ => false,
    }
}
