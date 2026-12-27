//! Opens a checked disk image on a private folder, and always detaches it.
use super::{MOUNT, Reason, package_name, plist::Dictionary, process};
use std::{
    fs::{self, DirBuilder},
    os::unix::fs::DirBuilderExt,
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
    pub fn open(hdiutil: &'a Path, folder: &'a Path, file: &Path) -> Result<Self, Reason> {
        // A former run may have left an image of any version, even one that
        // appeared after the cleaning: hdiutil outlives an app that ends.
        if !close(hdiutil, folder) {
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
        close(self.hdiutil, self.folder);
        let _ = fs::remove_dir(&self.mount);
    }
}

/// Detaches every image of ours, and says whether none is attached any more.
/// `folder` is the real path of the downloads: hdiutil lists images that way.
pub(super) fn close(hdiutil: &Path, folder: &Path) -> bool {
    let never = AtomicBool::new(false);
    let pause = || std::thread::sleep(Duration::from_millis(300));
    let mut waited = Vec::new();
    for attempt in 0..=CLOSE_ATTEMPTS {
        // Without an answer one may still be attached, so it asks again.
        let Some(images) = attached(hdiutil, folder) else {
            pause();
            continue;
        };
        if images.is_empty() {
            return true;
        }
        if attempt == CLOSE_ATTEMPTS {
            break;
        }
        let mut detached = true;
        let mut seen = Vec::new();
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
            detached &= process::run(&mut detach, CLOSE_LIMIT, &never, Reason::Install).is_ok();
        }
        waited = seen;
        if !detached {
            pause();
        }
    }
    false
}

/// Where an image is attached.
enum Place {
    Mount(String),
    Device(String),
    None,
}

/// The images of ours that hdiutil lists: one with a name of this module in
/// `folder`, also after the file was removed, or anything on our mount folder.
fn attached(hdiutil: &Path, folder: &Path) -> Option<Vec<Place>> {
    let mut output = Vec::new();
    let mut info = Command::new(hdiutil);
    info.args(["info", "-plist"]);
    let never = AtomicBool::new(false);
    let read = process::read(&mut info, CLOSE_LIMIT, &never, Reason::Install, |bytes| {
        output.extend_from_slice(bytes);
        if output.len() > INFO_LIMIT {
            return Err(Reason::Install);
        }
        Ok(())
    });
    read.ok()?;
    let mount = folder.join(MOUNT);
    let images = Dictionary::parse(&output)?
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
            let first = |key| entities.iter().find_map(|entity| entity.text(key));
            (named || mounted).then(|| {
                first("mount-point")
                    .map(Place::Mount)
                    .or_else(|| first("dev-entry").map(Place::Device))
                    .unwrap_or(Place::None)
            })
        })
        .collect();
    Some(images)
}
