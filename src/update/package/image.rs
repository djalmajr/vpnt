//! Opens a checked disk image on a private folder, and always detaches it.
use super::{Reason, plist::Dictionary, process};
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
    file: &'a Path,
    folder: PathBuf,
}

impl<'a> Image<'a> {
    /// `file` must be the real path of the image: hdiutil lists it that way.
    pub fn open(hdiutil: &'a Path, file: &'a Path, folder: PathBuf) -> Result<Self, Reason> {
        // A former run that crashed may have left both.
        close(hdiutil, file);
        let _ = fs::remove_dir(&folder);
        DirBuilder::new()
            .mode(0o700)
            .create(&folder)
            .map_err(|_| Reason::Install)?;
        // Before the attempt: one that fails or takes too long is detached too.
        let image = Self {
            hdiutil,
            file,
            folder,
        };
        let mut attach = Command::new(hdiutil);
        attach
            .args(["attach", "-readonly", "-nobrowse", "-noautoopen"])
            .arg("-mountpoint")
            .arg(&image.folder)
            .arg(file);
        // It is not stopped halfway: it takes about a second.
        let never = AtomicBool::new(false);
        process::run(&mut attach, OPEN_LIMIT, &never, Reason::Install)?;
        Ok(image)
    }

    pub fn folder(&self) -> &Path {
        &self.folder
    }
}

impl Drop for Image<'_> {
    fn drop(&mut self) {
        close(self.hdiutil, self.file);
        let _ = fs::remove_dir(&self.folder);
    }
}

/// Detaches `file` wherever it is attached. What is still attached after the
/// attempts is left for the cleaning of the next start.
pub(super) fn close(hdiutil: &Path, file: &Path) {
    let never = AtomicBool::new(false);
    for attempt in 0..CLOSE_ATTEMPTS {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(300));
        }
        // Without an answer it may still be attached, so it asks again.
        let Some(places) = attached(hdiutil, file) else {
            continue;
        };
        if places.is_empty() {
            return;
        }
        for place in places {
            let mut detach = Command::new(hdiutil);
            // Forced: the volume is read only, so nothing can be lost.
            detach.args(["detach", "-force"]).arg(place);
            let _ = process::run(&mut detach, CLOSE_LIMIT, &never, Reason::Install);
        }
    }
}

/// Where hdiutil says that `file` is attached: the mounted folder or, without
/// one, the device.
fn attached(hdiutil: &Path, file: &Path) -> Option<Vec<String>> {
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
    let places = Dictionary::parse(&output)?
        .list("images")
        .iter()
        .filter(|image| {
            let path = image.text("image-path");
            path.is_some_and(|path| Path::new(&path) == file)
        })
        .filter_map(|image| {
            let entities = image.list("system-entities");
            let first = |key| entities.iter().find_map(|entity| entity.text(key));
            first("mount-point").or_else(|| first("dev-entry"))
        })
        .collect();
    Some(places)
}
