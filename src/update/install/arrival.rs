//! The other side of the swap: the new app reads the record that the former
//! one left. Another process of the user can write that file, so it is used
//! only when every rule holds.
use super::{Swap, Version, record::RECORD, unix_seconds};
use crate::diagnostic_sink::{BROKER, Sink};
#[cfg(target_os = "macos")]
use crate::identifiers;
#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};
use std::{
    fs::{self, OpenOptions},
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

const SIZE_LIMIT: u64 = 64 * 1024;
/// In seconds.
const AGE_LIMIT: u64 = 10 * 60;
/// By then the former app left, or already ended this one.
#[cfg(target_os = "macos")]
const FORMER_LIMIT: Duration = Duration::from_secs(30);
/// What the helper of the former app has to end its session.
#[cfg(target_os = "macos")]
const SESSION_END: Duration = Duration::from_secs(1);

/// The private folder of the downloads in `home`.
#[cfg(target_os = "macos")]
pub(super) fn folder(home: &Path) -> std::path::PathBuf {
    home.join("Library/Caches")
        .join(identifiers::APP)
        .join("update")
}

/// The record of the swap that brought this app, if there is one to use. It is
/// gone from the disk when this returns.
pub fn take_swap() -> Option<Swap> {
    #[cfg(target_os = "macos")]
    return take_swap_from_home();
    #[cfg(target_os = "linux")]
    return take_swap_from(&crate::update::linux::installer::cache_home_path()?);
}

/// The record, from the private folder of `home` on macOS.
#[cfg(target_os = "macos")]
fn take_swap_from_home() -> Option<Swap> {
    let folder = folder(&std::env::home_dir()?);
    take_swap_in(&folder)
}

/// The record, from the private folder of the downloads under `caches`.
#[cfg(target_os = "linux")]
pub(super) fn take_swap_from(caches: &Path) -> Option<Swap> {
    let held = crate::update::linux::installer::open_private_folder_in(caches)?;
    take_swap_in(held.path())
}

fn take_swap_in(path: &Path) -> Option<Swap> {
    // SAFETY: it has no preconditions.
    let user = unsafe { libc::geteuid() };
    let taken = take(path, user, Version::current(), unix_seconds())?;
    let outcome = match &taken {
        Ok(_) => "used".to_owned(),
        Err(reason) => format!("refused reason={reason}"),
    };
    (&BROKER).record(format!("vpnt: update: record={outcome}"));
    taken.ok()
}

/// `None` without a record. It is removed before anything is decided about it,
/// so that a crash never repeats it.
pub(super) fn take(
    folder: &Path,
    user: u32,
    running: Version,
    now: u64,
) -> Option<Result<Swap, &'static str>> {
    let path = folder.join(RECORD);
    if let Err(error) = fs::symlink_metadata(&path)
        && error.kind() == io::ErrorKind::NotFound
    {
        return None;
    }
    let bytes = read(&path, user);
    if fs::remove_file(&path).is_err() {
        return Some(Err("removal"));
    }
    Some(bytes.and_then(|bytes| check(&bytes, running, now)))
}

/// All the checks are about the open file: replacing the name changes nothing.
fn read(path: &Path, user: u32) -> Result<Vec<u8>, &'static str> {
    let file = OpenOptions::new()
        .read(true)
        // Without waiting for the other end of a pipe.
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "file")?;
    let metadata = file.metadata().map_err(|_| "file")?;
    if !metadata.is_file() || metadata.uid() != user {
        return Err("file");
    }
    let mut bytes = Vec::new();
    file.take(SIZE_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "file")?;
    if bytes.len() as u64 > SIZE_LIMIT {
        return Err("size");
    }
    Ok(bytes)
}

fn check(bytes: &[u8], running: Version, now: u64) -> Result<Swap, &'static str> {
    // serde also takes a list in the place of an object.
    if bytes.first() != Some(&b'{') {
        return Err("format");
    }
    let swap: Swap = serde_json::from_slice(bytes).map_err(|_| "format")?;
    if swap.to != running || swap.from >= running {
        return Err("version");
    }
    if !now.checked_sub(swap.at).is_some_and(|age| age <= AGE_LIMIT) {
        return Err("time");
    }
    Ok(swap)
}

/// The app that made the swap. Until it leaves, this one does not call the
/// administrator component: the former one still has its session there.
#[cfg(target_os = "macos")]
pub struct Former {
    process: u32,
    until: Instant,
    gone: Option<Instant>,
}

#[cfg(target_os = "macos")]
impl Former {
    pub fn new(process: u32) -> Self {
        Self {
            process,
            until: Instant::now() + FORMER_LIMIT,
            gone: None,
        }
    }

    pub fn has_left(&mut self) -> bool {
        let now = Instant::now();
        if self.gone.is_none() && !is_running(self.process) {
            self.gone = Some(now);
        }
        now >= self.until || self.gone.is_some_and(|gone| now >= gone + SESSION_END)
    }
}

#[cfg(target_os = "macos")]
fn is_running(process: u32) -> bool {
    // Zero is a group, and this app is not the former one.
    let Some(process) = i32::try_from(process).ok().filter(|process| *process > 0) else {
        return false;
    };
    if process.unsigned_abs() == std::process::id() {
        return false;
    }
    // SAFETY: the signal zero only asks whether the process exists.
    let found = unsafe { libc::kill(process, 0) } == 0;
    found || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(all(test, target_os = "macos"))]
impl Former {
    pub fn ending_in(process: u32, limit: Duration) -> Self {
        Self {
            until: Instant::now() + limit,
            ..Self::new(process)
        }
    }

    /// Whole seconds from `started` to the end of the wait.
    pub fn left_to_wait(&self, started: Instant) -> Duration {
        Duration::from_secs(self.until.duration_since(started).as_secs())
    }
}
