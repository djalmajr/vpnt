//! One process that macOS opened for this app: the only one this app may end.
use block2::RcBlock;
use objc2::{
    msg_send,
    rc::{Retained, autoreleasepool},
};
use objc2_app_kit::{NSRunningApplication, NSWorkspace, NSWorkspaceOpenConfiguration};
use objc2_foundation::{NSError, NSString, NSURL};
use std::{
    os::{fd::AsRawFd, unix::net::UnixStream},
    path::Path,
    sync::{Arc, Condvar, Mutex, PoisonError},
    time::{Duration, Instant},
};

/// How long the process has to end by itself after being asked.
const ASK_LIMIT: Duration = Duration::from_secs(3);
/// And after being forced.
const FORCE_LIMIT: Duration = Duration::from_secs(2);

pub(super) struct Launched {
    app: Retained<NSRunningApplication>,
    pid: i32,
    /// When the process began. macOS uses the numbers again, so a number alone
    /// does not say which process it is. `None` when it had already ended.
    born: Option<(u64, u64)>,
}

/// The start of a process, `None` when it does not run.
pub(super) fn born(pid: i32) -> Option<(u64, u64)> {
    // SAFETY: an all-zero proc_bsdinfo is a valid value to be written over.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of_val(&info) as i32;
    // SAFETY: the output is a live structure of the size that is given.
    let written =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&raw mut info).cast(), size) };
    (written == size).then_some((info.pbi_start_tvsec, info.pbi_start_tvusec))
}

/// Whether the process `pid` that began at `then` is not gone yet. One that is
/// ending counts: it may still hold its socket.
pub(super) fn is_same_process(pid: i32, then: Option<(u64, u64)>) -> bool {
    // macOS gives -1 for an app that already ended, and to the system that is
    // every process.
    if pid <= 0 {
        return false;
    }
    match born(pid) {
        now @ Some(_) => now == then,
        // Ending, or gone. Nobody else gets the number before it is gone.
        // SAFETY: the signal zero only asks whether the process exists.
        None => unsafe { libc::kill(pid, 0) == 0 },
    }
}

impl Launched {
    fn new(app: Retained<NSRunningApplication>) -> Self {
        // SAFETY: the method has no arguments and returns a pid_t.
        let pid: i32 = unsafe { msg_send![&*app, processIdentifier] };
        Self {
            app,
            pid,
            born: born(pid),
        }
    }

    pub fn is_running(&self) -> bool {
        is_same_process(self.pid, self.born)
    }

    /// Whether this process is at the other end of `stream`.
    pub fn is_behind(&self, stream: &UnixStream) -> bool {
        let mut peer: libc::pid_t = 0;
        let mut size = std::mem::size_of_val(&peer) as libc::socklen_t;
        // SAFETY: the descriptor is open, and the output is a live pid_t of the
        // size that is given.
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                (&raw mut peer).cast(),
                &mut size,
            )
        };
        result == 0 && peer == self.pid && self.is_running()
    }

    /// Asks the process to end, then forces it. True when it is gone.
    pub fn end(&self) -> bool {
        if self.is_running() {
            autoreleasepool(|_| self.app.terminate());
        }
        if self.is_gone_in(ASK_LIMIT) {
            return true;
        }
        autoreleasepool(|_| self.app.forceTerminate());
        self.is_gone_in(FORCE_LIMIT)
    }

    fn is_gone_in(&self, limit: Duration) -> bool {
        let until = Instant::now() + limit;
        while self.is_running() {
            if Instant::now() >= until {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        true
    }
}

enum Answer {
    Waiting,
    Came(Option<Launched>),
    /// Nobody waits any more: a process that comes now has to end.
    Late,
}

pub(super) fn configuration() -> Retained<NSWorkspaceOpenConfiguration> {
    let configuration = NSWorkspaceOpenConfiguration::configuration();
    configuration.setCreatesNewApplicationInstance(true);
    configuration.setActivates(false);
    configuration.setAddsToRecentItems(false);
    // When the new app does not open, the former one says so: no alert of macOS.
    configuration.setPromptsUserIfNeeded(false);
    configuration
}

/// Opens the app at `path`, as a new instance and without taking the focus.
pub(super) fn open(path: &Path, until: Instant) -> Result<Launched, &'static str> {
    let shared = Arc::new((Mutex::new(Answer::Waiting), Condvar::new()));
    let answer = shared.clone();
    let done = RcBlock::new(move |app: *mut NSRunningApplication, _: *mut NSError| {
        // SAFETY: macOS gives a live object or null, for the time of the call.
        let app = unsafe { Retained::retain(app) }.map(Launched::new);
        let mut state = answer.0.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(*state, Answer::Waiting) {
            *state = Answer::Came(app);
            answer.1.notify_all();
        } else if let Some(app) = app {
            std::thread::spawn(move || app.end());
        }
    });
    autoreleasepool(|_| {
        let path = path.to_str().ok_or("path")?;
        let url = NSURL::fileURLWithPath_isDirectory(&NSString::from_str(path), true);
        let configuration = configuration();
        let workspace = NSWorkspace::sharedWorkspace();
        // SAFETY: the arguments have the types of
        // -openApplicationAtURL:configuration:completionHandler:, and macOS
        // copies the block. It may be called on any thread, and all that the
        // block holds is Send.
        let () = unsafe {
            msg_send![
                &*workspace,
                openApplicationAtURL: &*url,
                configuration: &*configuration,
                completionHandler: &*done
            ]
        };
        Ok::<(), &'static str>(())
    })?;
    let left = until.saturating_duration_since(Instant::now());
    let state = shared.0.lock().unwrap_or_else(PoisonError::into_inner);
    let mut state = shared
        .1
        .wait_timeout_while(state, left, |state| matches!(state, Answer::Waiting))
        .unwrap_or_else(PoisonError::into_inner)
        .0;
    match std::mem::replace(&mut *state, Answer::Late) {
        Answer::Came(Some(app)) => Ok(app),
        Answer::Came(None) => Err("refused"),
        _ => Err("not_opened"),
    }
}

#[cfg(test)]
impl Launched {
    /// This process, as if macOS had given its number to `other`.
    pub fn with_number_of(&self, other: &Self) -> Self {
        Self {
            app: other.app.clone(),
            pid: other.pid,
            born: self.born,
        }
    }
}
