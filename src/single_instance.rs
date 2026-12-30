//! Linux single-instance guard for the desktop app.
//!
//! The running copy holds an exclusive `flock` on a file in the same
//! private directory as the control socket: the parent directory of
//! `crate::ctl::socket_path()`, so without `XDG_RUNTIME_DIR` it uses
//! `/run/user/<uid>`, exactly as the channel does. A second copy that
//! cannot take the lock asks the running copy to show its panel over the
//! control channel and exits; it never opens a second window, tray or
//! backend. The lock is a property of the open file description: it is
//! released when the process ends (including a crash) and, because the
//! descriptor is `CLOEXEC`, when an update `exec`s the process, so the
//! new image takes it again. The lock file itself is never deleted.
//! `--demo` copies never take the lock, and a refused private directory
//! means no lock at all and the app opens as it did before.
//!
//! The same module reaps children inherited across an update `exec`:
//! [`start_inherited_reaper`] reads `/proc/self/task/*/children`
//! before any child of this image is created, and
//! if the list is not empty spawns one thread that repeatedly calls
//! `waitpid(pid, WNOHANG)` for only those PIDs — every 250 ms for the
//! first minute and every 30 s after — until each one is reaped or
//! stops being a child (`ECHILD`). A live inherited child is never
//! terminated, `waitpid(-1)` is never used, and a PID leaves the list
//! the moment it is reaped, so a reused number is never collected.

use std::{
    fs::{self, File, OpenOptions},
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

/// How long a second copy waits for a running copy that is still opening
/// or exiting: each round retries the lock before repeating the request.
pub const SHOW_PANEL_TIMEOUT: Duration = Duration::from_secs(5);
/// The longest one show-panel exchange may take before it is retried.
const SHOW_PANEL_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(1);
/// Pause between show-panel attempts while the running copy is opening.
const SHOW_PANEL_RETRY_INTERVAL: Duration = Duration::from_millis(100);
/// How long the running copy must keep the lock after its answer. A copy that
/// was already told to quit still answers what was queued before, and then no
/// app would be left.
const SHOWN_GRACE: Duration = Duration::from_secs(1);

/// How often the inherited-child reaper retries while the children may
/// still be shutting down.
const REAP_FIRST_INTERVAL: Duration = Duration::from_millis(250);
/// How often the reaper retries once the first minute has passed.
const REAP_LATER_INTERVAL: Duration = Duration::from_secs(30);
/// The first minute, when inherited children are expected to exit.
const REAP_FIRST_WINDOW: Duration = Duration::from_secs(60);

const LOCK_FILE_NAME: &str = "instance.lock";

/// An acquired single-instance lock. Holding the `File` holds the
/// `flock`; the end of the process or an `exec` (via `CLOEXEC`) releases
/// it, and so does dropping it. The file is left on disk.
pub struct InstanceLock {
    file: File,
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        // A child between `fork` and `exec` has a copy of the descriptor,
        // and closing only ours would leave the lock with it.
        // SAFETY: the descriptor is open for as long as `file` lives.
        unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

pub enum InstanceLockOutcome {
    Acquired(InstanceLock),
    Held,
    Unavailable,
}

/// Takes the instance lock in the control socket's directory, when that
/// directory passes the shared private-directory checks. `Unavailable`
/// means "open as before, without a lock".
pub fn try_acquire_instance_lock() -> InstanceLockOutcome {
    let Ok(socket) = crate::ctl::socket_path() else {
        return InstanceLockOutcome::Unavailable;
    };
    let Some(app_dir) = socket.parent() else {
        return InstanceLockOutcome::Unavailable;
    };
    try_acquire_at(app_dir)
}

fn try_acquire_at(app_dir: &Path) -> InstanceLockOutcome {
    // The single private-directory implementation, shared with the
    // control socket listener.
    if crate::ctl::listener::ensure_private_directory(app_dir).is_err() {
        return InstanceLockOutcome::Unavailable;
    }
    let path = app_dir.join(LOCK_FILE_NAME);
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .mode(0o600);
    let Ok(file) = options.open(&path) else {
        return InstanceLockOutcome::Unavailable;
    };
    // Judge the descriptor that was actually opened, never the path a
    // second time: a swapped-in symlink, a foreign owner or an open
    // mode all mean "no lock", not a lock somebody else can forge.
    let Ok(metadata) = file.metadata() else {
        return InstanceLockOutcome::Unavailable;
    };
    // SAFETY: geteuid has no memory preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if !metadata.is_file() || metadata.uid() != euid || metadata.mode() & 0o077 != 0 {
        return InstanceLockOutcome::Unavailable;
    }
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result == 0 {
        return InstanceLockOutcome::Acquired(InstanceLock { file });
    }
    let errno = io::Error::last_os_error().raw_os_error();
    if matches!(errno, Some(libc::EWOULDBLOCK) | Some(libc::EACCES)) {
        InstanceLockOutcome::Held
    } else {
        InstanceLockOutcome::Unavailable
    }
}

/// What one startup round should do, decided by
/// [`acquire_or_show`].
pub enum SingleInstanceDecision {
    /// Open normally, holding the lock when one was taken (`None` when
    /// there is no private directory).
    Open(Option<InstanceLock>),
    /// The running copy showed its panel; exit 0.
    Shown,
    /// The running copy is open but would not answer; exit 0 with the
    /// "already open" line.
    AlreadyOpen,
}

fn next_show_id() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
    format!("ctl-show-{}-{sequence}", std::process::id())
}

fn show_panel_line(id: &str) -> String {
    serde_json::json!({
        "protocol": crate::ctl::PROTOCOL,
        "request": {
            "id": id,
            "command": {"type": "show_panel"},
        },
    })
    .to_string()
}

fn show_success(frame: &str, id: &str) -> bool {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(frame) else {
        return false;
    };
    value.get("protocol").and_then(serde_json::Value::as_u64)
        == Some(u64::from(crate::ctl::PROTOCOL))
        && value
            .get("reply")
            .and_then(|reply| reply.get("id"))
            .and_then(serde_json::Value::as_str)
            == Some(id)
        && value
            .get("reply")
            .and_then(|reply| reply.get("error"))
            .is_none()
}

fn show_error(frame: &str) -> bool {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(frame) else {
        return false;
    };
    // The listener has no free slot right now: worth asking again.
    if value.get("error").and_then(serde_json::Value::as_str) == Some("busy") {
        return false;
    }
    value.get("error").is_some()
        || value
            .get("reply")
            .and_then(|reply| reply.get("error"))
            .is_some()
}

/// The outcome of one show-panel exchange against the running copy.
#[derive(Debug, PartialEq, Eq)]
enum ShowAttempt {
    Shown,
    /// A definitive error answer (an older copy that does not know the
    /// command): do not retry.
    Error,
    /// No answer yet (connect refused, timeout, stalled peer, garbled
    /// frame, every slot busy): the running copy may still be opening or
    /// exiting.
    NoAnswer,
}

fn request_show_panel_once(timeout: Duration) -> ShowAttempt {
    let Ok(path) = crate::ctl::socket_path() else {
        return ShowAttempt::NoAnswer;
    };
    let id = next_show_id();
    match crate::ctl::client::exchange(&path, &show_panel_line(&id), timeout) {
        Ok(frame) if show_success(&frame, &id) => ShowAttempt::Shown,
        Ok(frame) if show_error(&frame) => ShowAttempt::Error,
        _ => ShowAttempt::NoAnswer,
    }
}

/// Decides the startup of a normal copy: take the lock, or, when it is
/// held, ask the running copy to show the panel and retry the lock
/// before each repeated request, so a copy started while the existing
/// one is exiting opens normally instead of giving up. An answer counts only
/// if the running copy still holds the lock [`SHOWN_GRACE`] later. The caller
/// only acts on the returned decision.
pub fn acquire_or_show() -> SingleInstanceDecision {
    let mut try_lock = try_acquire_instance_lock;
    let mut request = request_show_panel_once;
    acquire_or_show_with(SHOW_PANEL_TIMEOUT, &mut try_lock, &mut request)
}

fn acquire_or_show_with(
    deadline_duration: Duration,
    try_lock: &mut dyn FnMut() -> InstanceLockOutcome,
    request: &mut dyn FnMut(Duration) -> ShowAttempt,
) -> SingleInstanceDecision {
    match try_lock() {
        InstanceLockOutcome::Acquired(lock) => {
            return SingleInstanceDecision::Open(Some(lock));
        }
        InstanceLockOutcome::Unavailable => {
            return SingleInstanceDecision::Open(None);
        }
        InstanceLockOutcome::Held => {}
    }
    let deadline = Instant::now() + deadline_duration;
    loop {
        match request(SHOW_PANEL_ATTEMPT_TIMEOUT) {
            ShowAttempt::Shown => return confirmed(SingleInstanceDecision::Shown, try_lock),
            ShowAttempt::Error => {
                return confirmed(SingleInstanceDecision::AlreadyOpen, try_lock);
            }
            ShowAttempt::NoAnswer => {}
        }
        if Instant::now() >= deadline {
            return SingleInstanceDecision::AlreadyOpen;
        }
        // The existing copy may have exited by now: try the lock again
        // before repeating the request.
        match try_lock() {
            InstanceLockOutcome::Acquired(lock) => {
                return SingleInstanceDecision::Open(Some(lock));
            }
            InstanceLockOutcome::Unavailable => {
                return SingleInstanceDecision::Open(None);
            }
            InstanceLockOutcome::Held => {
                if Instant::now() >= deadline {
                    return SingleInstanceDecision::AlreadyOpen;
                }
                std::thread::sleep(SHOW_PANEL_RETRY_INTERVAL);
            }
        }
    }
}

/// The answer of the running copy, or the lock when that copy quits right
/// after answering.
fn confirmed(
    answer: SingleInstanceDecision,
    try_lock: &mut dyn FnMut() -> InstanceLockOutcome,
) -> SingleInstanceDecision {
    let until = Instant::now() + SHOWN_GRACE;
    loop {
        if let InstanceLockOutcome::Acquired(lock) = try_lock() {
            return SingleInstanceDecision::Open(Some(lock));
        }
        if Instant::now() >= until {
            return answer;
        }
        std::thread::sleep(SHOW_PANEL_RETRY_INTERVAL);
    }
}

/// Reads the children inherited across an `exec` and, when the list is
/// not empty, spawns one detached thread that collects them until each
/// one is reaped or stops being a child. An empty list spawns nothing.
/// The thread never blocks the app's exit: the process ends when the
/// event loop does, taking the thread with it.
pub fn start_inherited_reaper() {
    // Union every task's children file: in production `run` is the
    // main thread, and after an `exec` the thread that forked an
    // inherited child becomes the main thread, but reading all tasks
    // costs nothing at startup and never misses a parent thread.
    let Ok(tasks) = fs::read_dir("/proc/self/task") else {
        return;
    };
    let mut pids: Vec<i32> = Vec::new();
    for task in tasks.flatten() {
        let Ok(content) = fs::read_to_string(task.path().join("children")) else {
            continue;
        };
        for pid in parse_children_list(&content) {
            if !pids.contains(&pid) {
                pids.push(pid);
            }
        }
    }
    if pids.is_empty() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("vpnt-inherited-reaper".to_owned())
        .spawn(move || {
            let started = Instant::now();
            reap_until_done(pids, waitpid_once, std::thread::sleep, move || {
                started.elapsed()
            });
        });
}

/// Collects only `pids`, repeatedly, until each one is reaped or
/// stops being a child. `wait` returns the `waitpid` result: positive
/// when reaped, `0` while still running, `-1` (including `ECHILD`)
/// when no longer a child. The retry interval is
/// [`REAP_FIRST_INTERVAL`] for the first minute and
/// [`REAP_LATER_INTERVAL`] after it.
fn reap_until_done(
    pids: Vec<i32>,
    mut wait: impl FnMut(i32) -> i32,
    mut sleep: impl FnMut(Duration),
    mut elapsed: impl FnMut() -> Duration,
) {
    let mut remaining = pids;
    while !remaining.is_empty() {
        remaining.retain(|&pid| wait(pid) == 0);
        if remaining.is_empty() {
            break;
        }
        let interval = if elapsed() < REAP_FIRST_WINDOW {
            REAP_FIRST_INTERVAL
        } else {
            REAP_LATER_INTERVAL
        };
        sleep(interval);
    }
}

fn waitpid_once(pid: i32) -> i32 {
    // SAFETY: waitpid only reports on the named child; WNOHANG never
    // blocks and never touches any other child.
    unsafe {
        let mut status: libc::c_int = 0;
        libc::waitpid(pid, &mut status, libc::WNOHANG)
    }
}

fn parse_children_list(content: &str) -> Vec<i32> {
    let mut pids = Vec::new();
    for token in content.split_ascii_whitespace() {
        if let Ok(pid) = token.parse::<i64>()
            && (1..=i64::from(i32::MAX)).contains(&pid)
            && !pids.contains(&(pid as i32))
        {
            pids.push(pid as i32);
        }
    }
    pids
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = PathBuf::from(".tmp").join(format!(
                "single-instance-{}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, AtomicOrdering::Relaxed),
                nanos % 1_000_000
            ));
            fs::create_dir_all(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
        fn app_dir(&self) -> PathBuf {
            self.0.join(crate::identifiers::APP)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn first_copy_acquires_second_is_held_and_the_lock_releases_on_drop() {
        let scratch = Scratch::new();
        let app_dir = scratch.app_dir();
        let first = try_acquire_at(&app_dir);
        assert!(matches!(first, InstanceLockOutcome::Acquired(_)));
        assert!(matches!(
            try_acquire_at(&app_dir),
            InstanceLockOutcome::Held
        ));
        // The descriptor is CLOEXEC, so an update exec releases the lock.
        if let InstanceLockOutcome::Acquired(lock) = first {
            // SAFETY: fcntl F_GETFD only reads the descriptor's flags.
            let flags = unsafe { libc::fcntl(lock.file.as_raw_fd(), libc::F_GETFD) };
            assert_ne!(flags & libc::FD_CLOEXEC, 0, "lock fd must be CLOEXEC");
            drop(lock);
        }
        // Dropping releases the flock; the file itself stays.
        assert!(app_dir.join(LOCK_FILE_NAME).exists());
        assert!(matches!(
            try_acquire_at(&app_dir),
            InstanceLockOutcome::Acquired(_)
        ));
        assert_eq!(
            fs::symlink_metadata(app_dir.join(LOCK_FILE_NAME))
                .unwrap()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn a_symlink_lock_file_is_refused_and_its_target_untouched() {
        let scratch = Scratch::new();
        let app_dir = scratch.app_dir();
        fs::create_dir_all(&app_dir).unwrap();
        fs::set_permissions(&app_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let target = scratch.0.join("target.txt");
        fs::write(&target, b"target-bytes").unwrap();
        std::os::unix::fs::symlink(&target, app_dir.join(LOCK_FILE_NAME)).unwrap();
        assert!(matches!(
            try_acquire_at(&app_dir),
            InstanceLockOutcome::Unavailable
        ));
        assert!(
            fs::symlink_metadata(app_dir.join(LOCK_FILE_NAME))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(&target).unwrap(), b"target-bytes");
    }

    #[test]
    fn an_open_mode_lock_file_and_an_open_directory_are_refused() {
        let scratch = Scratch::new();
        let app_dir = scratch.app_dir();
        fs::create_dir_all(&app_dir).unwrap();
        fs::set_permissions(&app_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(app_dir.join(LOCK_FILE_NAME), b"").unwrap();
        fs::set_permissions(
            app_dir.join(LOCK_FILE_NAME),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(matches!(
            try_acquire_at(&app_dir),
            InstanceLockOutcome::Unavailable
        ));
        fs::set_permissions(&app_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            try_acquire_at(&app_dir),
            InstanceLockOutcome::Unavailable
        ));
    }

    fn fake_acquired() -> InstanceLockOutcome {
        InstanceLockOutcome::Acquired(InstanceLock {
            file: File::open("/dev/null").unwrap(),
        })
    }

    #[test]
    fn an_open_directory_alone_is_refused() {
        let scratch = Scratch::new();
        let app_dir = scratch.app_dir();
        fs::create_dir_all(&app_dir).unwrap();
        fs::set_permissions(&app_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            try_acquire_at(&app_dir),
            InstanceLockOutcome::Unavailable
        ));
        assert!(
            !app_dir.join(LOCK_FILE_NAME).exists(),
            "no lock file may be created in a refused directory"
        );
    }

    #[test]
    fn acquire_or_show_opens_when_the_lock_frees_before_the_next_request() {
        let mut locks = vec![
            InstanceLockOutcome::Held,
            InstanceLockOutcome::Held,
            fake_acquired(),
        ]
        .into_iter();
        let mut requests = 0;
        let decision = acquire_or_show_with(
            Duration::from_secs(5),
            &mut || locks.next().unwrap(),
            &mut |_timeout| {
                requests += 1;
                ShowAttempt::NoAnswer
            },
        );
        assert!(matches!(decision, SingleInstanceDecision::Open(Some(_))));
        assert_eq!(requests, 2, "one request per held round");
    }

    #[test]
    fn acquire_or_show_shows_and_stops_on_a_definitive_error() {
        for (attempt, shown) in [(ShowAttempt::Shown, true), (ShowAttempt::Error, false)] {
            let mut attempt = Some(attempt);
            let decision = acquire_or_show_with(
                Duration::from_secs(5),
                &mut || InstanceLockOutcome::Held,
                &mut |_timeout| attempt.take().expect("one request is enough"),
            );
            assert_eq!(matches!(decision, SingleInstanceDecision::Shown), shown);
            assert_eq!(
                matches!(decision, SingleInstanceDecision::AlreadyOpen),
                !shown
            );
        }
    }

    #[test]
    fn a_copy_that_quits_right_after_answering_leaves_the_new_one_open() {
        for attempt in [ShowAttempt::Shown, ShowAttempt::Error] {
            let mut attempt = Some(attempt);
            // Still held when it answers and at the first look afterwards.
            let mut locks = vec![
                InstanceLockOutcome::Held,
                InstanceLockOutcome::Held,
                fake_acquired(),
            ]
            .into_iter();
            let decision = acquire_or_show_with(
                Duration::from_secs(5),
                &mut || locks.next().unwrap(),
                &mut |_timeout| attempt.take().expect("one request is enough"),
            );
            assert!(matches!(decision, SingleInstanceDecision::Open(Some(_))));
        }
    }

    #[test]
    fn only_a_busy_listener_is_asked_again() {
        assert!(!show_error(r#"{"protocol":1,"error":"busy"}"#));
        assert!(show_error(r#"{"protocol":1,"error":"not_allowed"}"#));
        assert!(show_error(
            r#"{"protocol":1,"reply":{"id":"a","error":"busy"}}"#
        ));
    }

    #[test]
    fn dropping_the_lock_releases_it_from_a_copied_descriptor() {
        let scratch = Scratch::new();
        let app_dir = scratch.app_dir();
        let InstanceLockOutcome::Acquired(lock) = try_acquire_at(&app_dir) else {
            panic!("the first copy takes the lock");
        };
        let copied = lock.file.try_clone().unwrap();
        drop(lock);
        assert!(matches!(
            try_acquire_at(&app_dir),
            InstanceLockOutcome::Acquired(_)
        ));
        drop(copied);
    }

    #[test]
    fn acquire_or_show_gives_up_at_the_deadline() {
        let started = Instant::now();
        let decision = acquire_or_show_with(
            Duration::from_millis(250),
            &mut || InstanceLockOutcome::Held,
            &mut |_timeout| ShowAttempt::NoAnswer,
        );
        assert!(matches!(decision, SingleInstanceDecision::AlreadyOpen));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn acquire_or_show_opens_without_a_lock_when_the_directory_is_unavailable() {
        let decision = acquire_or_show_with(
            Duration::from_secs(5),
            &mut || InstanceLockOutcome::Unavailable,
            &mut |_timeout| panic!("no request without a private directory"),
        );
        assert!(matches!(decision, SingleInstanceDecision::Open(None)));
    }

    #[test]
    fn acquire_or_show_keeps_asking_a_copy_that_is_still_opening() {
        let mut attempts = 0;
        let decision = acquire_or_show_with(
            Duration::from_secs(5),
            &mut || InstanceLockOutcome::Held,
            &mut |timeout| {
                attempts += 1;
                assert!(timeout <= SHOW_PANEL_ATTEMPT_TIMEOUT);
                if attempts < 3 {
                    ShowAttempt::NoAnswer
                } else {
                    ShowAttempt::Shown
                }
            },
        );
        assert!(matches!(decision, SingleInstanceDecision::Shown));
        assert_eq!(attempts, 3);
    }

    #[test]
    fn children_list_parsing_keeps_only_positive_unique_pids() {
        assert_eq!(parse_children_list(""), Vec::<i32>::new());
        assert_eq!(
            parse_children_list("  12 34 12 0 -1 abc 9999999999\n"),
            vec![12, 34]
        );
    }

    #[test]
    fn reaper_keeps_retrying_until_each_pid_is_reaped_or_gone() {
        // Pid 11 exits on the third attempt; pid 12 is already gone.
        let mut attempts: std::collections::HashMap<i32, usize> = Default::default();
        let mut sleeps = Vec::new();
        reap_until_done(
            vec![11, 12],
            |pid| {
                let count = attempts.entry(pid).or_default();
                *count += 1;
                match pid {
                    11 if *count < 3 => 0,
                    11 => 11,
                    _ => -1,
                }
            },
            |interval| sleeps.push(interval),
            || Duration::ZERO,
        );
        assert_eq!(attempts[&11], 3);
        assert_eq!(attempts[&12], 1);
        assert_eq!(sleeps, [REAP_FIRST_INTERVAL, REAP_FIRST_INTERVAL]);
    }

    #[test]
    fn reaper_widens_the_interval_after_the_first_minute() {
        let mut elapsed_calls = 0;
        let mut attempts = 0;
        let mut sleeps = Vec::new();
        reap_until_done(
            vec![42],
            |_pid| {
                attempts += 1;
                if attempts < 3 { 0 } else { 42 }
            },
            |interval| sleeps.push(interval),
            || {
                elapsed_calls += 1;
                if elapsed_calls < 2 {
                    Duration::ZERO
                } else {
                    Duration::from_secs(61)
                }
            },
        );
        assert_eq!(attempts, 3);
        assert_eq!(sleeps, [REAP_FIRST_INTERVAL, REAP_LATER_INTERVAL]);
    }

    #[test]
    fn waitpid_once_reports_only_the_named_child() {
        let mut first = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        let mut second = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(200));
        // waitpid(-1) would report the lower-pid first child here.
        assert_eq!(waitpid_once(second.id() as i32), second.id() as i32);
        assert_eq!(waitpid_once(first.id() as i32), first.id() as i32);
        let _ = first.try_wait();
        let _ = second.try_wait();
    }
}
