//! Single-instance lock, show request and inherited-child reaping
//! against real processes. The lock/show/reap functions under test are
//! the ones `desktop::run` calls; the holder child is this test binary
//! re-run as a helper, so no window or tray is needed.
#![cfg(target_os = "linux")]

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use vpnt::ctl::{Listener, Pending};
use vpnt::single_instance::{
    InstanceLockOutcome, SingleInstanceDecision, acquire_or_show, try_acquire_instance_lock,
};

const HELPER_ENV: &str = "VPNT_SINGLE_INSTANCE_HELPER";
const OUTCOME_ENV: &str = "VPNT_SINGLE_INSTANCE_OUTCOME";
const HOLD_MS_ENV: &str = "VPNT_SINGLE_INSTANCE_HOLD_MS";
const RESOLVE_ENV: &str = "VPNT_SINGLE_INSTANCE_RESOLVE";
const EXEC_ENV: &str = "VPNT_EXEC_HELPER";
const EXEC_PHASE_ENV: &str = "VPNT_EXEC_PHASE";
const EXEC_PID_ENV: &str = "VPNT_EXEC_INHERITED_PID";

/// Helper mode: take the lock for real, record the outcome, and hold
/// an acquired lock until the parent kills the process — or for
/// `HOLD_MS_ENV` milliseconds when that is set.
#[test]
fn single_instance_helper() {
    if std::env::var_os(RESOLVE_ENV).is_some() {
        let outcome_path = PathBuf::from(std::env::var_os(OUTCOME_ENV).unwrap());
        let word = match acquire_or_show() {
            vpnt::single_instance::SingleInstanceDecision::Open(_) => "open",
            vpnt::single_instance::SingleInstanceDecision::Shown => "shown",
            vpnt::single_instance::SingleInstanceDecision::AlreadyOpen => "already-open",
        };
        fs::write(&outcome_path, word).unwrap();
        std::process::exit(0);
    }
    if std::env::var_os(HELPER_ENV).is_none() {
        return;
    }
    let outcome_path = PathBuf::from(std::env::var_os(OUTCOME_ENV).unwrap());
    let word = match try_acquire_instance_lock() {
        InstanceLockOutcome::Acquired(_lock) => {
            fs::write(&outcome_path, "acquired").unwrap();
            if let Ok(hold_ms) = std::env::var(HOLD_MS_ENV) {
                std::thread::sleep(Duration::from_millis(hold_ms.parse().unwrap()));
                std::process::exit(0);
            }
            loop {
                std::thread::sleep(Duration::from_secs(30));
            }
        }
        InstanceLockOutcome::Held => "held",
        InstanceLockOutcome::Unavailable => "unavailable",
    };
    fs::write(&outcome_path, word).unwrap();
    std::process::exit(0);
}

/// `exec` helper, phase 1: spawn a child that exits one second from
/// now, then `exec` this same test binary. Phase 2 (after the `exec`):
/// start the production reaper, prove a new child still delivers its
/// exit to its creator, and prove the inherited child is reaped.
#[test]
fn single_instance_exec_helper() {
    if std::env::var_os(EXEC_ENV).is_none() {
        return;
    }
    use std::os::unix::process::CommandExt;
    let outcome_path = PathBuf::from(std::env::var_os(OUTCOME_ENV).unwrap());
    let pid_path = PathBuf::from(std::env::var_os(EXEC_PID_ENV).unwrap());
    if std::env::var_os(EXEC_PHASE_ENV).is_none() {
        let child = Command::new("/bin/sh")
            .args(["-c", "sleep 1; exit 0"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        fs::write(&pid_path, child.id().to_string()).unwrap();
        std::mem::forget(child);
        let error = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "single_instance_exec_helper", "--nocapture"])
            .env(EXEC_ENV, "1")
            .env(EXEC_PHASE_ENV, "2")
            .env(OUTCOME_ENV, &outcome_path)
            .env(EXEC_PID_ENV, &pid_path)
            .exec();
        panic!("exec failed: {error}");
    }
    vpnt::single_instance::start_inherited_reaper();
    // A child created after the exec: its exit must reach its creator.
    let mut new_child = Command::new("/bin/sh")
        .args(["-c", "exit 3"])
        .spawn()
        .unwrap();
    assert_eq!(new_child.wait().unwrap().code(), Some(3));
    let inherited: u32 = fs::read_to_string(&pid_path)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Path::new(&format!("/proc/{inherited}")).exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !Path::new(&format!("/proc/{inherited}")).exists(),
        "the inherited child must be reaped after the exec"
    );
    fs::write(&outcome_path, "ok").unwrap();
    std::process::exit(0);
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // Short: the socket under it must stay under the 108-byte sun_path
        // limit from the worktree root.
        let path = std::env::current_dir().unwrap().join(".tmp").join(format!(
            "si{}-{}",
            std::process::id() % 1000,
            nanos % 10_000
        ));
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
    fn app_dir(&self) -> PathBuf {
        self.0.join(vpnt::identifiers::APP)
    }
    fn socket(&self) -> PathBuf {
        self.app_dir().join("ctl.sock")
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn spawn_holder(scratch: &Scratch, name: &str) -> (Child, PathBuf) {
    spawn_holder_hold(scratch, name, None)
}

fn spawn_holder_hold(scratch: &Scratch, name: &str, hold_ms: Option<u64>) -> (Child, PathBuf) {
    let outcome = scratch.0.join(format!("{name}.outcome"));
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", "single_instance_helper", "--nocapture"])
        .env(HELPER_ENV, "1")
        .env(OUTCOME_ENV, &outcome)
        .env("XDG_RUNTIME_DIR", &scratch.0)
        .env("HOME", &scratch.0)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    if let Some(hold_ms) = hold_ms {
        command.env(HOLD_MS_ENV, hold_ms.to_string());
    }
    let child = command.spawn().unwrap();
    (child, outcome)
}

fn spawn_resolver(scratch: &Scratch, name: &str) -> (Child, PathBuf) {
    let outcome = scratch.0.join(format!("{name}.outcome"));
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "single_instance_helper", "--nocapture"])
        .env(RESOLVE_ENV, "1")
        .env(OUTCOME_ENV, &outcome)
        .env("XDG_RUNTIME_DIR", &scratch.0)
        .env("HOME", &scratch.0)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    (child, outcome)
}

fn wait_outcome(path: &Path) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(word) = fs::read_to_string(path) {
            return word.trim().to_owned();
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("no outcome at {}", path.display());
}

/// One test at a time: they share the environment, and the production reaper
/// collects every child of this process, also one the other test waits for.
fn alone() -> std::sync::MutexGuard<'static, ()> {
    static ALONE: Mutex<()> = Mutex::new(());
    ALONE.lock().unwrap_or_else(|error| error.into_inner())
}

#[test]
fn lock_show_and_reap_against_real_processes() {
    let scratch = Scratch::new();
    let _alone = alone();
    // The show request resolves its socket from the real environment.
    // SAFETY: `alone` keeps the other test that uses the environment out.
    unsafe { std::env::set_var("XDG_RUNTIME_DIR", &scratch.0) };
    // E2: two openings at once leave exactly one holder.
    let (first, first_outcome) = spawn_holder(&scratch, "first");
    let (second, second_outcome) = spawn_holder(&scratch, "second");
    let words = [wait_outcome(&first_outcome), wait_outcome(&second_outcome)];
    assert_eq!(
        words.iter().filter(|w| **w == "acquired").count(),
        1,
        "{words:?}"
    );
    assert!(words.contains(&"held".to_owned()), "{words:?}");
    let (mut holder, mut other) = if words[0] == "acquired" {
        (first, second)
    } else {
        (second, first)
    };
    let _ = other.wait();
    // E3: killing the holder releases the flock, the lock file stays,
    // and the next opening acquires it with no cleanup.
    holder.kill().unwrap();
    let _ = holder.wait();
    assert!(scratch.app_dir().join("instance.lock").exists());
    let (mut third, third_outcome) = spawn_holder(&scratch, "third");
    assert_eq!(wait_outcome(&third_outcome), "acquired");
    third.kill().unwrap();
    let _ = third.wait();

    // E2: the holder exits one second after the new copy starts; the
    // new copy retries the lock and opens instead of giving up.
    let (mut releasing, releasing_outcome) = spawn_holder_hold(&scratch, "releasing", Some(1000));
    assert_eq!(wait_outcome(&releasing_outcome), "acquired");
    let (mut resolver, resolver_outcome) = spawn_resolver(&scratch, "resolver");
    assert_eq!(wait_outcome(&resolver_outcome), "open");
    let _ = releasing.wait();
    let _ = resolver.wait();

    // E6: the real listener takes show_panel and the production
    // request reports Shown, with the exact command on the wire.
    let received: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&received);
    let listener = Listener::spawn(&scratch.socket(), move |pending: Pending| {
        recorded.lock().unwrap().push((*pending.body).clone());
        let reply = format!(r#"{{"id":"{}"}}"#, pending.id);
        let _ = pending.reply.send(reply);
    })
    .unwrap();
    let held = try_acquire_instance_lock();
    assert!(matches!(held, InstanceLockOutcome::Acquired(_)));
    assert!(matches!(acquire_or_show(), SingleInstanceDecision::Shown));
    drop(held);
    assert_eq!(received.lock().unwrap().len(), 1);
    let body: serde_json::Value = serde_json::from_str(&received.lock().unwrap()[0]).unwrap();
    assert_eq!(body["command"], serde_json::json!({"type": "show_panel"}));
    drop(listener);

    // E5: an exited child is reaped by the production reaper thread,
    // which reads /proc/self/task/<tid>/children on this thread.
    let mut exited = Command::new("/bin/sh")
        .args(["-c", "exit 0"])
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(200));
    vpnt::single_instance::start_inherited_reaper();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Path::new(&format!("/proc/{}", exited.id())).exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !Path::new(&format!("/proc/{}", exited.id())).exists(),
        "the exited inherited child must be reaped"
    );
    let _ = exited.try_wait();
    let mut live = Command::new("/usr/bin/sleep").arg("30").spawn().unwrap();
    assert_eq!(live.try_wait().unwrap(), None);
    live.kill().unwrap();
    let _ = live.wait();
    // SAFETY: same reason as the set above.
    unsafe { std::env::remove_var("XDG_RUNTIME_DIR") };
}

#[test]
fn exec_reaps_the_inherited_child_and_keeps_new_children() {
    let _alone = alone();
    let scratch = Scratch::new();
    let outcome = scratch.0.join("exec.outcome");
    let pid_path = scratch.0.join("exec.pid");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "single_instance_exec_helper", "--nocapture"])
        .env(EXEC_ENV, "1")
        .env(OUTCOME_ENV, &outcome)
        .env(EXEC_PID_ENV, &pid_path)
        .env("XDG_RUNTIME_DIR", &scratch.0)
        .env("HOME", &scratch.0)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(0));
    assert_eq!(fs::read_to_string(&outcome).unwrap().trim(), "ok");
    let inherited: u32 = fs::read_to_string(&pid_path)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        !Path::new(&format!("/proc/{inherited}")).exists(),
        "the inherited child must be gone after the exec"
    );
}
