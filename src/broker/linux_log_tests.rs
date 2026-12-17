//! Linux app-log wiring (VPT-73 fatia B, E1/E3/E4): the BROKER sink goes
//! to `<app_dir>/logs/app.log` through the shared sink writer, rotated
//! once per process; any refusal falls back silently to stderr and the
//! broker still starts. Test fixtures inject directory and owner, so no
//! test ever writes the real user data directory.

use super::TEST_APP_LOG;
use super::*;
use crate::secrets::SecretError;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::sync::atomic::AtomicU64;

static NEXT: AtomicU64 = AtomicU64::new(0);

/// The broker must not touch credentials on the startup path under test.
struct NoSecrets;
impl SecretStore for NoSecrets {
    fn contains(&self, _: &str, _: VpnKind) -> Result<bool, SecretError> {
        panic!("app-log startup must not query the keychain")
    }
    fn load(&self, _: &str, _: VpnKind) -> Result<Credentials, SecretError> {
        panic!("app-log startup must not load credentials")
    }
    fn save(&self, _: &str, _: VpnKind, _: &Credentials) -> Result<(), SecretError> {
        panic!("app-log startup must not save credentials")
    }
    fn remove(&self, _: &str, _: VpnKind) -> Result<(), SecretError> {
        panic!("app-log startup must not remove credentials")
    }
}

struct AppLogFixture {
    /// The resolved app directory (`.../vpnt`), injected as the sink state.
    app_dir: std::path::PathBuf,
    root: std::path::PathBuf,
    owner: u32,
}
impl AppLogFixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "vpnt-linux-app-log-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let app_dir = root.join("vpnt");
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::set_permissions(&app_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self {
            app_dir,
            root,
            owner: unsafe { libc::geteuid() },
        }
    }
    fn log(&self) -> std::path::PathBuf {
        self.app_dir.join("logs").join("app.log")
    }
    fn previous(&self) -> std::path::PathBuf {
        self.app_dir.join("logs").join("app.previous.log")
    }
    fn logs_dir(&self) -> std::path::PathBuf {
        self.app_dir.join("logs")
    }
    /// A valid `logs/` (0700, owned) already holding one previous run.
    fn seed_previous_run(&self) {
        std::fs::create_dir(self.logs_dir()).unwrap();
        std::fs::set_permissions(self.logs_dir(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(self.log(), b"previous run\n").unwrap();
        std::fs::set_permissions(self.log(), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}
impl Drop for AppLogFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn runtime_with_app_log(
    sink: &std::sync::Arc<diagnostic_sink::StderrSink>,
    fixture: &AppLogFixture,
) -> Broker<NoSecrets> {
    let retry = retry::Retry::fixture({
        let sink = std::sync::Arc::clone(sink);
        move || {
            assert!(
                sink.is_prepared(),
                "broker must prepare diagnostics before retry"
            );
            Err(Error::Missing)
        }
    });
    TEST_STARTUP.with(|startup| *startup.borrow_mut() = Some((std::sync::Arc::clone(sink), retry)));
    TEST_APP_LOG.with(|log| *log.borrow_mut() = Some((fixture.app_dir.clone(), fixture.owner)));
    Broker::runtime(NoSecrets)
}

fn record_broker_line(sink: &std::sync::Arc<diagnostic_sink::StderrSink>, line: &str) {
    let mut reference: &diagnostic_sink::StderrSink = sink;
    diagnostic_sink::Sink::record(&mut reference, line.to_owned());
}

fn poll_log_contains(path: &std::path::Path, needle: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        if text.contains(needle) || Instant::now() >= deadline {
            return text;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn linux_app_log_receives_broker_lines_with_rotation_timestamp_and_redaction() {
    let fixture = AppLogFixture::new();
    fixture.seed_previous_run();
    let sink = std::sync::Arc::new(diagnostic_sink::StderrSink::new("fixture-broker"));
    let _broker = runtime_with_app_log(&sink, &fixture);
    record_broker_line(&sink, "broker plain line");
    record_broker_line(&sink, "token=abcdef secret");
    let text = poll_log_contains(&fixture.log(), "[linha redigida]");
    assert!(text.contains("broker plain line"), "{text}");
    assert!(text.contains("[linha redigida]"), "{text}");
    assert!(!text.contains("abcdef"), "{text}");
    let first = text.lines().next().unwrap();
    let bytes = first.as_bytes();
    assert!(
        bytes.len() > 9 && bytes[2] == b':' && bytes[5] == b':' && bytes[8] == b' ',
        "{first}"
    );
    assert_eq!(
        std::fs::read_to_string(fixture.previous()).unwrap(),
        "previous run\n",
        "the previous run rotates to app.previous.log before the first line"
    );
    assert!(
        !fixture.app_dir.join("profiles").exists(),
        "the log path must never create profiles/"
    );
}

#[test]
fn linux_app_log_second_runtime_on_the_same_sink_does_not_rotate() {
    let fixture = AppLogFixture::new();
    fixture.seed_previous_run();
    let sink = std::sync::Arc::new(diagnostic_sink::StderrSink::new("fixture-broker"));
    let _first = runtime_with_app_log(&sink, &fixture);
    record_broker_line(&sink, "first broker run");
    let text = poll_log_contains(&fixture.log(), "first broker run");
    assert!(text.contains("first broker run"), "{text}");
    let _second = runtime_with_app_log(&sink, &fixture);
    assert_eq!(
        std::fs::read_to_string(fixture.previous()).unwrap(),
        "previous run\n",
        "a second runtime on the prepared sink must not rotate the live file"
    );
    record_broker_line(&sink, "second broker run");
    let text = poll_log_contains(&fixture.log(), "second broker run");
    assert!(text.contains("first broker run"), "{text}");
    assert!(text.contains("second broker run"), "{text}");
    assert_eq!(
        std::fs::read_to_string(fixture.previous()).unwrap(),
        "previous run\n"
    );
}

#[test]
fn linux_app_log_symlink_falls_back_to_stderr_and_leaves_the_target() {
    let fixture = AppLogFixture::new();
    std::fs::create_dir(fixture.logs_dir()).unwrap();
    std::fs::set_permissions(fixture.logs_dir(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let sentinel = fixture.root.join("sentinel");
    std::fs::write(&sentinel, b"unchanged").unwrap();
    symlink(&sentinel, fixture.log()).unwrap();
    let sink = std::sync::Arc::new(diagnostic_sink::StderrSink::new("fixture-broker"));
    let _broker = runtime_with_app_log(&sink, &fixture);
    assert!(
        sink.is_prepared(),
        "fallback sink must be prepared on stderr"
    );
    record_broker_line(&sink, "still received without error");
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"unchanged");
    assert!(
        std::fs::symlink_metadata(fixture.log())
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(!fixture.previous().exists());
}

#[test]
fn linux_app_log_open_logs_dir_falls_back_and_broker_still_starts() {
    let fixture = AppLogFixture::new();
    std::fs::create_dir(fixture.logs_dir()).unwrap();
    std::fs::set_permissions(fixture.logs_dir(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let sink = std::sync::Arc::new(diagnostic_sink::StderrSink::new("fixture-broker"));
    let _broker = runtime_with_app_log(&sink, &fixture);
    assert!(
        sink.is_prepared(),
        "fallback sink must be prepared on stderr"
    );
    record_broker_line(&sink, "still received without error");
    assert!(!fixture.log().exists(), "an open logs/ must not be adopted");
    assert_eq!(
        std::fs::symlink_metadata(fixture.logs_dir())
            .unwrap()
            .mode()
            & 0o7777,
        0o755,
        "a refused logs/ is never repaired"
    );
}
