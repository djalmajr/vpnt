//! Linux helper-log wiring (VPT-73 slice A, E1/E3): the ENGINE sink goes to
//! `<app_dir>/logs/helper.log` through the Slice-1 writer, and any refusal
//! falls back to stderr while the engine still starts.

use super::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::sync::{atomic::AtomicU64, mpsc};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct NoopAttempt;
impl Attempt for NoopAttempt {
    fn start(&mut self, _: &AtomicBool, _: Instant) -> Result<(), Failure> {
        Ok(())
    }
    fn ready(&mut self) -> Result<bool, Failure> {
        Ok(true)
    }
    fn healthy(&mut self) -> Result<(), Failure> {
        Ok(())
    }
    fn probe(&mut self, _: &AtomicBool, _: Duration) -> Result<bool, Failure> {
        Ok(true)
    }
    fn cleanup(&mut self) -> bool {
        true
    }
}

struct StartupFactory(Arc<crate::diagnostic_sink::StderrSink>);
impl Factory for StartupFactory {
    type Attempt = NoopAttempt;
    fn create(
        &self,
        _: Profile,
        _: u32,
        _: u64,
        _: Credentials,
        _: Arc<AtomicBool>,
    ) -> Self::Attempt {
        panic!("the startup fixture cannot connect");
    }
    fn idle(&self) -> bool {
        assert!(
            self.0.is_prepared(),
            "engine must prepare diagnostics at startup"
        );
        true
    }
}

struct LinuxHelperLogFixture {
    /// The resolved app directory (`.../vpnt`), passed as the sink state.
    app_dir: std::path::PathBuf,
    root: std::path::PathBuf,
    owner: u32,
}
impl LinuxHelperLogFixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "vpnt-linux-helper-log-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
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
        self.app_dir.join("logs").join("helper.log")
    }
    fn previous(&self) -> std::path::PathBuf {
        self.app_dir.join("logs").join("helper.previous.log")
    }
    fn logs_dir(&self) -> std::path::PathBuf {
        self.app_dir.join("logs")
    }
}
impl Drop for LinuxHelperLogFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn run_engine_with_helper_log(
    sink: &Arc<crate::diagnostic_sink::StderrSink>,
    fixture: &LinuxHelperLogFixture,
) {
    let (input, requests) = mpsc::sync_channel(1);
    let (output, _replies) = mpsc::sync_channel(1);
    drop(input);
    let mut options = RunOptions::new(Timing::default());
    options.sink = Some(Arc::clone(sink));
    options.helper_log = Some((fixture.app_dir.clone(), fixture.owner));
    let result = run_with_exit(
        StartupFactory(Arc::clone(sink)),
        501,
        Vec::new(),
        requests,
        output,
        options,
    );
    assert_eq!(result, Ok(()), "engine must start whatever the log does");
}

fn record_engine_line(sink: &Arc<crate::diagnostic_sink::StderrSink>, line: &str) {
    let mut reference: &crate::diagnostic_sink::StderrSink = sink;
    crate::diagnostic_sink::Sink::record(&mut reference, line.to_owned());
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
fn linux_helper_log_receives_engine_lines_with_timestamp_and_redaction() {
    let fixture = LinuxHelperLogFixture::new();
    let sink = Arc::new(crate::diagnostic_sink::StderrSink::new("fixture-engine"));
    run_engine_with_helper_log(&sink, &fixture);
    record_engine_line(&sink, "engine plain line");
    record_engine_line(&sink, "token=abcdef");
    let text = poll_log_contains(&fixture.log(), "[linha redigida]");
    assert!(text.contains("engine plain line"), "{text}");
    assert!(!text.contains("abcdef"), "{text}");
    let first = text.lines().next().unwrap();
    let bytes = first.as_bytes();
    assert!(
        bytes.len() > 9 && bytes[2] == b':' && bytes[5] == b':' && bytes[8] == b' ',
        "{first}"
    );
    assert!(
        !fixture.app_dir.join("profiles").exists(),
        "the log path must never create profiles/"
    );
}

#[test]
fn linux_helper_log_second_start_on_the_same_sink_does_not_rotate() {
    let fixture = LinuxHelperLogFixture::new();
    let sink = Arc::new(crate::diagnostic_sink::StderrSink::new("fixture-engine"));
    run_engine_with_helper_log(&sink, &fixture);
    record_engine_line(&sink, "first engine run");
    let text = poll_log_contains(&fixture.log(), "first engine run");
    assert!(text.contains("first engine run"), "{text}");
    run_engine_with_helper_log(&sink, &fixture);
    assert!(
        !fixture.previous().exists(),
        "second start on the same sink must not create helper.previous.log"
    );
    record_engine_line(&sink, "second engine run");
    let text = poll_log_contains(&fixture.log(), "second engine run");
    assert!(text.contains("first engine run"), "{text}");
    assert!(text.contains("second engine run"), "{text}");
    assert!(!fixture.previous().exists());
}

#[test]
fn linux_helper_log_symlink_falls_back_to_stderr_and_leaves_the_target() {
    let fixture = LinuxHelperLogFixture::new();
    std::fs::create_dir(fixture.logs_dir()).unwrap();
    std::fs::set_permissions(fixture.logs_dir(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let sentinel = fixture.root.join("sentinel");
    std::fs::write(&sentinel, b"unchanged").unwrap();
    symlink(&sentinel, fixture.log()).unwrap();
    let sink = Arc::new(crate::diagnostic_sink::StderrSink::new("fixture-engine"));
    run_engine_with_helper_log(&sink, &fixture);
    assert!(
        sink.is_prepared(),
        "fallback sink must be prepared on stderr"
    );
    record_engine_line(&sink, "still received without error");
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"unchanged");
    assert!(
        std::fs::symlink_metadata(fixture.log())
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[test]
fn linux_helper_log_open_logs_dir_falls_back_and_engine_still_starts() {
    let fixture = LinuxHelperLogFixture::new();
    std::fs::create_dir(fixture.logs_dir()).unwrap();
    std::fs::set_permissions(fixture.logs_dir(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let sink = Arc::new(crate::diagnostic_sink::StderrSink::new("fixture-engine"));
    run_engine_with_helper_log(&sink, &fixture);
    assert!(
        sink.is_prepared(),
        "fallback sink must be prepared on stderr"
    );
    record_engine_line(&sink, "still received without error");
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
