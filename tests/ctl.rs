//! `vpnt ctl` against a fixture listener on a private runtime directory.
#![cfg(unix)]

use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use vpnt::ctl::{Listener, Pending};

const PROFILE: &str = r#"{"id":"fixture-a","name":"Alpha","kind":"ipsec","gateway":"vpn.example.com","username":"alice","networks":["10.0.0.0/8"],"port":443,"certificate":"","probeHost":"probe.example.com","probePort":443,"probeMethod":"ping_tcp"}"#;

/// A private runtime directory the CLI and the fixture listener share.
struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // Short on every host: a macOS temp_dir() would push the socket
        // path past the 104-byte `sun_path` limit.
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let _ = label;
        let root = PathBuf::from("/tmp").join(format!(
            "vcc{}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            nanos % 1_000_000
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        // macOS resolves the socket under $HOME/Library/Application Support.
        #[cfg(target_os = "macos")]
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(root.join("Library").join("Application Support"))
            .unwrap();
        Self { root }
    }

    /// The directory `vpnt ctl` resolves its socket under on this host.
    fn base(&self) -> PathBuf {
        #[cfg(target_os = "macos")]
        return self.root.join("Library").join("Application Support");
        #[cfg(not(target_os = "macos"))]
        return self.root.clone();
    }

    fn socket(&self) -> PathBuf {
        self.base().join(vpnt::identifiers::APP).join("ctl.sock")
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_vpnt"))
            .arg("ctl")
            .args(args)
            .env("XDG_RUNTIME_DIR", &self.root)
            .env("HOME", &self.root)
            .output()
            .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A listener that answers `get_snapshot` with one fixed profile and echoes the
/// saved profile back, recording every request body it receives.
fn spawn_fixture(
    path: &Path,
    recorded: Arc<Mutex<Vec<String>>>,
    profile: &'static str,
) -> Listener {
    Listener::spawn(path, move |pending: Pending| {
        recorded.lock().unwrap().push(pending.body.clone());
        let body: serde_json::Value = serde_json::from_str(&pending.body).unwrap();
        let profile = if body["command"]["type"] == "save_profile" {
            body["command"]["profile"].clone()
        } else {
            serde_json::from_str(profile).unwrap()
        };
        let reply = format!(
            r#"{{"id":"{}","snapshot":{{"demo":false,"vpns":[{{"profile":{profile},"state":"off"}}]}}}}"#,
            pending.id
        );
        let _ = pending.reply.send(reply);
    })
    .unwrap()
}

#[test]
fn status_prints_one_line_per_profile_and_exits_zero() {
    let fixture = Fixture::new("status");
    let snapshot = r#"{"demo":false,"vpns":[
        {"profile":{"id":"fixture-a","name":"Alpha","kind":"ipsec"},"state":"connected"},
        {"profile":{"id":"fixture-b","name":"Beta","kind":"ovpn"},"state":"off"}]}"#;
    let listener = Listener::spawn(&fixture.socket(), move |pending: Pending| {
        let reply = format!(r#"{{"id":"{}","snapshot":{snapshot}}}"#, pending.id);
        let _ = pending.reply.send(reply);
    })
    .unwrap();
    let output = fixture.run(&["status"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "fixture-a\tAlpha\tipsec\tconnected\nfixture-b\tBeta\tovpn\toff\n"
    );
    assert!(output.stderr.is_empty(), "{}", stderr(&output));
    drop(listener);
}

#[test]
fn without_a_listener_the_cli_reports_the_app_is_not_running() {
    let fixture = Fixture::new("missing");
    let output = fixture.run(&["status"]);
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: VPN Tray is not running\n"
    );
}

#[test]
fn set_networks_sends_the_edited_profile_and_prints_the_read_back() {
    let fixture = Fixture::new("set-networks");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_by_listener = Arc::clone(&recorded);
    let listener = spawn_fixture(&fixture.socket(), recorded_by_listener, PROFILE);
    let output = fixture.run(&[
        "profile",
        "set-networks",
        "Alpha",
        "192.0.2.0/24",
        "198.51.100.0/24",
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "fixture-a\tnetworks=192.0.2.0/24,198.51.100.0/24\n"
    );
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.len(), 2, "{recorded:?}");
    let first: serde_json::Value = serde_json::from_str(&recorded[0]).unwrap();
    assert_eq!(
        first["command"],
        serde_json::json!({"type": "get_snapshot"})
    );
    let second: serde_json::Value = serde_json::from_str(&recorded[1]).unwrap();
    assert_eq!(second["command"]["type"], "save_profile");
    assert!(second["command"].get("ovpn_config").is_none(), "{second}");
    assert_eq!(
        second["command"]["profile"]["networks"],
        serde_json::json!(["192.0.2.0/24", "198.51.100.0/24"])
    );
    assert_eq!(second["command"]["profile"]["id"], "fixture-a");
    assert_eq!(second["command"]["profile"]["name"], "Alpha");
    assert_eq!(
        second["command"]["profile"]["probeHost"],
        "probe.example.com"
    );
    // The request id routes the reply and stays inside the bridge shape.
    assert!(second.get("locale").is_none(), "{second}");
    let id = second["id"].as_str().unwrap();
    assert!(id.starts_with("ctl-") && id.len() <= 64, "{id}");
    assert!(
        id.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
        "{id}"
    );
    drop(listener);
}

#[test]
fn status_json_reads_a_reply_well_over_the_request_limit() {
    let fixture = Fixture::new("big-reply");
    let padding = "x".repeat(100_000);
    let snapshot = format!(r#"{{"demo":false,"vpns":[],"padding":"{padding}"}}"#);
    let listener = Listener::spawn(&fixture.socket(), move |pending: Pending| {
        let reply = format!(r#"{{"id":"{}","snapshot":{snapshot}}}"#, pending.id);
        let _ = pending.reply.send(reply);
    })
    .unwrap();
    let output = fixture.run(&["status", "--json"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.len() > 100_000, "stdout was {} bytes", stdout.len());
    let printed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(
        printed["padding"].as_str().unwrap().len(),
        100_000,
        "the end-to-end reply must survive the listener and the client"
    );
    drop(listener);
}

/// A listener that answers each `request_quit` from a fixed script of quit
/// fragments, recording every request body it receives.
fn spawn_quit_fixture(
    path: &Path,
    recorded: Arc<Mutex<Vec<String>>>,
    script: Vec<&'static str>,
) -> Listener {
    let queue = Arc::new(Mutex::new(std::collections::VecDeque::from(script)));
    Listener::spawn(path, move |pending: Pending| {
        recorded.lock().unwrap().push(pending.body.clone());
        let quit = queue
            .lock()
            .unwrap()
            .pop_front()
            .expect("the fake server was asked for more replies than scripted");
        let reply = format!(r#"{{"id":"{}","quit":{quit}}}"#, pending.id);
        let _ = pending.reply.send(reply);
    })
    .unwrap()
}

const CONFIRM_ALPHA: &str = r#"{"type":"confirm","targets":[{"id":"fixture-a","name":"Alpha"}]}"#;

#[test]
fn quit_against_an_exit_reply_exits_zero_and_prints_nothing() {
    let fixture = Fixture::new("quit-exit");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_quit_fixture(
        &fixture.socket(),
        Arc::clone(&recorded),
        vec![r#"{"type":"exit"}"#],
    );
    let output = fixture.run(&["quit"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(output.stdout.is_empty(), "{}", stderr(&output));
    assert!(output.stderr.is_empty(), "{}", stderr(&output));
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    let body: serde_json::Value = serde_json::from_str(&recorded[0]).unwrap();
    assert_eq!(
        body["command"],
        serde_json::json!({"type": "request_quit"}),
        "the unconfirmed quit must carry no confirmed_ids"
    );
    drop(listener);
}

#[test]
fn quit_against_a_confirm_reply_exits_one_and_lists_the_targets_on_stderr() {
    let fixture = Fixture::new("quit-confirm");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_quit_fixture(
        &fixture.socket(),
        Arc::clone(&recorded),
        vec![CONFIRM_ALPHA],
    );
    let output = fixture.run(&["quit"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: confirmation_required\nfixture-a\tAlpha\n"
    );
    // No second request: nothing was confirmed or disconnected.
    assert_eq!(recorded.lock().unwrap().len(), 1);
    drop(listener);
}

#[test]
fn quit_disconnect_sends_exactly_the_returned_ids_and_exits_zero() {
    let fixture = Fixture::new("quit-disconnect");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let confirm_two = r#"{"type":"confirm","targets":[{"id":"fixture-a","name":"Alpha"},{"id":"fixture-b","name":"Beta"}]}"#;
    let listener = spawn_quit_fixture(
        &fixture.socket(),
        Arc::clone(&recorded),
        vec![confirm_two, r#"{"type":"exit"}"#],
    );
    let output = fixture.run(&["quit", "--disconnect"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(output.stdout.is_empty(), "{}", stderr(&output));
    assert!(output.stderr.is_empty(), "{}", stderr(&output));
    let recorded = recorded.lock().unwrap();
    assert_eq!(recorded.len(), 2, "{recorded:?}");
    let first: serde_json::Value = serde_json::from_str(&recorded[0]).unwrap();
    assert_eq!(
        first["command"],
        serde_json::json!({"type": "request_quit"})
    );
    let second: serde_json::Value = serde_json::from_str(&recorded[1]).unwrap();
    assert_eq!(
        second["command"],
        serde_json::json!({
            "type": "request_quit",
            "confirmed_ids": ["fixture-a", "fixture-b"],
        })
    );
    drop(listener);
}

#[test]
fn quit_disconnect_against_a_changed_selection_exits_one_with_the_new_targets() {
    let fixture = Fixture::new("quit-changed");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_quit_fixture(
        &fixture.socket(),
        Arc::clone(&recorded),
        vec![CONFIRM_ALPHA, CONFIRM_ALPHA],
    );
    let output = fixture.run(&["quit", "--disconnect"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: confirmation_changed\nfixture-a\tAlpha\n"
    );
    assert_eq!(recorded.lock().unwrap().len(), 2);
    drop(listener);
}

#[test]
fn an_answered_error_code_exits_one_with_the_code_on_stderr() {
    let fixture = Fixture::new("error-code");
    let listener = Listener::spawn(&fixture.socket(), move |pending: Pending| {
        let reply = format!(r#"{{"id":"{}","error":"not_found"}}"#, pending.id);
        let _ = pending.reply.send(reply);
    })
    .unwrap();
    let output = fixture.run(&["connect", "missing-profile"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: not_found\n"
    );
    drop(listener);
}
