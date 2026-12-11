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
