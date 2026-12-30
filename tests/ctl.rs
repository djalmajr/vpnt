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
        self.run_with_tz(args, None)
    }

    fn run_with_tz(&self, args: &[&str], tz: Option<&str>) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vpnt"));
        command
            .arg("ctl")
            .args(args)
            .env("XDG_RUNTIME_DIR", &self.root)
            .env("HOME", &self.root);
        if let Some(tz) = tz {
            command.env("TZ", tz);
        }
        command.output().unwrap()
    }

    fn run_with_stdin(&self, args: &[&str], stdin: &[u8]) -> Output {
        use std::io::Write;
        use std::process::Stdio;
        let mut child = Command::new(env!("CARGO_BIN_EXE_vpnt"))
            .arg("ctl")
            .args(args)
            .env("XDG_RUNTIME_DIR", &self.root)
            .env("HOME", &self.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(stdin).unwrap();
        child.wait_with_output().unwrap()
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
        recorded.lock().unwrap().push((*pending.body).clone());
        let body: serde_json::Value = serde_json::from_str(pending.body.as_str()).unwrap();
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

const BETA_PROFILE: &str = r#"{"id":"fixture-b","name":"Beta","kind":"ovpn"}"#;
const ALPHA_LOG: &str = r#"[{"timestamp":0,"state":"off"},{"timestamp":1700000000,"state":"failed","failure":{"code":"backend_failure","step":"routes"}}]"#;
const BASE_PREFS: &str = r#"{"interval":30,"notify":false,"reconnect":true,"startup":false}"#;

fn verb_snapshot(demo: bool, preferences: &str, vpns: &str) -> String {
    format!(r#"{{"demo":{demo},"preferences":{preferences},"vpns":[{vpns}]}}"#)
}

fn alpha_vpn(state: &str) -> String {
    format!(r#"{{"profile":{PROFILE},"state":"{state}","log":{ALPHA_LOG}}}"#)
}

fn beta_vpn(state: &str) -> String {
    format!(r#"{{"profile":{BETA_PROFILE},"state":"{state}"}}"#)
}

/// Alpha as the snapshot reports it after a secret was stored for it.
fn alpha_vpn_stored(state: &str) -> String {
    format!(
        r#"{{"profile":{PROFILE},"state":"{state}","hasPassword":true,"hasPsk":false,"log":{ALPHA_LOG}}}"#
    )
}

/// A fixture for the VPT-76 verbs: answers `get_snapshot` with Alpha (carrying
/// a log) and Beta, echoes `set_preferences`, drops Alpha on
/// `remove_profile`, and scripts two error codes (`unavailable` for a probe
/// of Beta, `startup_requires_approval` when startup is switched on).
fn spawn_verb_fixture(path: &Path, recorded: Arc<Mutex<Vec<String>>>, demo: bool) -> Listener {
    Listener::spawn(path, move |pending: Pending| {
        recorded.lock().unwrap().push((*pending.body).clone());
        let body: serde_json::Value = serde_json::from_str(pending.body.as_str()).unwrap();
        let command = &body["command"];
        let reply_for =
            |snapshot: String| format!(r#"{{"id":"{}","snapshot":{snapshot}}}"#, pending.id);
        let reply = match command["type"].as_str().unwrap_or_default() {
            "get_snapshot" => reply_for(verb_snapshot(
                demo,
                BASE_PREFS,
                &format!("{},{}", alpha_vpn("off"), beta_vpn("off")),
            )),
            "disconnect_all" => reply_for(verb_snapshot(
                false,
                BASE_PREFS,
                &format!("{},{}", alpha_vpn("disconnecting"), beta_vpn("off")),
            )),
            "reconnect" => {
                let vpns = if command["id"] == "fixture-b" {
                    beta_vpn("connecting")
                } else {
                    format!(
                        r#"{{"profile":{PROFILE},"state":"connecting"}},{}"#,
                        beta_vpn("off")
                    )
                };
                reply_for(verb_snapshot(false, BASE_PREFS, &vpns))
            }
            "probe" => {
                if command["id"] == "fixture-b" {
                    format!(r#"{{"id":"{}","error":"unavailable"}}"#, pending.id)
                } else {
                    reply_for(verb_snapshot(
                        false,
                        BASE_PREFS,
                        &format!("{},{}", alpha_vpn("connected"), beta_vpn("off")),
                    ))
                }
            }
            "remove_profile" => reply_for(verb_snapshot(false, BASE_PREFS, &beta_vpn("off"))),
            "set_preferences" => {
                if command["preferences"]["startup"] == true {
                    format!(
                        r#"{{"id":"{}","error":"startup_requires_approval"}}"#,
                        pending.id
                    )
                } else {
                    let preferences = command["preferences"].to_string();
                    reply_for(verb_snapshot(
                        false,
                        &preferences,
                        &format!("{},{}", alpha_vpn("off"), beta_vpn("off")),
                    ))
                }
            }
            _ => reply_for(verb_snapshot(false, BASE_PREFS, "")),
        };
        let _ = pending.reply.send(reply);
    })
    .unwrap()
}

const GAMMA_PROFILE: &str = r#"{"id":"fixture-c","name":"Gamma","kind":"ovpn","gateway":"vpn.example.test","username":"","networks":[],"port":1194,"certificate":"","probeHost":"probe.example.com","probePort":8443,"probeMethod":"ping_tcp","ovpn":{"certificateId":"00aa","module":"/fixture/token.so","tls":"pkcs1_only"}}"#;
const OVPN_CONTENT: &str = "remote vpn.example.test 1194\n<ca>\nFAKE-CA\n</ca>\n";

/// A fixture for the slice-B verbs: echoes a saved profile into the reply
/// snapshot, stores secrets (refusing the fixture password `fixture-refused`),
/// and answers an ovpn inspection. `demo` turns the snapshot demo on.
fn spawn_slice_b_fixture(path: &Path, recorded: Arc<Mutex<Vec<String>>>, demo: bool) -> Listener {
    Listener::spawn(path, move |pending: Pending| {
        recorded.lock().unwrap().push((*pending.body).clone());
        let body: serde_json::Value = serde_json::from_str(pending.body.as_str()).unwrap();
        let command = &body["command"];
        let reply_for =
            |snapshot: String| format!(r#"{{"id":"{}","snapshot":{snapshot}}}"#, pending.id);
        let reply = match command["type"].as_str().unwrap_or_default() {
            "get_snapshot" => reply_for(verb_snapshot(
                demo,
                BASE_PREFS,
                &format!("{},{}", alpha_vpn("off"), beta_vpn("off")),
            )),
            "save_profile" => {
                let saved = format!(r#"{{"profile":{},"state":"off"}}"#, command["profile"]);
                reply_for(verb_snapshot(false, BASE_PREFS, &saved))
            }
            "save_secrets" => {
                if command["password"] == "fixture-refused" {
                    format!(r#"{{"id":"{}","error":"invalid_secret"}}"#, pending.id)
                } else {
                    reply_for(verb_snapshot(
                        false,
                        BASE_PREFS,
                        &format!("{},{}", alpha_vpn_stored("off"), beta_vpn("off")),
                    ))
                }
            }
            "inspect_ovpn" => format!(
                r#"{{"id":"{}","ovpn":{{"name":"Fixture","gateway":"vpn.example.test","port":1194}}}}"#,
                pending.id
            ),
            _ => reply_for(verb_snapshot(false, BASE_PREFS, "")),
        };
        let _ = pending.reply.send(reply);
    })
    .unwrap()
}

#[test]
fn profile_save_sends_the_document_and_prints_id_and_name() {
    let fixture = Fixture::new("profile-save");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_b_fixture(&fixture.socket(), Arc::clone(&recorded), false);
    let file = fixture.root.join("gamma.json");
    fs::write(&file, GAMMA_PROFILE).unwrap();
    let output = fixture.run(&["profile", "save", "--file", file.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "fixture-c\tGamma\n"
    );
    let commands = recorded_commands(&recorded);
    assert_eq!(commands.len(), 2, "{commands:?}");
    assert_eq!(commands[0], serde_json::json!({"type": "get_snapshot"}));
    assert_eq!(
        commands[1],
        serde_json::json!({"type": "save_profile", "profile": serde_json::from_str::<serde_json::Value>(GAMMA_PROFILE).unwrap()})
    );
    drop(listener);
}

#[test]
fn profile_save_with_ovpn_file_sends_its_content() {
    let fixture = Fixture::new("profile-save-ovpn");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_b_fixture(&fixture.socket(), Arc::clone(&recorded), false);
    let profile_file = fixture.root.join("gamma.json");
    fs::write(&profile_file, GAMMA_PROFILE).unwrap();
    let ovpn_file = fixture.root.join("vpn.ovpn");
    fs::write(&ovpn_file, OVPN_CONTENT).unwrap();
    let output = fixture.run(&[
        "profile",
        "save",
        "--file",
        profile_file.to_str().unwrap(),
        "--ovpn-file",
        ovpn_file.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "fixture-c\tGamma\n"
    );
    let commands = recorded_commands(&recorded);
    assert_eq!(commands[1]["ovpn_config"], OVPN_CONTENT);
    assert_eq!(commands[1]["profile"]["id"], "fixture-c");
    drop(listener);
}

#[test]
fn profile_save_refuses_demo_and_oversize_inputs_before_the_save() {
    let fixture = Fixture::new("profile-save-demo");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_b_fixture(&fixture.socket(), Arc::clone(&recorded), true);
    let file = fixture.root.join("gamma.json");
    fs::write(&file, GAMMA_PROFILE).unwrap();
    let output = fixture.run(&["profile", "save", "--file", file.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: demo_mode\n"
    );
    assert_eq!(recorded_commands(&recorded).len(), 1);
    drop(listener);

    // An oversize document is refused before the listener is ever contacted.
    let fixture = Fixture::new("profile-save-oversize");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_b_fixture(&fixture.socket(), Arc::clone(&recorded), false);
    let file = fixture.root.join("big.json");
    fs::write(
        &file,
        format!(r#"{{"id":"fixture-c","name":"{}"}}"#, "x".repeat(66_000)),
    )
    .unwrap();
    let output = fixture.run(&["profile", "save", "--file", file.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: too_large\n"
    );
    assert!(recorded.lock().unwrap().is_empty());
    drop(listener);
}

#[test]
fn ovpn_inspect_prints_text_and_json_from_a_file_or_stdin() {
    let fixture = Fixture::new("ovpn-inspect");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_b_fixture(&fixture.socket(), Arc::clone(&recorded), false);
    let file = fixture.root.join("vpn.ovpn");
    fs::write(&file, OVPN_CONTENT).unwrap();
    let output = fixture.run(&["ovpn", "inspect", "--file", file.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "Fixture\tvpn.example.test\t1194\n"
    );
    let output = fixture.run(&[
        "ovpn",
        "inspect",
        "--file",
        file.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let printed: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&output.stdout).trim()).unwrap();
    assert_eq!(
        printed,
        serde_json::json!({"name": "Fixture", "gateway": "vpn.example.test", "port": 1194})
    );
    let commands = recorded_commands(&recorded);
    assert_eq!(commands.len(), 2, "{commands:?}");
    assert_eq!(
        commands[0],
        serde_json::json!({"type": "inspect_ovpn", "content": OVPN_CONTENT})
    );
    let output =
        fixture.run_with_stdin(&["ovpn", "inspect", "--file", "-"], OVPN_CONTENT.as_bytes());
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "Fixture\tvpn.example.test\t1194\n"
    );
    drop(listener);
}

#[test]
fn ovpn_inspect_prints_the_reply_detail_for_invalid_ovpn() {
    let fixture = Fixture::new("ovpn-inspect-detail");
    let listener = Listener::spawn(&fixture.socket(), move |pending: Pending| {
        let reply = format!(
            r#"{{"id":"{}","error":"invalid_ovpn","detail":"no_remote"}}"#,
            pending.id
        );
        let _ = pending.reply.send(reply);
    })
    .unwrap();
    let file = fixture.root.join("bad.ovpn");
    fs::write(&file, OVPN_CONTENT).unwrap();
    let output = fixture.run(&["ovpn", "inspect", "--file", file.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: invalid_ovpn: no_remote\n"
    );
    assert!(output.stdout.is_empty());
    drop(listener);
}

#[test]
fn ovpn_inspect_refuses_oversize_and_non_regular_inputs_before_the_socket() {
    let fixture = Fixture::new("ovpn-inspect-input");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_b_fixture(&fixture.socket(), Arc::clone(&recorded), false);
    let big = fixture.root.join("big.ovpn");
    fs::write(&big, "x".repeat(32 * 1024 + 1)).unwrap();
    let output = fixture.run(&["ovpn", "inspect", "--file", big.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: too_large\n"
    );
    let dir = fixture.root.join("adir");
    fs::create_dir(&dir).unwrap();
    let output = fixture.run(&["ovpn", "inspect", "--file", dir.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: not_regular_file\n"
    );
    assert!(recorded.lock().unwrap().is_empty());
    drop(listener);
}

#[test]
fn set_secrets_reads_stdin_and_never_prints_the_values() {
    let fixture = Fixture::new("set-secrets");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_b_fixture(&fixture.socket(), Arc::clone(&recorded), false);
    let output = fixture.run_with_stdin(
        &["profile", "set-secrets", "Alpha"],
        br#"{"password":"fixture-password","psk":"fixture-psk"}"#,
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(stdout, "fixture-a\tstored\n");
    assert!(!stdout.contains("fixture-password") && !stderr.contains("fixture-password"));
    assert!(!stdout.contains("fixture-psk") && !stderr.contains("fixture-psk"));
    let commands = recorded_commands(&recorded);
    assert_eq!(commands.len(), 2, "{commands:?}");
    assert_eq!(
        commands[1],
        serde_json::json!({"type": "save_secrets", "id": "fixture-a", "password": "fixture-password", "psk": "fixture-psk"})
    );
    drop(listener);
}

#[test]
fn set_secrets_errors_name_no_secret_and_demo_refuses_before_storing() {
    let fixture = Fixture::new("set-secrets-error");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_b_fixture(&fixture.socket(), Arc::clone(&recorded), false);
    let output = fixture.run_with_stdin(
        &["profile", "set-secrets", "Alpha"],
        br#"{"password":"fixture-refused"}"#,
    );
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: invalid_secret\n"
    );
    assert!(!String::from_utf8_lossy(&output.stderr).contains("fixture-refused"));
    let output = fixture.run_with_stdin(
        &["profile", "set-secrets", "Missing"],
        br#"{"password":"fixture-password"}"#,
    );
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: not_found\n"
    );
    assert!(!String::from_utf8_lossy(&output.stderr).contains("fixture-password"));
    drop(listener);

    let fixture = Fixture::new("set-secrets-demo");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_b_fixture(&fixture.socket(), Arc::clone(&recorded), true);
    let output = fixture.run_with_stdin(
        &["profile", "set-secrets", "Alpha"],
        br#"{"password":"fixture-password"}"#,
    );
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: demo_mode\n"
    );
    assert_eq!(recorded_commands(&recorded).len(), 1);
    drop(listener);
}

/// A slice-C snapshot: Alpha and Beta, a chosen helper state/operation,
/// and an optional route-diagnostic slot.
fn slice_c_snapshot(
    demo: bool,
    helper: &str,
    operation: Option<&str>,
    diagnostic: Option<serde_json::Value>,
) -> String {
    let operation_field = operation.map_or(String::new(), |operation| {
        format!(r#","componentOperation":"{operation}""#)
    });
    let diagnostic_field = diagnostic.map_or(String::new(), |diagnostic| {
        format!(r#","ovpnRouteDiagnostic":{diagnostic}"#)
    });
    format!(
        r#"{{"demo":{demo},"helper":"{helper}"{operation_field},"preferences":{BASE_PREFS},"vpns":[{},{}]{diagnostic_field}}}"#,
        alpha_vpn("off"),
        beta_vpn("off")
    )
}

fn route_diagnostic(
    profile_id: &str,
    destination: &str,
    status: &str,
    interface: Option<&str>,
) -> serde_json::Value {
    let mut diagnostic = serde_json::json!({
        "profileId": profile_id,
        "destination": destination,
        "status": status,
    });
    if let Some(interface) = interface {
        diagnostic["interface"] = serde_json::json!(interface);
        diagnostic["coverage"] = serde_json::json!("covered");
        diagnostic["configuration"] = serde_json::json!("applied");
    }
    diagnostic
}

/// A fixture for the slice-C verbs. Snapshot calls advance a route script:
/// the resolving snapshot carries no diagnostic, the first poll a ready
/// one for a foreign destination, the second the matching `pending`, and
/// later polls the matching `ready`. `list_certificates` for the module
/// `/fixture/refused.so` answers the app's `token_unavailable`.
fn spawn_slice_c_fixture(
    path: &Path,
    recorded: Arc<Mutex<Vec<String>>>,
    demo: bool,
    helper: &'static str,
    operation: Option<&'static str>,
) -> Listener {
    let snapshots = Arc::new(Mutex::new(0usize));
    Listener::spawn(path, move |pending: Pending| {
        recorded.lock().unwrap().push((*pending.body).clone());
        let body: serde_json::Value = serde_json::from_str(pending.body.as_str()).unwrap();
        let command = &body["command"];
        let reply_for =
            |snapshot: String| format!(r#"{{"id":"{}","snapshot":{snapshot}}}"#, pending.id);
        let reply = match command["type"].as_str().unwrap_or_default() {
            "get_snapshot" => {
                let count = {
                    let mut snapshots = snapshots.lock().unwrap();
                    *snapshots += 1;
                    *snapshots
                };
                let diagnostic = match count {
                    2 => Some(route_diagnostic(
                        "fixture-b",
                        "198.51.100.9",
                        "ready",
                        Some("vpnt9"),
                    )),
                    3 => Some(route_diagnostic(
                        "fixture-b",
                        "192.0.2.1",
                        "pending",
                        None,
                    )),
                    4.. => Some(route_diagnostic(
                        "fixture-b",
                        "192.0.2.1",
                        "ready",
                        Some("vpnt3"),
                    )),
                    _ => None,
                };
                reply_for(slice_c_snapshot(demo, helper, operation, diagnostic))
            }
            "list_certificates" => {
                if command["module"] == "/fixture/refused.so" {
                    format!(r#"{{"id":"{}","error":"token_unavailable"}}"#, pending.id)
                } else {
                    let certificates = serde_json::json!([
                        {"id": "01ab", "subject": "CN=Bad\tSubject\nLine", "issuer": "Fixture Issuer", "notAfter": "2030-01-01T00:00:00Z"},
                        {"id": "02cd"},
                    ]);
                    format!(
                        r#"{{"id":"{}","certificates":{certificates}}}"#,
                        pending.id
                    )
                }
            }
            "inspect_ovpn_route" => reply_for(slice_c_snapshot(
                false,
                helper,
                operation,
                Some(route_diagnostic(
                    "fixture-b",
                    "192.0.2.1",
                    "pending",
                    None,
                )),
            )),
            _ => reply_for(slice_c_snapshot(demo, helper, operation, None)),
        };
        let _ = pending.reply.send(reply);
    })
    .unwrap()
}

#[test]
fn helper_status_prints_the_helper_state_as_text_and_json() {
    let fixture = Fixture::new("helper-status");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_c_fixture(
        &fixture.socket(),
        Arc::clone(&recorded),
        false,
        "updating",
        Some("installing"),
    );
    let output = fixture.run(&["helper", "status"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "updating\tinstalling\n"
    );
    let output = fixture.run(&["helper", "status", "--json"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let printed: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&output.stdout).trim()).unwrap();
    assert_eq!(
        printed,
        serde_json::json!({"helper": "updating", "componentOperation": "installing"})
    );
    let commands = recorded_commands(&recorded);
    assert_eq!(commands.len(), 2, "{commands:?}");
    assert!(
        commands
            .iter()
            .all(|command| command["type"] == "get_snapshot")
    );
    drop(listener);

    let fixture = Fixture::new("helper-status-idle");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_c_fixture(
        &fixture.socket(),
        Arc::clone(&recorded),
        false,
        "installed",
        None,
    );
    let output = fixture.run(&["helper", "status"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(String::from_utf8_lossy(&output.stdout), "installed\n");
    let output = fixture.run(&["helper", "status", "--json"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let printed: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&output.stdout).trim()).unwrap();
    assert_eq!(printed, serde_json::json!({"helper": "installed"}));
    drop(listener);
}

#[test]
fn certificates_list_prints_text_and_json_and_surfaces_the_app_error() {
    let fixture = Fixture::new("certificates-list");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_c_fixture(
        &fixture.socket(),
        Arc::clone(&recorded),
        false,
        "installed",
        None,
    );
    let output = fixture.run(&["certificates", "list", "--module", "/fixture/module.so"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "01ab\tCN=Bad\\tSubject\\nLine\tFixture Issuer\t2030-01-01T00:00:00Z\n02cd\t-\t-\t-\n"
    );
    let output = fixture.run(&[
        "certificates",
        "list",
        "--module",
        "/fixture/module.so",
        "--json",
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let printed: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&output.stdout).trim()).unwrap();
    assert_eq!(printed[0]["subject"], "CN=Bad\tSubject\nLine");
    assert_eq!(printed[1]["id"], "02cd");
    let commands = recorded_commands(&recorded);
    assert_eq!(
        commands[0],
        serde_json::json!({"type": "list_certificates", "module": "/fixture/module.so"})
    );
    let output = fixture.run(&["certificates", "list", "--module", "/fixture/refused.so"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: token_unavailable\n"
    );
    drop(listener);
}

#[test]
fn certificates_list_is_answered_in_demo_mode_without_a_snapshot_check() {
    // The actor intercepts the listing before the demo dispatch, so ctl
    // sends it directly: only the listing itself crosses the socket.
    let fixture = Fixture::new("certificates-demo");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_c_fixture(
        &fixture.socket(),
        Arc::clone(&recorded),
        true,
        "installed",
        None,
    );
    let output = fixture.run(&["certificates", "list", "--module", "/fixture/module.so"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let commands = recorded_commands(&recorded);
    assert_eq!(commands.len(), 1, "{commands:?}");
    assert_eq!(commands[0]["type"], "list_certificates");
    drop(listener);
}

#[cfg(target_os = "linux")]
#[test]
fn ovpn_inspect_route_polls_past_pending_and_foreign_until_ready() {
    let fixture = Fixture::new("inspect-route");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_c_fixture(
        &fixture.socket(),
        Arc::clone(&recorded),
        false,
        "installed",
        None,
    );
    let output = fixture.run(&["ovpn", "inspect-route", "Beta", "192.0.2.1"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "fixture-b\t192.0.2.1\tready\tvpnt3\tcovered\tapplied\n"
    );
    let commands = recorded_commands(&recorded);
    let types: Vec<&str> = commands
        .iter()
        .map(|command| command["type"].as_str().unwrap())
        .collect();
    assert_eq!(
        types,
        [
            "get_snapshot",
            "inspect_ovpn_route",
            "get_snapshot",
            "get_snapshot",
            "get_snapshot"
        ]
    );
    assert_eq!(
        commands[1],
        serde_json::json!({"type": "inspect_ovpn_route", "id": "fixture-b", "destination": "192.0.2.1"})
    );
    drop(listener);

    let fixture = Fixture::new("inspect-route-json");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_c_fixture(
        &fixture.socket(),
        Arc::clone(&recorded),
        false,
        "installed",
        None,
    );
    let output = fixture.run(&["ovpn", "inspect-route", "Beta", "192.0.2.1", "--json"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let printed: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&output.stdout).trim()).unwrap();
    assert_eq!(
        printed,
        serde_json::json!({"profileId": "fixture-b", "destination": "192.0.2.1", "status": "ready", "interface": "vpnt3", "coverage": "covered", "configuration": "applied"})
    );
    drop(listener);
}

#[cfg(target_os = "linux")]
#[test]
fn ovpn_inspect_route_refuses_demo_mode_before_sending_the_command() {
    let fixture = Fixture::new("inspect-route-demo");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_c_fixture(
        &fixture.socket(),
        Arc::clone(&recorded),
        true,
        "installed",
        None,
    );
    let output = fixture.run(&["ovpn", "inspect-route", "Alpha", "192.0.2.1"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: demo_mode\n"
    );
    let commands = recorded_commands(&recorded);
    assert_eq!(commands.len(), 1, "{commands:?}");
    assert_eq!(commands[0], serde_json::json!({"type": "get_snapshot"}));
    drop(listener);
}

#[cfg(target_os = "linux")]
#[test]
fn ovpn_inspect_route_stalled_poll_ends_at_the_bound_as_timeout() {
    // The fixture answers the resolving snapshot and the inspect command
    // (pending), then never answers a poll read again. The verb must end
    // at its 10 s bound with `error: timeout` (exit 1), not after a
    // fresh full read timeout as a transport error.
    let fixture = Fixture::new("inspect-route-stalled");
    let snapshots = Arc::new(Mutex::new(0usize));
    let held: Arc<Mutex<Vec<Pending>>> = Arc::new(Mutex::new(Vec::new()));
    let held_by_listener = Arc::clone(&held);
    let listener = Listener::spawn(&fixture.socket(), move |pending: Pending| {
        let body: serde_json::Value = serde_json::from_str(pending.body.as_str()).unwrap();
        let reply_for =
            |snapshot: String| format!(r#"{{"id":"{}","snapshot":{snapshot}}}"#, pending.id);
        match body["command"]["type"].as_str().unwrap_or_default() {
            "get_snapshot" => {
                let count = {
                    let mut snapshots = snapshots.lock().unwrap();
                    *snapshots += 1;
                    *snapshots
                };
                if count == 1 {
                    let _ = pending.reply.send(reply_for(slice_c_snapshot(
                        false,
                        "installed",
                        None,
                        None,
                    )));
                } else {
                    // Stall: hold the request without ever replying.
                    held_by_listener.lock().unwrap().push(pending);
                }
            }
            "inspect_ovpn_route" => {
                let _ = pending.reply.send(reply_for(slice_c_snapshot(
                    false,
                    "installed",
                    None,
                    Some(route_diagnostic("fixture-b", "192.0.2.1", "pending", None)),
                )));
            }
            _ => {
                let _ =
                    pending
                        .reply
                        .send(reply_for(slice_c_snapshot(false, "installed", None, None)));
            }
        }
    })
    .unwrap();
    let started = std::time::Instant::now();
    let output = fixture.run(&["ovpn", "inspect-route", "Beta", "192.0.2.1"]);
    let elapsed = started.elapsed();
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(output.stdout.is_empty(), "{}", stderr(&output));
    assert_eq!(String::from_utf8_lossy(&output.stderr), "error: timeout\n");
    assert!(
        elapsed >= std::time::Duration::from_secs(9)
            && elapsed < std::time::Duration::from_secs(13),
        "{elapsed:?}"
    );
    drop(listener);
    drop(held);
}

#[test]
fn slice_c_usage_errors_never_touch_the_socket() {
    let fixture = Fixture::new("slice-c-usage");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_c_fixture(
        &fixture.socket(),
        Arc::clone(&recorded),
        false,
        "installed",
        None,
    );
    for args in [
        &["certificates", "list", "--module", "relative.so"][..],
        &["certificates", "list", "--module", ""][..],
        &["ovpn", "inspect-route", "Beta", "300.1.1.1"][..],
        &["ovpn", "inspect-route", "Beta", "::1"][..],
        &["ovpn", "inspect-route", "Beta", "192.0.2.1", "extra"][..],
        &["helper", "status", "extra"][..],
    ] {
        let output = fixture.run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
    assert!(recorded.lock().unwrap().is_empty());
    drop(listener);
}

const SLICE_D_LOG: &str = r#"[{"timestamp":7,"state":"dropped"}]"#;
const SLICE_D_LOG_GROWN: &str =
    r#"[{"timestamp":7,"state":"dropped"},{"timestamp":8,"state":"dropped"}]"#;

/// A slice-D snapshot: Alpha and Beta in chosen states, each with a
/// one-entry dropped log unless `beta_log` says otherwise.
fn slice_d_snapshot(
    demo: bool,
    helper: &str,
    alpha_state: &str,
    beta_state: &str,
    beta_log: &str,
) -> String {
    format!(
        r#"{{"demo":{demo},"helper":"{helper}","preferences":{BASE_PREFS},"vpns":[{{"profile":{PROFILE},"state":"{alpha_state}","log":{SLICE_D_LOG}}},{{"profile":{BETA_PROFILE},"state":"{beta_state}","log":{beta_log}}}]}}"#
    )
}

/// A fixture for the slice-D verbs: a dismiss of Beta is answered with a
/// grown log (the notice moved), a dismiss of any other profile with the
/// same identity it was sent; install reports `installed`, remove
/// `missing`.
fn spawn_slice_d_fixture(
    path: &Path,
    recorded: Arc<Mutex<Vec<String>>>,
    demo: bool,
    alpha_state: &'static str,
    beta_state: &'static str,
) -> Listener {
    Listener::spawn(path, move |pending: Pending| {
        recorded.lock().unwrap().push((*pending.body).clone());
        let body: serde_json::Value = serde_json::from_str(pending.body.as_str()).unwrap();
        let command = &body["command"];
        let reply_for =
            |snapshot: String| format!(r#"{{"id":"{}","snapshot":{snapshot}}}"#, pending.id);
        let reply = match command["type"].as_str().unwrap_or_default() {
            "get_snapshot" => reply_for(slice_d_snapshot(
                demo,
                "installed",
                alpha_state,
                beta_state,
                SLICE_D_LOG,
            )),
            "dismiss" => {
                let beta_log = if command["id"] == "fixture-b" {
                    SLICE_D_LOG_GROWN
                } else {
                    SLICE_D_LOG
                };
                reply_for(slice_d_snapshot(
                    false,
                    "installed",
                    alpha_state,
                    beta_state,
                    beta_log,
                ))
            }
            "install_helper" => reply_for(slice_d_snapshot(
                false,
                "installed",
                alpha_state,
                beta_state,
                SLICE_D_LOG,
            )),
            "remove_helper" => reply_for(slice_d_snapshot(
                false,
                "missing",
                alpha_state,
                beta_state,
                SLICE_D_LOG,
            )),
            _ => reply_for(slice_d_snapshot(
                demo,
                "installed",
                alpha_state,
                beta_state,
                SLICE_D_LOG,
            )),
        };
        let _ = pending.reply.send(reply);
    })
    .unwrap()
}

#[test]
fn dismiss_sends_the_identity_and_prints_the_state_when_unchanged() {
    let fixture = Fixture::new("dismiss");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_d_fixture(
        &fixture.socket(),
        Arc::clone(&recorded),
        false,
        "dropped",
        "dropped",
    );
    let output = fixture.run(&["dismiss", "Alpha"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "fixture-a\tdropped\n"
    );
    let commands = recorded_commands(&recorded);
    assert_eq!(commands.len(), 2, "{commands:?}");
    assert_eq!(
        commands[1],
        serde_json::json!({"type": "dismiss", "id": "fixture-a", "state": "dropped", "log_len": 1, "last_timestamp": 7})
    );
    drop(listener);
}

#[test]
fn dismiss_a_moved_notice_or_demo_mode_never_prints_success() {
    let fixture = Fixture::new("dismiss-changed");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_d_fixture(
        &fixture.socket(),
        Arc::clone(&recorded),
        false,
        "dropped",
        "dropped",
    );
    let output = fixture.run(&["dismiss", "Beta"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: notice_changed\n"
    );
    drop(listener);

    let fixture = Fixture::new("dismiss-demo");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_d_fixture(
        &fixture.socket(),
        Arc::clone(&recorded),
        true,
        "dropped",
        "dropped",
    );
    let output = fixture.run(&["dismiss", "Alpha"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: demo_mode\n"
    );
    assert_eq!(recorded_commands(&recorded).len(), 1);
    drop(listener);
}

#[test]
fn helper_install_and_remove_print_the_reply_helper_once() {
    let fixture = Fixture::new("helper-install");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_d_fixture(
        &fixture.socket(),
        Arc::clone(&recorded),
        false,
        "off",
        "off",
    );
    let output = fixture.run(&["helper", "install"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(String::from_utf8_lossy(&output.stdout), "installed\n");
    let output = fixture.run(&["helper", "remove", "--yes"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(String::from_utf8_lossy(&output.stdout), "missing\n");
    let commands = recorded_commands(&recorded);
    let types: Vec<&str> = commands
        .iter()
        .map(|command| command["type"].as_str().unwrap())
        .collect();
    assert_eq!(
        types,
        [
            "get_snapshot",
            "install_helper",
            "get_snapshot",
            "remove_helper"
        ]
    );
    drop(listener);
}

#[cfg(not(target_os = "linux"))]
#[test]
fn helper_remove_refuses_a_profile_that_is_not_off_before_sending() {
    let fixture = Fixture::new("helper-remove-connected");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_d_fixture(
        &fixture.socket(),
        Arc::clone(&recorded),
        false,
        "connected",
        "off",
    );
    let output = fixture.run(&["helper", "remove", "--yes"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: component_busy\n"
    );
    let commands = recorded_commands(&recorded);
    assert_eq!(commands.len(), 1, "{commands:?}");
    assert_eq!(commands[0], serde_json::json!({"type": "get_snapshot"}));
    drop(listener);
}

#[cfg(not(target_os = "linux"))]
#[test]
fn helper_remove_refuses_cleanup_unconfirmed_before_sending() {
    let fixture = Fixture::new("helper-remove-cleanup-unconfirmed");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_d_fixture(
        &fixture.socket(),
        Arc::clone(&recorded),
        false,
        "cleanup_unconfirmed",
        "off",
    );
    let output = fixture.run(&["helper", "remove", "--yes"]);
    assert_eq!(output.status.code(), Some(6), "{}", stderr(&output));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: component_cleanup_unconfirmed\n"
    );
    let commands = recorded_commands(&recorded);
    assert_eq!(commands.len(), 1, "{commands:?}");
    assert_eq!(commands[0], serde_json::json!({"type": "get_snapshot"}));
    drop(listener);
}

#[cfg(target_os = "linux")]
#[test]
fn helper_remove_on_linux_goes_straight_to_the_app_when_connected() {
    // On Linux there is no component flow to protect: `--yes` sends the
    // command without the connected pre-flight (the real app answers
    // `unsupported`; this fixture answers its success snapshot).
    let fixture = Fixture::new("helper-remove-linux-connected");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_d_fixture(
        &fixture.socket(),
        Arc::clone(&recorded),
        false,
        "connected",
        "off",
    );
    let output = fixture.run(&["helper", "remove", "--yes"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(String::from_utf8_lossy(&output.stdout), "missing\n");
    let commands = recorded_commands(&recorded);
    let types: Vec<&str> = commands
        .iter()
        .map(|command| command["type"].as_str().unwrap())
        .collect();
    assert_eq!(types, ["get_snapshot", "remove_helper"]);
    drop(listener);
}

#[test]
fn slice_d_usage_and_demo_refusals_never_send_the_command() {
    let fixture = Fixture::new("slice-d-usage");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_slice_d_fixture(
        &fixture.socket(),
        Arc::clone(&recorded),
        false,
        "off",
        "off",
    );
    for args in [
        &["helper", "remove"][..],
        &["helper", "remove", "--bogus"][..],
        &["dismiss"][..],
        &["dismiss", "Alpha", "extra"][..],
        &["helper", "install", "extra"][..],
    ] {
        let output = fixture.run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
    assert!(recorded.lock().unwrap().is_empty());
    drop(listener);

    let fixture = Fixture::new("slice-d-demo");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener =
        spawn_slice_d_fixture(&fixture.socket(), Arc::clone(&recorded), true, "off", "off");
    for args in [
        &["helper", "install"][..],
        &["helper", "remove", "--yes"][..],
    ] {
        let output = fixture.run(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "error: demo_mode\n",
            "{args:?}"
        );
    }
    let commands = recorded_commands(&recorded);
    assert_eq!(commands.len(), 2, "{commands:?}");
    assert!(
        commands
            .iter()
            .all(|command| command["type"] == "get_snapshot")
    );
    drop(listener);
}

fn recorded_commands(recorded: &Arc<Mutex<Vec<String>>>) -> Vec<serde_json::Value> {
    recorded
        .lock()
        .unwrap()
        .iter()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap()["command"].clone())
        .collect()
}

#[test]
fn disconnect_all_sends_the_command_and_prints_one_line_per_profile() {
    let fixture = Fixture::new("disconnect-all");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_verb_fixture(&fixture.socket(), Arc::clone(&recorded), false);
    let output = fixture.run(&["disconnect-all"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "fixture-a\tdisconnecting\nfixture-b\toff\n"
    );
    let commands = recorded_commands(&recorded);
    assert_eq!(commands.len(), 2, "{commands:?}");
    assert_eq!(commands[0], serde_json::json!({"type": "get_snapshot"}));
    assert_eq!(commands[1], serde_json::json!({"type": "disconnect_all"}));
    drop(listener);
}

#[test]
fn disconnect_all_json_prints_the_reply_snapshot() {
    let fixture = Fixture::new("disconnect-all-json");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_verb_fixture(&fixture.socket(), Arc::clone(&recorded), false);
    let output = fixture.run(&["disconnect-all", "--json"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    let printed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(printed["vpns"][0]["state"], "disconnecting");
    assert_eq!(printed["vpns"][1]["profile"]["id"], "fixture-b");
    drop(listener);
}

#[test]
fn reconnect_and_probe_send_the_resolved_id_and_print_the_state() {
    let fixture = Fixture::new("reconnect");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_verb_fixture(&fixture.socket(), Arc::clone(&recorded), false);
    let output = fixture.run(&["reconnect", "Beta"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "fixture-b\tconnecting\n"
    );
    let commands = recorded_commands(&recorded);
    assert_eq!(
        commands[1],
        serde_json::json!({"type": "reconnect", "id": "fixture-b"})
    );
    drop(listener);

    let fixture = Fixture::new("probe");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_verb_fixture(&fixture.socket(), Arc::clone(&recorded), false);
    let output = fixture.run(&["probe", "Alpha"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "fixture-a\tconnected\n"
    );
    let commands = recorded_commands(&recorded);
    assert_eq!(
        commands[1],
        serde_json::json!({"type": "probe", "id": "fixture-a"})
    );
    drop(listener);
}

#[test]
fn probe_error_code_passes_through_with_exit_one() {
    let fixture = Fixture::new("probe-error");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_verb_fixture(&fixture.socket(), Arc::clone(&recorded), false);
    let output = fixture.run(&["probe", "Beta"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: unavailable\n"
    );
    drop(listener);
}

#[test]
fn profile_remove_sends_the_resolved_id_and_prints_removed() {
    let fixture = Fixture::new("profile-remove");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_verb_fixture(&fixture.socket(), Arc::clone(&recorded), false);
    let output = fixture.run(&["profile", "remove", "Alpha"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "fixture-a\tremoved\n"
    );
    let commands = recorded_commands(&recorded);
    assert_eq!(commands.len(), 2, "{commands:?}");
    assert_eq!(
        commands[1],
        serde_json::json!({"type": "remove_profile", "id": "fixture-a"})
    );
    drop(listener);
}

#[test]
fn mutating_verbs_refuse_demo_mode_before_sending_the_command() {
    for args in [
        &["disconnect-all"][..],
        &["reconnect", "Alpha"][..],
        &["probe", "Alpha"][..],
        &["profile", "remove", "Alpha"][..],
        &["prefs", "set", "interval", "60"][..],
    ] {
        let fixture = Fixture::new("demo-refusal");
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let listener = spawn_verb_fixture(&fixture.socket(), Arc::clone(&recorded), true);
        let output = fixture.run(args);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{args:?}: {}",
            stderr(&output)
        );
        assert!(output.stdout.is_empty(), "{args:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "error: demo_mode\n",
            "{args:?}"
        );
        // Only the snapshot that revealed demo mode was sent.
        let commands = recorded_commands(&recorded);
        assert_eq!(commands.len(), 1, "{args:?}: {commands:?}");
        assert_eq!(commands[0], serde_json::json!({"type": "get_snapshot"}));
        drop(listener);
    }
}

#[test]
fn log_prints_local_timestamps_with_the_failure_step_and_code() {
    let fixture = Fixture::new("log");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_verb_fixture(&fixture.socket(), Arc::clone(&recorded), false);
    let output = fixture.run_with_tz(&["log", "Alpha"], Some("America/Sao_Paulo"));
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "1969-12-31T21:00:00-03:00\toff\n2023-11-14T19:13:20-03:00\tfailed\troutes:backend_failure\n"
    );
    let commands = recorded_commands(&recorded);
    assert_eq!(commands.len(), 1, "{commands:?}");
    drop(listener);
}

#[test]
fn log_json_prints_the_raw_array_and_read_verbs_work_in_demo() {
    let fixture = Fixture::new("log-json");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_verb_fixture(&fixture.socket(), Arc::clone(&recorded), true);
    let output = fixture.run(&["log", "Alpha", "--json"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let printed: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&output.stdout).trim()).unwrap();
    assert_eq!(
        printed,
        serde_json::from_str::<serde_json::Value>(ALPHA_LOG).unwrap()
    );
    // The text form never shows a demo history as a real tunnel's.
    let output = fixture.run(&["log", "Alpha"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(
        String::from_utf8_lossy(&output.stdout).starts_with("demo mode\n"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    drop(listener);
}

#[test]
fn prefs_get_prints_the_fields_and_the_document_as_json() {
    let fixture = Fixture::new("prefs-get");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_verb_fixture(&fixture.socket(), Arc::clone(&recorded), false);
    let output = fixture.run(&["prefs", "get"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "interval\t30\nnotify\toff\nreconnect\ton\nstartup\toff\n"
    );
    let output = fixture.run(&["prefs", "get", "--json"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let printed: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&output.stdout).trim()).unwrap();
    assert_eq!(
        printed,
        serde_json::json!({"interval": 30, "notify": false, "reconnect": true, "startup": false})
    );
    drop(listener);
}

#[test]
fn prefs_set_sends_the_full_document_from_the_snapshot_and_prints_the_result() {
    let fixture = Fixture::new("prefs-set");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_verb_fixture(&fixture.socket(), Arc::clone(&recorded), false);
    let output = fixture.run(&["prefs", "set", "interval", "60", "startup", "off"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "interval\t60\nnotify\toff\nreconnect\ton\nstartup\toff\n"
    );
    let commands = recorded_commands(&recorded);
    assert_eq!(commands.len(), 2, "{commands:?}");
    // Only interval changed from the snapshot document; notify and reconnect
    // keep their snapshot values, startup was already off.
    assert_eq!(
        commands[1],
        serde_json::json!({
            "type": "set_preferences",
            "preferences": {"interval": 60, "notify": false, "reconnect": true, "startup": false},
        })
    );
    drop(listener);
}

#[test]
fn prefs_set_startup_failure_is_reported_verbatim_with_exit_one() {
    let fixture = Fixture::new("prefs-set-startup-error");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_verb_fixture(&fixture.socket(), Arc::clone(&recorded), false);
    let output = fixture.run(&["prefs", "set", "startup", "on"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: startup_requires_approval\n"
    );
    drop(listener);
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
        recorded.lock().unwrap().push((*pending.body).clone());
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

/// What the app shows for Alpha before the command, in its reply, and in
/// every later snapshot.
struct Views {
    before: &'static str,
    reply: &'static str,
    end: &'static str,
}

fn spawn_attempt_fixture(path: &Path, recorded: Arc<Mutex<Vec<String>>>, views: Views) -> Listener {
    let started = std::sync::atomic::AtomicBool::new(false);
    Listener::spawn(path, move |pending: Pending| {
        use std::sync::atomic::Ordering;
        recorded.lock().unwrap().push((*pending.body).clone());
        let body: serde_json::Value = serde_json::from_str(pending.body.as_str()).unwrap();
        let view = if body["command"]["type"] != "get_snapshot" {
            started.store(true, Ordering::SeqCst);
            views.reply
        } else if started.load(Ordering::SeqCst) {
            views.end
        } else {
            views.before
        };
        let vpns = format!(r#"{{"profile":{PROFILE},{view}}}"#);
        let reply = format!(
            r#"{{"id":"{}","snapshot":{}}}"#,
            pending.id,
            verb_snapshot(false, BASE_PREFS, &vpns)
        );
        let _ = pending.reply.send(reply);
    })
    .unwrap()
}

/// Runs `connect Alpha <options>` against an app that is off, starts the
/// attempt, and then shows `end`.
fn run_attempt(end: &'static str, options: &[&str]) -> (Option<i32>, String, String) {
    let views = Views {
        before: r#""attempt":1,"state":"off","log":[]"#,
        reply: r#""attempt":2,"state":"connecting","log":[{"timestamp":1700000000,"state":"connecting"}]"#,
        end,
    };
    run_views("connect", views, options)
}

/// Runs `<verb> Alpha <options>` against [`spawn_attempt_fixture`] and
/// checks that the command went out exactly once.
fn run_views(verb: &str, views: Views, options: &[&str]) -> (Option<i32>, String, String) {
    let fixture = Fixture::new("attempt");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_attempt_fixture(&fixture.socket(), Arc::clone(&recorded), views);
    let output = fixture.run(&[&[verb, "Alpha"], options].concat());
    let sent = recorded_commands(&recorded)
        .iter()
        .filter(|command| command["type"] == verb)
        .count();
    assert_eq!(sent, 1, "{}", stderr(&output));
    drop(listener);
    (
        output.status.code(),
        String::from_utf8(output.stdout.clone()).unwrap(),
        stderr(&output),
    )
}

#[test]
fn connect_wait_exits_zero_when_the_attempt_connects() {
    let end = r#""attempt":2,"state":"connected","log":[{"timestamp":1700000000,"state":"connecting"},{"timestamp":1700000001,"state":"verifying"},{"timestamp":1700000002,"state":"connected"}]"#;
    let (code, stdout, stderr) = run_attempt(end, &["--wait", "20"]);
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (Some(0), "fixture-a\tconnected\n", "")
    );
    let (code, stdout, stderr) = run_attempt(end, &["--wait", "20", "--json"]);
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    let printed: serde_json::Value = serde_json::from_str(stdout.trim_end()).unwrap();
    assert_eq!(printed["outcome"], "connected");
    assert_eq!(printed["session"]["connectedSince"], 1_700_000_002);
}

#[test]
fn connect_wait_exits_one_when_the_attempt_fails() {
    let end = r#""attempt":2,"state":"dropped","failure":{"code":"backend_failure","step":"routes"},"log":[{"timestamp":1700000000,"state":"connecting"},{"timestamp":1700000001,"state":"dropped","failure":{"code":"backend_failure","step":"routes"}}]"#;
    let (code, stdout, stderr) = run_attempt(end, &["--wait", "20", "--json"]);
    assert_eq!(
        (code, stderr.as_str()),
        (Some(1), "error: backend_failure\n")
    );
    assert_eq!(
        stdout,
        "{\"id\":\"fixture-a\",\"name\":\"Alpha\",\"state\":\"dropped\",\"outcome\":\"failed\",\"failure\":{\"code\":\"backend_failure\",\"step\":\"routes\"},\"session\":{\"connectedSince\":null,\"connectedSeconds\":null,\"lastDrop\":{\"timestamp\":1700000001,\"state\":\"dropped\",\"failure\":{\"code\":\"backend_failure\",\"step\":\"routes\"}},\"needsPerson\":null}}\n"
    );
}

#[test]
fn connect_wait_exits_five_when_the_deadline_passes() {
    let end =
        r#""attempt":2,"state":"connecting","log":[{"timestamp":1700000000,"state":"connecting"}]"#;
    let (code, stdout, stderr) = run_attempt(end, &["--wait", "1", "--json"]);
    assert_eq!((code, stderr.as_str()), (Some(5), "error: wait_timeout\n"));
    assert_eq!(
        stdout,
        "{\"id\":\"fixture-a\",\"name\":\"Alpha\",\"state\":\"connecting\",\"outcome\":\"timeout\",\"failure\":null,\"session\":{\"connectedSince\":null,\"connectedSeconds\":null,\"lastDrop\":null,\"needsPerson\":null}}\n"
    );
}

#[test]
fn connect_wait_exits_six_when_a_person_has_to_act() {
    // Without the secret the app starts nothing: the number stays.
    let off = r#""attempt":1,"state":"off","log":[]"#;
    let missing = r#""attempt":1,"state":"missing_secret","log":[{"timestamp":1700000000,"state":"missing_secret"}]"#;
    for verb in ["connect", "reconnect"] {
        for before in [off, missing] {
            let views = Views {
                before,
                reply: missing,
                end: missing,
            };
            let (code, stdout, stderr) = run_views(verb, views, &["--wait", "20", "--json"]);
            assert_eq!(
                (code, stderr.as_str()),
                (Some(6), "error: missing_secret\n"),
                "{verb} from {before}"
            );
            let printed: serde_json::Value = serde_json::from_str(stdout.trim_end()).unwrap();
            assert_eq!(printed["outcome"], "needs_person");
            assert_eq!(printed["session"]["needsPerson"], "credentials");
        }
    }

    let end = r#""attempt":2,"state":"awaiting_approval","log":[{"timestamp":1700000000,"state":"connecting"},{"timestamp":1700000001,"state":"awaiting_approval"}]"#;
    let (code, stdout, stderr) = run_attempt(end, &["--wait", "1"]);
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (Some(6), "", "error: needs_person:approval\n")
    );
}

#[test]
fn an_error_code_with_control_characters_stays_one_escaped_line() {
    let fixture = Fixture::new("hostile-code");
    let listener = Listener::spawn(&fixture.socket(), move |pending: Pending| {
        let reply = format!(r#"{{"id":"{}","error":"bu\nsy\u001b[31m"}}"#, pending.id);
        let _ = pending.reply.send(reply);
    })
    .unwrap();
    let output = fixture.run(&["status"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(stderr(&output), "error: bu\\nsy\\u001b[31m\n");
    drop(listener);
}

#[test]
fn connect_wait_out_of_range_is_a_usage_error_before_the_socket() {
    let fixture = Fixture::new("wait-usage");
    for wait in ["0", "601", "soon"] {
        // No listener: reaching the socket would exit 3.
        let output = fixture.run(&["connect", "Alpha", "--wait", wait]);
        assert_eq!(output.status.code(), Some(2), "{wait}");
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn connect_wait_names_a_refused_or_replaced_attempt() {
    for (end, error) in [
        (
            r#""attempt":1,"state":"off","log":[]"#,
            "error: attempt_refused\n",
        ),
        (
            r#""attempt":3,"state":"reconnecting","log":[]"#,
            "error: attempt_replaced\n",
        ),
    ] {
        let (code, stdout, stderr) = run_attempt(end, &["--wait", "20"]);
        assert_eq!(
            (code, stdout.as_str(), stderr.as_str()),
            (Some(1), "", error)
        );
    }
}

#[test]
fn wait_against_an_app_without_the_attempt_number_sends_no_command() {
    let fixture = Fixture::new("old-app");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    // The verb fixture answers like an app from before the field.
    let listener = spawn_verb_fixture(&fixture.socket(), Arc::clone(&recorded), false);
    let output = fixture.run(&["reconnect", "Beta", "--wait", "5", "--json"]);
    assert_eq!(output.status.code(), Some(4));
    assert!(output.stdout.is_empty());
    assert_eq!(stderr(&output), "error: unsupported_app_version\n");
    let commands = recorded_commands(&recorded);
    assert_eq!(commands, [serde_json::json!({"type": "get_snapshot"})]);
    drop(listener);
}

#[test]
fn probe_json_prints_the_report_of_the_request() {
    let fixture = Fixture::new("probe-json");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_verb_fixture(&fixture.socket(), Arc::clone(&recorded), false);
    let output = fixture.run(&["probe", "Alpha", "--json"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "{\"id\":\"fixture-a\",\"name\":\"Alpha\",\"state\":\"connected\",\"outcome\":\"requested\",\"failure\":null,\"session\":{\"connectedSince\":null,\"connectedSeconds\":null,\"lastDrop\":{\"timestamp\":1700000000,\"state\":\"failed\",\"failure\":{\"code\":\"backend_failure\",\"step\":\"routes\"}},\"needsPerson\":null}}\n"
    );
    drop(listener);
}

/// An app whose snapshots carry the given `update` values in turn; the last
/// one stays. `null` is an app without the service.
fn run_update(
    args: &[&str],
    demo: bool,
    updates: &'static [&'static str],
) -> (Option<i32>, String, String, Vec<serde_json::Value>) {
    let fixture = Fixture::new("update");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let sent = Arc::clone(&recorded);
    let _listener = Listener::spawn(&fixture.socket(), move |pending: Pending| {
        let mut sent = sent.lock().unwrap();
        let update = updates[sent.len().min(updates.len() - 1)];
        sent.push((*pending.body).clone());
        let reply = format!(
            r#"{{"id":"{}","snapshot":{{"version":"0.5.0","demo":{demo},"vpns":[],"update":{update}}}}}"#,
            pending.id
        );
        let _ = pending.reply.send(reply);
    })
    .unwrap();
    let output = fixture.run(&[&["update"], args].concat());
    (
        output.status.code(),
        String::from_utf8(output.stdout.clone()).unwrap(),
        stderr(&output),
        recorded_commands(&recorded),
    )
}

const IDLE: &str = r#"{"mode":"notify","status":"idle","notice":false}"#;
const CHECKING: &str = r#"{"mode":"notify","status":"checking","notice":false}"#;
const AVAILABLE: &str = r#"{"mode":"notify","status":"available","latest":"0.6.1","checkedAt":1700000000,"notice":true}"#;
const FAILED: &str =
    r#"{"mode":"off","status":"failed","latest":"0.6.1","checkedAt":1700000000,"notice":false}"#;
const PAGE: &str = "https://github.com/djalmajr/vpnt/releases/tag/v0.6.1";

#[test]
fn update_check_follows_the_check_and_prints_the_version_with_its_page() {
    let (code, stdout, stderr, sent) = run_update(&["check"], false, &[IDLE, CHECKING, AVAILABLE]);
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    assert_eq!(stdout, format!("available\t0.6.1\t{PAGE}\n"));
    let names: Vec<_> = sent.iter().map(|command| &command["type"]).collect();
    assert_eq!(names, ["get_snapshot", "check_update", "get_snapshot"]);

    let (code, stdout, _, _) = run_update(&["check", "--json"], false, &[IDLE, AVAILABLE]);
    assert_eq!(code, Some(0));
    assert_eq!(
        stdout,
        format!(
            "{{\"version\":\"0.5.0\",\"status\":\"available\",\"latest\":\"0.6.1\",\"url\":\"{PAGE}\",\"mode\":\"notify\"}}\n"
        )
    );
    let current = r#"{"mode":"off","status":"current","checkedAt":1700000000,"notice":false}"#;
    let (code, stdout, _, _) = run_update(&["check"], false, Vec::leak(vec![IDLE, current]));
    assert_eq!((code, stdout.as_str()), (Some(0), "current\t0.5.0\n"));
}

#[test]
fn a_failed_update_check_exits_one_and_still_prints_the_report() {
    let (code, stdout, stderr, _) = run_update(&["check", "--json"], false, &[IDLE, FAILED]);
    assert_eq!((code, stderr.as_str()), (Some(1), "error: failed\n"));
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        report,
        serde_json::json!({"version": "0.5.0", "status": "failed", "latest": "0.6.1",
                           "url": PAGE, "mode": "off"})
    );
    let (code, stdout, _, _) = run_update(&["check"], false, &[IDLE, FAILED]);
    assert_eq!((code, stdout.as_str()), (Some(1), ""));
}

#[test]
fn update_check_never_prints_a_version_that_is_not_three_numbers() {
    const HOSTILE: &str =
        r#"{"mode":"notify","status":"available","latest":"0.6.1/../evil","notice":true}"#;
    for args in [&["check"][..], &["check", "--json"]] {
        let (code, stdout, stderr, _) = run_update(args, false, &[IDLE, HOSTILE]);
        assert_eq!((code, stdout.as_str()), (Some(4), ""));
        assert_eq!(stderr, "error: invalid_response\n");
    }
}

#[test]
fn update_mode_reads_and_changes_the_mode() {
    const OFF: &str = r#"{"mode":"off","status":"idle","notice":false}"#;
    const AUTO: &str = r#"{"mode":"auto","status":"idle","notice":false,"automatic":true}"#;
    for (args, demo, expected) in [
        (&["mode"][..], false, "notify\n"),
        (&["mode"][..], true, "demo mode\nnotify\n"),
        (&["mode", "--json"], false, "{\"mode\":\"notify\"}\n"),
        (&["mode", "--json"], true, "{\"mode\":\"notify\"}\n"),
    ] {
        let (code, stdout, _, sent) = run_update(args, demo, &[IDLE]);
        assert_eq!((code, stdout.as_str()), (Some(0), expected));
        assert_eq!(sent, [serde_json::json!({"type": "get_snapshot"})]);
    }
    let cases: [(&[&str], &'static [&'static str], &str); 4] = [
        (&["mode", "off"], &[IDLE, OFF], "off\n"),
        (
            &["mode", "off", "--json"],
            &[IDLE, OFF],
            "{\"mode\":\"off\"}\n",
        ),
        (&["mode", "auto"], &[IDLE, AUTO], "auto\n"),
        (
            &["mode", "auto", "--json"],
            &[IDLE, AUTO],
            "{\"mode\":\"auto\"}\n",
        ),
    ];
    for (args, answers, expected) in cases {
        let (code, stdout, _, sent) = run_update(args, false, answers);
        assert_eq!((code, stdout.as_str()), (Some(0), expected));
        assert_eq!(
            sent[1],
            serde_json::json!({"type": "set_update_mode", "mode": args[1]})
        );
    }
}

#[test]
fn update_refuses_the_demo_and_an_app_without_the_service_before_sending() {
    for args in [&["check"][..], &["mode", "off"]] {
        for (demo, update, expected) in [
            (true, &[IDLE][..], "error: demo_mode\n"),
            (false, &["null"][..], "error: unsupported\n"),
        ] {
            let (code, stdout, stderr, sent) = run_update(args, demo, update);
            assert_eq!((code, stdout.as_str()), (Some(1), ""));
            assert_eq!(stderr, expected);
            assert_eq!(sent, [serde_json::json!({"type": "get_snapshot"})]);
        }
    }
}

#[test]
fn update_usage_errors_never_touch_the_socket() {
    for args in [
        &[][..],
        &["--json"],
        &["check", "now"],
        &["check", "--json", "--json"],
        &["mode", "automatic"],
        &["mode", "off", "notify"],
        &["install", "0.6.1"],
        &["install", "--force"],
    ] {
        let (code, stdout, _, sent) = run_update(args, false, &[IDLE]);
        assert_eq!((code, stdout.as_str()), (Some(2), ""), "{args:?}");
        assert!(sent.is_empty(), "{args:?}");
    }
}

/// One snapshot of the scripted app.
fn update_snapshot(version: &str, state: &str, install: &str) -> String {
    format!(
        r#"{{"version":"{version}","demo":false,"vpns":[{}],"update":{{"mode":"notify","status":"available","latest":"0.6.1","notice":true,"installable":true{install}}}}}"#,
        alpha_vpn(state)
    )
}

fn install_field(phase: &str, component: bool, more: &str) -> String {
    format!(
        r#","install":{{"version":"0.6.1","phase":"{phase}","received":5,"size":5,"component":{component}{more}}}"#
    )
}

/// Runs `update install` against an app that gives `snapshots` in turn. After
/// it answers the confirmation the app leaves, and the new one takes its place.
fn run_install(
    args: &[&str],
    snapshots: Vec<String>,
) -> (Option<i32>, String, String, Vec<serde_json::Value>) {
    let new = r#"{"version":"0.6.1","demo":false,"vpns":[],"update":{"mode":"notify","status":"idle","notice":false}}"#;
    run_install_until(args, snapshots, new.into())
}

/// The same, and who answers after the confirmation gives `then`.
fn run_install_until(
    args: &[&str],
    snapshots: Vec<String>,
    then: String,
) -> (Option<i32>, String, String, Vec<serde_json::Value>) {
    let fixture = Fixture::new("install");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let sent = Arc::clone(&recorded);
    let (confirmed, wait) = std::sync::mpsc::channel();
    let listener = Listener::spawn(&fixture.socket(), move |pending: Pending| {
        let mut sent = sent.lock().unwrap();
        let snapshot = &snapshots[sent.len().min(snapshots.len() - 1)];
        sent.push((*pending.body).clone());
        let reply = format!(r#"{{"id":"{}","snapshot":{snapshot}}}"#, pending.id);
        let _ = pending.reply.send(reply);
        if pending.body.contains("confirm_update") {
            confirmed.send(()).unwrap();
        }
    })
    .unwrap();
    let socket = fixture.socket();
    let sent = Arc::clone(&recorded);
    let restart = std::thread::spawn(move || {
        if wait.recv().is_err() {
            return None;
        }
        // The answer is on its way.
        std::thread::sleep(std::time::Duration::from_millis(200));
        drop(listener);
        std::thread::sleep(std::time::Duration::from_millis(900));
        let listener = Listener::spawn(&socket, move |pending: Pending| {
            sent.lock().unwrap().push((*pending.body).clone());
            let reply = format!(r#"{{"id":"{}","snapshot":{then}}}"#, pending.id);
            let _ = pending.reply.send(reply);
        });
        Some(listener.unwrap())
    });
    let output = fixture.run(&[&["update", "install"], args].concat());
    let commands = recorded_commands(&recorded);
    // The second app, when there was one, may go now.
    if commands.iter().any(|sent| sent["type"] == "confirm_update") {
        drop(restart.join().unwrap());
    }
    (
        output.status.code(),
        String::from_utf8(output.stdout.clone()).unwrap(),
        stderr(&output),
        commands,
    )
}

#[test]
fn update_install_follows_the_app_until_the_new_one_answers() {
    for (args, component, expected) in [
        (&[][..], false, "installed\t0.5.0\t0.6.1\n".to_owned()),
        (
            &[],
            true,
            "installed\t0.5.0\t0.6.1\nmacOS will ask for the password to update the administrator component.\n".into(),
        ),
        (
            &["--json"],
            true,
            "{\"status\":\"installed\",\"from\":\"0.5.0\",\"to\":\"0.6.1\",\"component\":true}\n".into(),
        ),
    ] {
        let at = |phase: &str| update_snapshot("0.5.0", "off", &install_field(phase, component, ""));
        let idle = || update_snapshot("0.5.0", "off", "");
        let snapshots = vec![
            idle(),
            idle(),
            at("downloading"),
            at("checking"),
            at("ready"),
            at("disconnecting"),
        ];
        let (code, stdout, stderr, sent) = run_install(args, snapshots);
        assert_eq!((code, stdout), (Some(0), expected));
        assert_eq!(stderr, "downloading\nchecking\nready\ndisconnecting\n");
        let names: Vec<_> = sent[..6].iter().map(|command| &command["type"]).collect();
        assert_eq!(
            names,
            [
                "get_snapshot",
                "check_update",
                "install_update",
                "get_snapshot",
                "get_snapshot",
                "confirm_update"
            ]
        );
        assert_eq!(
            sent[2],
            serde_json::json!({"type": "install_update", "version": "0.6.1"})
        );
        assert_eq!(
            sent[5],
            serde_json::json!({"type": "confirm_update", "version": "0.6.1", "confirmed_ids": []})
        );
    }
}

/// The new app did not open: the former one gave way for a while, and is back.
#[test]
fn update_install_says_that_the_former_app_is_back() {
    let at = |phase: &str, more: &str| {
        update_snapshot("0.5.0", "off", &install_field(phase, true, more))
    };
    let idle = || update_snapshot("0.5.0", "off", "");
    let snapshots = vec![idle(), idle(), at("ready", ""), at("disconnecting", "")];
    let back = at("failed", r#","reason":"restart""#);
    let (code, stdout, stderr, _) = run_install_until(&["--json"], snapshots, back);
    assert_eq!(code, Some(1), "{stderr}");
    assert_eq!(
        stdout,
        "{\"status\":\"restart\",\"from\":\"0.5.0\",\"to\":\"0.6.1\",\"component\":true}\n"
    );
    assert!(stderr.starts_with("ready\ndisconnecting\n"), "{stderr}");
}

#[test]
fn update_install_refuses_a_vpn_that_is_on_before_and_after_the_download() {
    let refusal = "error: profile_busy\nfixture-a\tAlpha\n";
    let on = || update_snapshot("0.5.0", "connected", "");
    let (code, stdout, stderr, sent) = run_install(&[], vec![on()]);
    assert_eq!(
        (code, stdout.as_str(), stderr.as_str()),
        (Some(1), "", refusal)
    );
    let names: Vec<_> = sent.iter().map(|command| &command["type"]).collect();
    assert_eq!(names, ["get_snapshot", "check_update"]);

    let off = || update_snapshot("0.5.0", "off", "");
    let ready = update_snapshot("0.5.0", "verifying", &install_field("ready", false, ""));
    let (code, stdout, stderr, sent) = run_install(&[], vec![off(), off(), ready]);
    assert_eq!((code, stdout.as_str()), (Some(1), ""));
    assert_eq!(stderr, format!("ready\n{refusal}"));
    assert_eq!(sent.len(), 3);
}

#[test]
fn update_install_ends_well_without_a_newer_version() {
    const CURRENT: &str =
        r#"{"mode":"off","status":"current","checkedAt":1700000000,"notice":false}"#;
    for (args, expected) in [
        (&["install"][..], "current\t0.5.0\n"),
        (
            &["install", "--json"],
            "{\"status\":\"current\",\"from\":\"0.5.0\",\"to\":null,\"component\":false}\n",
        ),
    ] {
        let (code, stdout, stderr, sent) = run_update(args, false, &[IDLE, CURRENT]);
        assert_eq!(
            (code, stdout.as_str(), stderr.as_str()),
            (Some(0), expected, "")
        );
        assert_eq!(sent.len(), 2);
    }
}

#[test]
fn update_install_refuses_the_demo_and_an_app_that_cannot_replace_itself() {
    for (demo, updates, expected, count) in [
        (true, &[IDLE][..], "error: demo_mode\n", 1),
        (false, &["null"], "error: unsupported\n", 1),
        // `AVAILABLE` says nothing about installing.
        (false, &[IDLE, AVAILABLE], "error: unsupported\n", 2),
    ] {
        let (code, stdout, stderr, sent) = run_update(&["install"], demo, updates);
        assert_eq!((code, stdout.as_str()), (Some(1), ""));
        assert_eq!(stderr, expected);
        assert_eq!(sent.len(), count);
    }
}

#[test]
fn update_install_says_why_it_failed_and_when_somebody_canceled_it() {
    let off = || update_snapshot("0.5.0", "off", "");
    let failed = install_field("failed", false, r#","reason":"space""#);
    let failed = update_snapshot("0.5.0", "off", &failed);
    let (code, stdout, stderr, _) = run_install(&["--json"], vec![off(), off(), failed]);
    assert_eq!((code, stderr.as_str()), (Some(1), "error: space\n"));
    assert_eq!(
        stdout,
        "{\"status\":\"space\",\"from\":\"0.5.0\",\"to\":\"0.6.1\",\"component\":false}\n"
    );
    let checking = update_snapshot("0.5.0", "off", &install_field("checking", false, ""));
    let snapshots = vec![off(), off(), checking, off()];
    let (code, stdout, stderr, _) = run_install(&[], snapshots);
    assert_eq!((code, stdout.as_str()), (Some(1), ""));
    assert_eq!(stderr, "checking\nerror: operation_canceled\n");
}

const MATRIZ_PROFILE: &str = r#"{"id":"matriz-id","name":"Matriz","kind":"ipsec","gateway":"vpn.example.com","username":"fixture","networks":["10.20.0.0/24"],"port":500,"certificate":"","probeHost":"192.0.2.5","probePort":8443,"probeMethod":"ping_tcp"}"#;
const ESCRITORIO_PROFILE: &str = r#"{"id":"escritorio-id","name":"Escritório","kind":"ssl","gateway":"vpn.example.com","username":"fixture","networks":[],"port":443,"certificate":"","probeHost":"192.0.2.6","probePort":8443,"probeMethod":"tcp"}"#;

/// Two connected VPNs whose secrets are stored. `disconnect` changes only the
/// VPN it names; `alter` rewrites each reply before it is sent.
fn spawn_office_fixture(
    path: &Path,
    recorded: Arc<Mutex<Vec<String>>>,
    alter: fn(&str, serde_json::Value) -> serde_json::Value,
) -> Listener {
    Listener::spawn(path, move |pending: Pending| {
        recorded.lock().unwrap().push((*pending.body).clone());
        let body: serde_json::Value = serde_json::from_str(pending.body.as_str()).unwrap();
        let kind = body["command"]["type"].as_str().unwrap().to_owned();
        let vpns: Vec<_> = [MATRIZ_PROFILE, ESCRITORIO_PROFILE]
            .iter()
            .map(|profile| {
                let profile: serde_json::Value = serde_json::from_str(profile).unwrap();
                let stopped = kind == "disconnect" && body["command"]["id"] == profile["id"];
                serde_json::json!({
                    "profile": profile,
                    "state": if stopped { "disconnecting" } else { "connected" },
                    "hasPassword": true,
                    "hasPsk": true,
                    "log": [],
                })
            })
            .collect();
        let reply = serde_json::json!({
            "id": pending.id,
            "snapshot": {"demo": false, "vpns": vpns},
        });
        let _ = pending.reply.send(alter(&kind, reply).to_string());
    })
    .unwrap()
}

/// One run against [`spawn_office_fixture`]: the exit code, stdout, stderr
/// and the commands the app received.
fn run_office(
    args: &[&str],
    alter: fn(&str, serde_json::Value) -> serde_json::Value,
) -> (Option<i32>, String, String, Vec<serde_json::Value>) {
    let fixture = Fixture::new("office");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = spawn_office_fixture(&fixture.socket(), Arc::clone(&recorded), alter);
    let output = fixture.run(args);
    drop(listener);
    (
        output.status.code(),
        String::from_utf8(output.stdout.clone()).unwrap(),
        stderr(&output),
        recorded_commands(&recorded),
    )
}

#[test]
fn disconnect_sends_the_id_of_the_named_profile_and_prints_its_state() {
    // By name and by id, and never the first of the list by accident.
    for (selector, id) in [
        ("Matriz", "matriz-id"),
        ("Escritório", "escritorio-id"),
        ("escritorio-id", "escritorio-id"),
    ] {
        let (code, stdout, stderr, commands) =
            run_office(&["disconnect", selector], |_, reply| reply);
        assert_eq!(code, Some(0), "{selector}: {stderr}");
        assert_eq!(stdout, format!("{id}\tdisconnecting\n"));
        assert_eq!(stderr, "");
        assert_eq!(
            commands,
            [
                serde_json::json!({"type": "get_snapshot"}),
                serde_json::json!({"type": "disconnect", "id": id}),
            ]
        );
    }
}

#[test]
fn disconnect_json_prints_the_report_of_the_request() {
    let (code, stdout, stderr, _) =
        run_office(&["disconnect", "Escritório", "--json"], |_, reply| reply);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        stdout,
        "{\"id\":\"escritorio-id\",\"name\":\"Escritório\",\"state\":\"disconnecting\",\"outcome\":\"requested\",\"failure\":null,\"session\":{\"connectedSince\":null,\"connectedSeconds\":null,\"lastDrop\":null,\"needsPerson\":null}}\n"
    );
}

#[test]
fn profile_get_prints_the_profile_and_no_secret() {
    // The app stores both secrets. It never sends them, so this one puts them
    // beside the profile: whatever `profile get` adds to its output shows.
    let (code, stdout, stderr, commands) =
        run_office(&["profile", "get", "Matriz"], |_, mut reply| {
            for vpn in reply["snapshot"]["vpns"].as_array_mut().unwrap() {
                vpn["password"] = "fixture-password".into();
                vpn["psk"] = "fixture-key".into();
            }
            reply
        });
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        stdout,
        r#"{
  "certificate": "",
  "gateway": "vpn.example.com",
  "id": "matriz-id",
  "kind": "ipsec",
  "name": "Matriz",
  "networks": [
    "10.20.0.0/24"
  ],
  "port": 500,
  "probeHost": "192.0.2.5",
  "probeMethod": "ping_tcp",
  "probePort": 8443,
  "username": "fixture"
}
"#
    );
    assert_eq!(stderr, "");
    assert_eq!(commands, [serde_json::json!({"type": "get_snapshot"})]);

    let (code, stdout, stderr, _) =
        run_office(&["profile", "get", "escritorio-id"], |_, reply| reply);
    assert_eq!(code, Some(0), "{stderr}");
    let printed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        printed,
        serde_json::from_str::<serde_json::Value>(ESCRITORIO_PROFILE).unwrap()
    );
}

/// What the scripted app does to a reply, and how the program ends.
type Refusal = (
    fn(&str, serde_json::Value) -> serde_json::Value,
    i32,
    &'static str,
);

#[test]
fn disconnect_and_profile_get_fail_with_the_code_of_the_cause() {
    let read_only = [serde_json::json!({"type": "get_snapshot"})];
    for verb in [&["disconnect"][..], &["profile", "get"][..]] {
        // An unknown profile: nothing but the read reaches the app.
        let (code, stdout, stderr, commands) =
            run_office(&[verb, &["Filial"]].concat(), |_, reply| reply);
        assert_eq!(code, Some(1), "{verb:?}");
        assert_eq!(stdout, "", "{verb:?}");
        assert_eq!(stderr, "error: not_found\n", "{verb:?}");
        assert_eq!(commands, read_only, "{verb:?}");

        // No profile, or two: the app is never asked.
        for extra in [&[][..], &["Matriz", "Escritório"][..]] {
            let (code, stdout, stderr, commands) =
                run_office(&[verb, extra].concat(), |_, reply| reply);
            assert_eq!(code, Some(2), "{verb:?} {extra:?}");
            assert_eq!(stdout, "", "{verb:?} {extra:?}");
            assert!(
                stderr.contains("Provide exactly one profile selector."),
                "{verb:?} {extra:?}: {stderr}"
            );
            assert!(commands.is_empty(), "{verb:?} {extra:?}: {commands:?}");
        }

        // The app is closed.
        let output = Fixture::new("closed").run(&[verb, &["Matriz"]].concat());
        assert_eq!(output.status.code(), Some(3), "{verb:?}");
        assert!(output.stdout.is_empty(), "{verb:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "error: VPN Tray is not running\n",
            "{verb:?}"
        );

        let refusals: [Refusal; 2] = [
            // An answer without the state of the VPNs.
            (
                |_, reply| serde_json::json!({"id": reply["id"]}),
                4,
                "error: invalid_response\n",
            ),
            // The app refuses the read.
            (
                |_, reply| serde_json::json!({"id": reply["id"], "error": "unavailable"}),
                1,
                "error: unavailable\n",
            ),
        ];
        for (alter, expected, message) in refusals {
            let (code, stdout, stderr, commands) = run_office(&[verb, &["Matriz"]].concat(), alter);
            assert_eq!(code, Some(expected), "{verb:?}: {stderr}");
            assert_eq!(stdout, "", "{verb:?}");
            assert_eq!(stderr, message, "{verb:?}");
            assert_eq!(commands, read_only, "{verb:?}");
        }
    }
}

#[test]
fn disconnect_reports_a_refused_request_and_never_acts_on_the_demo() {
    let (code, stdout, stderr, commands) =
        run_office(&["disconnect", "Matriz"], |kind, reply| match kind {
            "disconnect" => serde_json::json!({"id": reply["id"], "error": "profile_busy"}),
            _ => reply,
        });
    assert_eq!(code, Some(1));
    assert_eq!(stdout, "");
    assert_eq!(stderr, "error: profile_busy\n");
    assert_eq!(commands.len(), 2, "{commands:?}");

    let (code, stdout, stderr, commands) = run_office(&["disconnect", "Matriz"], |_, mut reply| {
        reply["snapshot"]["demo"] = true.into();
        reply
    });
    assert_eq!(code, Some(1));
    assert_eq!(stdout, "");
    assert_eq!(stderr, "error: demo_mode\n");
    assert_eq!(commands, [serde_json::json!({"type": "get_snapshot"})]);
}

/// VPT-168 E6: `--json` output escapes U+007F and U+0080..=U+009F as
/// `\u00xx`, keeps accents and emoji raw, and parses back to the same
/// values. Every JSON verb goes through the same escape.
#[test]
fn json_output_escapes_c1_controls_and_keeps_text_intact() {
    let name = "A\u{7f}B\u{80}C\u{9b}D\u{9f} ç 🔑";
    let fixture = Fixture::new("json-c1-controls");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let listener = {
        let recorded = Arc::clone(&recorded);
        let snapshot = serde_json::json!({
            "demo": false,
            "vpns": [{
                "profile": {"id": "fixture-a", "name": name, "kind": "ssl"},
                "state": "off",
                "attempt": 0,
                "log": [{
                    "timestamp": 7,
                    "state": "off",
                    "failure": {"code": "x\u{7f}y\u{9b}", "step": "tunnel"}
                }]
            }]
        });
        Listener::spawn(&fixture.socket(), move |pending: Pending| {
            recorded.lock().unwrap().push((*pending.body).clone());
            let reply = format!(
                r#"{{"id":"{}","snapshot":{}}}"#,
                pending.id,
                serde_json::to_string(&snapshot).unwrap()
            );
            let _ = pending.reply.send(reply);
        })
        .unwrap()
    };
    for args in [
        &["status", "--json"][..],
        &["log", "fixture-a", "--json"][..],
        &["connect", "fixture-a", "--json"][..],
        &["reconnect", "fixture-a", "--json"][..],
        &["disconnect", "fixture-a", "--json"][..],
        &["probe", "fixture-a", "--json"][..],
    ] {
        let output = fixture.run(args);
        assert_eq!(
            output.status.code(),
            Some(0),
            "{args:?} {}",
            stderr(&output)
        );
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        for control in ['\u{7f}', '\u{80}', '\u{9b}', '\u{9f}'] {
            assert!(
                !stdout.contains(control),
                "{args:?} prints raw U+{:04X}: {stdout}",
                control as u32
            );
        }
        let is_log = args.first() == Some(&"log");
        if !is_log {
            assert!(stdout.contains("\\u0080"), "{args:?}: {stdout}");
            assert!(stdout.contains("\\u009f"), "{args:?}: {stdout}");
            assert!(stdout.contains('ç'), "{args:?}: {stdout}");
            assert!(stdout.contains("🔑"), "{args:?}: {stdout}");
        }
        assert!(stdout.contains("\\u007f"), "{args:?}: {stdout}");
        assert!(stdout.contains("\\u009b"), "{args:?}: {stdout}");
        // The parsed value is the one the app sent.
        let printed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
        if args.first() == Some(&"status") {
            assert_eq!(printed["vpns"][0]["profile"]["name"], name);
        } else if args.first() == Some(&"log") {
            assert_eq!(printed[0]["failure"]["code"], "x\u{7f}y\u{9b}");
        } else {
            assert_eq!(printed["name"], name);
        }
    }
    drop(listener);
}
