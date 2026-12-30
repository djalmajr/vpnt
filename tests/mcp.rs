//! `vpnt mcp` as a client sees it: the real binary over its stdin and stdout,
//! against a fake app on a private control socket.
#![cfg(unix)]

use serde_json::{Value, json};
use std::{
    collections::{BTreeSet, HashMap},
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Output, Stdio},
    sync::{
        Arc, Condvar, Mutex, MutexGuard,
        atomic::{AtomicUsize, Ordering},
        mpsc::{self, Receiver},
    },
    thread,
    time::{Duration, Instant},
};
use vpnt::ctl::{Listener, Pending};

/// Far above any step here; it only keeps a broken server from hanging a test.
const PATIENCE: Duration = Duration::from_secs(30);

const MODERN: &str = "2026-07-28";
const LEGACY: [&str; 2] = ["2025-11-25", "2025-06-18"];
const VERSIONS: [&str; 3] = [MODERN, LEGACY[0], LEGACY[1]];

/// Serializes only the spawn calls. On macOS std creates each pipe with
/// `pipe()` and marks it close-on-exec afterwards, so a child forked by
/// another test in that interval inherits the read end of a stdout pipe
/// and the server never sees the closed stdout. The lock covers the
/// spawn, not the test.
static SPAWN: Mutex<()> = Mutex::new(());

fn spawn_lock() -> MutexGuard<'static, ()> {
    SPAWN
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

const TOOLS: [&str; 7] = [
    "vpn_status",
    "vpn_log",
    "vpn_connect",
    "vpn_reconnect",
    "vpn_disconnect",
    "vpn_probe",
    "app_quit",
];

/// A private runtime directory, short enough for a socket path on macOS.
struct Home(PathBuf);

impl Home {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = PathBuf::from("/tmp").join(format!(
            "vmcp{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        #[cfg(target_os = "macos")]
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(root.join("Library").join("Application Support"))
            .unwrap();
        Self(root)
    }

    fn socket(&self) -> PathBuf {
        #[cfg(target_os = "macos")]
        let base = self.0.join("Library").join("Application Support");
        #[cfg(not(target_os = "macos"))]
        let base = self.0.clone();
        base.join(vpnt::identifiers::APP).join("ctl.sock")
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vpnt"));
        command
            .env("XDG_RUNTIME_DIR", &self.0)
            .env("HOME", &self.0)
            .stdin(Stdio::null());
        command
    }

    fn ctl(&self, args: &[&str]) -> Output {
        let mut command = self.command();
        command
            .arg("ctl")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = {
            let _spawn = spawn_lock();
            command.spawn().unwrap()
        };
        child.wait_with_output().unwrap()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Alpha on `attempt`. The time of `connected` is in the future, so the
/// seconds connected are always 0 and two runs print the same.
fn alpha(attempt: u64, state: &str) -> Value {
    json!({
        "profile": {"id": "a", "name": "São \"Alpha\"", "kind": "ssl"},
        "attempt": attempt,
        "state": state,
        "log": [
            {"timestamp": 1_000, "state": "dropped", "failure": {"code": "backend_failure", "step": "tunnel"}},
            {"timestamp": 99_999_999_999u64, "state": state},
        ],
    })
}

fn snapshot(vpn: Value) -> Value {
    json!({"demo": false, "vpns": [vpn]})
}

struct State {
    snapshot: Value,
    /// The answer to each command but `get_snapshot`; a snapshot in it also
    /// becomes the current one.
    answers: HashMap<&'static str, Value>,
    commands: Vec<Value>,
    /// While true, requests are recorded and their answers wait in `held`.
    hold: bool,
    held: Vec<Pending>,
}

impl State {
    fn answer(&mut self, pending: Pending) {
        let request: Value = serde_json::from_str(&pending.body).unwrap();
        let kind = request["command"]["type"].as_str().unwrap();
        let mut reply = match self.answers.get(kind) {
            Some(answer) => answer.clone(),
            None => json!({"snapshot": self.snapshot}),
        };
        if let Some(snapshot) = reply.get("snapshot") {
            self.snapshot = snapshot.clone();
        }
        reply["id"] = pending.id.into();
        let _ = pending.reply.send(reply.to_string());
    }

    fn count(&self, kind: &str) -> usize {
        self.commands
            .iter()
            .filter(|command| command["type"] == kind)
            .count()
    }
}

/// The fake app: every request it gets is recorded and signalled.
struct App {
    home: Home,
    shared: Arc<(Mutex<State>, Condvar)>,
    _listener: Listener,
}

impl App {
    fn new(snapshot: Value, answers: &[(&'static str, Value)]) -> Self {
        let home = Home::new();
        let shared = Arc::new((
            Mutex::new(State {
                snapshot,
                answers: answers.iter().cloned().collect(),
                commands: Vec::new(),
                hold: false,
                held: Vec::new(),
            }),
            Condvar::new(),
        ));
        let app = Arc::clone(&shared);
        let listener = Listener::spawn(&home.socket(), move |pending: Pending| {
            let request: Value = serde_json::from_str(&pending.body).unwrap();
            let mut state = app.0.lock().unwrap();
            state.commands.push(request["command"].clone());
            app.1.notify_all();
            if state.hold {
                state.held.push(pending);
            } else {
                state.answer(pending);
            }
        })
        .unwrap();
        Self {
            home,
            shared,
            _listener: listener,
        }
    }

    /// Alpha off, and a `connect` that stays `connecting`.
    fn slow() -> Self {
        Self::new(
            snapshot(alpha(1, "off")),
            &[(
                "connect",
                json!({"snapshot": snapshot(alpha(2, "connecting"))}),
            )],
        )
    }

    /// Blocks until the requests received satisfy `ready`.
    fn wait(&self, ready: impl Fn(&State) -> bool) {
        let (_state, timeout) = self
            .shared
            .1
            .wait_timeout_while(self.shared.0.lock().unwrap(), PATIENCE, |state| {
                !ready(state)
            })
            .unwrap();
        assert!(!timeout.timed_out(), "the app never got the request");
    }

    /// A wait is following the attempt: it read the state after `connect`.
    fn wait_until_followed(&self) {
        self.wait(|state| {
            let connect = state.commands.iter().position(|c| c["type"] == "connect");
            connect.is_some_and(|at| {
                state.commands[at..]
                    .iter()
                    .any(|command| command["type"] == "get_snapshot")
            })
        });
    }

    fn hold(&self) {
        self.shared.0.lock().unwrap().hold = true;
    }

    fn release(&self) {
        let mut state = self.shared.0.lock().unwrap();
        state.hold = false;
        for pending in std::mem::take(&mut state.held) {
            state.answer(pending);
        }
    }

    fn become_connected(&self) {
        self.shared.0.lock().unwrap().snapshot = snapshot(alpha(2, "connected"));
    }

    fn commands(&self) -> Vec<Value> {
        self.shared.0.lock().unwrap().commands.clone()
    }

    fn kinds(&self) -> BTreeSet<String> {
        self.commands()
            .iter()
            .map(|command| command["type"].as_str().unwrap().to_owned())
            .collect()
    }
}

struct Client {
    child: Child,
    stdin: Option<ChildStdin>,
    /// Here until something reads it.
    stdout: Option<ChildStdout>,
    lines: Receiver<String>,
    version: &'static str,
}

impl Client {
    /// Starts the server; a legacy version is opened with `initialize`.
    fn new(home: &Home, version: &'static str) -> Self {
        let mut client = Self::closed(home, version);
        if version != MODERN {
            let result = client.result(
                "open",
                "initialize",
                json!({"protocolVersion": version, "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}),
            );
            assert_eq!(result["protocolVersion"], version);
            client.raw(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        }
        client
    }

    fn closed(home: &Home, version: &'static str) -> Self {
        let mut client = Self::unread(home, version);
        client.read();
        client
    }

    /// A client that keeps stdout open and does not read it.
    fn unread(home: &Home, version: &'static str) -> Self {
        let spawn = spawn_lock();
        let mut child = home
            .command()
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(spawn);
        Self {
            stdin: child.stdin.take(),
            stdout: child.stdout.take(),
            child,
            lines: mpsc::channel().1,
            version,
        }
    }

    /// Starts to read stdout.
    fn read(&mut self) {
        let stdout = BufReader::new(self.stdout.take().unwrap());
        let (sender, lines) = mpsc::channel();
        self.lines = lines;
        thread::spawn(move || {
            for line in stdout.lines() {
                if sender.send(line.unwrap()).is_err() {
                    return;
                }
            }
        });
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.stdin.as_mut().unwrap().write_all(bytes).unwrap();
    }

    fn raw(&mut self, line: &str) {
        self.bytes(format!("{line}\n").as_bytes());
    }

    fn send(&mut self, id: impl Into<Value>, method: &str, mut params: Value) {
        if self.version == MODERN {
            params["_meta"] = meta(MODERN);
        }
        let id: Value = id.into();
        self.raw(
            &json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string(),
        );
    }

    fn call(&mut self, id: impl Into<Value>, tool: &str, arguments: Value) {
        self.send(
            id,
            "tools/call",
            json!({"name": tool, "arguments": arguments}),
        );
    }

    fn cancel(&mut self, id: Value) {
        self.raw(
            &json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": id, "reason": "test"}})
                .to_string(),
        );
    }

    /// The next line, which must be one whole JSON-RPC response.
    fn receive(&mut self) -> Value {
        let line = self.lines.recv_timeout(PATIENCE).expect("no answer");
        let message: Value = serde_json::from_str(&line).expect("stdout has something else");
        assert_eq!(message["jsonrpc"], "2.0", "{line}");
        assert!(
            message["result"].is_object() != message["error"].is_object(),
            "{line}"
        );
        message
    }

    /// The result of the next line, which must answer `id`.
    fn result(&mut self, id: impl Into<Value>, method: &str, params: Value) -> Value {
        let id: Value = id.into();
        self.send(id.clone(), method, params);
        let mut answer = self.receive();
        assert_eq!(answer["id"], id, "{answer}");
        answer["result"].take()
    }

    fn tool(&mut self, tool: &str, arguments: Value) -> Value {
        self.result(
            "tool",
            "tools/call",
            json!({"name": tool, "arguments": arguments}),
        )
    }

    /// Everything sent before was handled once this is answered: the server
    /// reads its messages in order.
    fn ping(&mut self) {
        let result = self.result("ping", "ping", json!({}));
        assert!(result.is_object());
    }

    /// Closes stdin and returns the lines still written, the exit status and
    /// the time to the exit.
    fn close(&mut self) -> (Vec<Value>, ExitStatus, Duration) {
        drop(self.stdin.take());
        let start = Instant::now();
        let status = self.exit();
        let elapsed = start.elapsed();
        let rest = self
            .lines
            .iter()
            .map(|line| serde_json::from_str(&line).unwrap())
            .collect();
        (rest, status, elapsed)
    }

    fn exit(&mut self) -> ExitStatus {
        let deadline = Instant::now() + PATIENCE;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "the server is still running");
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn stderr(&mut self) -> String {
        let mut text = String::new();
        let mut stderr = self.child.stderr.take().unwrap();
        stderr.read_to_string(&mut text).unwrap();
        text
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn meta(version: &str) -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": version,
        "io.modelcontextprotocol/clientInfo": {"name": "t", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": {},
    })
}

/// The text block and the structured content are the same document.
fn document(result: &Value, is_error: bool) -> Value {
    assert_eq!(result["isError"], is_error, "{result}");
    assert_eq!(result["content"].as_array().unwrap().len(), 1);
    assert_eq!(result["content"][0]["type"], "text");
    let text = result["content"][0]["text"].as_str().unwrap();
    let document: Value = serde_json::from_str(text).unwrap();
    assert!(document.is_object());
    assert_eq!(document, result["structuredContent"]);
    document
}

struct Case {
    tool: &'static str,
    arguments: Value,
    ctl: &'static [&'static str],
    snapshot: Value,
    answers: Vec<(&'static str, Value)>,
}

fn case(
    tool: &'static str,
    arguments: Value,
    ctl: &'static [&'static str],
    vpn: Value,
    answers: &[(&'static str, Value)],
) -> Case {
    Case {
        tool,
        arguments,
        ctl,
        snapshot: snapshot(vpn),
        answers: answers.to_vec(),
    }
}

#[test]
fn each_tool_returns_what_the_ctl_command_prints() {
    let then = |attempt, state| json!({"snapshot": snapshot(alpha(attempt, state))});
    let profile = json!({"profile": "a"});
    for version in VERSIONS {
        for case in [
            case(
                "vpn_status",
                json!({}),
                &["status", "--json"],
                alpha(1, "connected"),
                &[],
            ),
            case(
                "vpn_log",
                // Selected by name, with an accent, a space and quotes.
                json!({"profile": "São \"Alpha\""}),
                &["log", "São \"Alpha\"", "--json"],
                alpha(1, "off"),
                &[],
            ),
            case(
                "vpn_connect",
                profile.clone(),
                &["connect", "a", "--wait", "45", "--json"],
                alpha(1, "off"),
                &[("connect", then(2, "connected"))],
            ),
            case(
                "vpn_reconnect",
                json!({"profile": "a", "wait_seconds": 600}),
                &["reconnect", "a", "--wait", "600", "--json"],
                alpha(1, "dropped"),
                &[
                    ("reconnect", then(2, "connecting")),
                    ("get_snapshot", Value::Null),
                ],
            ),
            case(
                "vpn_disconnect",
                profile.clone(),
                &["disconnect", "a", "--json"],
                alpha(1, "connected"),
                &[("disconnect", then(1, "disconnecting"))],
            ),
            case(
                "vpn_probe",
                profile.clone(),
                &["probe", "a", "--json"],
                alpha(1, "unresponsive"),
                &[("probe", then(1, "verifying"))],
            ),
        ] {
            let mut answers = case.answers.clone();
            // `Null` marks the reconnect, whose tunnel is up on a later read.
            let later = answers.iter().any(|(_, answer)| answer.is_null());
            answers.retain(|(_, answer)| !answer.is_null());
            let run = |ask: &mut dyn FnMut(&App) -> Value| {
                let app = App::new(case.snapshot.clone(), &answers);
                thread::scope(|scope| {
                    if later {
                        scope.spawn(|| {
                            app.wait(|state| state.count("reconnect") == 1);
                            app.become_connected();
                        });
                    }
                    (ask(&app), app.commands())
                })
            };
            let (printed, ctl_commands) = run(&mut |app| {
                let output = app.home.ctl(case.ctl);
                assert!(output.status.success(), "{output:?}");
                String::from_utf8(output.stdout).unwrap().into()
            });
            let (result, commands) = run(&mut |app| {
                Client::new(&app.home, version).tool(case.tool, case.arguments.clone())
            });
            let label = format!("{version} {}", case.tool);
            let printed = printed.as_str().unwrap().trim_end();
            let mut expected: Value = serde_json::from_str(printed).unwrap();
            if case.tool == "vpn_log" {
                assert_eq!(expected.as_array().unwrap().len(), 2);
                expected = json!({"log": expected});
            } else {
                assert_eq!(result["content"][0]["text"], printed, "{label}");
            }
            assert_eq!(document(&result, false), expected, "{label}");
            // The number of reads of a wait depends on the time.
            let sent = |commands: Vec<Value>| -> Vec<Value> {
                commands
                    .into_iter()
                    .filter(|command| command["type"] != "get_snapshot")
                    .collect()
            };
            assert_eq!(sent(commands), sent(ctl_commands), "{label}");
        }
    }
}

#[test]
fn quit_confirms_only_with_disconnect_and_returns_the_active_profiles_without_it() {
    let targets = json!([{"id": "a", "name": "São \"Alpha\""}]);
    let confirm = json!({"quit": {"type": "confirm", "targets": targets}});
    for version in VERSIONS {
        for arguments in [json!({}), json!({"disconnect": false})] {
            let app = App::new(
                snapshot(alpha(1, "connected")),
                &[("request_quit", confirm.clone())],
            );
            let output = app.home.ctl(&["quit"]);
            assert_eq!(output.status.code(), Some(1));
            assert_eq!(
                String::from_utf8(output.stderr).unwrap(),
                "error: confirmation_required\na\tSão \"Alpha\"\n"
            );
            let result = Client::new(&app.home, version).tool("app_quit", arguments);
            assert_eq!(
                document(&result, true),
                json!({
                    "error": {"code": "confirmation_required", "exitCode": 1},
                    "targets": targets,
                })
            );
            // One question from each, and no confirmation.
            assert_eq!(app.commands(), vec![json!({"type": "request_quit"}); 2]);
        }
        // With `disconnect` the offered profiles are confirmed; this app
        // changes its mind, so both commands are visible.
        let app = App::new(
            snapshot(alpha(1, "connected")),
            &[("request_quit", confirm.clone())],
        );
        let result = Client::new(&app.home, version).tool("app_quit", json!({"disconnect": true}));
        assert_eq!(
            document(&result, true)["error"],
            json!({"code": "confirmation_changed", "exitCode": 1})
        );
        assert_eq!(
            app.commands(),
            [
                json!({"type": "request_quit"}),
                json!({"type": "request_quit", "confirmed_ids": ["a"]}),
            ]
        );
        let app = App::new(
            snapshot(alpha(1, "off")),
            &[("request_quit", json!({"quit": {"type": "exit"}}))],
        );
        let output = app.home.ctl(&["quit"]);
        assert!(output.status.success() && output.stdout.is_empty());
        let result = Client::new(&app.home, version).tool("app_quit", json!({}));
        assert_eq!(document(&result, false), json!({}));
    }
}

#[test]
fn a_failed_command_keeps_the_code_the_exit_code_and_the_report_of_ctl() {
    let then = |state| json!({"snapshot": snapshot(alpha(2, state))});
    let mut rejected = alpha(2, "credentials_rejected");
    rejected["failure"] = json!({"code": "credentials_rejected", "step": "authentication"});
    let mut demo = snapshot(alpha(1, "off"));
    demo["demo"] = true.into();
    let off = || snapshot(alpha(1, "off"));
    for version in VERSIONS {
        for (snapshot, answer, code, exit, outcome) in [
            (
                off(),
                json!({"error": "profile_busy"}),
                "profile_busy",
                1,
                None,
            ),
            (demo.clone(), then("connected"), "demo_mode", 1, None),
            (
                off(),
                then("awaiting_approval"),
                "needs_person:approval",
                6,
                Some("needs_person"),
            ),
            (
                off(),
                json!({"snapshot": {"demo": false, "vpns": [rejected]}}),
                "credentials_rejected",
                6,
                Some("needs_person"),
            ),
            (
                off(),
                then("connecting"),
                "wait_timeout",
                5,
                Some("timeout"),
            ),
        ] {
            let answers = [("connect", answer)];
            let app = App::new(snapshot.clone(), &answers);
            let output = app.home.ctl(&["connect", "a", "--wait", "1", "--json"]);
            assert_eq!(output.status.code(), Some(exit), "{code}");
            assert_eq!(
                String::from_utf8(output.stderr).unwrap(),
                format!("error: {code}\n")
            );
            let app = App::new(snapshot, &answers);
            let result = Client::new(&app.home, version)
                .tool("vpn_connect", json!({"profile": "a", "wait_seconds": 1}));
            let mut expected = json!({"error": {"code": code, "exitCode": exit}});
            if let Some(outcome) = outcome {
                expected["report"] = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(expected["report"]["outcome"], outcome);
            }
            assert_eq!(document(&result, true), expected, "{version} {code}");
        }
        // Nobody listens on the socket.
        let home = Home::new();
        let output = home.ctl(&["status", "--json"]);
        assert_eq!(output.status.code(), Some(3));
        assert_eq!(
            String::from_utf8(output.stderr).unwrap(),
            "error: VPN Tray is not running\n"
        );
        let mut client = Client::new(&home, version);
        for (tool, arguments) in [
            ("vpn_status", json!({})),
            ("vpn_connect", json!({"profile": "a"})),
            ("app_quit", json!({})),
        ] {
            assert_eq!(
                document(&client.tool(tool, arguments), true),
                json!({"error": {"code": "VPN Tray is not running", "exitCode": 3}})
            );
        }
    }
}

#[test]
fn wrong_arguments_are_refused_before_the_app_is_asked_and_never_repeated() {
    let app = App::slow();
    let mut client = Client::new(&app.home, MODERN);
    for (tool, arguments) in [
        ("vpn_status", json!({"profile": "a"})),
        ("vpn_log", json!({})),
        ("vpn_log", json!({"profile": ""})),
        ("vpn_log", json!({"profile": "a\nb"})),
        ("vpn_connect", json!({"profile": 7})),
        ("vpn_connect", json!({"profile": null})),
        (
            "vpn_connect",
            json!({"profile": "a", "password": "hunter2"}),
        ),
        ("vpn_connect", json!({"profile": "a", "wait_seconds": 0})),
        ("vpn_connect", json!({"profile": "a", "wait_seconds": 601})),
        ("vpn_connect", json!({"profile": "a", "wait_seconds": -1})),
        ("vpn_connect", json!({"profile": "a", "wait_seconds": 1.5})),
        ("vpn_connect", json!({"profile": "a", "wait_seconds": "9"})),
        ("vpn_connect", json!({"profile": "a", "wait_seconds": null})),
        (
            "vpn_reconnect",
            json!({"profile": "a", "wait_seconds": 601}),
        ),
        ("vpn_reconnect", json!({"wait_seconds": 5})),
        ("vpn_disconnect", json!({"profile": ["a"]})),
        ("vpn_disconnect", json!({"profile": "a", "wait_seconds": 5})),
        ("vpn_probe", json!({"id": "a"})),
        ("app_quit", json!({"disconnect": "true"})),
        ("app_quit", json!({"disconnect": 1})),
        ("app_quit", json!({"force": true})),
    ] {
        let result = client.tool(tool, arguments.clone());
        assert!(!result.to_string().contains("hunter2"));
        let error = &document(&result, true)["error"];
        assert_eq!(error["exitCode"], 2, "{tool} {arguments}");
        assert!(!error["code"].as_str().unwrap().is_empty());
    }
    for params in [
        json!({"name": "vpn_disconnect_all", "arguments": {}}),
        json!({"name": "hunter2"}),
        json!({"arguments": {}}),
        json!({"name": 5}),
        json!({"name": "vpn_status", "arguments": []}),
        json!({"name": "vpn_status", "arguments": null}),
    ] {
        client.send(9, "tools/call", params.clone());
        let answer = client.receive();
        assert_eq!(answer["id"], 9);
        assert_eq!(answer["error"]["code"], -32602, "{params}");
        assert!(!answer.to_string().contains("hunter2"));
    }
    assert_eq!(app.commands(), Vec::<Value>::new());
    client.close();
    assert_eq!(client.stderr(), "");
}

#[test]
fn a_line_that_is_not_a_request_gets_its_error_and_the_server_goes_on() {
    let app = App::slow();
    let mut client = Client::new(&app.home, LEGACY[0]);
    let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let error = |line: Vec<u8>, id: Option<Value>, code: i32| (line, id, code);
    let large = format!("{ping}{}", " ".repeat(1_048_577 - ping.len()));
    for (line, id, code) in [
        error(b"{".to_vec(), None, -32700),
        error(b"hunter2".to_vec(), None, -32700),
        error(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\xff\"}".to_vec(),
            None,
            -32700,
        ),
        error("[".repeat(100_000).into_bytes(), None, -32700),
        error(large.into_bytes(), None, -32700),
        error(format!("[{ping}]").into_bytes(), None, -32600),
        error(b"[]".to_vec(), None, -32600),
        error(b"7".to_vec(), None, -32600),
        error(b"{}".to_vec(), None, -32600),
        error(
            br#"{"jsonrpc":"2.0","id":1}"#.to_vec(),
            Some(json!(1)),
            -32600,
        ),
        error(
            br#"{"jsonrpc":"2.0","id":"x","method":5}"#.to_vec(),
            Some(json!("x")),
            -32600,
        ),
        error(
            br#"{"id":1,"method":"ping"}"#.to_vec(),
            Some(json!(1)),
            -32600,
        ),
        error(
            br#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#.to_vec(),
            Some(json!(1)),
            -32600,
        ),
        error(
            br#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#.to_vec(),
            None,
            -32600,
        ),
        error(
            br#"{"jsonrpc":"2.0","id":1.5,"method":"ping"}"#.to_vec(),
            None,
            -32600,
        ),
        error(
            br#"{"jsonrpc":"2.0","id":1,"method":"ping","params":[]}"#.to_vec(),
            Some(json!(1)),
            -32602,
        ),
        error(
            br#"{"jsonrpc":"2.0","id":1,"method":"resources/list"}"#.to_vec(),
            Some(json!(1)),
            -32601,
        ),
    ] {
        client.bytes(&line);
        client.bytes(b"\n");
        let answer = client.receive();
        let shown = String::from_utf8_lossy(&line[..line.len().min(80)]).into_owned();
        assert_eq!(answer["error"]["code"], code, "{shown}");
        assert_eq!(answer.get("id"), id.as_ref(), "{shown}");
        assert!(!answer["error"]["message"].as_str().unwrap().is_empty());
        client.ping();
    }
    // One byte less than the refused one, and a carriage return.
    client.raw(&format!("{ping}{}", " ".repeat(1_048_576 - ping.len())));
    assert_eq!(
        client.receive(),
        json!({"jsonrpc": "2.0", "id": 1, "result": {}})
    );
    client.raw(&format!("{ping}\r"));
    assert_eq!(
        client.receive(),
        json!({"jsonrpc": "2.0", "id": 1, "result": {}})
    );
    client.close();
    assert_eq!(client.stderr(), "");
}

#[test]
fn a_notification_is_never_answered_and_never_acts() {
    let app = App::slow();
    let mut client = Client::new(&app.home, LEGACY[0]);
    for line in [
        "",
        "  \t",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/unknown","params":{"a":1}}"#,
        r#"{"jsonrpc":"2.0","method":"ping"}"#,
        r#"{"jsonrpc":"2.0","method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"vpn_connect","arguments":{"profile":"a"}}}"#,
        r#"{"jsonrpc":"2.0","method":"tools/call","params":[]}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/cancelled"}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":404}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":{}}}"#,
        r#"{"method":"notifications/initialized"}"#,
        // A response answers nothing here: the server asks nothing.
        r#"{"jsonrpc":"2.0","id":1,"result":{}}"#,
        r#"{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"x"}}"#,
    ] {
        client.raw(line);
        // The next answer is the one to this ping.
        client.ping();
    }
    let (rest, status, _) = client.close();
    assert_eq!(rest, Vec::<Value>::new());
    assert_eq!(status.code(), Some(0));
    assert_eq!(app.commands(), Vec::<Value>::new());
}

#[test]
fn initialize_agrees_on_a_version_that_has_it() {
    let home = Home::new();
    for (requested, agreed) in [
        ("2025-11-25", "2025-11-25"),
        ("2025-06-18", "2025-06-18"),
        ("2024-11-05", "2025-11-25"),
        ("2026-07-28", "2025-11-25"),
        ("bogus", "2025-11-25"),
    ] {
        let mut client = Client::closed(&home, LEGACY[0]);
        // Allowed before the handshake; everything else is not.
        client.ping();
        client.send(1, "tools/list", json!({}));
        assert_eq!(client.receive()["error"]["code"], -32602);
        client.send(2, "initialize", json!({"protocolVersion": 7}));
        assert_eq!(client.receive()["error"]["code"], -32602);
        // The refused handshake opened nothing.
        client.send(5, "tools/list", json!({}));
        let refused = client.receive();
        assert_eq!(refused["id"], 5);
        assert_eq!(refused["error"]["code"], -32602);
        let result = client.result(3, "initialize", json!({"protocolVersion": requested}));
        assert_eq!(result["protocolVersion"], agreed);
        assert_eq!(result["capabilities"], json!({"tools": {}}));
        assert_eq!(result["serverInfo"]["name"], "vpnt");
        assert_eq!(result["serverInfo"]["version"], env!("CARGO_PKG_VERSION"));
        let tools = client.result(4, "tools/list", json!({}));
        assert_eq!(tools["tools"].as_array().unwrap().len(), 7);
        assert_eq!(
            tools.as_object().unwrap().keys().collect::<Vec<_>>(),
            ["tools"]
        );
        // The handshake does not change how a modern request is served.
        let tools = client.result(6, "tools/list", json!({"_meta": meta(MODERN)}));
        assert_eq!(tools["resultType"], "complete");
        assert_eq!(tools["cacheScope"], "public");
        assert_eq!(
            tools["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
            "vpnt"
        );
    }
}

#[test]
fn a_request_with_its_version_in_meta_is_served_without_initialize() {
    let app = App::slow();
    let mut client = Client::new(&app.home, MODERN);
    // The first message of the process, with nothing before it.
    let result = client.tool("vpn_status", json!({}));
    let info = json!({"name": "vpnt", "title": "VPN Tray", "version": env!("CARGO_PKG_VERSION")});
    let served = |result: &Value| {
        assert_eq!(result["resultType"], "complete");
        assert_eq!(
            result["_meta"],
            json!({"io.modelcontextprotocol/serverInfo": info})
        );
    };
    served(&result);
    let discover = client.result("d", "server/discover", json!({}));
    served(&discover);
    assert_eq!(discover["supportedVersions"], json!(VERSIONS));
    assert_eq!(discover["capabilities"], json!({"tools": {}}));
    assert_eq!(discover["cacheScope"], "public");
    assert!(discover["ttlMs"].is_u64());
    let tools = client.result("l", "tools/list", json!({}));
    served(&tools);
    assert_eq!(tools["cacheScope"], "public");
    assert!(tools["ttlMs"].is_u64());

    let mut ask = |meta: Value| {
        client.raw(
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": meta}})
                .to_string(),
        );
        client.receive()
    };
    for version in ["1900-01-01", "2024-11-05", "2027-01-01", ""] {
        assert_eq!(
            ask(meta(version))["error"],
            json!({
                "code": -32022,
                "message": "Unsupported protocol version",
                "data": {"supported": VERSIONS, "requested": version},
            })
        );
    }
    // The other versions of the list work here too, in their own form.
    for version in LEGACY {
        let answer = ask(meta(version));
        assert_eq!(answer["result"]["tools"].as_array().unwrap().len(), 7);
        assert_eq!(answer["result"].get("resultType"), None);
    }
    let version = "io.modelcontextprotocol/protocolVersion";
    for wrong in [
        json!({}),
        json!({version: 5}),
        json!({version: MODERN}),
        json!({version: MODERN, "io.modelcontextprotocol/clientCapabilities": []}),
        json!([]),
        Value::Null,
    ] {
        assert_eq!(ask(wrong.clone())["error"]["code"], -32602, "{wrong}");
    }
}

#[test]
fn the_tools_have_closed_schemas_and_say_what_they_change() {
    let home = Home::new();
    let profile = json!({"type": "string", "minLength": 1});
    let wait = json!({"type": "integer", "minimum": 1, "maximum": 600, "default": 45});
    let read_only = json!({"readOnlyHint": true});
    let changes = |destructive: bool, idempotent: bool| json!({"readOnlyHint": false, "destructiveHint": destructive, "idempotentHint": idempotent});
    let one = || (json!({"profile": profile}), json!(["profile"]));
    let two = || {
        (
            json!({"profile": profile, "wait_seconds": wait}),
            json!(["profile"]),
        )
    };
    let expected = [
        ("vpn_status", (json!({}), json!([])), read_only.clone()),
        ("vpn_log", one(), read_only.clone()),
        ("vpn_connect", two(), changes(false, true)),
        ("vpn_reconnect", two(), changes(true, false)),
        ("vpn_disconnect", one(), changes(true, true)),
        ("vpn_probe", one(), changes(false, true)),
        (
            "app_quit",
            (
                json!({"disconnect": {"type": "boolean", "default": false}}),
                json!([]),
            ),
            changes(true, false),
        ),
    ];
    for version in VERSIONS {
        let mut client = Client::new(&home, version);
        let result = client.result(1, "tools/list", json!({}));
        let tools = result["tools"].as_array().unwrap();
        assert_eq!(
            tools.iter().map(|tool| &tool["name"]).collect::<Vec<_>>(),
            TOOLS
        );
        for (tool, (name, (properties, required), annotations)) in tools.iter().zip(&expected) {
            let mut schema = tool["inputSchema"].clone();
            for property in schema["properties"].as_object_mut().unwrap().values_mut() {
                let description = property.as_object_mut().unwrap().remove("description");
                assert!(description.is_some_and(|text| text.is_string()));
            }
            assert_eq!(
                schema,
                json!({
                    "type": "object",
                    "properties": properties,
                    "required": required,
                    "additionalProperties": false,
                }),
                "{name}"
            );
            assert_eq!(&tool["annotations"], annotations, "{name}");
            let description = tool["description"].as_str().unwrap();
            assert!(description.is_ascii() && description.len() < 420, "{name}");
            if ["vpn_connect", "vpn_reconnect"].contains(name) {
                assert!(
                    description.contains("a cancelled call does not stop the attempt"),
                    "{description}"
                );
                assert!(description.contains("Kind ovpn"), "{description}");
            }
        }
    }
}

#[test]
fn both_openings_carry_the_same_short_instructions() {
    let home = Home::new();
    let opened = Client::closed(&home, LEGACY[0]).result(
        1,
        "initialize",
        json!({"protocolVersion": LEGACY[0]}),
    );
    let discovered = Client::new(&home, MODERN).result(1, "server/discover", json!({}));
    let text = opened["instructions"].as_str().expect("no instructions");
    assert_eq!(discovered["instructions"], text);
    assert!(text.split_whitespace().count() <= 120, "{text}");
    for part in [
        "Do not connect or reconnect a profile that asks for approval on a phone",
        // Without the kind, an agent finds out only after it sent the request.
        "every profile of kind ovpn",
        "After credentials_rejected, stop",
        "can lock the account",
        "when another session may be using it",
        "vpnt ctl",
    ] {
        assert!(text.contains(part), "{part}");
    }
}

#[test]
fn a_waiting_call_does_not_hold_the_others() {
    for version in VERSIONS {
        let app = App::slow();
        let mut client = Client::new(&app.home, version);
        client.call(
            1,
            "vpn_connect",
            json!({"profile": "a", "wait_seconds": 600}),
        );
        app.wait_until_followed();
        // `result` takes the next line, so call 1 has no answer yet.
        client.ping();
        let status = client.tool("vpn_status", json!({}));
        assert_eq!(document(&status, false)["vpns"][0]["state"], "connecting");
        app.become_connected();
        let answer = client.receive();
        assert_eq!(answer["id"], 1);
        assert_eq!(document(&answer["result"], false)["outcome"], "connected");
    }
}

#[test]
fn eight_calls_run_together_and_the_ninth_is_refused_at_once() {
    let app = App::slow();
    let mut client = Client::new(&app.home, MODERN);
    let connect = json!({"profile": "a", "wait_seconds": 600});
    for id in 1..=8 {
        client.call(id, "vpn_connect", connect.clone());
    }
    client.call(9, "vpn_status", json!({}));
    let refused = client.receive();
    assert_eq!(refused["id"], 9);
    assert_eq!(refused["error"]["code"], -32603);
    let message = refused["error"]["message"].as_str().unwrap();
    assert!(message.starts_with("Too many calls in progress"));
    // All eight reached the app, and none of them was answered before it.
    app.wait(|state| state.count("connect") == 8);
    client.ping();
    app.become_connected();
    let answered: BTreeSet<u64> = (0..8)
        .map(|_| {
            let answer = client.receive();
            document(&answer["result"], false);
            answer["id"].as_u64().unwrap()
        })
        .collect();
    assert_eq!(answered, (1..=8).collect());
    // Each answer freed its slot.
    client.tool("vpn_status", json!({}));
}

#[test]
fn large_answers_and_a_stream_of_pings_stay_one_per_line() {
    let mut vpn = alpha(1, "off");
    vpn["padding"] = "é".repeat(400_000).into();
    let app = App::new(snapshot(vpn), &[]);
    let mut client = Client::new(&app.home, MODERN);
    for _ in 0..5 {
        for id in 0..8 {
            client.call(id, "vpn_status", json!({}));
        }
        // The reader always has pings to answer while the calls answer: each
        // answered ping is replaced until the last call is answered.
        let ping = r#"{"jsonrpc":"2.0","id":"p","method":"ping"}"#;
        let mut pings = 300;
        client.raw(&vec![ping; pings].join("\n"));
        let mut answered = BTreeSet::new();
        while answered.len() < 8 || pings > 0 {
            // `receive` refuses a line that is not one whole message.
            let answer = client.receive();
            if answer["id"] == "p" {
                if answered.len() < 8 {
                    client.raw(ping);
                } else {
                    pings -= 1;
                }
                continue;
            }
            document(&answer["result"], false);
            let id = answer["id"].as_u64().unwrap();
            assert!(id < 8 && answered.insert(id), "{id} was answered twice");
        }
    }
}

#[test]
fn a_cancelled_call_is_not_answered_and_stops_asking_the_app() {
    for version in VERSIONS {
        let app = App::slow();
        let mut client = Client::new(&app.home, version);
        for id in 1..=8 {
            client.call(
                id,
                "vpn_connect",
                json!({"profile": "a", "wait_seconds": 600}),
            );
        }
        app.wait(|state| state.count("connect") == 8);
        app.wait_until_followed();
        // Another type, an unknown id: neither is one of the calls.
        client.cancel(json!("1"));
        client.cancel(json!(99));
        client.send(20, "tools/call", json!({"name": "vpn_status"}));
        assert_eq!(client.receive()["error"]["code"], -32603);
        client.cancel(json!(1));
        client.ping();
        // The slot is free only when the thread of the call has ended.
        let cancelled = Instant::now();
        let mut id = 100;
        loop {
            client.send(id, "tools/call", json!({"name": "vpn_status"}));
            let answer = client.receive();
            assert_eq!(answer["id"], id);
            if answer["result"].is_object() {
                break;
            }
            assert!(
                cancelled.elapsed() < Duration::from_secs(1),
                "the cancelled call still runs"
            );
            id += 1;
            thread::sleep(Duration::from_millis(10));
        }
        // The attempt goes on: the app was told nothing.
        assert_eq!(
            app.kinds().iter().collect::<Vec<_>>(),
            ["connect", "get_snapshot"]
        );
        app.become_connected();
        let answered: BTreeSet<u64> = (0..7)
            .map(|_| client.receive()["id"].as_u64().unwrap())
            .collect();
        assert_eq!(answered, (2..=8).collect());
        let (rest, status, _) = client.close();
        assert_eq!(rest, Vec::<Value>::new());
        assert_eq!(status.code(), Some(0));
    }
}

#[test]
fn an_id_belongs_to_one_call_until_it_ends() {
    let app = App::slow();
    let mut client = Client::new(&app.home, MODERN);
    let connect = json!({"profile": "a", "wait_seconds": 600});
    client.call(1, "vpn_connect", connect.clone());
    app.wait_until_followed();
    // The same id while the call runs; the text "1" is another id.
    client.call(1, "vpn_status", json!({}));
    let refused = client.receive();
    assert_eq!(refused["id"], 1);
    assert_eq!(refused["error"]["code"], -32600);
    client.call("1", "vpn_status", json!({}));
    let answer = client.receive();
    assert_eq!(answer["id"], "1");
    document(&answer["result"], false);
    // Cancelled and used again: the old call must not take the new one away.
    client.cancel(json!(1));
    client.call(1, "vpn_connect", connect);
    app.wait(|state| state.count("connect") == 2);
    app.become_connected();
    let answer = client.receive();
    assert_eq!(answer["id"], 1);
    assert_eq!(document(&answer["result"], false)["outcome"], "connected");
    // Already answered: nothing to cancel.
    client.cancel(json!(1));
    client.ping();
    assert_eq!(client.close().0, Vec::<Value>::new());
}

#[test]
fn the_end_of_stdin_ends_the_server_with_a_call_waiting() {
    for version in VERSIONS {
        let app = App::slow();
        let mut client = Client::new(&app.home, version);
        client.call(
            1,
            "vpn_connect",
            json!({"profile": "a", "wait_seconds": 600}),
        );
        app.wait_until_followed();
        let (rest, status, elapsed) = client.close();
        assert_eq!(status.code(), Some(0));
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        assert_eq!(rest, Vec::<Value>::new());
        assert_eq!(client.stderr(), "");
    }
}

#[test]
fn a_call_that_can_end_is_answered_after_the_end_of_stdin() {
    let app = App::slow();
    let mut client = Client::new(&app.home, MODERN);
    client.call(1, "vpn_status", json!({}));
    // The last line may come without a newline.
    client.bytes(
        json!({"jsonrpc": "2.0", "id": 2, "method": "ping"})
            .to_string()
            .as_bytes(),
    );
    let (rest, status, _) = client.close();
    let answered: BTreeSet<u64> = rest
        .iter()
        .map(|answer| answer["id"].as_u64().unwrap())
        .collect();
    assert_eq!(answered, BTreeSet::from([1, 2]));
    assert_eq!(status.code(), Some(0));
}

#[test]
fn a_closed_stdout_ends_the_server_without_a_panic() {
    let app = App::slow();
    let mut client = Client::unread(&app.home, MODERN);
    drop(client.stdout.take());
    client.raw(PING);
    // stdin stays open: the server ends by itself.
    assert_eq!(client.exit().code(), Some(0));
    assert_eq!(client.stderr(), "");
}

const PING: &str = r#"{"jsonrpc":"2.0","id":"p","method":"ping"}"#;

/// Pings whose answers are more than the pipe of stdout holds.
fn fill_stdout(client: &mut Client) {
    let id = "p".repeat(200);
    let ping = json!({"jsonrpc": "2.0", "id": id, "method": "ping"}).to_string();
    client.raw(&vec![ping; 500].join("\n"));
}

/// Returns once the server has read everything sent before, without an
/// answer: the blank line is far larger than what the pipe of stdin and the
/// reader hold, so its end is only taken after all the rest.
fn wait_until_read(client: &mut Client) {
    client.raw(&" ".repeat(1_000_000));
}

fn assert_ends_unread(client: &mut Client) {
    drop(client.stdin.take());
    let start = Instant::now();
    assert_eq!(client.exit().code(), Some(0));
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    assert_eq!(client.stderr(), "");
}

#[test]
fn the_end_of_stdin_ends_the_server_when_nobody_reads_its_answers() {
    let home = Home::new();
    let mut client = Client::unread(&home, MODERN);
    fill_stdout(&mut client);
    assert_ends_unread(&mut client);

    let mut vpn = alpha(1, "off");
    vpn["padding"] = "x".repeat(200_000).into();
    let app = App::new(snapshot(vpn), &[]);
    let mut client = Client::unread(&app.home, MODERN);
    for id in 0..66 {
        client.call(id, "vpn_status", json!({}));
    }
    client.raw(PING);
    app.wait(|state| state.count("get_snapshot") >= 8);
    assert_ends_unread(&mut client);
}

#[test]
fn answers_wait_for_a_client_that_reads_late() {
    let home = Home::new();
    let mut client = Client::unread(&home, MODERN);
    let burst: Vec<String> = (0..5_000)
        .map(|id| json!({"jsonrpc": "2.0", "id": id, "method": "ping"}).to_string())
        .collect();
    client.raw(&burst.join("\n"));
    wait_until_read(&mut client);
    client.read();
    for id in 0..5_000 {
        assert_eq!(client.receive()["id"], id);
    }
    // More than 64 MiB in all, and never much at the same time.
    let id = "p".repeat(1_000_000);
    for _ in 0..70 {
        let result = client.result(id.clone(), "ping", json!({}));
        assert!(result.is_object());
    }
    let (rest, status, _) = client.close();
    assert_eq!(rest, Vec::<Value>::new());
    assert_eq!(status.code(), Some(0));
    assert_eq!(client.stderr(), "");
}

#[test]
fn a_client_that_never_reads_is_given_up_after_64_mebibytes() {
    let home = Home::new();
    let mut client = Client::unread(&home, MODERN);
    let ping = json!({"jsonrpc": "2.0", "id": "hunter2".repeat(140_000), "method": "ping"});
    let line = format!("{ping}\n");
    let stdin = client.stdin.as_mut().unwrap();
    // The server may be gone before the last one.
    let sent = (0..80)
        .take_while(|_| stdin.write_all(line.as_bytes()).is_ok())
        .count();
    assert!(sent > 60, "it gave up after {sent}");
    // stdin and stdout stay open: the server ends by itself.
    assert_eq!(client.exit().code(), Some(1));
    assert_eq!(client.stderr(), "error: the client is not reading stdout\n");
}

#[test]
fn a_call_cancelled_during_its_first_request_sends_no_command() {
    let connected = json!({"snapshot": snapshot(alpha(2, "connected"))});
    let confirm = json!({"quit": {"type": "confirm", "targets": [{"id": "a", "name": "Alpha"}]}});
    for (tool, arguments, first) in [
        ("vpn_connect", json!({"profile": "a"}), "get_snapshot"),
        ("vpn_reconnect", json!({"profile": "a"}), "get_snapshot"),
        ("vpn_disconnect", json!({"profile": "a"}), "get_snapshot"),
        ("vpn_probe", json!({"profile": "a"}), "get_snapshot"),
        ("app_quit", json!({"disconnect": true}), "request_quit"),
    ] {
        let app = App::new(
            snapshot(alpha(1, "off")),
            &[
                ("connect", connected.clone()),
                ("reconnect", connected.clone()),
                ("disconnect", connected.clone()),
                ("probe", connected.clone()),
                ("request_quit", confirm.clone()),
            ],
        );
        app.hold();
        let mut client = Client::new(&app.home, MODERN);
        client.call(1, tool, arguments);
        app.wait(|state| state.commands.len() == 1);
        client.cancel(json!(1));
        client.ping();
        app.release();
        // The exit comes when the thread of the call has ended.
        let (rest, status, _) = client.close();
        assert_eq!(rest, Vec::<Value>::new(), "{tool}");
        assert_eq!(status.code(), Some(0));
        assert_eq!(app.commands(), [json!({"type": first})], "{tool}");
    }
}

#[test]
fn a_call_keeps_its_slot_until_its_answer_leaves_the_queue() {
    let app = App::new(snapshot(alpha(1, "off")), &[]);
    let mut client = Client::unread(&app.home, MODERN);
    // The writer is stuck before the first answer of a call.
    fill_stdout(&mut client);
    for id in 1..=8 {
        client.call(id, "vpn_status", json!({}));
        app.wait(|state| state.commands.len() == id);
    }
    for id in 9..=300 {
        client.call(id, "vpn_status", json!({}));
    }
    wait_until_read(&mut client);
    client.read();
    for _ in 0..500 {
        assert!(client.receive()["id"].is_string());
    }
    let (mut served, mut refused) = (BTreeSet::new(), BTreeSet::new());
    for _ in 1..=300 {
        let answer = client.receive();
        let id = answer["id"].as_u64().unwrap();
        if answer["result"].is_object() {
            served.insert(id);
        } else {
            assert_eq!(answer["error"]["code"], -32603);
            refused.insert(id);
        }
    }
    assert_eq!(served, (1..=8).collect());
    assert_eq!(refused, (9..=300).collect());
    assert_eq!(app.commands().len(), 8);

    // Each slot came back, and only once: eight calls again, not nine.
    app.hold();
    for id in 1..=8 {
        client.call(id, "vpn_status", json!({}));
    }
    client.call(9, "vpn_status", json!({}));
    let refused = client.receive();
    assert_eq!(refused["id"], 9);
    assert_eq!(refused["error"]["code"], -32603);
    app.wait(|state| state.commands.len() == 16);
    app.release();
    let served: BTreeSet<u64> = (0..8)
        .map(|_| client.receive()["id"].as_u64().unwrap())
        .collect();
    assert_eq!(served, (1..=8).collect());
}

#[test]
fn a_cancelled_call_frees_its_slot_while_the_writer_is_stuck() {
    let app = App::new(snapshot(alpha(1, "off")), &[]);
    let mut client = Client::unread(&app.home, MODERN);
    fill_stdout(&mut client);
    app.hold();
    for id in 1..=8 {
        client.call(id, "vpn_status", json!({}));
    }
    app.wait(|state| state.commands.len() == 8);
    for id in 1..=8 {
        client.cancel(json!(id));
    }
    wait_until_read(&mut client);
    app.release();
    // Nothing can be read, so a new call is known by its request.
    let deadline = Instant::now() + PATIENCE;
    let mut id = 100;
    while app.commands().len() == 8 {
        assert!(Instant::now() < deadline, "no slot came back");
        client.call(id, "vpn_status", json!({}));
        id += 1;
        thread::sleep(Duration::from_millis(5));
    }
}
