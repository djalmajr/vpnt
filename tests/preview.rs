#![cfg(feature = "desktop")]

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

/// Bounded window for the demo child to print the readiness banner.
const STARTUP_DEADLINE: Duration = Duration::from_secs(10);
/// Bounded window for the demo child to exit on a bind failure.
const FAILURE_DEADLINE: Duration = Duration::from_secs(10);
/// Bound used while collecting stderr after the child is done.
const STDERR_DEADLINE: Duration = Duration::from_secs(2);

struct Preview {
    child: Child,
}

impl Drop for Preview {
    fn drop(&mut self) {
        // This handle owns the child; no PID lookup or process-name matching.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A spawned demo server whose stdout and stderr are captured on bounded windows.
struct DemoServer {
    preview: Preview,
    stdout_rx: mpsc::Receiver<std::io::Result<String>>,
    stderr_rx: mpsc::Receiver<std::io::Result<String>>,
}

impl DemoServer {
    fn spawn(port: &str) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_vpnt"))
            .args(["--demo-server", port])
            // Predictable locale so the bind error text is stable across hosts.
            .env("LC_ALL", "C")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx_line, rx_line) = mpsc::channel();
        thread::spawn(move || {
            let mut line = String::new();
            let result = BufReader::new(stdout).read_line(&mut line).map(|_| line);
            let _ = tx_line.send(result);
        });
        let stderr = child.stderr.take().unwrap();
        let (tx_err, rx_err) = mpsc::channel();
        thread::spawn(move || {
            let mut err = String::new();
            let result = BufReader::new(stderr).read_to_string(&mut err).map(|_| err);
            let _ = tx_err.send(result);
        });
        Self {
            preview: Preview { child },
            stdout_rx: rx_line,
            stderr_rx: rx_err,
        }
    }

    /// Reads the stdout banner line with a bounded deadline. The child is still
    /// alive when the banner parses; a malformed or missing banner is a failure.
    fn banner(&mut self) -> u16 {
        let line = match self.stdout_rx.recv_timeout(STARTUP_DEADLINE) {
            Ok(Ok(line)) => line,
            Ok(Err(error)) => self.fail_startup(format!("could not read preview stdout: {error}")),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.fail_startup("preview did not print the ready banner".to_string())
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                self.fail_startup("preview stdout closed before the banner".to_string())
            }
        };
        self.require_alive("preview exited after printing the banner");
        parse_banner(&line)
            .unwrap_or_else(|| self.fail_startup(format!("malformed ready banner: {line:?}")))
    }

    /// Asserts the child is still running, failing with its status and stderr.
    fn require_alive(&mut self, reason: &str) {
        match self.preview.child.try_wait().unwrap() {
            None => {}
            Some(status) => {
                let mut detail = format!("{reason} ({status:?})");
                self.attach_stderr(&mut detail);
                panic!("{detail}");
            }
        }
    }

    /// Bounded stderr capture used to enrich a startup failure.
    fn attach_stderr(&self, detail: &mut String) {
        match self.stderr_rx.recv_timeout(STDERR_DEADLINE) {
            Ok(Ok(stderr)) => {
                let stderr = stderr.trim();
                if !stderr.is_empty() {
                    detail.push_str(&format!("; stderr: {stderr}"));
                }
            }
            Ok(Err(error)) => detail.push_str(&format!("; stderr read error: {error}")),
            Err(_) => {}
        }
    }

    fn fail_startup(&mut self, reason: String) -> ! {
        let mut detail = reason;
        if let Ok(Some(status)) = self.preview.child.try_wait() {
            detail.push_str(&format!("; child exited with {status:?}"));
        }
        self.attach_stderr(&mut detail);
        panic!("{detail}");
    }

    /// Waits for the child to exit, failing with a bounded deadline.
    fn wait_for_exit(&mut self) -> std::process::ExitStatus {
        let deadline = Instant::now() + FAILURE_DEADLINE;
        loop {
            if let Some(status) = self.preview.child.try_wait().unwrap() {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "preview did not exit within the failure window"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// Returns the first stdout line captured so far (empty when the pipe closed).
    fn stdout_line(&self) -> String {
        match self.stdout_rx.recv_timeout(STDERR_DEADLINE) {
            Ok(Ok(line)) => line,
            Ok(Err(error)) => panic!("could not read preview stdout: {error}"),
            Err(_) => panic!("preview stdout did not close after exit"),
        }
    }

    /// Returns the full stderr captured so far.
    fn stderr(&self) -> String {
        match self.stderr_rx.recv_timeout(STDERR_DEADLINE) {
            Ok(Ok(stderr)) => stderr,
            Ok(Err(error)) => panic!("could not read preview stderr: {error}"),
            Err(_) => panic!("preview stderr did not close after exit"),
        }
    }
}

fn parse_banner(line: &str) -> Option<u16> {
    let rest = line.trim().strip_prefix("vpnt demo: http://127.0.0.1:")?;
    let port: u16 = rest.parse().ok()?;
    (port != 0).then_some(port)
}

fn request(port: u16, host: &str, origin: &str, body: &[u8]) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write!(stream, "POST /api/command HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", body.len()).unwrap();
    stream.write_all(body).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

// Consumer boundary: a foreign document cannot mutate the demo, and malformed
// UTF-8 must not terminate the process before a subsequent valid command.
//
// The child is spawned on the ephemeral port 0; the banner reports the address
// it actually bound, and every assertion below runs against that address.
#[test]
fn demo_http_boundary_rejects_foreign_requests_and_survives_invalid_input() {
    let mut preview = DemoServer::spawn("0");
    let port = preview.banner();
    let host = format!("127.0.0.1:{port}");
    let origin = format!("http://{host}");
    let valid = br#"{"id":"test-1","command":{"type":"get_snapshot"}}"#;
    assert!(request(port, &host, "https://foreign.example", valid).starts_with("HTTP/1.1 403"));
    assert!(request(port, "foreign.example", &origin, valid).starts_with("HTTP/1.1 403"));
    assert!(request(port, &host, &origin, b"\xff").starts_with("HTTP/1.1 400"));
    assert!(
        request(
            port,
            &host,
            &origin,
            br#"{"id":"test-1","command":{"type":"get_snapshot","extra":true}}"#
        )
        .starts_with("HTTP/1.1 400")
    );
    let response = request(port, &host, &origin, valid);
    assert!(response.starts_with("HTTP/1.1 200"));
    let (_, body) = response.split_once("\r\n\r\n").unwrap();
    let value: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(value["id"], "test-1");
    assert_eq!(value["snapshot"]["demo"], true);
    assert_eq!(value["snapshot"]["vpns"][0]["state"], "off");
    assert_eq!(value["snapshot"]["vpns"][0]["attempt"], 0);
}

// An explicit port occupied by the fixture itself must fail cleanly: the child
// exits with a normal non-zero status, prints no ready banner, and reports a
// legible bind error under a predictable locale.
#[test]
fn explicit_port_held_by_fixture_fails_without_ready_banner() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut preview = DemoServer::spawn(&port.to_string());

    let status = preview.wait_for_exit();
    assert!(
        status.code().is_some_and(|code| code != 0),
        "expected a normal non-zero exit status, got {status:?}"
    );

    let banner = preview.stdout_line();
    assert!(
        !banner.contains("vpnt demo:"),
        "a failed child printed a ready banner: {banner:?}"
    );

    let stderr = preview.stderr();
    assert!(
        stderr.contains("Address already in use"),
        "expected a legible bind error, got: {stderr:?}"
    );
    // The fixture's listener stays alive for the whole window; the child owned it.
    let _ = listener;
}

#[test]
fn the_demo_simulates_updates_in_memory() {
    let mut preview = DemoServer::spawn("0");
    let port = preview.banner();
    let host = format!("127.0.0.1:{port}");
    let origin = format!("http://{host}");
    let ask = |command: serde_json::Value| -> serde_json::Value {
        let body = serde_json::json!({"id": "test-1", "command": command}).to_string();
        let response = request(port, &host, &origin, body.as_bytes());
        serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap()
    };
    let update = |command: serde_json::Value| ask(command)["snapshot"]["update"].clone();
    let snapshot = serde_json::json!({"type": "get_snapshot"});
    let open = serde_json::json!({"type": "open_release"});

    let mut start = update(snapshot.clone());
    let checked_at = start.as_object_mut().unwrap().remove("checkedAt");
    assert!(checked_at.is_some_and(|at| at.as_u64() > Some(1_700_000_000)));
    assert_eq!(
        start,
        serde_json::json!({
            "mode": "notify", "status": "current", "notice": false, "installable": true
        })
    );
    assert_eq!(ask(open.clone())["error"], "unavailable");

    let mut numbers: Vec<u32> = env!("CARGO_PKG_VERSION")
        .split('.')
        .map(|number| number.parse().unwrap())
        .collect();
    numbers[2] += 1;
    let next = format!("{}.{}.{}", numbers[0], numbers[1], numbers[2]);
    let found = update(serde_json::json!({"type": "check_update"}));
    assert_eq!(found["status"], "available");
    assert_eq!(found["latest"], next);
    assert_eq!(found["notice"], true);
    assert_eq!(ask(open)["error"], serde_json::Value::Null);

    let snooze = |version: &str| serde_json::json!({"type": "snooze_update", "version": version});
    assert_eq!(ask(snooze("999.0.0"))["error"], "unavailable");
    let off = update(serde_json::json!({"type": "set_update_mode", "mode": "off"}));
    assert_eq!(
        (&off["mode"], &off["notice"]),
        (&"off".into(), &false.into())
    );
    let on = update(serde_json::json!({"type": "set_update_mode", "mode": "notify"}));
    assert_eq!(
        (&on["mode"], &on["notice"]),
        (&"notify".into(), &true.into())
    );
    assert_eq!(update(snooze(&next))["notice"], false);
    assert_eq!(update(snapshot)["notice"], false);

    let install = |version: &str| serde_json::json!({"type": "install_update", "version": version});
    assert_eq!(ask(install("999.0.0"))["error"], "unavailable");
    let begun = update(install(&next))["install"].clone();
    assert_eq!(
        (&begun["version"], &begun["phase"], &begun["size"]),
        (
            &next.as_str().into(),
            &"downloading".into(),
            &15_000_000.into()
        )
    );
    let early = serde_json::json!({
        "type": "confirm_update", "version": next, "confirmed_ids": []
    });
    assert_eq!(ask(early)["error"], "unavailable");
    let canceled = update(serde_json::json!({"type": "cancel_update"}));
    assert_eq!(canceled["install"], serde_json::Value::Null);
}
