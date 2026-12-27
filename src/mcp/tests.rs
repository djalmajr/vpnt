use super::*;
use std::sync::mpsc::Receiver;

fn arguments(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(arguments) => arguments,
        other => panic!("{other} is not an object"),
    }
}

#[test]
fn each_tool_builds_its_ctl_action_with_json_on() {
    for (name, given, action) in [
        ("vpn_status", json!({}), "Status { json: true }"),
        (
            "vpn_log",
            json!({"profile": "São João"}),
            "Log { profile: \"São João\", json: true }",
        ),
        (
            "vpn_connect",
            json!({"profile": "a"}),
            "Connect { profile: \"a\", options: AttemptOptions { wait: Some(45s), json: true } }",
        ),
        (
            "vpn_reconnect",
            json!({"profile": "a", "wait_seconds": 1}),
            "Reconnect { profile: \"a\", options: AttemptOptions { wait: Some(1s), json: true } }",
        ),
        (
            "vpn_connect",
            json!({"profile": "a", "wait_seconds": 600}),
            "Connect { profile: \"a\", options: AttemptOptions { wait: Some(600s), json: true } }",
        ),
        // An integer in JSON Schema, whatever its spelling.
        (
            "vpn_connect",
            json!({"profile": "a", "wait_seconds": 30.0}),
            "Connect { profile: \"a\", options: AttemptOptions { wait: Some(30s), json: true } }",
        ),
        (
            "vpn_disconnect",
            json!({"profile": "a"}),
            "Disconnect { profile: \"a\", json: true }",
        ),
        (
            "vpn_probe",
            json!({"profile": "a"}),
            "Probe { profile: \"a\", json: true }",
        ),
        ("app_quit", json!({}), "Quit { disconnect: false }"),
        (
            "app_quit",
            json!({"disconnect": true}),
            "Quit { disconnect: true }",
        ),
    ] {
        let built = Tool::named(name).unwrap().action(&arguments(given));
        assert_eq!(format!("{:?}", built.unwrap()), action);
    }
    assert!(Tool::named("vpn_disconnect_all").is_none());
}

fn lines(input: &[u8]) -> Vec<Option<usize>> {
    let mut input = io::BufReader::with_capacity(4096, input);
    let mut line = Vec::new();
    let mut read = Vec::new();
    loop {
        match read_line(&mut input, &mut line).unwrap() {
            Line::Message => read.push(Some(line.len())),
            Line::TooLong => read.push(None),
            Line::End => return read,
        }
    }
}

#[test]
fn a_line_over_one_mebibyte_is_skipped_and_the_next_one_is_read() {
    const MEBIBYTE: usize = 1_048_576;
    let mut input = vec![b'x'; MEBIBYTE];
    input.extend(b"\n\n");
    input.extend(vec![b'x'; MEBIBYTE + 1]);
    input.extend(b"\nab\n");
    input.extend(vec![b'x'; 3 * MEBIBYTE]);
    input.extend(b"\nlast");
    assert_eq!(
        lines(&input),
        [Some(MEBIBYTE), Some(0), None, Some(2), None, Some(4)]
    );
    assert_eq!(lines(&vec![b'x'; MEBIBYTE + 1]), [None]);
}

struct Full;

impl Write for Full {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::from(io::ErrorKind::StorageFull))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// An input that stays open, as the stdin of a client that waits.
struct Open(Receiver<()>, &'static [u8]);

impl Read for Open {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if self.1.is_empty() {
            let _ = self.0.recv();
        }
        self.1.read(bytes)
    }
}

#[test]
fn a_failed_write_ends_the_server_while_the_input_is_open() {
    let (open, input) = mpsc::channel();
    let ping = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n";
    assert_eq!(serve(|| io::BufReader::new(Open(input, ping)), Full), 1);
    drop(open);
}
