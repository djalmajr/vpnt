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

/// An output whose first write waits until the test ends.
struct Stuck(Receiver<()>);

impl Write for Stuck {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let _ = self.0.recv();
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A ping whose answer has exactly `size` bytes, newline included.
fn ping_answered_in(size: usize) -> String {
    let empty = "{\"id\":\"\",\"jsonrpc\":\"2.0\",\"result\":{}}\n".len();
    let id = "x".repeat(size - empty);
    format!("{{\"jsonrpc\":\"2.0\",\"id\":\"{id}\",\"method\":\"ping\"}}\n")
}

#[test]
fn sixty_four_mebibytes_may_wait_and_not_one_byte_more() {
    for (extra, code) in [(0, 0), (1, 1)] {
        // 128 answers of half a mebibyte.
        let mut input = ping_answered_in(524_288).repeat(127);
        input.push_str(&ping_answered_in(524_288 + extra));
        let (open, output) = mpsc::channel();
        assert_eq!(
            serve(move || io::Cursor::new(input), Stuck(output)),
            code,
            "{extra}"
        );
        drop(open);
    }
}

#[test]
fn a_slot_comes_back_once_and_an_id_used_again_keeps_its_call() {
    let calls = Arc::new(Calls::default());
    let id = json!(1);
    let answered = Calls::start(&calls, &id).unwrap();
    assert!(answered.claim());
    // The answer is still in the queue when the client uses the id again.
    let again = Calls::start(&calls, &id).unwrap();
    assert_eq!(calls.taken.load(Ordering::Relaxed), 2);
    drop(answered);
    assert_eq!(calls.taken.load(Ordering::Relaxed), 1);
    assert!(calls.has(&id));
    calls.cancel(&id);
    assert!(again.cancelled.load(Ordering::Relaxed));
    assert!(!again.claim());
    drop(again);
    assert_eq!(calls.taken.load(Ordering::Relaxed), 0);

    // A writer that died takes its answers with it.
    let (queue, queued) = mpsc::channel();
    let (ended, _end) = mpsc::channel();
    let answers = Answers {
        queue,
        unread: Arc::default(),
        ended,
    };
    let waiting = Calls::start(&calls, &id).unwrap();
    assert!(waiting.claim());
    answers.send("a\n".to_owned(), Some(waiting));
    assert_eq!(calls.taken.load(Ordering::Relaxed), 1);
    drop(queued);
    assert_eq!(calls.taken.load(Ordering::Relaxed), 0);
    answers.send("b\n".to_owned(), Calls::start(&calls, &id));
    assert_eq!(calls.taken.load(Ordering::Relaxed), 0);
    assert!(!calls.has(&id));
}
