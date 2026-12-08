use super::*;
use crate::netd::{
    protocol::{Dns, parse_request},
    server::tests::{Fixture, configure},
};
use std::{
    fs,
    io::BufReader,
    os::unix::net::{UnixListener, UnixStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
};

fn config(transport: Option<&str>) -> Config {
    Config {
        name: TunName::parse("vpnt0").unwrap(),
        address: "10.1.2.3".parse().unwrap(),
        prefix: 24,
        mtu: 1500,
        routes: vec![],
        dns: Dns {
            servers: vec![],
            domains: vec![],
        },
        transport: transport.map(|t| t.parse().unwrap()),
    }
}

/// First-Hello behavior a scripted helper shows. `Old` models the real
/// legacy helper of this codebase: it only accepts version one, and its
/// session ends right after any answer that refused to run (an unsupported
/// version or an unparseable configure shape), so nothing can be replayed
/// on that socket.
enum Reply {
    /// A helper that learned the negotiation: answers with exactly the
    /// offered version.
    Echo,
    /// The real old helper, close-after-refusal included.
    Old,
    /// Answers a fixed version whatever was offered (wrong echo).
    Version(u32),
    /// A plain `ok` where a version reply is required (wrong shape).
    Ok,
    /// A refusal named by its wire code (anything but the version one).
    Error(&'static str),
    /// Accepts and drops without answering (transport failure).
    Close,
}

/// Scripted helper that keeps every connection it ever accepted: one
/// transcript per socket plus a connection counter, so tests can prove
/// which socket carried which requests.
struct FakeHelper {
    path: std::path::PathBuf,
    sessions: Arc<Mutex<Vec<Vec<String>>>>,
    connections: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}
impl FakeHelper {
    fn start(hello: Reply, configure: Vec<&'static str>) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let directory = std::env::temp_dir().join(format!(
            "vpnt-netd-fake-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("socket");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let sessions = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let worker = {
            let (sessions, connections, stop) =
                (sessions.clone(), connections.clone(), stop.clone());
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let transcript = Vec::new();
                            sessions.lock().unwrap().push(transcript);
                            connections.fetch_add(1, Ordering::Relaxed);
                            let index = sessions.lock().unwrap().len() - 1;
                            Self::serve(stream, &hello, &configure, &sessions, index);
                        }
                        Err(error)
                            if matches!(
                                error.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) =>
                        {
                            thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            })
        };
        Self {
            path,
            sessions,
            connections,
            stop,
            worker: Some(worker),
        }
    }
    fn serve(
        mut stream: UnixStream,
        hello: &Reply,
        configure: &[&'static str],
        sessions: &Arc<Mutex<Vec<Vec<String>>>>,
        index: usize,
    ) -> bool {
        use std::io::Write;
        if stream.set_nonblocking(false).is_err() {
            return false;
        }
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let answer =
            |stream: &mut UnixStream, reply: &str| stream.write_all(reply.as_bytes()).is_ok();
        while let Ok(line) = read_line(&mut reader) {
            if line.is_empty() {
                return true;
            }
            let text = String::from_utf8_lossy(&line).into_owned();
            sessions.lock().unwrap()[index].push(text.clone());
            let reply: String = if text.starts_with(r#"{"op":"hello""#) {
                match hello {
                    Reply::Echo => match parse_request(&line) {
                        Ok(Request::Hello { version }) => {
                            format!("{{\"ok\":true,\"version\":{version}}}\n")
                        }
                        _ => {
                            return answer(
                                &mut stream,
                                "{\"ok\":false,\"error\":\"bad_request\"}\n",
                            );
                        }
                    },
                    Reply::Old => {
                        if text.contains(r#""version":1"#) {
                            "{\"ok\":true,\"version\":1}\n".to_owned()
                        } else {
                            // The old session ends right after the refusal.
                            answer(
                                &mut stream,
                                "{\"ok\":false,\"error\":\"unsupported_version\"}\n",
                            );
                            return false;
                        }
                    }
                    Reply::Version(version) => {
                        format!("{{\"ok\":true,\"version\":{version}}}\n")
                    }
                    Reply::Ok => "{\"ok\":true}\n".to_owned(),
                    Reply::Error(code) => {
                        format!("{{\"ok\":false,\"error\":\"{code}\"}}\n")
                    }
                    Reply::Close => return false,
                }
            } else if text.contains("\"open_tun\"") {
                "{\"ok\":true,\"ifname\":\"vpnt0\"}\n".to_owned()
            } else if text.contains("\"configure\"") {
                if matches!(hello, Reply::Old) && text.contains("transport") {
                    // The legacy parser rejects the unknown field and the
                    // session is over.
                    answer(&mut stream, "{\"ok\":false,\"error\":\"bad_request\"}\n");
                    return false;
                }
                match configure.first().copied().unwrap_or("ok") {
                    "bad_request" => "{\"ok\":false,\"error\":\"bad_request\"}\n",
                    "backend" => "{\"ok\":false,\"error\":\"backend\"}\n",
                    "route_conflict" => "{\"ok\":false,\"error\":\"route_conflict\"}\n",
                    _ => "{\"ok\":true}\n",
                }
                .to_owned()
            } else if text.contains("\"close_tun\"") {
                "{\"ok\":true}\n".to_owned()
            } else {
                "{\"ok\":false,\"error\":\"bad_request\"}\n".to_owned()
            };
            if !answer(&mut stream, &reply) {
                return false;
            }
        }
        true
    }
    fn sessions(&self) -> Vec<Vec<String>> {
        self.sessions.lock().unwrap().clone()
    }
    /// Waits for `expected` sockets, settles a beat so a wrongly opened
    /// extra socket shows up, then reports the count.
    fn settled_connections(&self, expected: usize) -> usize {
        for _ in 0..50 {
            if self.connections.load(Ordering::Relaxed) >= expected {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        thread::sleep(Duration::from_millis(100));
        self.connections.load(Ordering::Relaxed)
    }
}
impl Drop for FakeHelper {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        let _ = fs::remove_dir_all(self.path.parent().unwrap());
    }
}

#[test]
fn real_old_helper_gets_the_offer_then_the_legacy_shape_on_a_fresh_socket() {
    let helper = FakeHelper::start(Reply::Old, vec!["ok"]);
    let mut client = Client::connect(&helper.path).unwrap();
    // The fallback records the version actually negotiated.
    assert_eq!(client.version, VERSION);
    client.open_tun().unwrap();
    client.configure(&config(Some("203.0.113.7"))).unwrap();
    drop(client);
    let sessions = helper.sessions();
    assert_eq!(sessions.len(), 2, "{sessions:?}");
    // The first socket carried the version-two offer and nothing else:
    // no effectful request ever reached the old helper's first session.
    assert_eq!(
        sessions[0],
        [String::from_utf8(encode_request(&Request::Hello {
            version: MAX_VERSION
        }))
        .unwrap()]
    );
    // The fallback opened a fresh socket, spoke the legacy hello, and the
    // configure it delivered is exactly the metadata-free legacy shape.
    assert_eq!(sessions[1][0], "{\"op\":\"hello\",\"version\":1}\n");
    assert!(
        sessions[1][1].contains("\"open_tun\""),
        "{}",
        sessions[1][1]
    );
    assert_eq!(
        sessions[1][2],
        String::from_utf8(encode_request(&Request::Configure((&config(None)).into()))).unwrap()
    );
    assert!(
        !sessions[1][2].contains("transport"),
        "fallback must not carry metadata: {}",
        sessions[1][2]
    );
    assert_eq!(helper.settled_connections(2), 2);
}

#[test]
fn configure_never_replays_after_any_refusal() {
    // Every refusal stands on its own, replay removed: even the shape
    // code `bad_request` may not resend a second configure (the old
    // same-session replay could never reach a helper that closes, and a
    // negotiated session makes it unnecessary).
    for (refusal, expected) in [
        ("bad_request", ErrorCode::BadRequest),
        ("backend", ErrorCode::Backend),
        ("route_conflict", ErrorCode::RouteConflict),
    ] {
        let helper = FakeHelper::start(Reply::Echo, vec![refusal]);
        let mut client = Client::connect(&helper.path).unwrap();
        client.open_tun().unwrap();
        let error = client.configure(&config(Some("203.0.113.7"))).unwrap_err();
        assert!(
            matches!(&error, ClientError::Refused(code) if *code == expected),
            "{refusal}: {error:?}"
        );
        drop(client);
        let lines: Vec<String> = helper.sessions()[0]
            .iter()
            .filter(|line| line.contains("\"configure\""))
            .cloned()
            .collect();
        assert_eq!(lines.len(), 1, "{refusal}: {lines:?}");
    }
}

#[test]
fn no_downgrade_on_non_version_hello_failures() {
    // Only the exact unsupported_version answer may retry. A dropped
    // socket, a wrong reply shape, a wrong echoed version or any other
    // refusal fails the connect on a single socket.
    for (reply, expect) in [
        (Reply::Close, "io-or-protocol"),
        (Reply::Ok, "protocol"),
        (Reply::Version(1), "protocol"),
        (Reply::Error("not_owned"), "not_owned"),
        (Reply::Error("bad_request"), "bad_request"),
    ] {
        let helper = FakeHelper::start(reply, vec!["ok"]);
        let error = Client::connect(&helper.path).unwrap_err();
        match expect {
            "io-or-protocol" => assert!(
                matches!(error, ClientError::Io(_) | ClientError::Protocol),
                "{error:?}"
            ),
            "protocol" => assert!(matches!(error, ClientError::Protocol), "{error:?}"),
            "not_owned" => assert!(
                matches!(&error, ClientError::Refused(ErrorCode::NotOwned)),
                "{error:?}"
            ),
            _ => assert!(
                matches!(&error, ClientError::Refused(ErrorCode::BadRequest)),
                "{error:?}"
            ),
        }
        assert_eq!(helper.settled_connections(1), 1, "{expect}");
        assert_eq!(helper.sessions()[0].len(), 1, "{expect}: only a hello");
    }
}

#[test]
fn negotiates_two_with_the_current_helper_and_carries_metadata() {
    let helper = FakeHelper::start(Reply::Echo, vec!["ok"]);
    let mut client = Client::connect(&helper.path).unwrap();
    assert_eq!(client.version, MAX_VERSION);
    client.open_tun().unwrap();
    client.configure(&config(Some("203.0.113.7"))).unwrap();
    drop(client);
    let sessions = helper.sessions();
    assert_eq!(sessions[0][0], "{\"op\":\"hello\",\"version\":2}\n");
    // On a negotiated version-two session the scope metadata really is
    // on the wire.
    assert!(
        sessions[0][2].contains(r#""transport":"203.0.113.7""#),
        "{}",
        sessions[0][2]
    );
}

#[test]
fn fallback_happens_exactly_once() {
    // A helper that refuses even the legacy hello gets exactly one
    // fallback offer, then the connect fails with the version refusal.
    let helper = FakeHelper::start(Reply::Error("unsupported_version"), vec!["ok"]);
    let error = Client::connect(&helper.path).unwrap_err();
    assert!(
        matches!(&error, ClientError::Refused(ErrorCode::UnsupportedVersion)),
        "{error:?}"
    );
    assert_eq!(helper.settled_connections(2), 2);
    for session in helper.sessions() {
        assert_eq!(session.len(), 1, "only hellos: {session:?}");
    }
}

#[test]
fn client_rejects_unsupported_transport_before_writing() {
    // A caller that bypasses the controller's filter still cannot put a
    // non-unicast transport address on the wire.
    for address in ["127.0.0.1", "0.1.2.3", "224.0.0.1", "255.255.255.255"] {
        let helper = FakeHelper::start(Reply::Echo, vec!["ok"]);
        let mut client = Client::connect(&helper.path).unwrap();
        client.open_tun().unwrap();
        let error = client.configure(&config(Some(address))).unwrap_err();
        assert!(
            matches!(&error, ClientError::Validation(ErrorCode::InvalidAddress)),
            "{address}: {error:?}"
        );
        drop(client);
        let lines: Vec<String> = helper.sessions()[0]
            .iter()
            .filter(|line| line.contains("\"configure\""))
            .cloned()
            .collect();
        assert!(lines.is_empty(), "{address}: {lines:?}");
    }
}

#[test]
fn invalid_configuration_is_local_validation_without_a_wire_write() {
    use std::io::Read;
    let (stream, mut peer) = UnixStream::pair().unwrap();
    peer.set_nonblocking(true).unwrap();
    let mut client = Client {
        stream: Some(stream),
        version: VERSION,
    };
    let mut invalid = config(None);
    invalid.dns.domains.push("example.test".into());
    let error = client.configure(&invalid).unwrap_err();
    assert!(
        matches!(&error, ClientError::Validation(ErrorCode::InvalidDns)),
        "{error:?}"
    );
    // The helper's end of the socket received nothing at all.
    let mut byte = [0u8; 1];
    assert_eq!(
        peer.read(&mut byte).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn a_refusal_from_the_other_end_stays_a_helper_refusal() {
    use std::io::Write;
    let (stream, mut peer) = UnixStream::pair().unwrap();
    let mut client = Client {
        stream: Some(stream),
        version: VERSION,
    };
    peer.write_all(b"{\"ok\":false,\"error\":\"route_conflict\"}\n")
        .unwrap();
    let error = client.configure(&config(None)).unwrap_err();
    assert!(
        matches!(&error, ClientError::Refused(ErrorCode::RouteConflict)),
        "{error:?}"
    );
}

#[test]
fn all_requests_refusal_and_drop_against_server() {
    let fixture = Fixture::new(Duration::from_secs(1));
    thread::scope(|scope| {
        let worker = scope.spawn(|| fixture.accept(1000).unwrap().join().unwrap());
        let mut client = Client::connect(&fixture.path).unwrap();
        let first = client.open_tun().unwrap();
        assert_eq!(first.as_str(), "vpnt0");
        let Request::Configure(request) =
            parse_request(configure(first.as_str()).as_bytes()).unwrap()
        else {
            panic!("expected configure");
        };
        client.configure(&request.validate().unwrap()).unwrap();
        let second = client.open_tun().unwrap();
        assert!(matches!(
            client.open_tun(),
            Err(ClientError::Refused(ErrorCode::Limit))
        ));
        client.close_tun(&second).unwrap();
        assert!(matches!(
            client.close_tun(&second),
            Err(ClientError::Refused(ErrorCode::NotOwned))
        ));
        drop(client);
        worker.join().unwrap();
    });
    assert_eq!(
        *fixture.fake.events.lock().unwrap(),
        [
            "create vpnt0 1000",
            "configure vpnt0",
            "create vpnt1 1000",
            "delete vpnt1",
            "delete vpnt0"
        ]
    );
}
