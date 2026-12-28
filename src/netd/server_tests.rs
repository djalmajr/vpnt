use super::*;
use crate::netd::iproute::{Egress, Existing};
use crate::netd::protocol::{Config, decode_response};
use crate::netlease::{LeaseKind, LeaseScope, LeaseState, RouteRange};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

type Pause = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);

#[derive(Default)]
pub(in crate::netd) struct Fake {
    pub(in crate::netd) events: Mutex<Vec<String>>,
    names: Mutex<HashSet<TunName>>,
    foreign: Mutex<HashSet<TunName>>,
    unmarked: Mutex<HashMap<TunName, (NonZeroU32, bool)>>,
    partial_create: Mutex<Option<NonZeroU32>>,
    fail_delete: AtomicBool,
    fail_all_deletes: AtomicBool,
    fail_delete_for: Mutex<Option<TunName>>,
    failed_delete_times: Mutex<Vec<Instant>>,
    inventory_calls: AtomicUsize,
    fail_inventory_call: AtomicUsize,
    slow_inventory_calls: AtomicUsize,
    conflict: AtomicBool,
    fail_create: AtomicBool,
    fail_configure: AtomicBool,
    egress_dev: Mutex<Option<String>>,
    egress_via: Mutex<Option<Ipv4Addr>>,
    egress_src: Mutex<Option<Ipv4Addr>>,
    fail_egress: AtomicBool,
    break_egress_after_configure: AtomicBool,
    partner_proof_budget: AtomicUsize,
    partner_proofs: Mutex<Vec<Vec<RouteRange>>>,
    owned_ifindex: Mutex<HashMap<TunName, NonZeroU32>>,
    pause_create: Mutex<Option<Pause>>,
    pause_inventory: Mutex<Option<Pause>>,
    pause_delete: Mutex<Option<Pause>>,
}
impl Backend for Arc<Fake> {
    fn proves_partner_routes(
        &self,
        _partner: &LeaseClaim,
        routes: &[RouteRange],
    ) -> io::Result<bool> {
        let mut proofs = self.partner_proofs.lock().unwrap();
        proofs.push(routes.to_vec());
        Ok(proofs.len() <= self.partner_proof_budget.load(Ordering::SeqCst))
    }
    fn create_tun(&self, name: &TunName, owner: u32) -> io::Result<()> {
        self.events
            .lock()
            .unwrap()
            .push(format!("create {name} {owner}"));
        if self.fail_create.swap(false, Ordering::SeqCst) {
            return Err(io::Error::other("private input"));
        }
        if let Some(ifindex) = self.partial_create.lock().unwrap().take() {
            self.unmarked
                .lock()
                .unwrap()
                .insert(name.clone(), (ifindex, true));
            return Err(io::Error::other(PartialCreate {
                ifindex,
                alias: io::Error::other("alias failed"),
                rollback: io::Error::other("rollback failed"),
            }));
        }
        let pause = self.pause_create.lock().unwrap().take();
        if let Some((started, resume)) = pause {
            started.send(()).unwrap();
            resume.recv_timeout(Duration::from_secs(2)).unwrap();
        }
        assert!(self.names.lock().unwrap().insert(name.clone()));
        Ok(())
    }
    fn configure(&self, config: &Config) -> io::Result<()> {
        self.events
            .lock()
            .unwrap()
            .push(format!("configure {}", config.name));
        if self.conflict.swap(false, Ordering::SeqCst) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        if self.fail_configure.swap(false, Ordering::SeqCst) {
            return Err(io::Error::other("private input"));
        }
        Ok(())
    }
    fn delete_tun(&self, name: &TunName) -> io::Result<()> {
        self.events.lock().unwrap().push(format!("delete {name}"));
        if self.fail_all_deletes.load(Ordering::SeqCst) {
            self.failed_delete_times
                .lock()
                .unwrap()
                .push(Instant::now());
            return Err(io::Error::other("delete failed"));
        }
        if self.fail_delete.swap(false, Ordering::SeqCst) {
            return Err(io::Error::other("delete failed"));
        }
        if self.fail_delete_for.lock().unwrap().as_ref() == Some(name) {
            return Err(io::Error::other("delete failed"));
        }
        let pause = self.pause_delete.lock().unwrap().take();
        if let Some((started, resume)) = pause {
            let _ = started.send(());
            resume
                .recv_timeout(Duration::from_secs(2))
                .map_err(io::Error::other)?;
        }
        self.names.lock().unwrap().remove(name);
        self.foreign.lock().unwrap().remove(name);
        self.unmarked.lock().unwrap().remove(name);
        Ok(())
    }
    fn existing(&self) -> io::Result<Vec<Existing>> {
        let call = self.inventory_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if call == self.fail_inventory_call.load(Ordering::SeqCst) {
            return Err(io::Error::other("inventory failed"));
        }
        let pause = self.pause_inventory.lock().unwrap().take();
        if let Some((started, resume)) = pause {
            started.send(()).unwrap();
            resume.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        if call <= self.slow_inventory_calls.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_secs(3));
        }
        let owned = self.names.lock().unwrap().clone();
        let foreign = self.foreign.lock().unwrap().clone();
        let overrides = self.owned_ifindex.lock().unwrap().clone();
        Ok(owned
            .into_iter()
            .map(|name| Existing {
                ifindex: overrides.get(&name).copied().unwrap_or(NonZeroU32::MIN),
                name,
                owned: true,
                is_tun: true,
            })
            .chain(foreign.into_iter().map(|name| Existing {
                name,
                owned: false,
                ifindex: NonZeroU32::MIN,
                is_tun: false,
            }))
            .chain(
                self.unmarked
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|(name, (ifindex, is_tun))| Existing {
                        name: name.clone(),
                        owned: false,
                        ifindex: *ifindex,
                        is_tun: *is_tun,
                    }),
            )
            .collect())
    }
    fn transport_egress(&self, destination: Ipv4Addr) -> io::Result<Option<Egress>> {
        self.events
            .lock()
            .unwrap()
            .push(format!("egress {destination}"));
        if self.fail_egress.load(Ordering::SeqCst) {
            return Err(io::Error::other("egress lookup failed"));
        }
        let configured = self
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|event| event.starts_with("configure"));
        if self.break_egress_after_configure.load(Ordering::SeqCst) && configured {
            return Ok(None);
        }
        let via = *self.egress_via.lock().unwrap();
        let src = *self.egress_src.lock().unwrap();
        Ok(self
            .egress_dev
            .lock()
            .unwrap()
            .clone()
            .map(|dev| Egress { dev, via, src }))
    }
}
impl Fake {
    fn set_egress(&self, dev: &str, via: Option<&str>) {
        *self.egress_dev.lock().unwrap() = Some(dev.to_string());
        *self.egress_via.lock().unwrap() = via.map(|via| via.parse().unwrap());
    }
    fn set_egress_src(&self, src: &str) {
        *self.egress_src.lock().unwrap() = Some(src.parse().unwrap());
    }
    fn set_owned_ifindex(&self, name: &str, ifindex: NonZeroU32) {
        self.owned_ifindex
            .lock()
            .unwrap()
            .insert(TunName::parse(name).unwrap(), ifindex);
    }
    fn configure_events(&self) -> Vec<String> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| event.starts_with("configure"))
            .cloned()
            .collect()
    }
}

pub(in crate::netd) struct Fixture {
    pub(in crate::netd) path: PathBuf,
    listener: UnixListener,
    pub(in crate::netd) server: Arc<Server<Arc<Fake>>>,
    pub(in crate::netd) fake: Arc<Fake>,
}
impl Fixture {
    pub(in crate::netd) fn new(timeout: Duration) -> Self {
        Self::with_timeouts(timeout, IDLE_TIMEOUT, FRAME_TIMEOUT)
    }
    fn with_timeouts(hello: Duration, idle: Duration, frame: Duration) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let directory = std::env::temp_dir().join(format!(
            "vpnt-netd-session-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o700).create(&directory).unwrap();
        let path = directory.join("socket");
        let listener = UnixListener::bind(&path).unwrap();
        let fake = Arc::new(Fake::default());
        let mut server = Server::new(Arc::clone(&fake), hello);
        server.network_directory = Some(directory);
        server.idle_timeout = idle;
        server.frame_timeout = frame;
        let server = Arc::new(server);
        Self {
            path,
            listener,
            fake,
            server,
        }
    }
    fn network_lock(&self) -> NetworkGuard {
        self.server
            .network_lock(self.server.lock_deadline())
            .unwrap()
    }
    fn leases(&self) -> LeaseState {
        self.network_lock().lease_state().unwrap()
    }
    fn publish_partner(&self, key: &str, kind: LeaseKind, scope: &LeaseScope) {
        let lock = self.network_lock();
        lock.register(key).unwrap();
        lock.publish(key, kind, scope).unwrap();
    }
    pub(in crate::netd) fn accept(&self, uid: u32) -> Option<thread::JoinHandle<()>> {
        self.server
            .dispatch(self.listener.accept().unwrap().0, move |_| Ok(uid))
    }
    fn connection(&self, uid: u32) -> (BufReader<UnixStream>, Option<thread::JoinHandle<()>>) {
        let stream = UnixStream::connect(&self.path).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        (BufReader::new(stream), self.accept(uid))
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.path.parent().unwrap());
    }
}
type Wire = BufReader<UnixStream>;
const HELLO: &str = "{\"op\":\"hello\",\"version\":1}\n";
const OPEN: &str = "{\"op\":\"open_tun\"}\n";
fn exchange(wire: &mut Wire, request: &str) -> Response {
    wire.get_mut().write_all(request.as_bytes()).unwrap();
    response(wire)
}
fn response(wire: &mut Wire) -> Response {
    decode_response(&read_line(wire).unwrap()).unwrap()
}
fn assert_waiting(wire: &mut Wire) {
    let stream = wire.get_ref();
    let previous = stream.read_timeout().unwrap();
    stream
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let result = read_line(wire);
    wire.get_ref().set_read_timeout(previous).unwrap();
    assert!(
        matches!(&result, Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)),
        "{result:?}"
    );
}
fn hello(wire: &mut Wire) {
    assert!(matches!(exchange(wire, HELLO), Response::Version(1)));
}
/// Negotiate version two: only such a session may carry scope metadata.
fn hello_v2(wire: &mut Wire) {
    assert!(matches!(
        exchange(wire, "{\"op\":\"hello\",\"version\":2}\n"),
        Response::Version(2)
    ));
}
fn open(wire: &mut Wire, expected: &str) {
    let Response::Opened(name) = exchange(wire, OPEN) else {
        panic!("expected opened")
    };
    assert_eq!(name.as_str(), expected);
}
pub(in crate::netd) fn configure(name: &str) -> String {
    format!(
        "{{\"op\":\"configure\",\"ifname\":\"{name}\",\"address\":\"10.1.2.3\",\"prefix\":24,\"routes\":[],\"dns\":{{\"servers\":[],\"domains\":[]}}}}\n"
    )
}
fn configure_extended(name: &str, transport: &str) -> String {
    format!(
        "{{\"op\":\"configure\",\"ifname\":\"{name}\",\"address\":\"10.1.2.3\",\"prefix\":24,\"routes\":[],\"dns\":{{\"servers\":[],\"domains\":[]}},\"transport\":\"{transport}\"}}\n"
    )
}
#[test]
fn hello_echoes_exactly_the_accepted_version() {
    for (offer, echo) in [
        (
            "{\"op\":\"hello\",\"version\":1}\n",
            "{\"ok\":true,\"version\":1}\n",
        ),
        (
            "{\"op\":\"hello\",\"version\":2}\n",
            "{\"ok\":true,\"version\":2}\n",
        ),
    ] {
        let f = Fixture::new(HELLO_TIMEOUT);
        let (mut wire, thread) = f.connection(1000);
        wire.get_mut().write_all(offer.as_bytes()).unwrap();
        // The reply names exactly the version the session may use.
        assert_eq!(read_line(&mut wire).unwrap(), echo.as_bytes());
        drop(wire);
        thread.unwrap().join().unwrap();
    }
}
#[test]
fn legacy_version_refuses_scope_metadata_before_effects() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut wire, thread) = f.connection(1000);
    hello(&mut wire);
    open(&mut wire, "vpnt0");
    // A session on the legacy version never carries scope metadata: the
    // field belongs to version two's schema, so it is refused with the
    // same pre-effect shape answer the old parser gave, and no configure
    // ever reaches the backend.
    assert!(matches!(
        exchange(&mut wire, &configure_extended("vpnt0", "203.0.113.7")),
        Response::Error(ErrorCode::BadRequest)
    ));
    assert_eq!(*f.fake.events.lock().unwrap(), ["create vpnt0 1000"]);
    // The refusal is a schema answer, not a session end: the same session
    // still delivers the legacy shape it negotiated.
    assert!(matches!(
        exchange(&mut wire, &configure("vpnt0")),
        Response::Ok
    ));
    assert_eq!(
        *f.fake.events.lock().unwrap(),
        ["create vpnt0 1000", "configure vpnt0"]
    );
    drop(wire);
    thread.unwrap().join().unwrap();
}
#[test]
fn version_two_session_carries_scope_metadata_without_extra_license() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut wire, thread) = f.connection(1000);
    assert!(matches!(
        exchange(&mut wire, "{\"op\":\"hello\",\"version\":2}\n"),
        Response::Version(2)
    ));
    open(&mut wire, "vpnt0");
    assert!(matches!(
        exchange(&mut wire, &configure_extended("vpnt0", "203.0.113.7")),
        Response::Ok
    ));
    // The integrated helper reads the (read-only) transport egress proof
    // before writing, so the lookup appears ahead of the configure.
    assert_eq!(
        *f.fake.events.lock().unwrap(),
        ["create vpnt0 1000", "egress 203.0.113.7", "configure vpnt0"]
    );
    // The accepted version only authorizes its schema: ownership checks
    // stay exactly as strict.
    assert!(matches!(
        exchange(&mut wire, &configure("vpnt1")),
        Response::Error(ErrorCode::NotOwned)
    ));
    drop(wire);
    thread.unwrap().join().unwrap();
}
#[test]
fn hello_is_mandatory_and_version_checked() {
    let f = Fixture::new(HELLO_TIMEOUT);
    for (request, code) in [
        (OPEN, ErrorCode::BadRequest),
        (
            // Outside the accepted range 1..=2.
            "{\"op\":\"hello\",\"version\":3}\n",
            ErrorCode::UnsupportedVersion,
        ),
    ] {
        let (mut wire, thread) = f.connection(1000);
        assert!(matches!(exchange(&mut wire, request), Response::Error(actual) if actual == code));
        assert!(read_line(&mut wire).unwrap().is_empty());
        thread.unwrap().join().unwrap();
    }
}
#[test]
fn admission_rejects_root() {
    assert_eq!(admit(0), Err(ErrorCode::NotOwned));
    assert_eq!(admit(1000), Ok(()));
    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut wire, thread) = f.connection(0);
    assert!(matches!(
        decode_response(&read_line(&mut wire).unwrap()).unwrap(),
        Response::Error(ErrorCode::NotOwned)
    ));
    assert!(read_line(&mut wire).unwrap().is_empty());
    thread.unwrap().join().unwrap();
}
#[test]
fn reservations_ownership_limit_and_disconnect() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut a, a_thread) = f.connection(1000);
    let (mut b, b_thread) = f.connection(1001);
    hello(&mut a);
    hello(&mut b);
    open(&mut a, "vpnt0");
    open(&mut b, "vpnt1");
    open(&mut a, "vpnt2");
    assert!(matches!(
        exchange(&mut a, OPEN),
        Response::Error(ErrorCode::Limit)
    ));
    assert!(matches!(
        exchange(&mut b, &configure("vpnt0")),
        Response::Error(ErrorCode::NotOwned)
    ));
    assert!(matches!(
        exchange(&mut b, "{\"op\":\"close_tun\",\"ifname\":\"vpnt0\"}\n"),
        Response::Error(ErrorCode::NotOwned)
    ));
    assert_eq!(
        *f.fake.events.lock().unwrap(),
        [
            "create vpnt0 1000",
            "create vpnt1 1001",
            "create vpnt2 1000"
        ]
    );
    drop(a);
    a_thread.unwrap().join().unwrap();
    assert_eq!(
        &f.fake.events.lock().unwrap()[3..],
        ["delete vpnt0", "delete vpnt2"]
    );
    open(&mut b, "vpnt0");
    drop(b);
    b_thread.unwrap().join().unwrap();
    assert!(f.fake.names.lock().unwrap().is_empty());
}
#[test]
fn startup_cleans_existing_and_allocator_skips_existing() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let owned = TunName::parse("vpnt7").unwrap();
    let foreign = TunName::parse("vpnt0").unwrap();
    f.fake.names.lock().unwrap().insert(owned.clone());
    f.fake.foreign.lock().unwrap().insert(foreign.clone());
    f.server.startup().unwrap();
    assert_eq!(*f.fake.events.lock().unwrap(), ["delete vpnt7"]);
    assert!(!f.fake.names.lock().unwrap().contains(&owned));
    assert!(f.fake.foreign.lock().unwrap().contains(&foreign));
    let (mut wire, thread) = f.connection(1000);
    hello(&mut wire);
    open(&mut wire, "vpnt1");
    drop(wire);
    thread.unwrap().join().unwrap();
}
#[test]
fn backend_failures_are_generic_and_create_releases_name() {
    let f = Fixture::new(HELLO_TIMEOUT);
    f.fake.fail_create.store(true, Ordering::SeqCst);
    let (mut wire, thread) = f.connection(1000);
    hello(&mut wire);
    wire.get_mut().write_all(OPEN.as_bytes()).unwrap();
    assert_eq!(
        read_line(&mut wire).unwrap(),
        b"{\"ok\":false,\"error\":\"backend\"}\n"
    );
    open(&mut wire, "vpnt0");
    f.fake.fail_configure.store(true, Ordering::SeqCst);
    assert!(matches!(
        exchange(&mut wire, &configure("vpnt0")),
        Response::Error(ErrorCode::Backend)
    ));
    assert!(matches!(
        exchange(&mut wire, &configure("vpnt0")),
        Response::Ok
    ));
    drop(wire);
    thread.unwrap().join().unwrap();
    assert!(f.fake.names.lock().unwrap().is_empty());
}
#[test]
fn malformed_frames_reply_then_disconnect() {
    let f = Fixture::new(HELLO_TIMEOUT);
    for line in [
        format!("{}\n", " ".repeat(crate::netd::protocol::MAX_LINE)).into_bytes(),
        b"\xff\n".to_vec(),
        b"{}\n".to_vec(),
    ] {
        let (mut wire, thread) = f.connection(1000);
        hello(&mut wire);
        wire.get_mut().write_all(&line).unwrap();
        assert!(matches!(
            decode_response(&read_line(&mut wire).unwrap()).unwrap(),
            Response::Error(ErrorCode::BadRequest)
        ));
        // Unread overflow bytes can cause Linux to reset after sending the reply.
        match read_line(&mut wire) {
            Ok(line) => assert!(line.is_empty()),
            Err(error) => assert_eq!(error.kind(), io::ErrorKind::ConnectionReset),
        }
        thread.unwrap().join().unwrap();
    }
}
#[test]
fn ninth_connection_closes_and_hello_deadline_expires() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let connections: Vec<_> = (0..8)
        .map(|index| {
            let (mut wire, worker) = f.connection(1000 + index);
            hello(&mut wire);
            (wire, worker.unwrap())
        })
        .collect();
    let (mut ninth, worker) = f.connection(1008);
    assert!(worker.is_none());
    assert!(read_line(&mut ninth).unwrap().is_empty());
    for (wire, worker) in connections {
        drop(wire);
        worker.join().unwrap();
    }
    let f = Fixture::new(Duration::from_millis(40));
    let (mut idle, worker) = f.connection(1000);
    assert!(read_line(&mut idle).unwrap().is_empty());
    worker.unwrap().join().unwrap();
}
#[test]
fn development_arguments_are_exact() {
    let parse = |args: &[&str], activation| {
        mode(
            &args.iter().map(OsString::from).collect::<Vec<_>>(),
            activation,
        )
    };
    assert_eq!(
        parse(
            &["--socket", "/run/dev.sock", "--socket-owner", "1000"],
            false
        ),
        Some(Mode::Development {
            path: "/run/dev.sock".into(),
            owner: 1000
        })
    );
    assert_eq!(parse(&[], true), Some(Mode::Activated));
    for args in [
        &[][..],
        &["--help"],
        &["--socket", "/run/dev.sock"],
        &["--socket", "", "--socket-owner", "0"],
        &["--socket", "/run/dev.sock", "--socket-owner", "-1"],
        &["--socket", "/run/dev.sock", "--socket-owner", "4294967295"],
    ] {
        assert_eq!(parse(args, false), None);
    }
}

#[test]
fn concurrent_open_waits_for_create_before_allocating_another_name() {
    use std::sync::mpsc::channel;
    let f = Fixture::new(HELLO_TIMEOUT);
    let (started, pending) = channel();
    let (resume, proceed) = channel();
    *f.fake.pause_create.lock().unwrap() = Some((started, proceed));
    let (mut a, a_thread) = f.connection(1000);
    let (mut b, b_thread) = f.connection(1001);
    hello(&mut a);
    hello(&mut b);
    a.get_mut().write_all(OPEN.as_bytes()).unwrap();
    pending.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(f.fake.names.lock().unwrap().is_empty());
    assert!(
        f.server
            .reserved
            .lock()
            .unwrap()
            .contains(&TunName::parse("vpnt0").unwrap())
    );
    b.get_mut().write_all(OPEN.as_bytes()).unwrap();
    assert_waiting(&mut b);
    let events = f.fake.events.lock().unwrap().clone();
    resume.send(()).unwrap();
    assert!(matches!(response(&mut a), Response::Opened(name) if name.as_str() == "vpnt0"));
    assert!(matches!(response(&mut b), Response::Opened(name) if name.as_str() == "vpnt1"));
    assert_eq!(events, ["create vpnt0 1000"]);
    drop((a, b));
    a_thread.unwrap().join().unwrap();
    b_thread.unwrap().join().unwrap();
    assert!(f.fake.names.lock().unwrap().is_empty());
}

#[test]
fn per_uid_quota_leaves_slots_for_other_uids() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut a, a_worker) = f.connection(1000);
    let (mut b, b_worker) = f.connection(1000);
    hello(&mut a);
    hello(&mut b);
    let (mut third, worker) = f.connection(1000);
    assert!(worker.is_none());
    assert!(read_line(&mut third).unwrap().is_empty());
    let (mut c, c_worker) = f.connection(1001);
    hello(&mut c);
    drop((a, b, c));
    for worker in [a_worker, b_worker, c_worker] {
        worker.unwrap().join().unwrap();
    }
    let (mut returned, worker) = f.connection(1000);
    hello(&mut returned);
    drop(returned);
    worker.unwrap().join().unwrap();
}

#[test]
fn idle_timeout_applies_only_without_tuns_and_rearms_on_last_close() {
    // Long enough for a busy machine to send the next request in time.
    let idle = Duration::from_millis(600);
    let f = Fixture::with_timeouts(HELLO_TIMEOUT, idle, FRAME_TIMEOUT);
    let (mut waiting, worker) = f.connection(1000);
    // The server counts from the request, so the test does too: this thread
    // can stop for long after it reads the answer.
    let start = Instant::now();
    hello(&mut waiting);
    assert!(read_line(&mut waiting).unwrap().is_empty());
    assert!(start.elapsed() >= idle / 2);
    worker.unwrap().join().unwrap();

    let (mut live, worker) = f.connection(1000);
    hello(&mut live);
    open(&mut live, "vpnt0");
    thread::sleep(idle * 2);
    assert!(matches!(
        exchange(&mut live, &configure("vpnt0")),
        Response::Ok
    ));
    let start = Instant::now();
    assert!(matches!(
        exchange(&mut live, "{\"op\":\"close_tun\",\"ifname\":\"vpnt0\"}\n"),
        Response::Ok
    ));
    assert!(read_line(&mut live).unwrap().is_empty());
    assert!(start.elapsed() >= idle / 2);
    worker.unwrap().join().unwrap();
}

#[test]
fn partial_frames_expire_during_hello_and_when_tun_is_open() {
    let frame = Duration::from_millis(60);
    let f = Fixture::with_timeouts(Duration::from_secs(4), Duration::from_secs(4), frame);
    for with_tun in [false, true] {
        let (mut wire, worker) = f.connection(1000);
        if with_tun {
            hello(&mut wire);
            open(&mut wire, "vpnt0");
        }
        let start = Instant::now();
        wire.get_mut().write_all(b"{").unwrap();
        assert!(read_line(&mut wire).unwrap().is_empty());
        assert!(start.elapsed() >= frame / 2);
        worker.unwrap().join().unwrap();
        assert!(f.fake.names.lock().unwrap().is_empty());
    }
}

#[test]
fn classify_refusal_reason_names_the_blocking_registry_entry() {
    let own: HashSet<String> = ["vpnt0".to_owned()].into_iter().collect();
    // Own pending/malformed entries never block; a foreign malformed one does.
    let state = LeaseState {
        malformed: vec!["vpnt0".into(), "gen-x".into()],
        ..LeaseState::default()
    };
    assert_eq!(
        classify_refusal_reason(&state, &own).as_deref(),
        Some("route_conflict name=gen-x kind=malformed")
    );
    let name = TunName::parse("vpnt0").unwrap();
    assert_eq!(
        classify_registry(&state, &own, 1000, Some(&name)),
        Err(ErrorCode::RouteConflict)
    );
    let state = LeaseState {
        pending: vec!["gen-p".into()],
        ..LeaseState::default()
    };
    assert_eq!(
        classify_refusal_reason(&state, &own).as_deref(),
        Some("route_conflict name=gen-p kind=pending")
    );
    let state = LeaseState {
        ready: vec![LeaseClaim {
            name: "gen-o".into(),
            kind: LeaseKind::Openvpn,
            scope: partner(vec![], &["192.0.2.1"], &[], false),
        }],
        ..LeaseState::default()
    };
    assert_eq!(
        classify_refusal_reason(&state, &own).as_deref(),
        Some("route_conflict name=gen-o kind=openvpn")
    );
    // A foreign sibling scope and own entries do not block.
    let state = LeaseState {
        pending: vec!["vpnt0".into()],
        ready: vec![LeaseClaim {
            name: "gen-f".into(),
            kind: LeaseKind::Fortinet,
            scope: partner(vec![], &["192.0.2.1"], &[], false),
        }],
        ..LeaseState::default()
    };
    assert_eq!(classify_refusal_reason(&state, &own), None);
    assert_eq!(classify_registry(&state, &own, 1000, Some(&name)), Ok(()));
}

#[test]
fn configure_refused_reasons_name_each_error_code() {
    assert_eq!(error_code_reason(ErrorCode::NotOwned), "not_owned");
    assert_eq!(error_code_reason(ErrorCode::BadRequest), "bad_request");
    assert_eq!(error_code_reason(ErrorCode::InvalidRoute), "invalid_route");
    assert_eq!(
        error_code_reason(ErrorCode::RouteConflict),
        "route_conflict"
    );
    let reason = configure_failed_reason(&io::Error::from(io::ErrorKind::AlreadyExists));
    assert!(reason.contains("error_kind=AlreadyExists"), "{reason}");
}

#[test]
fn route_conflict_is_distinct_and_preserves_session_ownership() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut wire, worker) = f.connection(1000);
    hello(&mut wire);
    open(&mut wire, "vpnt0");
    f.fake.conflict.store(true, Ordering::SeqCst);
    wire.get_mut()
        .write_all(configure("vpnt0").as_bytes())
        .unwrap();
    assert_eq!(
        read_line(&mut wire).unwrap(),
        b"{\"ok\":false,\"error\":\"route_conflict\"}\n"
    );
    assert!(matches!(
        exchange(&mut wire, &configure("vpnt0")),
        Response::Ok
    ));
    drop(wire);
    worker.unwrap().join().unwrap();
}

#[test]
fn disconnect_failure_retries_on_accept_and_releases_name() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut wire, worker) = f.connection(1000);
    hello(&mut wire);
    open(&mut wire, "vpnt0");
    let name = TunName::parse("vpnt0").unwrap();
    f.fake.fail_delete.store(true, Ordering::SeqCst);
    drop(wire);
    worker.unwrap().join().unwrap();
    assert!(f.server.pending.lock().unwrap().contains_key(&name));
    assert!(f.server.reserved.lock().unwrap().contains(&name));

    let (mut next, worker) = f.connection(1001);
    hello(&mut next);
    let deadline = Instant::now() + Duration::from_secs(2);
    while f.server.reserved.lock().unwrap().contains(&name) {
        assert!(Instant::now() < deadline, "accept did not finish cleanup");
        thread::yield_now();
    }
    assert!(f.fake.existing().unwrap().is_empty());
    assert_eq!(
        *f.fake.events.lock().unwrap(),
        ["create vpnt0 1000", "delete vpnt0", "delete vpnt0"]
    );
    open(&mut next, "vpnt0");
    drop(next);
    worker.unwrap().join().unwrap();
}

#[test]
fn open_retries_pending_and_never_deletes_missing_or_unmarked_interface() {
    for foreign in [false, true] {
        let f = Fixture::new(HELLO_TIMEOUT);
        let (mut wire, worker) = f.connection(1000);
        hello(&mut wire);
        open(&mut wire, "vpnt0");
        let (mut next, next_worker) = f.connection(1001);
        hello(&mut next);
        let name = TunName::parse("vpnt0").unwrap();
        f.fake.fail_delete.store(true, Ordering::SeqCst);
        drop(wire);
        worker.unwrap().join().unwrap();
        f.fake.names.lock().unwrap().remove(&name);
        if foreign {
            f.fake.foreign.lock().unwrap().insert(name.clone());
        }
        open(&mut next, if foreign { "vpnt1" } else { "vpnt0" });
        assert_eq!(
            f.fake
                .events
                .lock()
                .unwrap()
                .iter()
                .filter(|event| event.as_str() == "delete vpnt0")
                .count(),
            1
        );
        assert_eq!(
            f.server.pending.lock().unwrap().contains_key(&name),
            foreign
        );
        assert_eq!(f.fake.foreign.lock().unwrap().contains(&name), foreign);
        drop(next);
        next_worker.unwrap().join().unwrap();
    }
}

#[test]
fn open_expires_without_creating_while_background_retry_holds_lock() {
    use std::sync::mpsc::channel;
    let mut f = Fixture::new(HELLO_TIMEOUT);
    Arc::get_mut(&mut f.server).unwrap().open_lock_timeout = Duration::from_millis(100);
    let (mut wire, worker) = f.connection(1000);
    hello(&mut wire);
    open(&mut wire, "vpnt0");
    f.fake.fail_delete.store(true, Ordering::SeqCst);
    drop(wire);
    worker.unwrap().join().unwrap();
    let (started, arrived) = channel();
    let (resume, proceed) = channel();
    *f.fake.pause_delete.lock().unwrap() = Some((started, proceed));

    let (mut next, next_worker) = f.connection(1001);
    hello(&mut next);
    arrived.recv_timeout(Duration::from_secs(1)).unwrap();
    let denied = exchange(&mut next, OPEN);
    let events = f.fake.events.lock().unwrap().clone();
    resume.send(()).unwrap();
    let lock = f.network_lock();
    assert!(!ovpn_present(&f.fake).unwrap());
    drop(lock);
    assert!(
        matches!(denied, Response::Error(ErrorCode::Backend)),
        "{denied:?}"
    );
    assert_eq!(
        events,
        ["create vpnt0 1000", "delete vpnt0", "delete vpnt0"]
    );
    open(&mut next, "vpnt0");
    drop(next);
    next_worker.unwrap().join().unwrap();
    assert!(f.fake.existing().unwrap().is_empty());
}

fn failed_alias_and_rollback(f: &Fixture, ifindex: NonZeroU32) -> TunName {
    *f.fake.partial_create.lock().unwrap() = Some(ifindex);
    let (mut wire, worker) = f.connection(1000);
    hello(&mut wire);
    assert!(matches!(
        exchange(&mut wire, OPEN),
        Response::Error(ErrorCode::Backend)
    ));
    drop(wire);
    worker.unwrap().join().unwrap();
    let name = TunName::parse("vpnt0").unwrap();
    assert!(f.server.reserved.lock().unwrap().contains(&name));
    assert!(matches!(
        f.server.pending.lock().unwrap().get(&name),
        Some(PendingCleanup { proof: CleanupProof::Created { ifindex: actual }, .. })
            if *actual == ifindex
    ));
    name
}

#[test]
fn partially_created_tun_retries_on_next_accept_and_releases_name() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let name = failed_alias_and_rollback(&f, NonZeroU32::new(42).unwrap());
    assert!(!f.fake.existing().unwrap()[0].owned);

    let (mut next, worker) = f.connection(1001);
    hello(&mut next);
    let deadline = Instant::now() + Duration::from_secs(2);
    while f.server.reserved.lock().unwrap().contains(&name) {
        assert!(
            Instant::now() < deadline,
            "accept did not clean up the partial create"
        );
        thread::yield_now();
    }
    assert!(f.fake.existing().unwrap().is_empty());
    assert_eq!(
        *f.fake.events.lock().unwrap(),
        ["create vpnt0 1000", "delete vpnt0"]
    );
    open(&mut next, "vpnt0");
    drop(next);
    worker.unwrap().join().unwrap();
}

#[test]
fn partial_create_does_not_delete_a_replacement_link() {
    let original = NonZeroU32::new(42).unwrap();
    for replacement in [(NonZeroU32::new(43).unwrap(), true), (original, false)] {
        let f = Fixture::new(HELLO_TIMEOUT);
        let name = failed_alias_and_rollback(&f, original);
        f.fake
            .unmarked
            .lock()
            .unwrap()
            .insert(name.clone(), replacement);

        let (mut next, worker) = f.connection(1001);
        hello(&mut next);
        open(&mut next, "vpnt1");
        assert_eq!(
            *f.fake.events.lock().unwrap(),
            ["create vpnt0 1000", "create vpnt1 1001"]
        );
        assert!(f.server.reserved.lock().unwrap().contains(&name));
        assert!(f.server.pending.lock().unwrap().contains_key(&name));
        assert_eq!(f.fake.unmarked.lock().unwrap()[&name], replacement);
        drop(next);
        worker.unwrap().join().unwrap();
    }
}

#[test]
fn close_failure_retains_ownership_until_retry_succeeds() {
    struct End {
        stream: UnixStream,
        worker: Option<thread::JoinHandle<()>>,
    }
    impl Drop for End {
        fn drop(&mut self) {
            let _ = self.stream.shutdown(std::net::Shutdown::Both);
            if let Some(worker) = self.worker.take() {
                worker.join().unwrap();
            }
        }
    }
    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut wire, worker) = f.connection(1000);
    let _end = End {
        stream: wire.get_ref().try_clone().unwrap(),
        worker,
    };
    hello(&mut wire);
    open(&mut wire, "vpnt0");
    let name = TunName::parse("vpnt0").unwrap();
    f.fake.fail_delete.store(true, Ordering::SeqCst);
    assert!(matches!(
        exchange(&mut wire, "{\"op\":\"close_tun\",\"ifname\":\"vpnt0\"}\n"),
        Response::Error(ErrorCode::Backend)
    ));
    assert!(!f.server.pending.lock().unwrap().contains_key(&name));
    assert!(f.server.reserved.lock().unwrap().contains(&name));
    assert!(matches!(
        exchange(&mut wire, &configure("vpnt0")),
        Response::Ok
    ));
    assert!(matches!(
        exchange(&mut wire, "{\"op\":\"close_tun\",\"ifname\":\"vpnt0\"}\n"),
        Response::Ok
    ));
    assert!(f.fake.names.lock().unwrap().is_empty());
    assert!(!f.server.reserved.lock().unwrap().contains(&name));
}

#[test]
fn close_retry_refuses_to_delete_unmarked_replacement() {
    struct End {
        stream: UnixStream,
        worker: Option<thread::JoinHandle<()>>,
    }
    impl Drop for End {
        fn drop(&mut self) {
            let _ = self.stream.shutdown(std::net::Shutdown::Both);
            if let Some(worker) = self.worker.take() {
                worker.join().unwrap();
            }
        }
    }
    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut wire, worker) = f.connection(1000);
    let _end = End {
        stream: wire.get_ref().try_clone().unwrap(),
        worker,
    };
    hello(&mut wire);
    open(&mut wire, "vpnt0");
    let name = TunName::parse("vpnt0").unwrap();
    f.fake.fail_delete.store(true, Ordering::SeqCst);
    assert!(matches!(
        exchange(&mut wire, "{\"op\":\"close_tun\",\"ifname\":\"vpnt0\"}\n"),
        Response::Error(ErrorCode::Backend)
    ));
    assert!(f.fake.names.lock().unwrap().remove(&name));
    assert!(f.fake.foreign.lock().unwrap().insert(name.clone()));
    assert!(matches!(
        exchange(&mut wire, "{\"op\":\"close_tun\",\"ifname\":\"vpnt0\"}\n"),
        Response::Ok
    ));
    assert!(f.fake.foreign.lock().unwrap().contains(&name));
    assert!(!f.server.reserved.lock().unwrap().contains(&name));
    assert_eq!(
        f.fake
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| *event == "delete vpnt0")
            .count(),
        1
    );
}

#[test]
fn disconnect_after_failed_close_keeps_an_unmarked_replacement() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut wire, worker) = f.connection(1000);
    hello(&mut wire);
    open(&mut wire, "vpnt0");
    let name = TunName::parse("vpnt0").unwrap();
    f.fake.fail_delete.store(true, Ordering::SeqCst);
    assert!(matches!(
        exchange(&mut wire, "{\"op\":\"close_tun\",\"ifname\":\"vpnt0\"}\n"),
        Response::Error(ErrorCode::Backend)
    ));
    f.fake.fail_delete.store(false, Ordering::SeqCst);
    assert!(f.fake.names.lock().unwrap().remove(&name));
    assert!(f.fake.foreign.lock().unwrap().insert(name.clone()));
    drop(wire);
    worker.unwrap().join().unwrap();
    assert!(f.fake.foreign.lock().unwrap().contains(&name));
    assert!(!f.server.reserved.lock().unwrap().contains(&name));
    assert_eq!(
        f.fake
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| *event == "delete vpnt0")
            .count(),
        1
    );
}

#[test]
fn disconnect_after_failed_close_deletes_our_marked_tun() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut wire, worker) = f.connection(1000);
    hello(&mut wire);
    open(&mut wire, "vpnt0");
    let name = TunName::parse("vpnt0").unwrap();
    f.fake.fail_delete.store(true, Ordering::SeqCst);
    assert!(matches!(
        exchange(&mut wire, "{\"op\":\"close_tun\",\"ifname\":\"vpnt0\"}\n"),
        Response::Error(ErrorCode::Backend)
    ));
    f.fake.fail_delete.store(false, Ordering::SeqCst);
    drop(wire);
    worker.unwrap().join().unwrap();
    assert!(!f.fake.names.lock().unwrap().contains(&name));
    assert!(!f.server.reserved.lock().unwrap().contains(&name));
}

#[test]
fn close_retry_releases_a_missing_interface() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut wire, worker) = f.connection(1000);
    hello(&mut wire);
    open(&mut wire, "vpnt0");
    let name = TunName::parse("vpnt0").unwrap();
    f.fake.fail_delete.store(true, Ordering::SeqCst);
    let close = "{\"op\":\"close_tun\",\"ifname\":\"vpnt0\"}\n";
    assert!(matches!(
        exchange(&mut wire, close),
        Response::Error(ErrorCode::Backend)
    ));
    assert!(f.fake.names.lock().unwrap().remove(&name));
    assert!(matches!(exchange(&mut wire, close), Response::Ok));
    assert!(!f.server.reserved.lock().unwrap().contains(&name));
    assert_eq!(
        f.fake
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| *event == "delete vpnt0")
            .count(),
        1
    );
    drop(wire);
    worker.unwrap().join().unwrap();
}

#[test]
fn open_refuses_a_registered_tunnel_before_create() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let registry = f.path.parent().unwrap().join("tunnel-leases");
    DirBuilder::new().mode(0o700).create(&registry).unwrap();
    fs::write(registry.join("test-tunnel"), []).unwrap();
    fs::set_permissions(
        registry.join("test-tunnel"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let (mut wire, worker) = f.connection(1000);
    hello(&mut wire);
    let response = exchange(&mut wire, OPEN);
    let events = f.fake.events.lock().unwrap().clone();
    drop(wire);
    worker.unwrap().join().unwrap();
    assert!(
        matches!(response, Response::Error(ErrorCode::RouteConflict)),
        "{response:?}"
    );
    assert!(events.is_empty(), "{events:?}");
}

#[test]
fn open_refuses_an_insecure_registry_before_create() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let registry = f.path.parent().unwrap().join("tunnel-leases");
    DirBuilder::new().mode(0o700).create(&registry).unwrap();
    fs::set_permissions(&registry, fs::Permissions::from_mode(0o755)).unwrap();
    let (mut wire, worker) = f.connection(1000);
    hello(&mut wire);
    let response = exchange(&mut wire, OPEN);
    let events = f.fake.events.lock().unwrap().clone();
    drop(wire);
    worker.unwrap().join().unwrap();
    assert!(
        matches!(response, Response::Error(ErrorCode::Backend)),
        "{response:?}"
    );
    assert!(events.is_empty(), "{events:?}");
}

#[test]
fn registration_during_open_wait_blocks_creation() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let lock = f.network_lock();
    let (mut wire, worker) = f.connection(1000);
    hello(&mut wire);
    wire.get_mut().write_all(OPEN.as_bytes()).unwrap();
    assert_waiting(&mut wire);
    lock.register("test-tunnel").unwrap();
    drop(lock);
    assert!(matches!(
        response(&mut wire),
        Response::Error(ErrorCode::RouteConflict)
    ));
    assert!(f.fake.events.lock().unwrap().is_empty());
    drop(wire);
    worker.unwrap().join().unwrap();
}

#[test]
fn creation_during_tunnel_admission_wait_blocks_registration() {
    use std::sync::mpsc::channel;
    let f = Fixture::new(HELLO_TIMEOUT);
    let (started, creating) = channel();
    let (resume, proceed) = channel();
    *f.fake.pause_create.lock().unwrap() = Some((started, proceed));
    let (mut wire, worker) = f.connection(1000);
    hello(&mut wire);
    wire.get_mut().write_all(OPEN.as_bytes()).unwrap();
    creating.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(!ovpn_present(&f.fake).unwrap());

    thread::scope(|scope| {
        let (waiting, contender_started) = channel();
        let (result, admitted) = channel();
        let f = &f;
        scope.spawn(move || {
            waiting.send(()).unwrap();
            let lock = f.network_lock();
            let conflict = ovpn_present(&f.fake).unwrap();
            if !conflict {
                lock.register("test-tunnel").unwrap();
            }
            result.send(conflict).unwrap();
        });
        contender_started
            .recv_timeout(Duration::from_secs(1))
            .unwrap();
        let during_create = admitted.recv_timeout(Duration::from_millis(50));
        resume.send(()).unwrap();
        assert!(matches!(
            during_create,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));
        assert!(admitted.recv_timeout(Duration::from_secs(1)).unwrap());
    });
    assert!(matches!(response(&mut wire), Response::Opened(name) if name.as_str() == "vpnt0"));
    // The opened tunnel carries its own seeded protective marker; the blocked
    // contender never landed its generation marker.
    let state = f.leases();
    assert_eq!(state.pending, ["vpnt0"]);
    assert!(state.ready.is_empty() && state.malformed.is_empty());
    drop(wire);
    worker.unwrap().join().unwrap();
    assert_eq!(f.leases(), LeaseState::default());
}

#[test]
fn ovpn_receipt_survives_failed_close_and_clears_on_successful_close() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut wire, worker) = f.connection(1000);
    hello(&mut wire);
    open(&mut wire, "vpnt0");
    assert!(ovpn_receipt(&f));
    f.fake.fail_delete.store(true, Ordering::SeqCst);
    let close = "{\"op\":\"close_tun\",\"ifname\":\"vpnt0\"}\n";
    assert!(matches!(
        exchange(&mut wire, close),
        Response::Error(ErrorCode::Backend)
    ));
    assert!(ovpn_receipt(&f));
    assert!(matches!(exchange(&mut wire, close), Response::Ok));
    assert!(!ovpn_receipt(&f));
    drop(wire);
    worker.unwrap().join().unwrap();
}

#[test]
fn ovpn_receipt_survives_server_restart_until_startup_cleanup() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let name = TunName::parse("vpnt0").unwrap();
    {
        let _lock = f.network_lock();
        f.fake.create_tun(&name, 1000).unwrap();
    }
    let mut restarted = Server::new(Arc::clone(&f.fake), HELLO_TIMEOUT);
    restarted.network_directory = f.server.network_directory.clone();
    assert!(restarted.reserved.lock().unwrap().is_empty());
    assert!(ovpn_receipt(&f));
    f.fake.fail_delete.store(true, Ordering::SeqCst);
    restarted.startup().unwrap();
    assert!(restarted.pending.lock().unwrap().contains_key(&name));
    assert!(ovpn_receipt(&f));
    let lock = f.network_lock();
    restarted.retry_inline(&lock, restarted.lock_deadline());
    assert!(!ovpn_present(&f.fake).unwrap());
}

fn ovpn_receipt(f: &Fixture) -> bool {
    let _lock = f.network_lock();
    ovpn_present(&f.fake).unwrap()
}

#[test]
fn lock_deadline_leaves_open_configure_close_and_eof_without_backend_writes() {
    let mut f = Fixture::new(HELLO_TIMEOUT);
    let server = Arc::get_mut(&mut f.server).unwrap();
    server.lock_timeout = Duration::from_millis(80);
    server.open_lock_timeout = server.lock_timeout;
    let (mut wire, worker) = f.connection(1000);
    hello(&mut wire);
    let lock = f.network_lock();
    assert!(matches!(
        exchange(&mut wire, OPEN),
        Response::Error(ErrorCode::Backend)
    ));
    assert!(f.fake.events.lock().unwrap().is_empty());
    drop(lock);
    open(&mut wire, "vpnt0");

    let lock = f.network_lock();
    let config = exchange(&mut wire, &configure("vpnt0"));
    let close = exchange(&mut wire, "{\"op\":\"close_tun\",\"ifname\":\"vpnt0\"}\n");
    drop(wire);
    worker.unwrap().join().unwrap();
    assert!(matches!(config, Response::Error(ErrorCode::Backend)));
    assert!(matches!(close, Response::Error(ErrorCode::Backend)));
    assert_eq!(*f.fake.events.lock().unwrap(), ["create vpnt0 1000"]);
    let name = TunName::parse("vpnt0").unwrap();
    assert!(f.server.pending.lock().unwrap().contains_key(&name));
    assert!(ovpn_present(&f.fake).unwrap());
    f.fake.fail_all_deletes.store(true, Ordering::SeqCst);
    drop(lock);

    wait_for_cleanup(|| f.fake.failed_delete_times.lock().unwrap().len() >= 2);
    {
        let attempts = f.fake.failed_delete_times.lock().unwrap();
        assert!(attempts[1] - attempts[0] >= Duration::from_millis(500));
    }
    assert!(f.server.pending.lock().unwrap().contains_key(&name));
    assert!(ovpn_receipt(&f));
    f.fake.fail_all_deletes.store(false, Ordering::SeqCst);
    wait_for_cleanup(|| !f.server.retry_running.load(Ordering::Relaxed));
    assert!(f.server.pending.lock().unwrap().is_empty());
    assert!(!ovpn_receipt(&f));
}

fn wait_for_cleanup(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        assert!(
            Instant::now() < deadline,
            "background cleanup did not progress"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn enqueue_marked(f: &Fixture, name: &str) -> TunName {
    let name = TunName::parse(name).unwrap();
    let _lock = f.network_lock();
    f.fake.create_tun(&name, 1000).unwrap();
    f.server.reserved.lock().unwrap().insert(name.clone());
    f.server.defer(&name, CleanupProof::Marked);
    name
}

#[test]
fn open_acquires_network_lock_between_background_items() {
    use std::sync::mpsc::channel;

    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut wire, worker) = f.connection(1001);
    hello(&mut wire);
    enqueue_marked(&f, "vpnt0");
    enqueue_marked(&f, "vpnt1");
    let (in_inventory, inventory) = channel();
    let (resume, proceed) = channel();
    *f.fake.pause_inventory.lock().unwrap() = Some((in_inventory, proceed));
    f.fake.slow_inventory_calls.store(2, Ordering::SeqCst);

    f.server.retry_pending();
    inventory.recv_timeout(Duration::from_secs(2)).unwrap();
    wire.get_mut().write_all(OPEN.as_bytes()).unwrap();
    assert_waiting(&mut wire);
    wire.get_ref()
        .set_read_timeout(Some(Duration::from_secs(9)))
        .unwrap();
    resume.send(()).unwrap();
    let opened = response(&mut wire);
    wait_for_cleanup(|| !f.server.retry_running.load(Ordering::Relaxed));
    let events = f.fake.events.lock().unwrap().clone();
    drop(wire);
    worker.unwrap().join().unwrap();

    assert!(
        matches!(opened, Response::Opened(ref name) if name.as_str() == "vpnt0"),
        "{opened:?}"
    );
    assert_eq!(
        events,
        [
            "create vpnt0 1000",
            "create vpnt1 1000",
            "delete vpnt0",
            "create vpnt0 1001",
            "delete vpnt1",
        ]
    );
    assert!(f.fake.names.lock().unwrap().is_empty());
    assert!(f.server.reserved.lock().unwrap().is_empty());
}

#[test]
fn background_cleanup_skips_entry_removed_by_inline_retry() {
    use std::sync::mpsc::channel;

    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut wire, worker) = f.connection(1001);
    hello(&mut wire);
    enqueue_marked(&f, "vpnt0");
    enqueue_marked(&f, "vpnt1");
    let (in_inventory, inventory) = channel();
    let (resume, proceed) = channel();
    *f.fake.pause_inventory.lock().unwrap() = Some((in_inventory, proceed));

    f.server.retry_pending();
    inventory.recv_timeout(Duration::from_secs(2)).unwrap();
    wire.get_mut().write_all(OPEN.as_bytes()).unwrap();
    assert_waiting(&mut wire);
    resume.send(()).unwrap();
    let opened = response(&mut wire);
    wait_for_cleanup(|| !f.server.retry_running.load(Ordering::Relaxed));
    let events = f.fake.events.lock().unwrap().clone();
    drop(wire);
    worker.unwrap().join().unwrap();

    assert!(matches!(opened, Response::Opened(name) if name.as_str() == "vpnt0"));
    assert_eq!(
        events,
        [
            "create vpnt0 1000",
            "create vpnt1 1000",
            "delete vpnt0",
            "delete vpnt1",
            "create vpnt0 1001",
        ]
    );
    assert_eq!(
        f.fake.inventory_calls.load(Ordering::SeqCst),
        3,
        "worker inventories only its first item; inline retry and create each inventory once"
    );
    assert!(f.fake.names.lock().unwrap().is_empty());
    assert!(f.server.reserved.lock().unwrap().is_empty());
}

#[test]
fn background_cleanup_deletes_after_a_three_second_inventory() {
    use std::sync::mpsc::channel;

    let f = Fixture::new(HELLO_TIMEOUT);
    let first = enqueue_marked(&f, "vpnt0");
    let second = enqueue_marked(&f, "vpnt1");
    let (in_inventory, inventory) = channel();
    let (resume, proceed) = channel();
    *f.fake.pause_inventory.lock().unwrap() = Some((in_inventory, proceed));

    f.server.retry_pending();
    inventory.recv_timeout(Duration::from_secs(2)).unwrap();
    thread::sleep(Duration::from_secs(3));
    resume.send(()).unwrap();
    wait_for_cleanup(|| !f.server.retry_running.load(Ordering::Relaxed));

    assert_eq!(
        f.fake.inventory_calls.load(Ordering::SeqCst),
        2,
        "each item must be inventoried exactly once"
    );
    assert_eq!(
        *f.fake.events.lock().unwrap(),
        [
            "create vpnt0 1000",
            "create vpnt1 1000",
            "delete vpnt0",
            "delete vpnt1"
        ]
    );
    for name in [first, second] {
        assert!(!f.fake.names.lock().unwrap().contains(&name));
        assert!(!f.server.reserved.lock().unwrap().contains(&name));
    }
}

#[test]
fn background_cleanup_resumes_with_first_pending_name_without_attempt() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let first = enqueue_marked(&f, "vpnt0");
    let second = enqueue_marked(&f, "vpnt1");
    *f.fake.fail_delete_for.lock().unwrap() = Some(first.clone());
    f.fake.fail_inventory_call.store(2, Ordering::SeqCst);

    f.server.retry_pending();
    wait_for_cleanup(|| !f.server.pending.lock().unwrap().contains_key(&second));
    let events = f.fake.events.lock().unwrap().clone();
    let names = f.fake.names.lock().unwrap().clone();
    let reserved = f.server.reserved.lock().unwrap().clone();
    *f.fake.fail_delete_for.lock().unwrap() = None;
    wait_for_cleanup(|| !f.server.retry_running.load(Ordering::Relaxed));

    assert!(
        events.starts_with(&[
            "create vpnt0 1000".into(),
            "create vpnt1 1000".into(),
            "delete vpnt0".into(),
            "delete vpnt1".into(),
        ]),
        "the next pass must try vpnt1 before retrying vpnt0: {events:?}"
    );
    assert!(names.contains(&first) && reserved.contains(&first));
    assert!(!names.contains(&second) && !reserved.contains(&second));
}

#[test]
fn open_with_v1_client_finishes_inventory_after_lock_acquisition_deadline() {
    use crate::netd::client::Client;
    use std::sync::mpsc::channel;

    let f = Fixture::new(HELLO_TIMEOUT);
    let lock = f.network_lock();
    let (before_open, opening) = channel();
    let (in_inventory, inventory) = channel();
    let (resume, proceed) = channel();
    *f.fake.pause_inventory.lock().unwrap() = Some((in_inventory, proceed));

    thread::scope(|scope| {
        let client = scope.spawn(|| {
            let mut client = Client::connect(&f.path).unwrap();
            before_open.send(Instant::now()).unwrap();
            client.open_tun()
        });
        let worker = f.accept(1000).unwrap();
        let start = opening.recv_timeout(Duration::from_secs(2)).unwrap();
        thread::sleep(Duration::from_millis(3250).saturating_sub(start.elapsed()));
        drop(lock);
        inventory.recv_timeout(Duration::from_secs(2)).unwrap();
        thread::sleep(Duration::from_millis(5400).saturating_sub(start.elapsed()));
        resume.send(()).unwrap();
        let opened = client.join().unwrap();
        worker.join().unwrap();
        assert_eq!(opened.unwrap().as_str(), "vpnt0");
    });
}

#[test]
fn inline_retry_stops_before_deleting_after_its_own_budget() {
    use std::sync::mpsc::channel;

    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut wire, worker) = f.connection(1000);
    hello(&mut wire);
    let pending = [
        TunName::parse("vpnt0").unwrap(),
        TunName::parse("vpnt1").unwrap(),
    ];
    {
        let _lock = f.network_lock();
        for name in &pending {
            f.fake.create_tun(name, 1001).unwrap();
            f.server.reserved.lock().unwrap().insert(name.clone());
            f.server.defer(name, CleanupProof::Marked);
        }
    }
    let (in_inventory, inventory) = channel();
    let (resume, proceed) = channel();
    *f.fake.pause_inventory.lock().unwrap() = Some((in_inventory, proceed));
    wire.get_mut().write_all(OPEN.as_bytes()).unwrap();
    wire.get_ref()
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    inventory.recv_timeout(Duration::from_secs(2)).unwrap();
    thread::sleep(Duration::from_millis(2100));
    resume.send(()).unwrap();
    let opened = response(&mut wire);
    let events = f.fake.events.lock().unwrap().clone();
    let retained = f.server.pending.lock().unwrap().clone();
    let names = f.fake.names.lock().unwrap().clone();
    drop(wire);
    worker.unwrap().join().unwrap();
    wait_for_cleanup(|| !f.server.retry_running.load(Ordering::Relaxed));

    assert!(matches!(opened, Response::Opened(name) if name.as_str() == "vpnt2"));
    assert_eq!(
        events,
        [
            "create vpnt0 1001",
            "create vpnt1 1001",
            "create vpnt2 1000"
        ]
    );
    assert!(pending.iter().all(|name| {
        matches!(
            retained.get(name),
            Some(PendingCleanup {
                proof: CleanupProof::Marked,
                ..
            })
        ) && names.contains(name)
    }));
    assert!(f.server.pending.lock().unwrap().is_empty());
    assert!(f.fake.names.lock().unwrap().is_empty());
    assert!(f.server.reserved.lock().unwrap().is_empty());
}

#[test]
fn cleanup_retry_delays_increase_and_then_stay_at_five_seconds() {
    let delays: Vec<_> = retry_delays().take(7).collect();
    assert_eq!(
        delays,
        [250, 500, 1000, 2000, 5000, 5000, 5000].map(Duration::from_millis)
    );
}

// --- scoped coexistence (VPT-56 netd wiring) --------------------------------

fn range(address: &str, prefix: u8) -> RouteRange {
    RouteRange::new(address.parse().unwrap(), prefix).unwrap()
}
fn sorted(mut routes: Vec<RouteRange>) -> Vec<RouteRange> {
    routes.sort();
    routes
}
fn partner(
    routes: Vec<RouteRange>,
    gateways: &[&str],
    domains: &[&str],
    default_dns: bool,
) -> LeaseScope {
    LeaseScope {
        routes,
        gateways: gateways.iter().map(|g| g.parse().unwrap()).collect(),
        dns_domains: domains.iter().map(|d| (*d).to_string()).collect(),
        default_dns,
        tun_ifindex: None,
    }
}
fn published_scope(
    routes: Vec<RouteRange>,
    gateway: &str,
    domains: &[&str],
    default_dns: bool,
) -> LeaseScope {
    LeaseScope {
        tun_ifindex: Some(1),
        ..partner(routes, std::slice::from_ref(&gateway), domains, default_dns)
    }
}
fn scoped_configure(
    name: &str,
    routes: serde_json::Value,
    dns: serde_json::Value,
    transport: Option<&str>,
) -> String {
    let mut request = serde_json::json!({
        "op": "configure",
        "ifname": name,
        "address": "10.1.2.3",
        "prefix": 24,
        "routes": routes,
        "dns": dns,
    });
    if let Some(transport) = transport {
        request["transport"] = serde_json::Value::String(transport.to_string());
    }
    format!("{request}\n")
}
fn our_dns() -> serde_json::Value {
    serde_json::json!({"servers":["10.200.0.1"],"domains":["vpn.example"]})
}
fn our_routes() -> serde_json::Value {
    serde_json::json!([{"network":"10.20.0.0","prefix":16}])
}
fn our_configure(name: &str, transport: Option<&str>) -> String {
    scoped_configure(name, our_routes(), our_dns(), transport)
}
fn our_published_scope() -> LeaseScope {
    // Physical facts and the resolver are protected as endpoints. The scope
    // carries only pushed and connected networks as ranges.
    LeaseScope {
        routes: sorted(vec![range("10.1.2.0", 24), range("10.20.0.0", 16)]),
        gateways: vec![
            "10.200.0.1".parse().unwrap(),
            "192.0.2.1".parse().unwrap(),
            "198.51.100.7".parse().unwrap(),
        ],
        dns_domains: vec!["vpn.example".to_string()],
        default_dns: false,
        tun_ifindex: Some(1),
    }
}
fn standard_partner() -> LeaseScope {
    partner(
        vec![range("10.30.0.0", 16)],
        &["192.0.2.1"],
        &["corp.example"],
        false,
    )
}
fn close_tun(name: &str) -> String {
    format!("{{\"op\":\"close_tun\",\"ifname\":\"{name}\"}}\n")
}

#[test]
fn configure_alone_publishes_the_verified_scope_and_close_withdraws_it() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut wire, worker) = f.connection(1000);
    hello_v2(&mut wire);
    open(&mut wire, "vpnt0");
    // OpenTun seeded a protective marker before the (inert) TUN creation.
    let state = f.leases();
    assert_eq!(state.pending, ["vpnt0"]);
    assert!(state.ready.is_empty() && state.malformed.is_empty());

    f.fake.set_egress("eth0", Some("192.0.2.1"));
    assert!(matches!(
        exchange(&mut wire, &our_configure("vpnt0", Some("198.51.100.7"))),
        Response::Ok
    ));
    let state = f.leases();
    assert!(state.pending.is_empty() && state.malformed.is_empty());
    let claim = state
        .ready
        .iter()
        .find(|claim| claim.name == "vpnt0")
        .expect("published claim");
    assert_eq!(claim.kind, LeaseKind::Openvpn);
    assert_eq!(claim.scope, our_published_scope());
    assert_eq!(f.fake.configure_events(), ["configure vpnt0"]);

    assert!(matches!(
        exchange(&mut wire, &close_tun("vpnt0")),
        Response::Ok
    ));
    assert_eq!(f.leases(), LeaseState::default());
    drop(wire);
    worker.unwrap().join().unwrap();
}

#[test]
fn configure_alone_without_transport_keeps_the_protective_pending_marker() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut wire, worker) = f.connection(1000);
    hello(&mut wire);
    open(&mut wire, "vpnt0");
    // The old wire shape (no transport metadata) keeps working unchanged,
    // but nothing is proven, so the claim stays pending and blocking.
    assert!(matches!(
        exchange(&mut wire, &configure("vpnt0")),
        Response::Ok
    ));
    let state = f.leases();
    assert_eq!(state.pending, ["vpnt0"]);
    assert!(state.ready.is_empty());
    assert!(
        !f.fake
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|event| event.starts_with("egress"))
    );
    drop(wire);
    worker.unwrap().join().unwrap();
    assert_eq!(f.leases(), LeaseState::default());
}

#[test]
fn open_and_configure_share_verified_partner_scopes() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let ipsec = standard_partner();
    let fortinet = partner(vec![range("172.16.0.0", 12)], &["192.0.2.1"], &[], false);
    f.publish_partner("gen-f", LeaseKind::Fortinet, &fortinet);
    f.publish_partner("gen-i", LeaseKind::Ipsec, &ipsec);
    let (mut wire, worker) = f.connection(1000);
    hello_v2(&mut wire);
    // Established disjoint partner scopes permit the (effect-free) open.
    open(&mut wire, "vpnt0");
    f.fake.set_egress("eth0", Some("192.0.2.1"));
    assert!(matches!(
        exchange(&mut wire, &our_configure("vpnt0", Some("198.51.100.7"))),
        Response::Ok
    ));
    let state = f.leases();
    let names: Vec<_> = state
        .ready
        .iter()
        .map(|claim| claim.name.as_str())
        .collect();
    assert_eq!(names, ["gen-f", "gen-i", "vpnt0"]);
    assert!(state.pending.is_empty() && state.malformed.is_empty());
    // Closing withdraws only the owned link's lease.
    assert!(matches!(
        exchange(&mut wire, &close_tun("vpnt0")),
        Response::Ok
    ));
    let state = f.leases();
    assert_eq!(state.ready[0].scope, fortinet);
    assert_eq!(state.ready[1].scope, ipsec);
    drop(wire);
    worker.unwrap().join().unwrap();
}

#[test]
fn a_broad_openvpn_route_requires_narrower_partner_routes_before_and_after_configure() {
    let vip = range("10.99.0.2", 32);
    let narrow = range("10.50.60.0", 24);
    for budget in [0, 2, 4] {
        let f = Fixture::new(HELLO_TIMEOUT);
        f.fake.partner_proof_budget.store(budget, Ordering::SeqCst);
        f.fake.set_egress("eth0", Some("192.0.2.1"));
        let ipsec = partner(vec![vip], &["192.0.2.1"], &[], false);
        let fortinet = partner(vec![vip, narrow], &["192.0.2.1"], &["corp.example"], false);
        f.publish_partner("gen-f", LeaseKind::Fortinet, &fortinet);
        f.publish_partner("gen-i", LeaseKind::Ipsec, &ipsec);
        let (mut wire, worker) = f.connection(1000);
        hello_v2(&mut wire);
        open(&mut wire, "vpnt0");
        let response = exchange(
            &mut wire,
            &scoped_configure(
                "vpnt0",
                serde_json::json!([{"network": "10.0.0.0", "prefix": 8}]),
                our_dns(),
                Some("198.51.100.7"),
            ),
        );
        match budget {
            0 => {
                assert!(matches!(
                    response,
                    Response::Error(ErrorCode::RouteConflict)
                ));
                assert!(f.fake.configure_events().is_empty());
            }
            2 => {
                assert!(matches!(response, Response::Error(ErrorCode::Backend)));
                assert_eq!(f.fake.configure_events(), ["configure vpnt0"]);
                assert!(
                    !f.leases()
                        .ready
                        .iter()
                        .any(|claim| claim.kind == LeaseKind::Openvpn)
                );
            }
            _ => {
                assert!(matches!(response, Response::Ok));
                assert_eq!(f.fake.configure_events(), ["configure vpnt0"]);
                assert!(
                    f.leases()
                        .ready
                        .iter()
                        .any(|claim| claim.kind == LeaseKind::Openvpn
                            && claim.scope.routes.contains(&range("10.0.0.0", 8)))
                );
                assert!(matches!(
                    exchange(&mut wire, &close_tun("vpnt0")),
                    Response::Ok
                ));
                let proofs = f.fake.partner_proofs.lock().unwrap();
                assert_eq!(
                    proofs.as_slice(),
                    [vec![narrow, vip], vec![vip], vec![narrow, vip], vec![vip]]
                );
            }
        }
        drop(wire);
        worker.unwrap().join().unwrap();
        let state = f.leases();
        assert_eq!(
            state.ready,
            [
                LeaseClaim {
                    name: "gen-f".into(),
                    kind: LeaseKind::Fortinet,
                    scope: LeaseScope {
                        routes: sorted(fortinet.routes),
                        ..fortinet
                    }
                },
                LeaseClaim {
                    name: "gen-i".into(),
                    kind: LeaseKind::Ipsec,
                    scope: ipsec
                },
            ]
        );
    }
}

#[test]
fn a_pushed_copy_of_the_openvpn_connected_range_still_conflicts() {
    let f = Fixture::new(HELLO_TIMEOUT);
    f.fake.partner_proof_budget.store(2, Ordering::SeqCst);
    f.fake.set_egress("eth0", Some("192.0.2.1"));
    let fortinet = partner(vec![range("10.1.2.128", 25)], &["192.0.2.1"], &[], false);
    f.publish_partner("gen-f", LeaseKind::Fortinet, &fortinet);

    let (mut wire, worker) = f.connection(1000);
    hello_v2(&mut wire);
    open(&mut wire, "vpnt0");
    let response = exchange(
        &mut wire,
        &scoped_configure(
            "vpnt0",
            serde_json::json!([{"network": "10.1.2.0", "prefix": 24}]),
            our_dns(),
            Some("198.51.100.7"),
        ),
    );

    assert!(matches!(
        response,
        Response::Error(ErrorCode::RouteConflict)
    ));
    assert!(f.fake.partner_proofs.lock().unwrap().is_empty());
    assert!(f.fake.configure_events().is_empty());
    drop(wire);
    worker.unwrap().join().unwrap();
}

#[test]
fn narrower_partner_routes_never_excuse_connected_transport_or_dns_conflicts() {
    let wire = scoped_configure(
        "vpnt0",
        serde_json::json!([{"network": "10.0.0.0", "prefix": 8}]),
        our_dns(),
        Some("198.51.100.7"),
    );
    let Request::Configure(config) = parse_request(wire.as_bytes()).unwrap() else {
        panic!()
    };
    let config = config.validate().unwrap();
    let candidate =
        scope_from(&config, &["198.51.100.7".parse().unwrap()], NonZeroU32::MIN).unwrap();
    let mut claim = LeaseClaim {
        name: "gen-f".into(),
        kind: LeaseKind::Fortinet,
        scope: partner(
            vec![range("10.50.60.0", 24)],
            &["192.0.2.1"],
            &["corp.example"],
            false,
        ),
    };
    assert!(preserved_partner_routes(&config, &candidate, &claim).is_some());
    claim.scope.routes.push(range("10.1.2.7", 32));
    assert!(preserved_partner_routes(&config, &candidate, &claim).is_none());
    claim.scope.routes.pop();
    claim.scope.gateways.push("10.50.60.1".parse().unwrap());
    assert!(preserved_partner_routes(&config, &candidate, &claim).is_none());
    claim.scope.gateways.pop();
    claim.scope.dns_domains.push("example".into());
    assert!(preserved_partner_routes(&config, &candidate, &claim).is_none());
}

#[test]
fn sharing_without_transport_proof_refuses_and_writes_nothing() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let ipsec = standard_partner();
    f.publish_partner("gen-i", LeaseKind::Ipsec, &ipsec);
    let (mut wire, worker) = f.connection(1000);
    hello_v2(&mut wire);
    open(&mut wire, "vpnt0");

    // (a) configure without transport metadata: nothing can be proven.
    assert!(matches!(
        exchange(&mut wire, &our_configure("vpnt0", None)),
        Response::Error(ErrorCode::RouteConflict)
    ));
    // (b) transport present, kernel proves no usable egress.
    assert!(matches!(
        exchange(&mut wire, &our_configure("vpnt0", Some("198.51.100.7"))),
        Response::Error(ErrorCode::RouteConflict)
    ));
    assert!(
        f.fake
            .events
            .lock()
            .unwrap()
            .contains(&"egress 198.51.100.7".to_string())
    );
    // (c) lookup itself failed: never treated as proof.
    f.fake.fail_egress.store(true, Ordering::SeqCst);
    assert!(matches!(
        exchange(&mut wire, &our_configure("vpnt0", Some("198.51.100.7"))),
        Response::Error(ErrorCode::RouteConflict)
    ));

    assert!(f.fake.configure_events().is_empty());
    let state = f.leases();
    assert_eq!(
        state.pending,
        ["vpnt0"],
        "refusal must not suspend or publish"
    );
    assert_eq!(state.ready[0].scope, ipsec);
    drop(wire);
    worker.unwrap().join().unwrap();
}

#[test]
fn scope_conflicts_refuse_before_backend_writes() {
    struct Case {
        name: &'static str,
        partner: LeaseScope,
        routes: serde_json::Value,
        dns: serde_json::Value,
        egress_dev: &'static str,
        egress_via: Option<&'static str>,
    }
    let cases = [
        Case {
            name: "route-overlap",
            partner: partner(
                vec![range("10.30.0.0", 16)],
                &["192.0.2.1"],
                &["corp.example"],
                false,
            ),
            routes: serde_json::json!([{"network":"10.30.0.0","prefix":16}]),
            dns: our_dns(),
            egress_dev: "eth0",
            egress_via: Some("192.0.2.1"),
        },
        Case {
            name: "route-captures-partner-gateway",
            partner: standard_partner(),
            routes: serde_json::json!([{"network":"192.0.2.0","prefix":24}]),
            dns: our_dns(),
            egress_dev: "eth0",
            egress_via: Some("192.0.2.1"),
        },
        Case {
            name: "partner-route-captures-our-egress-gateway",
            partner: partner(
                vec![range("192.0.2.0", 24)],
                &["203.0.113.1"],
                &["corp.example"],
                false,
            ),
            routes: our_routes(),
            dns: our_dns(),
            egress_dev: "eth0",
            egress_via: Some("192.0.2.1"),
        },
        Case {
            name: "partner-route-captures-our-resolver",
            partner: partner(
                vec![range("10.200.0.0", 24)],
                &["203.0.113.1"],
                &["corp.example"],
                false,
            ),
            routes: our_routes(),
            dns: our_dns(),
            egress_dev: "eth0",
            egress_via: Some("192.0.2.1"),
        },
        Case {
            name: "dns-suffix-collision",
            partner: partner(
                vec![range("10.30.0.0", 16)],
                &["192.0.2.1"],
                &["example"],
                false,
            ),
            routes: our_routes(),
            dns: our_dns(),
            egress_dev: "eth0",
            egress_via: Some("192.0.2.1"),
        },
        Case {
            name: "our-global-dns-against-partner-dns",
            partner: standard_partner(),
            routes: our_routes(),
            dns: serde_json::json!({"servers":["10.200.0.1"],"domains":[]}),
            egress_dev: "eth0",
            egress_via: Some("192.0.2.1"),
        },
        Case {
            name: "partner-global-dns-against-our-dns",
            partner: partner(vec![range("10.30.0.0", 16)], &["192.0.2.1"], &[], true),
            routes: our_routes(),
            dns: our_dns(),
            egress_dev: "eth0",
            egress_via: Some("192.0.2.1"),
        },
        Case {
            name: "transport-egress-through-own-tun",
            partner: standard_partner(),
            routes: our_routes(),
            dns: our_dns(),
            egress_dev: "vpnt0",
            egress_via: Some("192.0.2.1"),
        },
        Case {
            name: "transport-egress-loopback-gateway",
            partner: standard_partner(),
            routes: our_routes(),
            dns: our_dns(),
            egress_dev: "eth0",
            egress_via: Some("127.0.0.1"),
        },
    ];
    for case in cases {
        let f = Fixture::new(HELLO_TIMEOUT);
        f.publish_partner("gen-i", LeaseKind::Ipsec, &case.partner);
        let (mut wire, worker) = f.connection(1000);
        hello_v2(&mut wire);
        open(&mut wire, "vpnt0");
        f.fake.set_egress(case.egress_dev, case.egress_via);
        let response = exchange(
            &mut wire,
            &scoped_configure("vpnt0", case.routes, case.dns, Some("198.51.100.7")),
        );
        assert!(
            matches!(response, Response::Error(ErrorCode::RouteConflict)),
            "{}: {response:?}",
            case.name
        );
        assert!(
            f.fake.configure_events().is_empty(),
            "{}: refused scope check must not reach the backend",
            case.name
        );
        let state = f.leases();
        assert_eq!(state.pending, ["vpnt0"], "{}", case.name);
        assert_eq!(state.ready[0].scope, case.partner, "{}", case.name);
        drop(wire);
        worker.unwrap().join().unwrap();
    }
}

#[test]
fn preflight_refusal_preserves_the_ready_claim_and_failed_configure_suspends_it() {
    let f = Fixture::new(HELLO_TIMEOUT);
    f.publish_partner("gen-i", LeaseKind::Ipsec, &standard_partner());
    let (mut wire, worker) = f.connection(1000);
    hello_v2(&mut wire);
    open(&mut wire, "vpnt0");
    f.fake.set_egress("eth0", Some("192.0.2.1"));
    assert!(matches!(
        exchange(&mut wire, &our_configure("vpnt0", Some("198.51.100.7"))),
        Response::Ok
    ));
    assert_eq!(
        f.leases()
            .ready
            .iter()
            .find(|claim| claim.name == "vpnt0")
            .expect("ready claim")
            .scope,
        our_published_scope()
    );

    // Preflight refusal: the previously published scope stays ready.
    let capture = scoped_configure(
        "vpnt0",
        serde_json::json!([{"network":"192.0.2.0","prefix":24}]),
        our_dns(),
        Some("198.51.100.7"),
    );
    assert!(matches!(
        exchange(&mut wire, &capture),
        Response::Error(ErrorCode::RouteConflict)
    ));
    assert_eq!(
        f.leases()
            .ready
            .iter()
            .find(|claim| claim.name == "vpnt0")
            .expect("claim survived the preflight refusal")
            .scope,
        our_published_scope()
    );

    // A backend failure after the suspend leaves the pending blocker.
    f.fake.fail_configure.store(true, Ordering::SeqCst);
    assert!(matches!(
        exchange(&mut wire, &our_configure("vpnt0", Some("198.51.100.7"))),
        Response::Error(ErrorCode::Backend)
    ));
    let state = f.leases();
    assert_eq!(state.pending, ["vpnt0"]);
    assert!(!state.ready.iter().any(|claim| claim.name == "vpnt0"));

    // A later successful configure publishes the actual scope again.
    assert!(matches!(
        exchange(&mut wire, &our_configure("vpnt0", Some("198.51.100.7"))),
        Response::Ok
    ));
    assert_eq!(
        f.leases()
            .ready
            .iter()
            .find(|claim| claim.name == "vpnt0")
            .expect("republished claim")
            .scope,
        our_published_scope()
    );
    drop(wire);
    worker.unwrap().join().unwrap();
    assert_eq!(f.leases().ready.len(), 1);
}

#[test]
fn disconnect_withdraws_only_the_helper_owned_leases() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let ipsec = standard_partner();
    f.publish_partner("gen-i", LeaseKind::Ipsec, &ipsec);
    let (mut wire, worker) = f.connection(1000);
    hello_v2(&mut wire);
    open(&mut wire, "vpnt0");
    open(&mut wire, "vpnt1");
    f.fake.set_egress("eth0", Some("192.0.2.1"));
    assert!(matches!(
        exchange(&mut wire, &our_configure("vpnt0", Some("198.51.100.7"))),
        Response::Ok
    ));
    assert!(matches!(
        exchange(&mut wire, &our_configure("vpnt1", Some("198.51.100.7"))),
        Response::Ok
    ));
    drop(wire);
    worker.unwrap().join().unwrap();
    let state = f.leases();
    assert_eq!(state.ready.len(), 1, "only the partner scope survives");
    assert_eq!(state.ready[0].name, "gen-i");
    assert_eq!(state.ready[0].scope, ipsec);
    assert!(state.pending.is_empty() && state.malformed.is_empty());
}

#[test]
fn configure_refuses_a_substituted_ifindex_before_any_write() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut wire, worker) = f.connection(1000);
    hello_v2(&mut wire);
    open(&mut wire, "vpnt0");
    f.fake.set_egress("eth0", Some("192.0.2.1"));
    assert!(matches!(
        exchange(&mut wire, &our_configure("vpnt0", Some("198.51.100.7"))),
        Response::Ok
    ));

    // The link behind the name was replaced (different ifindex) while a
    // ready claim named the old one. That identity mismatch is a known
    // conflict: Configure refuses before any lock-driven write, and the
    // refusal does not suspend or otherwise damage the previous claim.
    f.fake
        .set_owned_ifindex("vpnt0", NonZeroU32::new(7).unwrap());
    assert!(matches!(
        exchange(&mut wire, &our_configure("vpnt0", Some("198.51.100.7"))),
        Response::Error(ErrorCode::RouteConflict)
    ));
    let state = f.leases();
    assert_eq!(
        state
            .ready
            .iter()
            .find(|claim| claim.name == "vpnt0")
            .expect("the pre-write refusal left the prior claim intact")
            .scope,
        our_published_scope()
    );
    assert!(state.pending.is_empty());
    assert_eq!(f.fake.configure_events(), ["configure vpnt0"]);
    drop(wire);
    worker.unwrap().join().unwrap();
}

#[test]
fn startup_sweep_withdraws_only_proven_stale_helper_markers() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let ipsec = standard_partner();
    {
        let lock = f.network_lock();
        lock.register("gen-p").unwrap();
        lock.register("gen-i").unwrap();
        lock.publish("gen-i", LeaseKind::Ipsec, &ipsec).unwrap();
        lock.register("vpnt8").unwrap();
        lock.register("vpnt6").unwrap();
        lock.publish(
            "vpnt6",
            LeaseKind::Openvpn,
            &published_scope(vec![range("10.44.0.0", 16)], "192.0.2.1", &[], false),
        )
        .unwrap();
    }
    let registry = f.path.parent().unwrap().join("tunnel-leases");
    fs::write(registry.join("vpnt5"), "junk").unwrap();
    fs::set_permissions(registry.join("vpnt5"), fs::Permissions::from_mode(0o600)).unwrap();
    let live = TunName::parse("vpnt1").unwrap();
    {
        let lock = f.network_lock();
        f.fake.create_tun(&live, 1000).unwrap();
        lock.register("vpnt1").unwrap();
        lock.publish(
            "vpnt1",
            LeaseKind::Openvpn,
            &published_scope(vec![range("10.40.0.0", 16)], "192.0.2.1", &[], false),
        )
        .unwrap();
    }

    f.server.startup().unwrap();

    let state = f.leases();
    assert_eq!(
        state.pending,
        ["gen-p"],
        "tunneld legacy markers are preserved"
    );
    assert_eq!(state.ready.len(), 1);
    assert_eq!(state.ready[0].name, "gen-i");
    assert_eq!(state.ready[0].scope, ipsec);
    assert!(state.malformed.is_empty());
    assert!(
        !f.fake.names.lock().unwrap().contains(&live),
        "the marked link must still be deleted by startup cleanup"
    );
}

#[test]
fn startup_keeps_a_claim_whose_link_cleanup_was_not_proven() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let name = TunName::parse("vpnt0").unwrap();
    {
        let lock = f.network_lock();
        f.fake.create_tun(&name, 1000).unwrap();
        lock.register("vpnt0").unwrap();
        lock.publish(
            "vpnt0",
            LeaseKind::Openvpn,
            &published_scope(vec![range("10.40.0.0", 16)], "192.0.2.1", &[], false),
        )
        .unwrap();
    }
    f.fake.fail_delete.store(true, Ordering::SeqCst);
    f.server.startup().unwrap();
    let state = f.leases();
    assert!(
        state
            .ready
            .iter()
            .any(|claim| claim.name == "vpnt0" && claim.kind == LeaseKind::Openvpn),
        "uncertain ownership keeps the claim: {state:?}"
    );
}

#[test]
fn open_refuses_unproven_openvpn_generations() {
    for case in ["pending", "ready", "malformed"] {
        let f = Fixture::new(HELLO_TIMEOUT);
        match case {
            "pending" => {
                f.network_lock().register("vpnt8").unwrap();
            }
            "ready" => f.publish_partner(
                "vpnt9",
                LeaseKind::Openvpn,
                &published_scope(vec![range("10.50.0.0", 16)], "192.0.2.1", &[], false),
            ),
            _ => {
                let registry = f.path.parent().unwrap().join("tunnel-leases");
                DirBuilder::new().mode(0o700).create(&registry).unwrap();
                fs::write(registry.join("vpnt5"), "junk").unwrap();
                fs::set_permissions(registry.join("vpnt5"), fs::Permissions::from_mode(0o600))
                    .unwrap();
            }
        }
        let (mut wire, worker) = f.connection(1000);
        hello(&mut wire);
        assert!(
            matches!(
                exchange(&mut wire, OPEN),
                Response::Error(ErrorCode::RouteConflict)
            ),
            "{case}"
        );
        assert!(f.fake.events.lock().unwrap().is_empty(), "{case}");
        drop(wire);
        worker.unwrap().join().unwrap();
    }
}

#[test]
fn open_rolls_the_seeded_marker_back_when_create_fails() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut wire, worker) = f.connection(1000);
    hello(&mut wire);
    f.fake.fail_create.store(true, Ordering::SeqCst);
    assert!(matches!(
        exchange(&mut wire, OPEN),
        Response::Error(ErrorCode::Backend)
    ));
    assert_eq!(f.leases(), LeaseState::default());
    // The name and marker are fully released for the retry.
    open(&mut wire, "vpnt0");
    assert_eq!(f.leases().pending, ["vpnt0"]);
    drop(wire);
    worker.unwrap().join().unwrap();
    assert_eq!(f.leases(), LeaseState::default());
}

#[test]
fn shared_physical_endpoint_and_gateways_are_not_a_route_overlap() {
    let f = Fixture::new(HELLO_TIMEOUT);
    // The sibling reaches the same physical server: our endpoint and gateway
    // appear in its gateway list. Gateways are physical facts and are never
    // compared against each other across claims.
    // Gateways are stored normalized (sorted), like the claim read back.
    let shared = partner(
        vec![range("10.30.0.0", 16)],
        &["192.0.2.1", "198.51.100.7"],
        &["corp.example"],
        false,
    );
    f.publish_partner("gen-i", LeaseKind::Ipsec, &shared);
    let (mut wire, worker) = f.connection(1000);
    hello_v2(&mut wire);
    open(&mut wire, "vpnt0");
    f.fake.set_egress("eth0", Some("192.0.2.1"));
    assert!(matches!(
        exchange(&mut wire, &our_configure("vpnt0", Some("198.51.100.7"))),
        Response::Ok
    ));
    let state = f.leases();
    let names: Vec<_> = state
        .ready
        .iter()
        .map(|claim| claim.name.as_str())
        .collect();
    assert_eq!(names, ["gen-i", "vpnt0"]);
    assert_eq!(
        state
            .ready
            .iter()
            .find(|claim| claim.name == "vpnt0")
            .expect("published claim")
            .scope,
        our_published_scope()
    );
    assert_eq!(
        state
            .ready
            .iter()
            .find(|claim| claim.name == "gen-i")
            .expect("partner claim")
            .scope,
        shared
    );
    drop(wire);
    worker.unwrap().join().unwrap();
}

#[test]
fn candidate_capturing_its_own_physical_facts_refuses_coexistence() {
    // Routes that capture the tunnel's own server endpoint, preferred
    // source, or connected range over its own gateway would blackhole the
    // transport. That candidate is never offered for coexistence. The
    // partner below cannot catch these cases itself: its routes and
    // gateways are disjoint from every captured fact.
    let detached = || {
        partner(
            vec![range("10.30.0.0", 16)],
            &["192.0.3.1"],
            &["corp.example"],
            false,
        )
    };
    for (name, routes, address, src) in [
        (
            "pushed-captures-endpoint",
            serde_json::json!([{"network":"198.51.100.0","prefix":24}]),
            "10.1.2.3",
            None,
        ),
        (
            "connected-captures-gateway",
            serde_json::json!([]),
            "192.0.2.50",
            None,
        ),
        (
            "pushed-captures-preferred-source",
            serde_json::json!([{"network":"203.0.113.0","prefix":24}]),
            "10.1.2.3",
            Some("203.0.113.9"),
        ),
    ] {
        let f = Fixture::new(HELLO_TIMEOUT);
        f.publish_partner("gen-i", LeaseKind::Ipsec, &detached());
        let (mut wire, worker) = f.connection(1000);
        hello_v2(&mut wire);
        open(&mut wire, "vpnt0");
        f.fake.set_egress("eth0", Some("192.0.2.1"));
        if let Some(src) = src {
            f.fake.set_egress_src(src);
        }
        let request = serde_json::json!({
            "op": "configure",
            "ifname": "vpnt0",
            "address": address,
            "prefix": 24,
            "routes": routes,
            "dns": our_dns(),
            "transport": "198.51.100.7",
        });
        assert!(
            matches!(
                exchange(&mut wire, &format!("{request}\n")),
                Response::Error(ErrorCode::RouteConflict)
            ),
            "{name}"
        );
        assert!(f.fake.configure_events().is_empty(), "{name}");
        let state = f.leases();
        assert_eq!(state.pending, ["vpnt0"], "{name}");
        assert_eq!(state.ready[0].scope, detached(), "{name}");
        drop(wire);
        worker.unwrap().join().unwrap();
    }

    // Control: the same partner and observation, with routes capturing no
    // physical fact, publishes normally.
    let f = Fixture::new(HELLO_TIMEOUT);
    f.publish_partner("gen-i", LeaseKind::Ipsec, &detached());
    let (mut wire, worker) = f.connection(1000);
    hello_v2(&mut wire);
    open(&mut wire, "vpnt0");
    f.fake.set_egress("eth0", Some("192.0.2.1"));
    f.fake.set_egress_src("203.0.113.9");
    assert!(matches!(
        exchange(&mut wire, &our_configure("vpnt0", Some("198.51.100.7"))),
        Response::Ok
    ));
    assert!(f.leases().ready.iter().any(|claim| claim.name == "vpnt0"));
    drop(wire);
    worker.unwrap().join().unwrap();
}

#[test]
fn egress_through_vpnt_managed_devices_refuses_coexistence() {
    for dev in ["vpnti0", "vpntp1", "vpnt9"] {
        let f = Fixture::new(HELLO_TIMEOUT);
        f.publish_partner("gen-i", LeaseKind::Ipsec, &standard_partner());
        let (mut wire, worker) = f.connection(1000);
        hello_v2(&mut wire);
        open(&mut wire, "vpnt0");
        f.fake.set_egress(dev, Some("192.0.2.1"));
        assert!(
            matches!(
                exchange(&mut wire, &our_configure("vpnt0", Some("198.51.100.7"))),
                Response::Error(ErrorCode::RouteConflict)
            ),
            "{dev}"
        );
        assert!(f.fake.configure_events().is_empty(), "{dev}");
        let state = f.leases();
        assert_eq!(state.pending, ["vpnt0"], "{dev}");
        assert_eq!(state.ready[0].scope, standard_partner(), "{dev}");
        drop(wire);
        worker.unwrap().join().unwrap();
    }

    // Alone, the same observation keeps the compatible singleton path but
    // publishes nothing: an unproven egress never becomes a ready scope.
    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut wire, worker) = f.connection(1000);
    hello_v2(&mut wire);
    open(&mut wire, "vpnt0");
    f.fake.set_egress("vpnti0", Some("192.0.2.1"));
    assert!(matches!(
        exchange(&mut wire, &our_configure("vpnt0", Some("198.51.100.7"))),
        Response::Ok
    ));
    let state = f.leases();
    assert_eq!(state.pending, ["vpnt0"]);
    assert!(state.ready.is_empty());
    drop(wire);
    worker.unwrap().join().unwrap();
}

#[test]
fn own_malformed_marker_blocks_configure_until_proven_cleanup() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut wire, worker) = f.connection(1000);
    hello_v2(&mut wire);
    open(&mut wire, "vpnt0");
    f.fake.set_egress("eth0", Some("192.0.2.1"));
    assert!(matches!(
        exchange(&mut wire, &our_configure("vpnt0", Some("198.51.100.7"))),
        Response::Ok
    ));

    // The own marker's content becomes unreadable. The next Configure must
    // refuse without any backend write: a suspension that fails is never
    // treated as done just because it was logged.
    let registry = f.path.parent().unwrap().join("tunnel-leases");
    fs::write(registry.join("vpnt0"), "junk").unwrap();
    fs::set_permissions(registry.join("vpnt0"), fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(f.leases().malformed, ["vpnt0"]);
    assert!(matches!(
        exchange(&mut wire, &our_configure("vpnt0", Some("198.51.100.7"))),
        Response::Error(ErrorCode::RouteConflict)
    ));
    assert_eq!(
        f.fake.configure_events(),
        ["configure vpnt0"],
        "a failed suspension must not continue to writes"
    );
    let state = f.leases();
    assert_eq!(state.malformed, ["vpnt0"], "the blocker must remain");

    // Proven cleanup at disconnect (link deleted, marker unlinked) is what
    // finally clears the path.
    drop(wire);
    worker.unwrap().join().unwrap();
    assert_eq!(f.leases(), LeaseState::default());
}

#[test]
fn publish_blocked_with_tunneld_partner_runs_cleanup_and_errors() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let ipsec = standard_partner();
    f.publish_partner("gen-i", LeaseKind::Ipsec, &ipsec);
    let (mut wire, worker) = f.connection(1000);
    hello_v2(&mut wire);
    open(&mut wire, "vpnt0");
    f.fake.set_egress("eth0", Some("192.0.2.1"));
    // The transport proof exists before the write but not after: the actual
    // identity cannot be re-verified, so no matching ready scope can be
    // positively published. With a tunneld partner that is an error, and
    // the existing per-link cleanup path must tear the link down.
    f.fake
        .break_egress_after_configure
        .store(true, Ordering::SeqCst);
    assert!(matches!(
        exchange(&mut wire, &our_configure("vpnt0", Some("198.51.100.7"))),
        Response::Error(ErrorCode::Backend)
    ));
    assert!(matches!(
        exchange(&mut wire, &close_tun("vpnt0")),
        Response::Error(ErrorCode::NotOwned)
    ));

    // Deferred cleanup is asynchronous: wait (bounded) for the delete, then
    // require convergence. The partner claim is never touched.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let events = f.fake.events.lock().unwrap().clone();
        let withdrawn = f.leases().pending.is_empty();
        let queued = !f.server.pending.lock().unwrap().is_empty();
        if events.iter().any(|event| event == "delete vpnt0") && withdrawn && !queued {
            break;
        }
        assert!(Instant::now() < deadline, "cleanup never ran: {events:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
    // The channel that opened the tunnel and took the scoped failure may end
    // its worker now that the withdrawal is proven. Its close issues no write
    // of its own, so the established partner claim has to stand.
    assert!(matches!(
        exchange(&mut wire, &close_tun("vpnt0")),
        Response::Ok
    ));
    let state = f.leases();
    assert!(
        state.pending.is_empty() && state.malformed.is_empty(),
        "{state:?}"
    );
    assert_eq!(state.ready.len(), 1, "{state:?}");
    assert_eq!(state.ready[0].scope, ipsec);
    drop(wire);
    worker.unwrap().join().unwrap();
}

#[test]
fn scoped_configure_alone_cannot_report_ready_when_publication_fails() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut wire, worker) = f.connection(1000);
    hello_v2(&mut wire);
    open(&mut wire, "vpnt0");
    f.fake.set_egress("eth0", Some("192.0.2.1"));
    f.fake
        .break_egress_after_configure
        .store(true, Ordering::SeqCst);

    assert!(matches!(
        exchange(&mut wire, &our_configure("vpnt0", Some("198.51.100.7"))),
        Response::Error(ErrorCode::Backend)
    ));
    assert!(matches!(
        exchange(&mut wire, &close_tun("vpnt0")),
        Response::Error(ErrorCode::NotOwned)
    ));
    drop(wire);
    worker.unwrap().join().unwrap();
}

/// Bounded wait for the cleanup queue to prove one deferral: the named link
/// went through a delete and the registry settled at `expected`. A queue that
/// never converges fails naming the events and state it reached.
fn await_cleanup_converged(f: &Fixture, name: &str, expected: &LeaseState) {
    let want = format!("delete {name}");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let events = f.fake.events.lock().unwrap().clone();
        let state = f.leases();
        let queued = !f.server.pending.lock().unwrap().is_empty();
        if events.contains(&want) && !queued && &state == expected {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "cleanup never converged: {events:?} {state:?} queued: {queued}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn delete_events(f: &Fixture, name: &str) -> usize {
    let want = format!("delete {name}");
    f.fake
        .events
        .lock()
        .unwrap()
        .iter()
        .filter(|event| **event == want)
        .count()
}

/// A version-two channel that opened `vpnt0` and got the post-write
/// publication failure on its scoped Configure: the link is deferred to the
/// cleanup queue by ifindex and left this session's ownership. `other` is a
/// second channel of the same UID, which holds no token for that deferral.
struct Deferred {
    f: Fixture,
    wire: Wire,
    worker: Option<thread::JoinHandle<()>>,
    other: Wire,
    other_worker: Option<thread::JoinHandle<()>>,
}

fn deferred_open() -> Deferred {
    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut wire, worker) = f.connection(1000);
    hello_v2(&mut wire);
    open(&mut wire, "vpnt0");
    f.fake.set_egress("eth0", Some("192.0.2.1"));
    // The transport proof exists before the write and not after: the actual
    // identity cannot be re-verified, so nothing can be published.
    f.fake
        .break_egress_after_configure
        .store(true, Ordering::SeqCst);
    let (mut other, other_worker) = f.connection(1000);
    hello_v2(&mut other);
    assert!(matches!(
        exchange(&mut wire, &our_configure("vpnt0", Some("198.51.100.7"))),
        Response::Error(ErrorCode::Backend)
    ));
    Deferred {
        f,
        wire,
        worker,
        other,
        other_worker,
    }
}

#[test]
fn delegated_close_is_confirmed_by_the_queue_that_proved_the_withdrawal() {
    let mut d = deferred_open();

    // Another channel of the same UID holds no token for the deferral.
    assert!(matches!(
        exchange(&mut d.other, &close_tun("vpnt0")),
        Response::Error(ErrorCode::NotOwned)
    ));
    // The owning channel keeps refusing while that exact withdrawal is still
    // queued: a doubtful cleanup never completes the worker.
    assert!(matches!(
        exchange(&mut d.wire, &close_tun("vpnt0")),
        Response::Error(ErrorCode::NotOwned)
    ));

    await_cleanup_converged(&d.f, "vpnt0", &LeaseState::default());

    // The other channel still cannot acknowledge a completed withdrawal.
    assert!(matches!(
        exchange(&mut d.other, &close_tun("vpnt0")),
        Response::Error(ErrorCode::NotOwned)
    ));
    // Deletion proven, marker withdrawn, reservation released: the channel
    // that opened the tunnel may now end its worker.
    assert!(matches!(
        exchange(&mut d.wire, &close_tun("vpnt0")),
        Response::Ok
    ));
    // The confirmation is single-use and never a license for the name.
    assert!(matches!(
        exchange(&mut d.wire, &close_tun("vpnt0")),
        Response::Error(ErrorCode::NotOwned)
    ));
    assert!(matches!(
        exchange(&mut d.other, &close_tun("vpnt0")),
        Response::Error(ErrorCode::NotOwned)
    ));
    assert_eq!(d.f.leases(), LeaseState::default());
    assert_eq!(delete_events(&d.f, "vpnt0"), 1);
    drop(d.wire);
    drop(d.other);
    d.worker.unwrap().join().unwrap();
    d.other_worker.unwrap().join().unwrap();
}

#[test]
fn delegated_close_after_reuse_leaves_the_new_owner_and_claim_intact() {
    let mut d = deferred_open();
    await_cleanup_converged(&d.f, "vpnt0", &LeaseState::default());

    // The freed name is taken by another session, which seeds its own marker.
    let (mut next, next_worker) = d.f.connection(1001);
    hello_v2(&mut next);
    open(&mut next, "vpnt0");

    // The original channel's late close confirms only its own completed
    // withdrawal: it reads and deletes nothing, so the new owner stands.
    assert!(matches!(
        exchange(&mut d.wire, &close_tun("vpnt0")),
        Response::Ok
    ));
    assert_eq!(d.f.leases().pending, ["vpnt0"], "the new marker stands");
    assert_eq!(
        delete_events(&d.f, "vpnt0"),
        1,
        "the close issued no delete of its own"
    );

    // The new owner still closes its own tunnel through the owned path.
    assert!(matches!(
        exchange(&mut next, &close_tun("vpnt0")),
        Response::Ok
    ));
    assert_eq!(delete_events(&d.f, "vpnt0"), 2);
    assert_eq!(d.f.leases(), LeaseState::default());
    drop(d.wire);
    drop(d.other);
    drop(next);
    d.worker.unwrap().join().unwrap();
    d.other_worker.unwrap().join().unwrap();
    next_worker.unwrap().join().unwrap();
}

#[test]
fn a_channel_cannot_reopen_a_name_until_it_confirms_its_delegated_close() {
    let mut d = deferred_open();
    await_cleanup_converged(&d.f, "vpnt0", &LeaseState::default());

    open(&mut d.wire, "vpnt1");
    assert!(matches!(
        exchange(&mut d.wire, &close_tun("vpnt0")),
        Response::Ok
    ));
    assert_eq!(d.f.leases().pending, ["vpnt1"]);
    assert_eq!(delete_events(&d.f, "vpnt0"), 1);
    assert_eq!(delete_events(&d.f, "vpnt1"), 0);

    open(&mut d.wire, "vpnt0");
    for name in ["vpnt0", "vpnt1"] {
        assert!(matches!(
            exchange(&mut d.wire, &close_tun(name)),
            Response::Ok
        ));
    }
    assert_eq!(d.f.leases(), LeaseState::default());
    drop(d.wire);
    drop(d.other);
    d.worker.unwrap().join().unwrap();
    d.other_worker.unwrap().join().unwrap();
}

#[test]
fn delegated_close_stays_refused_while_the_link_identity_conflicts() {
    let mut d = deferred_open();
    // From here no pass can prove a deletion of this link.
    *d.f.fake.fail_delete_for.lock().unwrap() = Some(TunName::parse("vpnt0").unwrap());

    // The kernel identity behind the proof is substituted and a delete could
    // now succeed. The queued pass must refuse the replacement by ifindex, so
    // the withdrawal never completes and the close keeps refusing.
    d.f.fake
        .set_owned_ifindex("vpnt0", NonZeroU32::new(7).unwrap());
    *d.f.fake.fail_delete_for.lock().unwrap() = None;
    let passes = d.f.fake.inventory_calls.load(Ordering::SeqCst);
    let deletes = delete_events(&d.f, "vpnt0");

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(Instant::now() < deadline, "the queue ran no further pass");
        if d.f.fake.inventory_calls.load(Ordering::SeqCst) >= passes + 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    assert!(matches!(
        exchange(&mut d.wire, &close_tun("vpnt0")),
        Response::Error(ErrorCode::NotOwned)
    ));
    assert_eq!(
        delete_events(&d.f, "vpnt0"),
        deletes,
        "a link that fails the proof is never deleted"
    );
    assert_eq!(d.f.leases().pending, ["vpnt0"], "the blocker must remain");
    assert!(
        Backend::existing(&d.f.fake)
            .unwrap()
            .iter()
            .any(|entry| entry.name.as_str() == "vpnt0"),
        "the substituted link is left alone"
    );
    drop(d.wire);
    drop(d.other);
    d.worker.unwrap().join().unwrap();
    d.other_worker.unwrap().join().unwrap();
}

#[test]
fn a_session_that_never_closes_a_deferred_tunnel_converges_once() {
    let d = deferred_open();
    // The channel leaves without any close: the queue owns the deferral.
    await_cleanup_converged(&d.f, "vpnt0", &LeaseState::default());
    drop(d.wire);
    d.worker.unwrap().join().unwrap();

    // Session Drop holds nothing of the deferred tunnel: the queue's proven
    // pass stays the only deletion and nothing is deferred again.
    assert_eq!(delete_events(&d.f, "vpnt0"), 1);
    assert_eq!(d.f.leases(), LeaseState::default());
    drop(d.other);
    d.other_worker.unwrap().join().unwrap();
}

/// The deletion alone does not conclude the cleanup: the queued pass must also
/// withdraw the marker. While the registry refuses that withdrawal, the close
/// of the owning channel stays refused, and converges once it can run.
#[test]
fn delegated_close_waits_for_the_marker_withdrawal_too() {
    let mut d = deferred_open();
    let registry = d.f.path.parent().unwrap().join("tunnel-leases");
    // A lease this helper may not unlink: the withdrawal keeps failing.
    fs::set_permissions(registry.join("vpnt0"), fs::Permissions::from_mode(0o644)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while delete_events(&d.f, "vpnt0") == 0 {
        assert!(
            Instant::now() < deadline,
            "the queue never deleted the link"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        matches!(
            exchange(&mut d.wire, &close_tun("vpnt0")),
            Response::Error(ErrorCode::NotOwned)
        ),
        "the link is gone while the claim still blocks the next generation"
    );

    fs::set_permissions(registry.join("vpnt0"), fs::Permissions::from_mode(0o600)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        assert!(Instant::now() < deadline, "the withdrawal never converged");
        if matches!(exchange(&mut d.wire, &close_tun("vpnt0")), Response::Ok) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(d.f.leases(), LeaseState::default());
    assert_eq!(delete_events(&d.f, "vpnt0"), 1);
    drop(d.wire);
    drop(d.other);
    d.worker.unwrap().join().unwrap();
    d.other_worker.unwrap().join().unwrap();
}

#[test]
fn a_channel_can_confirm_all_of_its_outstanding_delegated_closes() {
    let f = Fixture::new(HELLO_TIMEOUT);
    let (mut wire, worker) = f.connection(1000);
    hello_v2(&mut wire);
    f.fake.set_egress("eth0", Some("192.0.2.1"));
    f.fake
        .break_egress_after_configure
        .store(true, Ordering::SeqCst);
    // Nothing can be deleted yet, so every deferral keeps its name reserved
    // and each open is forced onto a new name.
    f.fake.fail_all_deletes.store(true, Ordering::SeqCst);
    let mut names: Vec<String> = Vec::new();
    for _ in 0..5 {
        // A failed scoped Configure leaves no owned tunnel, so the same
        // channel may open the next one.
        let Response::Opened(name) = exchange(&mut wire, OPEN) else {
            panic!("expected opened");
        };
        // The publication proof is broken by the write itself, so the next
        // Configure needs a log without one: the queue is kept from deleting
        // anything by `fail_all_deletes`, never by a stale event.
        f.fake.events.lock().unwrap().clear();
        assert!(matches!(
            exchange(
                &mut wire,
                &our_configure(name.as_str(), Some("198.51.100.7"))
            ),
            Response::Error(ErrorCode::Backend)
        ));
        names.push(name.as_str().to_string());
    }
    assert_eq!(
        names.iter().collect::<HashSet<_>>().len(),
        names.len(),
        "each deferral must hold its own name: {names:?}"
    );
    f.fake.fail_all_deletes.store(false, Ordering::SeqCst);
    for name in &names {
        await_cleanup_converged(&f, name, &LeaseState::default());
    }

    for name in &names {
        assert!(
            matches!(exchange(&mut wire, &close_tun(name)), Response::Ok),
            "{name}"
        );
    }
    assert_eq!(f.leases(), LeaseState::default());
    drop(wire);
    worker.unwrap().join().unwrap();
}

#[path = "server_model_tests.rs"]
mod model_tests;
