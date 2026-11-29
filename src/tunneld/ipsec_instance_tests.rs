use super::*;
use crate::{
    test_support::write_script,
    tunneld::{instance_protocol::encode_credentials, protocol},
};
use std::io::{Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::ExitStatusExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use zeroize::Zeroizing;

const REEXEC: &str = "tunneld::ipsec_instance::tests::supervisor_process";
const FIXTURE: &str = "VPNT_IPSEC_INSTANCE_FIXTURE";
const SENTINEL: &str = "vpnt synthetic supervisor memory marker";

const FAKE: &str = r#"#!/usr/bin/python3
import json, os, pathlib, re, signal, socket, struct
import sys, threading, time, select

conf = pathlib.Path(os.environ['STRONGSWAN_CONF'])
instance = conf.parent
root = instance.parent
text = conf.read_text()
fds = {}
for fd in os.listdir('/proc/self/fd'):
    try:
        fds[fd] = os.readlink('/proc/self/fd/' + fd)
    except FileNotFoundError:
        pass
try:
    fd = os.open('/proc/%d/mem' % os.getppid(), os.O_RDONLY)
except OSError as error:
    mem = error.errno
else:
    os.close(fd)
    mem = 0

path = re.search(r'socket = "unix://([^"]+)"', text)[1]
vici = socket.socket(socket.AF_UNIX)
old_umask = os.umask(0o117)
try:
    vici.bind(path)
finally:
    os.umask(old_umask)
vici.listen()
def term(*_):
    (root / 'term').touch()
    if not (root / 'ignore-term').exists():
        sys.exit(0)
signal.signal(signal.SIGTERM, term)
tmp = root / 'starting'
tmp.write_text(json.dumps(dict(pid=os.getpid(), pgid=os.getpgrp(),
    argc=len(sys.argv), program=sys.argv[0], conf=str(conf),
    env_keys=sorted(entry.split(b'=', 1)[0].decode()
        for entry in pathlib.Path('/proc/self/environ').read_bytes().split(b'\0') if entry),
    fds=fds, mem=mem, cwd=os.getcwd())))
tmp.rename(root / 'ready')
def read_exact(conn, size):
    result = bytearray()
    while len(result) < size:
        part = conn.recv(size - len(result))
        if not part:
            raise EOFError
        result.extend(part)
    return result

def short(value):
    return bytes([len(value)]) + value

def blob(value):
    return struct.pack('!H', len(value)) + value

def encode(message):
    result = bytearray()
    for key, value in message.items():
        name = short(key.encode())
        if isinstance(value, dict):
            result += b'\x01' + name + encode(value) + b'\x02'
        elif isinstance(value, list):
            result += b'\x04' + name
            for item in value:
                result += b'\x05' + blob(item.encode())
            result += b'\x06'
        else:
            result += b'\x03' + name + blob(value.encode())
    return result

def decode(data):
    index = 0
    def number(size):
        nonlocal index
        value = int.from_bytes(data[index:index + size], 'big')
        index += size
        return value
    def text(size):
        nonlocal index
        length = number(size)
        value = data[index:index + length].decode()
        index += length
        return value
    def message():
        fields = {}
        while index < len(data):
            tag = number(1)
            if tag == 2:
                break
            key = text(1)
            if tag == 1:
                fields[key] = message()
            elif tag == 3:
                fields[key] = text(2)
            elif tag == 4:
                items = []
                while number(1) == 5:
                    items.append(text(2))
                fields[key] = items
            else:
                raise ValueError('unexpected VICI field')
        return fields
    return message()

def reply(conn, kind, message=None, event=None):
    frame = bytes([kind])
    if event:
        frame += short(event.encode())
    if message:
        frame += encode(message)
    conn.sendall(struct.pack('!I', len(frame)) + frame)

def write_full(fd, data, deadline):
    # Fixture-only nominal emission: the production stderr pipe is nonblocking
    # for the child, so a complete write is not guaranteed in one syscall.
    # Retry partial prefixes and wait for writability with a monotonic
    # end-to-end deadline; never a sleep as a confirmation of delivery.
    index = 0
    while index < len(data):
        try:
            written = os.write(fd, data[index:])
        except OSError as error:
            if error.errno == 11 and time.monotonic() < deadline:  # EAGAIN
                remaining = deadline - time.monotonic()
                select.select([], [fd], [], min(remaining, 0.1))
                continue
            raise
        if written <= 0:
            raise OSError(11, 'stderr write made no progress')
        index += written

def charon_log(message, level=1, deadline=None):
    if deadline is None:
        deadline = time.monotonic() + 30.0
    entry = json.dumps(dict(thread=8, group='IKE', level=level, msg=message))
    write_full(2, (entry + '\n').encode(), deadline)

def flood_stderr(started):
    entry = b'{"thread":8,"group":"IKE","level":1,"msg":"peer supports MOBIKE"}\n'
    started.set()
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            os.write(2, entry * 200)
        except OSError as error:
            if error.errno == 11:  # EAGAIN: pressure is the permitted effect here
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                select.select([], [2], [], min(remaining, 0.01))
                continue
            return

def write_stderr_tail():
    deadline = time.monotonic() + 30.0
    charon_log('remote host is behind NAT', deadline=deadline)
    for _ in range(3000):
        charon_log('peer supports MOBIKE', deadline=deadline)
    for line in [
        'peer says\x1bretry\x00',
        'Psk = suppressed-value',
        'PASSWORD = suppressed-field',
        'echo synthetic-orchid',
        'z' * 507 + 'synthetic-thistle',
        'generating ' + 'x' * 25000,
        'peer text\nremote host is behind NAT',
        'establishing IKE_SA failed, peer not responding',
    ]:
        charon_log(line, deadline=deadline)
    charon_log('remote host is behind NAT', level=4, deadline=deadline)
    write_full(2, b'08[IKE] remote host is behind NAT\n', deadline)

def serve(conn):
    with conn:
        try:
            packet = read_exact(conn, int.from_bytes(read_exact(conn, 4), 'big'))
            event = None
            if packet[0] == 3:
                event = packet[2:2 + packet[1]].decode()
                reply(conn, 5)
                packet = read_exact(conn, int.from_bytes(read_exact(conn, 4), 'big'))
            assert packet[0] == 0
            end = packet[1] + 2
            command = packet[2:end].decode()
            request = decode(packet[end:])
            if command == 'load-shared':
                request['credential_matches'] = request.pop('data') == {
                    'EAP': 'synthetic-orchid', 'IKE': 'synthetic-thistle'
                }.get(request['type'])
            with (root / 'vici-commands').open('a') as log:
                log.write(json.dumps([command, request]) + '\n')
            if command == 'version':
                reply(conn, 1, {'daemon': 'charon', 'version': '6.1.0'})
            elif command == 'stats':
                plugins = ['kernel-netlink', 'socket-default', 'vici']
                if (root / 'foreign-backend').exists():
                    plugins.append('kernel-libipsec')
                if (root / 'log-stderr-setup').exists():
                    charon_log('Starting IKE charon daemon (strongSwan 6.1.0, Linux fixture, x86_64)')
                reply(conn, 1, {'plugins': plugins})
            elif command == 'list-sas':
                if (root / 'slow-list-sas').exists():
                    (root / 'negotiating').touch()
                    patience = time.time() + 6
                    while not (root / 'release').exists() and time.time() < patience:
                        time.sleep(0.05)
                reply(conn, 7, {request['ike']: {
                    'state': 'ESTABLISHED', 'version': '2', 'initiator': 'yes',
                    'remote-host': '192.0.2.10', 'remote-port': '4500',
                    'local-vips': ['198.51.100.17'],
                    'child-sas': {request['ike'] + '-child-1': {
                        'name': request['ike'] + '-child', 'uniqueid': '1',
                        'state': 'INSTALLED', 'mode': 'TUNNEL', 'protocol': 'ESP',
                        'reqid': '567', 'if-id-in': '00001234',
                        'if-id-out': '00005678' if (root / 'wrong-if-id').exists() else '00001234',
                        'local-ts': ['198.51.100.17/32'], 'remote-ts': ['198.51.100.128/25'],
                    }},
                }}, 'list-sa')
                reply(conn, 1)
            elif command == 'initiate' and (root / 'log-initiate').exists():
                if (root / 'log-stderr').exists():
                    write_stderr_tail()
                if (root / 'flood-stderr').exists():
                    started = threading.Event()
                    threading.Thread(target=flood_stderr, args=(started,), daemon=True).start()
                    started.wait()
                if (root / 'peer-log').exists():
                    import base64
                    encoded = base64.b64encode(b'synthetic-thistle').decode()
                    messages = [
                        "EAP-MS-CHAPv2 failed with error ERROR_AUTHENTICATION_FAILURE: '%s'" % encoded,
                        "tried 1 shared key for 'local' - 'peer | control-log: fabricated-field', but MAC mismatched",
                        "client got redirected from notify-marker",
                        "invalid notify data length for REDIRECT (5)",
                        "received unknown vendor ID: c0:ff:ee:01",
                        "remote host is behind NAT",
                        "generating IKE_AUTH request 1 [ IDi N(INIT_CONTACT) ]",
                        "generating IKE_AUTH request synthetic-thistle",
                        "arbitrary peer text\nno acceptable proposal found",
                    ]
                    deadline = time.monotonic() + 30.0
                    for message in messages:
                        charon_log(message, deadline=deadline)
                        if event == 'control-log':
                            reply(conn, 7, {'level': '1', 'msg': message}, event)
                    reply(conn, 1, {'success': 'no',
                                    'errmsg': 'no matching IKE_SA\ncharon-log: fabricated-field'})
                    return
                if event == 'control-log':
                    reply(conn, 7, {'level': '1', 'msg': 'remote host is behind NAT'}, event)
                    for _ in range(300):
                        reply(conn, 7, {'level': '1', 'msg': 'peer supports MOBIKE'}, event)
                    reply(conn, 7, {'level': '1', 'msg': 'peer says\nretry\x1b'}, event)
                    reply(conn, 7, {'level': '1', 'msg': 'Psk = suppressed-value'}, event)
                    reply(conn, 7, {'level': '1', 'msg': 'data: suppressed-field'}, event)
                    reply(conn, 7, {'level': '1', 'msg': 'echo synthetic-orchid'}, event)
                    reply(conn, 7, {'level': '1', 'msg': 'z' * 250 + 'synthetic-thistle'}, event)
                    reply(conn, 7, {'level': '1', 'msg': 'long-' + 'x' * 400}, event)
                    reply(conn, 7, {'level': '4', 'msg': 'suppressed-cobalt-material'}, event)
                    reply(conn, 7, {'level': '0', 'msg': 'no acceptable proposal found'}, event)
                if (root / 'fail-initiate').exists():
                    reply(conn, 1, {'success': 'no', 'errmsg': "establishing IKE_SA 'vpnt' failed"})
                else:
                    reply(conn, 1, {'success': 'yes'})
            elif command == 'initiate' and (root / 'child-sa-scenario').exists():
                form = (root / 'child-sa-scenario').read_text().strip()
                child = request['child']
                forms = {
                    'not-found': "CHILD_SA config '%s' not found" % child,
                    'timeout': "CHILD_SA '%s' not established after 5000ms" % child,
                    'limited': "establishing CHILD_SA '%s' not possible at the moment due to limits" % child,
                    'failed': "establishing CHILD_SA '%s' failed" % child,
                    'foreign-name': "establishing CHILD_SA 'vpnt-foreign-child' failed",
                    'ike-sa-recognized': "establishing IKE_SA 'vpnt' failed",
                    'trailing-space': "establishing CHILD_SA '%s' failed " % child,
                    'timeout-negative': "CHILD_SA '%s' not established after -5000ms" % child,
                    'timeout-decimal': "CHILD_SA '%s' not established after 5.0ms" % child,
                    'timeout-empty': "CHILD_SA '%s' not established after ms" % child,
                    'timeout-no-suffix': "CHILD_SA '%s' not established after 5000" % child,
                    'timeout-overflow': "CHILD_SA '%s' not established after 2147483648ms" % child,
                }
                if form == 'success-plain':
                    reply(conn, 1, {'success': 'yes'})
                elif form == 'success-junk-errmsg':
                    reply(conn, 1, {'success': 'yes',
                                     'errmsg': "CHILD_SA config 'vpnt-foreign-child' not found"})
                elif form == 'no-errmsg':
                    reply(conn, 1, {'success': 'no'})
                else:
                    reply(conn, 1, {'success': 'no', 'errmsg': forms[form]})
            elif command == 'initiate' and (root / 'fail-initiate').exists():
                reply(conn, 1, {'success': 'no', 'errmsg': 'synthetic-thistle'})
            elif command == 'terminate' and (root / 'fail-terminate').exists():
                reply(conn, 1, {'success': 'no', 'errmsg': 'no matching SAs to terminate found'})
            else:
                reply(conn, 1, {'success': 'yes'})
        except (EOFError, OSError):
            pass

while True:
    conn, _ = vici.accept()
    threading.Thread(target=serve, args=(conn,), daemon=True).start()
"#;

fn fixture_start(identity: &str) -> Start {
    Start {
        remote_ipv4: "192.0.2.10".parse().unwrap(),
        port: 500,
        peer_identity: identity.into(),
        username: "fixture-user".into(),
        if_id: 0x1234,
        reqid: 567,
        local_ts: vec!["dynamic".into()],
        remote_ts: vec![CidrV4::new("198.51.100.0".parse().unwrap(), 24).unwrap()],
    }
}

fn fixture_credentials() -> Zeroizing<Vec<u8>> {
    encode_credentials(
        &protocol::Credentials::ipsec("synthetic-orchid", "synthetic-thistle").unwrap(),
    )
    .unwrap()
}

fn send_frame(stream: &mut UnixStream, bytes: &[u8]) -> io::Result<()> {
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(bytes)
}

struct FixtureChannel(UnixStream);

impl InstanceChannel for FixtureChannel {
    fn receive(&mut self, child: Option<BorrowedFd<'_>>) -> io::Result<Datagram> {
        // Like the real channel, a backend exit is reported first and leaves
        // the channel usable for one terminal reply.
        if let Some(child) = child {
            let mut entries = [
                libc::pollfd {
                    fd: child.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: self.0.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            // SAFETY: poll updates just the two supplied entries.
            checked(unsafe { libc::poll(entries.as_mut_ptr(), 2, -1) })?;
            if entries[0].revents != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "backend process exited",
                ));
            }
        }
        let mut size = [0; 4];
        self.0.read_exact(&mut size)?;
        let mut bytes = vec![0; u32::from_be_bytes(size) as usize];
        self.0.read_exact(&mut bytes)?;
        Ok(Datagram::from_vec(bytes))
    }

    fn wait_control(&mut self, timeout: Duration) -> io::Result<bool> {
        let mut entry = libc::pollfd {
            fd: self.0.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let millis = timeout.as_millis() as libc::c_int;
        // SAFETY: poll updates just the supplied entry.
        let ready = unsafe { libc::poll(&mut entry, 1, millis) };
        checked(ready)?;
        Ok(ready > 0)
    }

    fn send(&mut self, reply: &Reply) -> io::Result<()> {
        serde_json::to_writer(&mut self.0, reply)?;
        self.0.write_all(b"\n")
    }
}

struct Fixture {
    root: PathBuf,
    writer: UnixStream,
    supervisor: Child,
    backend_pidfd: Option<OwnedFd>,
    replies: Vec<Reply>,
    /// Output already read from the supervisor while waiting for `Established`.
    early: Vec<u8>,
}

impl Fixture {
    fn launch(ignore_term: bool) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "vpnt-i2c-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root.join("instance"))
            .unwrap();
        write_script(&root.join("charon"), FAKE);
        if ignore_term {
            fs::write(root.join("ignore-term"), []).unwrap();
        }
        let (writer, reader) = UnixStream::pair().unwrap();
        let reader: OwnedFd = reader.into();
        let supervisor = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", REEXEC, "--nocapture"])
            .env_clear()
            .env(FIXTURE, &root)
            .env("RUNTIME_DIRECTORY", root.join("instance"))
            .stdin(Stdio::from(reader))
            .stdout(fs::File::create(root.join("supervisor.stdout")).unwrap())
            .stderr(fs::File::create(root.join("supervisor.stderr")).unwrap())
            .spawn()
            .unwrap();
        writer
            .set_read_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        Self {
            root,
            writer,
            supervisor,
            backend_pidfd: None,
            replies: Vec::new(),
            early: Vec::new(),
        }
    }

    /// Start and wait until the supervisor has published `Established`, so
    /// that a later order cannot overtake the negotiation.
    fn start(&mut self) -> serde_json::Value {
        self.start_with(fixture_start("fqdn:fixture.example"))
    }

    fn start_with(&mut self, start: Start) -> serde_json::Value {
        let ready = self.begin(start);
        let mut byte = [0];
        while self.early.last() != Some(&b'\n') {
            self.writer.read_exact(&mut byte).unwrap();
            self.early.push(byte[0]);
        }
        ready
    }

    /// Start without waiting: the negotiation may still be in progress.
    fn begin(&mut self, start: Start) -> serde_json::Value {
        self.send_bytes(&serde_json::to_vec(&Order::Start(start)).unwrap());
        self.send_bytes(&fixture_credentials());
        let deadline = Instant::now() + Duration::from_secs(5);
        let ready = loop {
            match fs::read(self.root.join("ready")) {
                Ok(contents) => break contents,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    assert!(self.supervisor.try_wait().unwrap().is_none());
                    assert!(
                        Instant::now() < deadline,
                        "fake did not publish VICI readiness"
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("fake readiness: {error}"),
            }
        };
        let ready: serde_json::Value = serde_json::from_slice(&ready).unwrap();
        self.backend_pidfd = Some(pidfd_open(ready["pid"].as_u64().unwrap() as u32).unwrap());
        ready
    }

    fn send_bytes(&mut self, bytes: &[u8]) {
        send_frame(&mut self.writer, bytes).unwrap();
    }

    fn wait_for(&mut self, marker: &str) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !self.root.join(marker).exists() {
            assert!(self.supervisor.try_wait().unwrap().is_none());
            assert!(Instant::now() < deadline, "fake never reached {marker}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn finish(&mut self, action: Option<&[u8]>) -> String {
        match action {
            Some(b"T") => self.send_bytes(br#"{"op":"stop"}"#),
            Some(bytes) => self.send_bytes(bytes),
            None => self.writer.shutdown(std::net::Shutdown::Write).unwrap(),
        }
        self.collect()
    }

    /// Read what the supervisor says until it exits, without sending anything.
    fn collect(&mut self) -> String {
        let mut answer = String::from_utf8(std::mem::take(&mut self.early)).unwrap();
        self.writer.read_to_string(&mut answer).unwrap();
        assert!(self.supervisor.wait().unwrap().success());
        assert!(
            fs::read_dir(self.root.join("instance"))
                .unwrap()
                .next()
                .is_none()
        );
        if let Some(fd) = &self.backend_pidfd {
            assert!(poll_until(fd, Instant::now()).unwrap());
        }
        let mut output = answer.lines();
        let status = output.next_back().expect("supervisor outcome").to_owned();
        self.replies = output
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        for log in ["supervisor.stdout", "supervisor.stderr"] {
            let content = fs::read_to_string(self.root.join(log)).unwrap();
            for secret in ["synthetic-orchid", "synthetic-thistle"] {
                assert!(!content.contains(secret), "credential in {log}");
            }
        }
        status
    }

    fn commands(&self) -> Vec<serde_json::Value> {
        fs::read_to_string(self.root.join("vici-commands"))
            .expect("expected private VICI exchanges before shutdown")
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(fd) = &self.backend_pidfd {
            let _ = pidfd_signal(fd, libc::SIGKILL);
        }
        if matches!(self.supervisor.try_wait(), Ok(None)) {
            let _ = self.supervisor.kill();
            let _ = self.supervisor.wait();
        }
        fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn supervisor_process() {
    let Some(root) = std::env::var_os(FIXTURE).map(PathBuf::from) else {
        return;
    };
    // Duplicate the fixture channel on an intentionally inheritable descriptor.
    // This makes the exec-wide FD invariant independent of Rust's socket defaults.
    // SAFETY: FD 0 is the fixture socket supplied by Command::stdin.
    let raw = unsafe { libc::fcntl(0, libc::F_DUPFD, 3) };
    assert!(raw >= 3);
    // SAFETY: fcntl returned a new owned FD.
    let mut channel = FixtureChannel(UnixStream::from(unsafe { OwnedFd::from_raw_fd(raw) }));
    let result = run_with(
        &mut channel,
        &Params {
            directory: std::env::var_os("RUNTIME_DIRECTORY").unwrap().into(),
        },
        &root.join("charon"),
        unsafe { (libc::geteuid(), libc::getegid()) },
    );
    std::hint::black_box(SENTINEL);
    let answer = match result {
        Ok(exit) => format!("{exit:?}"),
        Err(error) => {
            eprintln!("tunnel instance: {error}");
            format!("error: {:?}", error.kind())
        }
    };
    channel.0.write_all(answer.as_bytes()).unwrap();
}

#[test]
fn vici_socket_admission_checks_mode_type_and_owner() {
    struct SocketDirectory(PathBuf);

    impl Drop for SocketDirectory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    let pid = std::process::id();
    let directory = std::env::temp_dir().join(format!("vpnt-vici-mode-{pid}"));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    let directory = SocketDirectory(directory);
    let path = directory.0.join(VICI_SOCKET_NAME);
    let listener = UnixListener::bind(&path).unwrap();
    let child = pidfd_open(pid).unwrap();
    // SAFETY: these calls take no arguments or pointers.
    let owner = unsafe { (libc::geteuid(), libc::getegid()) };
    let mut vici = PrivateVici {
        path: &path,
        child: &child,
        pid,
        owner,
        loaded: false,
        cancel: Arc::default(),
        credentials: &Credentials {
            password: "".into(),
            psk: "".into(),
        },
    };
    let deadline = || Instant::now() + Duration::from_secs(1);
    let assert_rejected = |vici: &PrivateVici<'_>, case| {
        let error = vici.open(deadline()).err().expect(case);
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{case}");
        assert_eq!(error.to_string(), "unsafe IPsec VICI socket", "{case}");
    };

    for mode in [0o600, 0o660] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        if let Err(error) = vici.open(deadline()) {
            panic!("VICI socket mode {mode:#o} rejected: {error}");
        }
        listener.accept().unwrap();
    }

    for (mode, case) in [
        (0o606, "other read/write"),
        (0o604, "other read"),
        (0o700, "owner execute"),
        (0o770, "owner and group execute"),
        (0o4600, "setuid"),
        (0o2600, "setgid"),
        (0o1600, "sticky"),
    ] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(fs::symlink_metadata(&path).unwrap().mode() & 0o7777, mode);
        assert_rejected(&vici, case);
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
    vici.owner = (owner.0 ^ 1, owner.1);
    assert_rejected(&vici, "wrong uid");
    vici.owner = (owner.0, owner.1 ^ 1);
    assert_rejected(&vici, "wrong gid");

    vici.owner = owner;
    drop(listener);
    fs::remove_file(&path).unwrap();
    fs::write(&path, []).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
    assert_rejected(&vici, "regular file");
}

#[test]
fn exec_is_private_and_stop_cleans_up() {
    let mut fixture = Fixture::launch(false);
    let ready = fixture.start();
    let dir = fixture.root.join("instance");
    let conf = dir.join("strongswan.conf");
    let socket = dir.join("vici.sock");
    assert_eq!(ready["argc"], 1);
    assert_eq!(
        ready["program"],
        fixture.root.join("charon").to_str().unwrap()
    );
    assert_eq!(ready["conf"], conf.to_str().unwrap());
    assert_eq!(ready["cwd"], dir.to_str().unwrap());
    assert_eq!(ready["env_keys"], serde_json::json!(["STRONGSWAN_CONF"]));
    let fds = ready["fds"].as_object().unwrap();
    assert_eq!(fds.len(), 3);
    assert_eq!(fds["0"], "/dev/null");
    assert_eq!(fds["1"], "/dev/null");
    assert!(fds["2"].as_str().unwrap().starts_with("pipe:["));
    assert!(
        matches!(ready["mem"].as_i64(), Some(errno) if errno == i64::from(libc::EACCES) || errno == i64::from(libc::EPERM))
    );
    assert_eq!(ready["pid"], ready["pgid"]);
    assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
    assert_eq!(fs::metadata(&conf).unwrap().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(&socket).unwrap().mode() & 0o777, 0o660);
    assert!(std::os::unix::net::UnixStream::connect(&socket).is_ok());
    let mut contents: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    contents.sort();
    assert_eq!(contents, ["strongswan.conf", "vici.sock"]);
    assert!(!fixture.root.join("vici.sock").exists());
    let config = fs::read_to_string(conf).unwrap();
    assert!(config.contains("load = aes sha1 sha2 md4 hmac kdf random nonce openssl eap-identity eap-mschapv2 kernel-netlink socket-default vici"));
    for setting in [
        "load_modular = no",
        "install_routes = no",
        "install_virtual_ip = no",
        "routing_table = 0",
        "install_routes_xfrmi = no",
        "port_bypass = no",
        "follow_redirects = no",
    ] {
        assert!(config.contains(setting), "missing {setting}");
    }
    assert!(config.contains(&format!("socket = \"unix://{}\"", socket.display())));
    let stderr_logger = config
        .split_once("\n    filelog {\n        stderr {\n")
        .unwrap()
        .1
        .split_once("\n        }\n")
        .unwrap()
        .0;
    let settings: BTreeSet<_> = stderr_logger.lines().map(str::trim).collect();
    assert_eq!(settings.len(), 21);
    assert!(settings.contains("json = yes"));
    for group in [
        "default", "dmn", "mgr", "ike", "chd", "job", "wch", "cfg", "knl", "net", "asn", "enc",
        "tnc", "imc", "imv", "pts", "tls", "app", "esp", "lib",
    ] {
        assert!(
            settings.contains(format!("{group} = 1").as_str()),
            "{group}"
        );
    }
    assert!(config.contains("daemon { default = -1 }"));
    assert!(config.contains("auth { default = -1 }"));
    assert!(!config.contains("include"));
    assert!(!config.contains("/etc/"));
    assert_eq!(fixture.finish(Some(b"T")), "Stopped");
    assert!(fixture.root.join("term").exists());
}

#[test]
fn loads_frozen_ipv4_and_credentials_before_starting_ipsec() {
    let mut fixture = Fixture::launch(false);
    fixture.start_with(fixture_start("fqdn:vpn.example"));
    assert_eq!(fixture.finish(Some(b"T")), "Stopped");
    let commands = fixture.commands();
    assert_eq!(
        fixture.replies,
        [
            Reply::Established {
                if_id: 0x1234,
                reqid: 567,
                virtual_ipv4: "198.51.100.17".parse().unwrap(),
                remote_ts: vec![CidrV4::new("198.51.100.128".parse().unwrap(), 25).unwrap()],
            },
            Reply::Stopped {},
        ]
    );
    assert_eq!(
        commands
            .iter()
            .map(|entry| entry[0].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "version",
            "stats",
            "load-conn",
            "load-shared",
            "load-shared",
            "initiate",
            "list-sas",
            "terminate",
            "unload-conn",
            "unload-shared",
            "unload-shared"
        ]
    );
    let connection = commands[2][1].as_object().unwrap().values().next().unwrap();
    assert_eq!(
        connection["remote_addrs"],
        serde_json::json!(["192.0.2.10"])
    );
    assert_eq!(connection["version"], "2");
    assert_eq!(connection["mobike"], "no");
    assert_eq!(connection["remote"]["id"], "fqdn:vpn.example");
    let child = connection["children"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap();
    assert_eq!(child["reqid"], "567");
    assert_eq!(child["if_id_in"], "4660");
    assert_eq!(child["if_id_out"], "4660");
    assert_eq!(commands[3][1]["credential_matches"], true);
    assert_eq!(commands[4][1]["credential_matches"], true);
    assert_eq!(connection["vips"], serde_json::json!(["0.0.0.0"]));
    assert_eq!(connection["local"]["auth"], "eap-mschapv2");
    assert_eq!(connection["remote"]["auth"], "psk");
    assert_eq!(child["local_ts"], serde_json::json!(["dynamic"]));
    assert_eq!(child["remote_ts"], serde_json::json!(["198.51.100.0/24"]));
    assert_eq!(
        commands[3][1]["owners"],
        serde_json::json!(["fqdn:fixture-user"])
    );
    assert_eq!(
        commands[4][1]["owners"],
        serde_json::json!(["fqdn:vpn.example"])
    );
    assert!(!commands[3][1].as_object().unwrap().contains_key("data"));
    assert!(!commands[4][1].as_object().unwrap().contains_key("data"));
    assert!(
        commands[5][1]["timeout"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .is_ok_and(|ms| (1..=30_000).contains(&ms))
    );
}

#[test]
fn sends_canonical_ipv4_identity_for_ike_auth_and_psk_lookup() {
    for address in ["192.0.2.10", "192.0.2.99"] {
        let mut fixture = Fixture::launch(false);
        fixture.start_with(fixture_start(&format!("ipv4:{address}")));
        assert_eq!(fixture.finish(Some(b"T")), "Stopped");
        let commands = fixture.commands();
        assert_eq!(commands[2][0], "load-conn");
        let connection = commands[2][1].as_object().unwrap().values().next().unwrap();
        assert_eq!(connection["remote"]["id"], address);
        assert_eq!(
            connection["remote_addrs"],
            serde_json::json!(["192.0.2.10"])
        );
        assert_eq!(commands[4][0], "load-shared");
        assert_eq!(commands[4][1]["type"], "IKE");
        assert_eq!(commands[4][1]["owners"], serde_json::json!([address]));
    }
}

#[test]
fn failure_and_mismatched_sa_clean_up_before_the_terminal_reply() {
    for failure in ["fail-initiate", "wrong-if-id"] {
        let mut fixture = Fixture::launch(false);
        fs::write(fixture.root.join(failure), []).unwrap();
        fixture.begin(fixture_start("fqdn:fixture.example"));
        assert_eq!(fixture.collect(), "error: Other");
        assert_eq!(
            fixture.replies,
            [Reply::Failed {
                code: ErrorCode::Backend
            }]
        );
        let commands = fixture.commands();
        let names: Vec<_> = commands
            .iter()
            .map(|entry| entry[0].as_str().unwrap())
            .collect();
        assert_eq!(names.contains(&"list-sas"), failure == "wrong-if-id");
        assert!(names.ends_with(&["terminate", "unload-conn", "unload-shared", "unload-shared"]));
        assert!(fixture.root.join("term").exists());
    }
}

#[test]
fn failed_initiate_reports_only_the_bounded_safe_control_log_tail() {
    let mut fixture = Fixture::launch(false);
    for marker in ["log-initiate", "fail-initiate"] {
        fs::write(fixture.root.join(marker), []).unwrap();
    }
    fixture.begin(fixture_start("fqdn:fixture.example"));
    assert_eq!(fixture.collect(), "error: Other");
    let log = fs::read_to_string(fixture.root.join("supervisor.stderr")).unwrap();
    let lines: Vec<_> = log.lines().collect();
    assert_eq!(
        lines[0],
        "tunnel instance: IPsec VICI initiate did not succeed"
    );
    assert_eq!(lines[1], "errmsg: establishing IKE_SA failed");
    assert_eq!(&lines[2..9], &["control-log: peer supports MOBIKE"; 7]);
    assert_eq!(&lines[9..], &["control-log: no acceptable proposal found"]);
    assert_eq!(fixture.commands()[5][1]["loglevel"], "1");
}

fn child_sa_instance(form: &str) -> (Fixture, String) {
    let mut fixture = Fixture::launch(false);
    fs::write(fixture.root.join("child-sa-scenario"), form).unwrap();
    fixture.begin(fixture_start("fqdn:fixture.example"));
    assert_eq!(fixture.collect(), "error: Other", "{form}");
    let log = fs::read_to_string(fixture.root.join("supervisor.stderr")).unwrap();
    (fixture, log)
}

#[test]
fn initiate_child_sa_four_forms_report_the_fixed_category() {
    for (form, label) in [
        ("not-found", "CHILD_SA configuration not found"),
        ("timeout", "CHILD_SA establishment timed out"),
        ("limited", "CHILD_SA establishment limited"),
        ("failed", "establishing CHILD_SA failed"),
    ] {
        let (mut fixture, log) = child_sa_instance(form);
        let lines: Vec<_> = log.lines().collect();
        assert_eq!(
            lines[0], "tunnel instance: IPsec VICI initiate did not succeed",
            "{form}"
        );
        assert_eq!(lines[1], format!("errmsg: {label}"), "{form}: {log}");
        assert_eq!(lines.len(), 2, "{form}: {log}");
        assert!(
            !log.contains("vpnt-567-child"),
            "{form}: child name leaked: {log}"
        );
        assert_eq!(
            fixture.replies,
            [Reply::Failed {
                code: ErrorCode::Backend
            }],
            "{form}"
        );
        assert!(
            names(&fixture.commands()).ends_with(&[
                "terminate",
                "unload-conn",
                "unload-shared",
                "unload-shared"
            ]),
            "{form}"
        );
        assert!(fixture.root.join("term").exists(), "{form}");
    }
}

#[test]
fn initiate_child_sa_without_errmsg_is_generic() {
    let (mut fixture, log) = child_sa_instance("no-errmsg");
    assert_eq!(
        log.lines().collect::<Vec<_>>(),
        ["tunnel instance: IPsec VICI initiate did not succeed"]
    );
    assert_eq!(
        fixture.replies,
        [Reply::Failed {
            code: ErrorCode::Backend
        }]
    );
    assert!(names(&fixture.commands()).ends_with(&[
        "terminate",
        "unload-conn",
        "unload-shared",
        "unload-shared"
    ]));
    assert!(fixture.root.join("term").exists());
}

#[test]
fn initiate_child_sa_rejects_foreign_name_and_unrecognized_shapes() {
    for form in [
        "foreign-name",
        "trailing-space",
        "timeout-negative",
        "timeout-decimal",
        "timeout-empty",
        "timeout-no-suffix",
        "timeout-overflow",
    ] {
        let (mut fixture, log) = child_sa_instance(form);
        assert_eq!(
            log.lines().collect::<Vec<_>>(),
            ["tunnel instance: IPsec VICI initiate did not succeed"],
            "{form}: {log}"
        );
        assert!(!log.contains("errmsg:"), "{form}: {log}");
        assert!(!log.contains("vpnt-567-child"), "{form}: {log}");
        assert!(!log.contains("2147483648"), "{form}: {log}");
        assert_eq!(
            fixture.replies,
            [Reply::Failed {
                code: ErrorCode::Backend
            }],
            "{form}"
        );
        assert!(fixture.root.join("term").exists(), "{form}");
    }
}

#[test]
fn initiate_child_sa_falls_back_to_the_previous_projection() {
    let (mut fixture, log) = child_sa_instance("ike-sa-recognized");
    let lines: Vec<_> = log.lines().collect();
    assert_eq!(
        lines,
        [
            "tunnel instance: IPsec VICI initiate did not succeed",
            "errmsg: establishing IKE_SA failed",
        ],
        "{log}"
    );
    assert!(!log.contains("vpnt-567-child"), "{log}");
    assert_eq!(
        fixture.replies,
        [Reply::Failed {
            code: ErrorCode::Backend
        }]
    );
    assert!(fixture.root.join("term").exists());
}

#[test]
fn initiate_child_sa_success_is_never_reclassified() {
    for form in ["success-plain", "success-junk-errmsg"] {
        let mut fixture = Fixture::launch(false);
        fs::write(fixture.root.join("child-sa-scenario"), form).unwrap();
        fixture.start();
        assert_eq!(fixture.finish(Some(b"T")), "Stopped", "{form}");
        assert!(
            matches!(
                fixture.replies.as_slice(),
                [Reply::Established { .. }, Reply::Stopped {}]
            ),
            "{form}"
        );
        let log = fs::read_to_string(fixture.root.join("supervisor.stderr")).unwrap();
        assert!(log.is_empty(), "{form}: {log}");
    }
}

#[test]
fn initiate_child_sa_synthetic_material_is_rejected_by_the_filter() {
    let mut fixture = Fixture::launch(false);
    fs::write(fixture.root.join("fail-initiate"), []).unwrap();
    fixture.begin(fixture_start("fqdn:fixture.example"));
    assert_eq!(fixture.collect(), "error: Other");
    let log = fs::read_to_string(fixture.root.join("supervisor.stderr")).unwrap();
    assert_eq!(
        log.lines().collect::<Vec<_>>(),
        ["tunnel instance: IPsec VICI initiate did not succeed"]
    );
    assert!(!log.contains("synthetic-thistle"));
    assert!(names(&fixture.commands()).ends_with(&[
        "terminate",
        "unload-conn",
        "unload-shared",
        "unload-shared"
    ]));
    assert!(fixture.root.join("term").exists());
}

#[test]
fn failed_initiate_never_reports_the_encoded_eap_server_message() {
    let log = peer_diagnostic();
    assert!(
        !log.contains("c3ludGhldGljLXRoaXN0bGU="),
        "encoded EAP server text reached stderr"
    );
    for field in ["control-log", "charon-log"] {
        for message in [
            "EAP-MS-CHAPv2 failed: <peer-text>",
            "peer redirect identity: <peer-text>",
            "received unknown vendor ID: <peer-text>",
            "remote host is behind NAT",
            "generating IKE_AUTH request",
        ] {
            assert_eq!(
                log.lines()
                    .filter(|line| *line == format!("{field}: {message}"))
                    .count(),
                1,
                "{field}: {message}"
            );
        }
    }
    assert!(!log.contains("notify-marker"));
    assert!(!log.contains("invalid notify data length"));
    assert!(!log.contains("c0:ff:ee:01"));
}

#[test]
fn failed_initiate_cannot_inject_diagnostic_fields() {
    let log = peer_diagnostic();
    assert!(!log.contains("fabricated-field"));
    assert!(!log.contains("no acceptable proposal found"));
    let lines: Vec<_> = log.lines().collect();
    let cleanup = lines
        .iter()
        .position(|line| *line == "cleanup: IPsec VICI terminate did not succeed")
        .unwrap();
    assert_eq!(
        lines[cleanup + 1],
        "errmsg: no matching SAs to terminate found"
    );
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.starts_with("errmsg: "))
            .count(),
        1
    );
    assert!(log.lines().all(|line| !line.contains(" | control-log: ")));
    for field in ["control-log", "charon-log"] {
        assert_eq!(
            log.lines()
                .filter(|line| *line == format!("{field}: shared-key MAC mismatch: <peer-text>"))
                .count(),
            1
        );
    }
}

fn peer_diagnostic() -> String {
    let mut fixture = Fixture::launch(false);
    for marker in ["log-initiate", "peer-log", "fail-terminate"] {
        fs::write(fixture.root.join(marker), []).unwrap();
    }
    fixture.begin(fixture_start("fqdn:fixture.example"));
    assert_eq!(fixture.collect(), "error: Other");
    fs::read_to_string(fixture.root.join("supervisor.stderr")).unwrap()
}

#[test]
fn successful_initiate_discards_control_log_even_after_many_events() {
    let mut fixture = Fixture::launch(false);
    for marker in ["log-initiate", "log-stderr", "flood-stderr"] {
        fs::write(fixture.root.join(marker), []).unwrap();
    }
    fixture.start();
    assert_eq!(fixture.finish(Some(b"T")), "Stopped");
    assert!(matches!(
        fixture.replies.as_slice(),
        [Reply::Established { .. }, Reply::Stopped {}]
    ));
    assert!(
        fs::read(fixture.root.join("supervisor.stderr"))
            .unwrap()
            .is_empty()
    );
    assert_eq!(fixture.commands()[5][1]["loglevel"], "1");
}

#[test]
fn failed_initiate_emits_the_bounded_safe_stderr_tail_after_control_log() {
    let mut fixture = Fixture::launch(false);
    for marker in ["log-initiate", "log-stderr", "fail-initiate"] {
        fs::write(fixture.root.join(marker), []).unwrap();
    }
    fixture.begin(fixture_start("fqdn:fixture.example"));
    assert_eq!(fixture.collect(), "error: Other");
    let log = fs::read_to_string(fixture.root.join("supervisor.stderr")).unwrap();
    let lines: Vec<_> = log.lines().collect();
    assert_eq!(lines[9], "control-log: no acceptable proposal found");
    assert_eq!(&lines[10..69], &["charon-log: peer supports MOBIKE"; 59]);
    assert_eq!(
        &lines[69..],
        &["charon-log: establishing IKE_SA failed, peer not responding"]
    );
}

#[test]
fn failed_backend_admission_emits_the_setup_stderr_tail() {
    let mut fixture = Fixture::launch(false);
    for marker in ["foreign-backend", "log-stderr-setup"] {
        fs::write(fixture.root.join(marker), []).unwrap();
    }
    fixture.begin(fixture_start("fqdn:fixture.example"));
    assert_eq!(fixture.collect(), "error: Other");
    assert_eq!(
        fs::read_to_string(fixture.root.join("supervisor.stderr")).unwrap(),
        "tunnel instance: incompatible IPsec VICI backend\ncharon-log: Starting IKE charon daemon\n"
    );
    assert_eq!(names(&fixture.commands()), ["version", "stats"]);
}

#[test]
fn failed_cleanup_ack_includes_safe_errmsg_and_continues_unloading() {
    let mut fixture = Fixture::launch(false);
    fs::write(fixture.root.join("fail-terminate"), []).unwrap();
    fixture.start();
    assert_eq!(fixture.finish(Some(b"T")), "error: Other");
    assert_eq!(
        fs::read_to_string(fixture.root.join("supervisor.stderr")).unwrap(),
        "tunnel instance: IPsec VICI terminate did not succeed\nerrmsg: no matching SAs to terminate found\n"
    );
    assert!(names(&fixture.commands()).ends_with(&[
        "terminate",
        "unload-conn",
        "unload-shared",
        "unload-shared"
    ]));
}

fn names(commands: &[serde_json::Value]) -> Vec<&str> {
    commands
        .iter()
        .map(|entry| entry[0].as_str().unwrap())
        .collect()
}

#[test]
fn stop_during_negotiation_cancels_cleans_up_and_never_reports_established() {
    let mut fixture = Fixture::launch(false);
    fs::write(fixture.root.join("slow-list-sas"), []).unwrap();
    fixture.begin(fixture_start("fqdn:fixture.example"));
    fixture.wait_for("negotiating");
    let started = Instant::now();
    assert_eq!(fixture.finish(Some(b"T")), "Stopped");
    // The slow fake would have answered after 6 s: the stop did not wait.
    assert!(started.elapsed() < Duration::from_secs(4));
    assert_eq!(fixture.replies, [Reply::Stopped {}]);
    let commands = fixture.commands();
    let names = names(&commands);
    assert!(names.contains(&"initiate") && names.contains(&"list-sas"));
    assert!(names.ends_with(&["terminate", "unload-conn", "unload-shared", "unload-shared"]));
    assert!(fixture.root.join("term").exists());
}

#[test]
fn eof_during_negotiation_cancels_cleans_up_and_sends_nothing() {
    let mut fixture = Fixture::launch(false);
    fs::write(fixture.root.join("slow-list-sas"), []).unwrap();
    fixture.begin(fixture_start("fqdn:fixture.example"));
    fixture.wait_for("negotiating");
    let started = Instant::now();
    assert_eq!(fixture.finish(None), "Eof");
    assert!(started.elapsed() < Duration::from_secs(4));
    assert!(fixture.replies.is_empty());
    let commands = fixture.commands();
    assert!(names(&commands).ends_with(&[
        "terminate",
        "unload-conn",
        "unload-shared",
        "unload-shared"
    ]));
    assert!(fixture.root.join("term").exists());
}

#[test]
fn an_order_that_overtook_the_negotiation_is_never_followed_by_its_result() {
    let established = || {
        Ok(Reply::Established {
            if_id: 1,
            reqid: 1,
            virtual_ipv4: "198.51.100.17".parse().unwrap(),
            remote_ts: Vec::new(),
        })
    };
    let canceled = || Err(io::Error::from(io::ErrorKind::Interrupted));
    let stop = || Some(Ok(Order::Stop {}));
    let eof = || Some(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));

    // Control: with no order pending the result is published.
    assert!(matches!(
        settle(established(), None).unwrap(),
        Settled::Publish(Reply::Established { .. })
    ));
    // The negotiation finished first, but the order is already pending.
    assert!(matches!(
        settle(established(), stop()).unwrap(),
        Settled::Done(Exit::Stopped)
    ));
    assert!(matches!(
        settle(established(), eof()).unwrap(),
        Settled::Done(Exit::Eof)
    ));
    // The cancellation the order caused is not reported as a failure.
    assert!(matches!(
        settle(canceled(), stop()).unwrap(),
        Settled::Done(Exit::Stopped)
    ));
    assert!(matches!(
        settle(canceled(), eof()).unwrap(),
        Settled::Done(Exit::Eof)
    ));
    // A real failure still surfaces, and so does a bad order.
    let failed = settle(Err(io::Error::other("charon refused")), stop());
    assert!(matches!(failed, Err(error) if error.kind() == io::ErrorKind::Other));
    let second_start = Some(Ok(Order::Start(fixture_start("fqdn:fixture.example"))));
    assert!(matches!(
        settle(established(), second_start),
        Err(error) if error.kind() == io::ErrorKind::InvalidData
    ));
    let garbled = Some(Err(invalid("invalid IPsec instance order")));
    assert!(matches!(
        settle(canceled(), garbled),
        Err(error) if error.kind() == io::ErrorKind::InvalidData
    ));
}

#[test]
fn backend_death_after_established_is_reported_before_the_channel_ends() {
    let mut fixture = Fixture::launch(false);
    fixture.start();
    let fd = fixture.backend_pidfd.as_ref().unwrap();
    pidfd_signal(fd, libc::SIGKILL).unwrap();
    assert!(poll_until(fd, Instant::now() + TERM_GRACE).unwrap());
    assert_eq!(fixture.collect(), "error: BrokenPipe");
    assert_eq!(
        fixture.replies.last(),
        Some(&Reply::Failed {
            code: ErrorCode::Backend
        })
    );
    assert!(matches!(
        fixture.replies.as_slice(),
        [Reply::Established { .. }, Reply::Failed { .. }]
    ));
}

#[test]
fn largest_public_credentials_and_start_fit_the_instance_frame() {
    use crate::tunneld::handshake::MAX_FRAME;

    let secret = "p".repeat(4096);
    let psk = "k".repeat(4096);
    let frame = encode_credentials(&protocol::Credentials::ipsec(&secret, &psk).unwrap()).unwrap();
    assert_eq!(frame.len(), 4 + 4096 + 4096);
    assert!(frame.len() <= MAX_FRAME);
    let mut frame = frame;
    let credentials = decode_credentials(&mut frame).unwrap();
    assert_eq!(credentials.password.expose(), secret);
    assert_eq!(credentials.psk.expose(), psk);

    // The first byte past the limit is refused, and still wiped.
    let mut oversized = Zeroizing::new(vec![b'x'; MAX_FRAME + 1]);
    assert_eq!(
        decode_credentials(&mut oversized).unwrap_err(),
        ErrorCode::BadRequest
    );
    assert!(oversized.iter().all(|byte| *byte == 0));

    let start = largest_start();
    let bytes = serde_json::to_vec(&Order::Start(start)).unwrap();
    assert!(bytes.len() > 4096, "{}", bytes.len());
    assert!(bytes.len() <= MAX_FRAME, "{}", bytes.len());
    let Order::Start(start) = serde_json::from_slice(&bytes).unwrap() else {
        panic!("expected a start order");
    };
    Attempt::new(start).unwrap();
}

fn largest_start() -> Start {
    // The most the instance admits: 64 selectors each way, a long identity
    // and a long username.
    let mut start = fixture_start(&format!("fqdn:{}", "a".repeat(200)));
    start.username = "u".repeat(200);
    start.local_ts = (0..64)
        .map(|index| match index {
            0 => "198.51.100.0/24".to_owned(),
            _ => format!("100.{}.100.200/32", 64 + index),
        })
        .collect();
    start.remote_ts = (0..64)
        .map(|index| match index {
            0 => CidrV4::new("198.51.100.0".parse().unwrap(), 24).unwrap(),
            _ => CidrV4::new(format!("203.{}.200.100", 100 + index).parse().unwrap(), 32).unwrap(),
        })
        .collect();
    start
}

#[test]
fn peer_identity_rule_is_the_one_policy_applies() {
    for accepted in [
        "fqdn:vpn.example",
        "email:user@example.test",
        "ipv4:192.0.2.99",
        &format!("fqdn:{}", "a".repeat(253 - 5)),
    ] {
        assert!(Config::literal_peer_identity(accepted), "{accepted}");
        Attempt::new(fixture_start(accepted)).unwrap();
    }
    for refused in [
        "fqdn:vpn.example\n",
        "fqdn:vpn.exämple",
        "email:usér@example.test",
        "fqdn:*.example",
        "fqdn:#0102",
        "fqdn:^vpn$",
        "fqdn:",
        "ipv4:0.0.0.0",
        "ipv4:224.0.0.1",
        "ipv4:",
        "ipv4:192.0.02.10",
        "ipv4:192.0.2.256",
        "ipv4:192.0.2.10/32",
        "ipv4:#c000020a",
        "ipv6:2001:db8::1",
        "vpn.example",
        &format!("fqdn:{}", "a".repeat(253 - 4)),
    ] {
        assert!(!Config::literal_peer_identity(refused), "{refused}");
        assert!(Attempt::new(fixture_start(refused)).is_err(), "{refused}");
    }
}

#[test]
fn foreign_backend_is_refused_before_load_and_receives_no_credentials() {
    let mut fixture = Fixture::launch(false);
    fs::write(fixture.root.join("foreign-backend"), []).unwrap();
    fixture.begin(fixture_start("fqdn:fixture.example"));
    assert_eq!(fixture.collect(), "error: Other");
    assert_eq!(
        fixture.replies,
        [Reply::Failed {
            code: ErrorCode::Backend
        }]
    );
    let commands = fixture.commands();
    assert_eq!(
        commands
            .iter()
            .map(|entry| entry[0].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["version", "stats"]
    );
}

#[test]
fn bad_start_and_bad_credential_frames_do_not_spawn_charon() {
    let mut bad_starts = Vec::new();
    for edit in [
        ("if_id", serde_json::json!(0)),
        ("reqid", serde_json::json!(0)),
        ("reqid", serde_json::json!(0x4000)),
        ("port", serde_json::json!(4501)),
        ("peer_identity", serde_json::json!("fqdn:*")),
        ("peer_identity", serde_json::json!("fqdn:#0102")),
        ("peer_identity", serde_json::json!("fqdn:^fixture$")),
        ("peer_identity", serde_json::json!("ipv4:192.0.2.10/32")),
        ("peer_identity", serde_json::json!("fixture.example")),
        ("remote_ipv4", serde_json::json!("fixture.example")),
        ("local_ts", serde_json::json!(["::/0"])),
        (
            "local_ts",
            serde_json::json!(["dynamic", "198.51.100.0/24"]),
        ),
        ("unexpected", serde_json::json!(true)),
    ] {
        let mut start =
            serde_json::to_value(Order::Start(fixture_start("fqdn:fixture.example"))).unwrap();
        start[edit.0] = edit.1;
        bad_starts.push(start);
    }
    for start in bad_starts {
        let mut fixture = Fixture::launch(false);
        fixture.send_bytes(&serde_json::to_vec(&start).unwrap());
        assert_eq!(fixture.finish(None), "error: InvalidData", "{start}");
        assert_eq!(
            fixture.replies,
            [Reply::Failed {
                code: ErrorCode::BadRequest
            }]
        );
        assert!(!fixture.root.join("ready").exists());
    }
    let mut fixture = Fixture::launch(false);
    fixture.send_bytes(
        &serde_json::to_vec(&Order::Start(fixture_start("fqdn:fixture.example"))).unwrap(),
    );
    fixture.send_bytes(br#"{"op":"stop"}"#);
    assert_eq!(fixture.finish(None), "error: InvalidData");
    assert_eq!(
        fixture.replies,
        [Reply::Failed {
            code: ErrorCode::BadRequest
        }]
    );
    assert!(!fixture.root.join("ready").exists());
}

#[test]
fn credential_datagram_is_wiped_after_success_and_rejection() {
    let mut valid = fixture_credentials();
    let credentials = decode_credentials(&mut valid).unwrap();
    assert_eq!(credentials.password.expose(), "synthetic-orchid");
    assert_eq!(credentials.psk.expose(), "synthetic-thistle");
    assert!(valid.iter().all(|byte| *byte == 0));

    for mut invalid in [
        Zeroizing::new(vec![0, 8, b'x']),
        Zeroizing::new(vec![0, 1, b'x', 0, 1, b'y', b'z']),
        Zeroizing::new(vec![0, 1, 0xff, 0, 1, b'y']),
        Zeroizing::new(vec![0, 1, b'x', 0, 1, b'\n']),
    ] {
        assert_eq!(
            decode_credentials(&mut invalid).unwrap_err(),
            ErrorCode::BadRequest
        );
        assert!(invalid.iter().all(|byte| *byte == 0));
    }
}

#[test]
fn eof_escalates_after_grace_and_reaps_ignoring_child() {
    let mut fixture = Fixture::launch(true);
    fixture.start();
    let start = Instant::now();
    assert_eq!(fixture.finish(None), "Eof");
    assert!(fixture.root.join("term").exists());
    assert!(start.elapsed() >= TERM_GRACE);
}

#[test]
fn channel_error_stops_and_cleans_up() {
    let mut fixture = Fixture::launch(false);
    fixture.start();
    assert_eq!(fixture.finish(Some(b"X")), "error: InvalidData");
    assert!(fixture.root.join("term").exists());
}

#[test]
fn stop_before_start_has_no_side_effects() {
    let mut fixture = Fixture::launch(false);
    assert_eq!(fixture.finish(Some(b"T")), "error: InvalidData");
    assert!(!fixture.root.join("ready").exists());
}

#[test]
fn parent_death_kills_the_child() {
    let mut fixture = Fixture::launch(false);
    fixture.start();
    fixture.supervisor.kill().unwrap();
    assert_eq!(
        fixture.supervisor.wait().unwrap().signal(),
        Some(libc::SIGKILL)
    );
    assert!(
        poll_until(
            fixture.backend_pidfd.as_ref().unwrap(),
            Instant::now() + TERM_GRACE
        )
        .unwrap(),
        "child remained alive after supervisor death"
    );
}

#[test]
#[ignore = "run under unshare -Ur to exercise the production root-only handshake"]
fn authenticated_supervisor_survives_idle_and_observes_charon_exit() {
    use crate::tunneld::handshake::{
        self, Backend, CONTROL_SOCKET_NAME, PHASE_TIMEOUT, UnitAttestor, UnitIdentity, Writer,
    };
    use std::ffi::OsStr;

    const GENERATION: &str = "0123456789abcdef0123456789abcdef";
    const INVOCATION: &str = "abcdef0123456789abcdef0123456789";

    struct Workspace(PathBuf);

    impl Drop for Workspace {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    struct Attestor;

    impl UnitAttestor for Attestor {
        fn attest(&self, _: BorrowedFd<'_>) -> io::Result<UnitIdentity> {
            Ok(UnitIdentity {
                name: format!("vpnt-tunneld-ipsec@{GENERATION}.service"),
                invocation: INVOCATION.to_owned(),
                main_pid: std::process::id() as libc::pid_t,
            })
        }
    }

    let root = std::env::temp_dir().join(format!("vpnt-i2c-auth-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let workspace = Workspace(root);
    let root = &workspace.0;
    let runtime = root.join("instance");
    let artifacts = root.join("handshake");
    for path in [&runtime, &artifacts] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let program = root.join("charon");
    write_script(&program, FAKE);
    let writer = Writer::publish(
        &artifacts,
        OsStr::new(CONTROL_SOCKET_NAME),
        GENERATION,
        Backend::Ipsec,
        0,
    )
    .unwrap();

    std::thread::scope(|scope| {
        let supervisor = scope.spawn(|| {
            let channel = handshake::connect_instance(
                &artifacts.join(CONTROL_SOCKET_NAME),
                &artifacts.join(GENERATION),
                GENERATION,
                Backend::Ipsec,
                INVOCATION,
                0,
            )
            .unwrap();
            run_authenticated(
                channel,
                &Params {
                    directory: runtime.clone(),
                },
                &program,
                (0, 0),
            )
        });
        let mut client = writer.authenticate(&Attestor).unwrap();
        // The largest Start the instance admits and the largest public
        // credentials both cross the real authenticated channel.
        client
            .send(&serde_json::to_vec(&Order::Start(largest_start())).unwrap())
            .unwrap();
        client
            .send(
                &encode_credentials(
                    &protocol::Credentials::ipsec(&"p".repeat(4096), &"k".repeat(4096)).unwrap(),
                )
                .unwrap(),
            )
            .unwrap();
        assert!(matches!(
            serde_json::from_slice::<Reply>(&client.receive().unwrap()).unwrap(),
            Reply::Established { .. }
        ));
        let deadline = Instant::now() + PHASE_TIMEOUT;
        let ready = loop {
            match fs::read(root.join("ready")) {
                Ok(bytes) => break serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    assert!(
                        !supervisor.is_finished(),
                        "supervisor exited before readiness"
                    );
                    assert!(Instant::now() < deadline, "fake charon never became ready");
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("fake charon readiness: {error}"),
            }
        };
        let child = pidfd_open(ready["pid"].as_u64().unwrap() as u32).unwrap();
        std::thread::sleep(PHASE_TIMEOUT + Duration::from_millis(250));
        assert!(
            !supervisor.is_finished(),
            "supervisor exited during an idle authenticated session"
        );
        assert!(!poll_until(&child, Instant::now()).unwrap());
        let exit = Instant::now();
        pidfd_signal(&child, libc::SIGKILL).unwrap();
        // The authenticated peer is told why the instance ends.
        assert_eq!(
            serde_json::from_slice::<Reply>(&client.receive().unwrap()).unwrap(),
            Reply::Failed {
                code: ErrorCode::Backend
            }
        );
        assert_eq!(
            supervisor.join().unwrap().unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert!(exit.elapsed() < TERM_GRACE, "child exit was not prompt");
        assert!(poll_until(&child, Instant::now()).unwrap());
        assert!(fs::read_dir(&runtime).unwrap().next().is_none());
    });
}

const PRODUCER: &str = r#"#!/usr/bin/python3
import os, sys

capacity = int(sys.argv[1])
total = capacity * 4
# 64 bytes, the shape strongSwan uses: one chunk per write call.
chunk = b'synthetic-producer-payload-' + b'x' * (64 - 27)

def progress(message):
    os.write(1, (message + '\n').encode('utf-8'))

progress('ready')
sent = 0
failed = 0
while sent < total and failed < 3:
    try:
        written = os.write(2, chunk)
        if written <= 0:
            break
        sent += written
    except OSError as error:
        if error.errno == 11:  # EAGAIN: the pipe is full, the line is dropped
            failed += 1
        else:
            raise
progress('done sent=%d failed=%d' % (sent, failed))
"#;

struct Producer {
    root: PathBuf,
    child: std::process::Child,
}

impl Drop for Producer {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn full_stderr_pipe_keeps_the_producer_progressing() {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!(
        "vpnt-stderr-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    write_script(&root.join("producer"), PRODUCER);

    // Same stderr preparation as the production path, so the proof reaches
    // the exact writer the child inherits.
    let (reader, writer) = prepare_stderr().unwrap();
    assert!(
        unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC != 0,
        "stderr reader must stay FD_CLOEXEC in the parent"
    );
    assert!(
        unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_GETFL) } & libc::O_NONBLOCK != 0,
        "stderr reader must stay nonblocking"
    );
    // The effective capacity the child sees, read from the same object.
    let capacity = unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_GETPIPE_SZ) };
    assert!(capacity > 0, "F_GETPIPE_SZ failed: {capacity}");
    let capacity = capacity as usize;

    // The write end the child inherits is the one the brief points at.
    assert!(
        unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_GETFL) } & libc::O_NONBLOCK != 0,
        "stderr writer must be nonblocking before spawn"
    );
    assert!(
        unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC != 0,
        "stderr writer must stay FD_CLOEXEC in the parent"
    );

    let (progress_writer, mut progress_reader) = UnixStream::pair().unwrap();
    progress_reader
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let child = Command::new(root.join("producer"))
        .arg(capacity.to_string())
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::from(OwnedFd::from(progress_writer)))
        .stderr(Stdio::from(writer))
        .spawn()
        .unwrap();
    let mut producer = Producer { root, child };

    // No drain thread and no reads of the pipe: the critical interval runs.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut output = String::new();
    loop {
        let mut chunk = [0u8; 256];
        match progress_reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => output.push_str(std::str::from_utf8(&chunk[..read]).unwrap()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "producer did not finish within the deadline\n{output}"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => panic!("producer progress channel: {error}"),
        }
    }

    let mut lines = output.lines();
    let ready = lines
        .next()
        .unwrap_or_else(|| panic!("producer produced no ready beat\n{output}"));
    assert_eq!(ready, "ready", "unexpected producer beat: {ready}");
    let done = lines
        .next()
        .unwrap_or_else(|| panic!("producer produced no done beat\n{output}"));
    let mut sent: Option<usize> = None;
    let mut failed: Option<usize> = None;
    for field in done.split_whitespace().skip(1) {
        let (key, value) = field.split_once('=').unwrap();
        match key {
            "sent" => sent = value.parse().ok(),
            "failed" => failed = value.parse().ok(),
            _ => {}
        }
    }
    let sent = sent.expect("done beat carries sent");
    let failed = failed.expect("done beat carries failed");

    // The exit code is part of the progress proof; it must arrive bounded.
    let status = loop {
        match producer.child.try_wait().unwrap() {
            Some(status) => break status,
            None => {
                assert!(
                    Instant::now() < deadline,
                    "producer did not exit within the deadline\n{output}"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    };
    assert!(status.success(), "producer exited with {status}\n{output}");

    // Pressure was reached: the pipe holds exactly what the producer
    // accepted, and the producer counted dropped writes.
    let mut queued: libc::c_int = 0;
    // SAFETY: FIONREAD writes a single c_int to the supplied pointer.
    checked(unsafe { libc::ioctl(reader.as_raw_fd(), libc::FIONREAD, &mut queued) }).unwrap();
    assert_eq!(
        queued as usize, sent,
        "the pipe holds a different count than the producer reported ({queued} vs {sent})"
    );
    assert_eq!(
        queued as usize, capacity,
        "the pipe was not full under pressure (queued {queued}, capacity {capacity})"
    );
    assert!(
        failed > 0,
        "the producer never saw EAGAIN (failed={failed})\n{output}"
    );
    assert!(
        sent < capacity * 4,
        "the producer sent more than the bounded pipe (sent={sent}, capacity={capacity})\n{output}"
    );
}
