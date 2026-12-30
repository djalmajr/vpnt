//! Contract tests for the management conversation: the driver talks to a
//! scripted openvpn over a socket pair, with a fake token.
use super::*;
use crate::connection::ovpn::signing::Hash;
use crate::test_support::write_script_with_mode;
use base64::{Engine, engine::general_purpose::STANDARD};
#[cfg(not(target_os = "linux"))]
use std::os::unix::fs::MetadataExt;
use std::{io::BufRead, os::unix::fs::PermissionsExt};
#[cfg(not(target_os = "linux"))]
use std::{os::unix::ffi::OsStrExt, os::unix::fs::DirBuilderExt};

#[derive(Clone, Default)]
struct FakeToken {
    refusal: Option<SignError>,
    no_certificate: bool,
    /// How long `sign` takes, like a user approving on a phone.
    delay: Duration,
    /// The stall clock of the test and how far it moves in each answer.
    moves: Option<(TestClock, Duration)>,
    /// When set, `sign` waits for the test to open the gate.
    gate: Option<Arc<Mutex<mpsc::Receiver<()>>>>,
    signing: Option<mpsc::Sender<()>>,
    requests: Arc<Mutex<Vec<(Padding, usize)>>>,
}

impl FakeToken {
    fn move_clock(&self) {
        if let Some((clock, by)) = &self.moves {
            clock.advance(*by);
        }
    }
}

/// A clock that stands still until the test moves it.
#[derive(Clone)]
struct TestClock(Arc<Mutex<Instant>>);

impl TestClock {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Instant::now())))
    }

    fn advance(&self, by: Duration) {
        *self.0.lock().unwrap() += by;
    }
}

impl Signer for FakeToken {
    fn certificate(&mut self) -> Result<Vec<u8>, SignError> {
        self.move_clock();
        if self.no_certificate {
            return Err(SignError::Unavailable);
        }
        Ok(vec![1, 2, 3])
    }

    fn sign(&mut self, padding: Padding, data: &[u8]) -> Result<Vec<u8>, SignError> {
        if let Some(signing) = &self.signing {
            let _ = signing.send(());
        }
        if let Some(gate) = &self.gate {
            let _ = gate.lock().unwrap().recv_timeout(Duration::from_secs(5));
        }
        thread::sleep(self.delay);
        self.move_clock();
        self.requests.lock().unwrap().push((padding, data.len()));
        self.refusal.map_or(Ok(vec![9; 4]), Err)
    }
}

struct Openvpn {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
    worker: JoinHandle<()>,
    reason: Arc<Mutex<Option<Reason>>>,
    progress: mpsc::Receiver<Progress>,
    control: Arc<Mutex<UnixStream>>,
    done: mpsc::Receiver<()>,
}

impl Openvpn {
    fn connect(token: FakeToken) -> Self {
        Self::connect_with(token, Diagnostics::Engine)
    }

    /// The same harness with an injected diagnostics sink: the driver
    /// records its UP lines there instead of the engine's `ENGINE`, so a
    /// test can observe them (the seam the Linux controller's `Diagnostics`
    /// uses).
    fn connect_with(token: FakeToken, diagnostics: Diagnostics) -> Self {
        Self::connect_with_stall(token, diagnostics, StallRestart::disabled())
    }

    fn connect_with_stall(token: FakeToken, diagnostics: Diagnostics, stall: StallRestart) -> Self {
        let (driver, openvpn) = UnixStream::pair().unwrap();
        openvpn
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        openvpn
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        driver
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let control = Arc::new(Mutex::new(driver.try_clone().unwrap()));
        let session_control = Arc::clone(&control);
        let reason = Arc::new(Mutex::new(None));
        let (sender, progress) = mpsc::channel();
        let (done_tx, done) = mpsc::channel();
        let last_reason = Arc::clone(&reason);
        let worker = thread::spawn(move || {
            drive_with_stall(
                driver,
                &control,
                token,
                &sender,
                &last_reason,
                &diagnostics,
                stall,
            );
            let _ = done_tx.send(());
        });
        let mut session = Self {
            writer: openvpn.try_clone().unwrap(),
            reader: BufReader::new(openvpn),
            worker,
            reason,
            progress,
            control: session_control,
            done,
        };
        assert_eq!(session.hear(), "version 3\n");
        assert_eq!(session.hear(), "state on\n");
        session
    }

    fn say(&mut self, line: &str) {
        self.writer.write_all(line.as_bytes()).unwrap();
    }

    fn hear(&mut self) -> String {
        let mut line = String::new();
        self.reader
            .read_line(&mut line)
            .expect("timed out waiting for a line from drive");
        line
    }

    /// Asserts the driver sends nothing within `timeout`, then restores
    /// the 5 s read timeout `hear` relies on.
    fn expect_nothing(&mut self, timeout: Duration) {
        self.reader
            .get_ref()
            .set_read_timeout(Some(timeout))
            .unwrap();
        let mut line = String::new();
        let result = self.reader.read_line(&mut line);
        self.reader
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        assert!(
            matches!(&result, Err(error) if error.kind() == io::ErrorKind::WouldBlock),
            "unexpected reply within {timeout:?}: {result:?} {line:?}"
        );
    }

    fn hear_block(&mut self) -> String {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut lines = Vec::new();
        while lines.last().is_none_or(|line| line != "END\n") {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for END from drive"
            );
            lines.push(self.hear());
        }
        lines.concat()
    }

    fn hang_up(self) -> (Option<Reason>, Vec<Progress>) {
        let Openvpn {
            reader,
            writer,
            worker,
            reason,
            progress,
            control,
            done,
        } = self;
        writer.shutdown(Shutdown::Both).unwrap();
        // A peer shutdown alone did not reliably wake a drive blocked in
        // its read (the CI hang: join here, recvfrom in drive, forever).
        // Shut the drive end itself down and close this end fully, so the
        // read sees a persistent EOF, then wait with a deadline: on
        // timeout this fails fast (the JoinHandle drops detached) instead
        // of parking the whole job, mirroring `Session::wait`.
        let _ = control
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .shutdown(Shutdown::Both);
        drop(writer);
        drop(reader);
        match done.recv_timeout(Duration::from_secs(5)) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => {}
            Err(mpsc::RecvTimeoutError::Timeout) => {
                panic!("drive thread did not exit within 5s of hang-up")
            }
        }
        worker.join().unwrap();
        let reason = *reason.lock().unwrap_or_else(|error| error.into_inner());
        (reason, progress.try_iter().collect())
    }
}

fn pss_request(digest_len: usize) -> String {
    format!(
        ">PK_SIGN:{},RSA_PKCS1_PSS_PADDING,hashalg=SHA256,saltlen=digest\n",
        STANDARD.encode(vec![5; digest_len])
    )
}

/// A writer that appends to a buffer shared with the test: the sink drain
/// thread writes each recorded line here, and the test polls it.
#[derive(Clone)]
struct SharedLog(Arc<Mutex<String>>);

impl Write for SharedLog {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push_str(&String::from_utf8_lossy(buf));
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A prepared `StderrSink` the test observes, injected into the driver the
/// way the Linux controller injects its `Diagnostics::Injected`. Returns the
/// log buffer and the diagnostics to hand to `Openvpn::connect_with`. The
/// sink must be prepared before the driver starts: a line recorded before
/// `prepare` is dropped.
fn observed_sink() -> (Arc<Mutex<String>>, Diagnostics) {
    let log = Arc::new(Mutex::new(String::new()));
    let sink = crate::diagnostic_sink::StderrSink::new("vpnt-ovpn-test");
    let buffer = Arc::clone(&log);
    sink.prepare(move || SharedLog(buffer));
    (log, Diagnostics::Injected(Mutex::new(sink)))
}

/// The drain is asynchronous: poll the buffer with a short deadline instead
/// of a fixed long sleep. The whole line must match, so a value appended to
/// it (raw UP pairs, for instance) fails the test.
fn wait_for_sink_line(log: &Arc<Mutex<String>>, needle: &str) {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let text = log.lock().unwrap().clone();
        if text.lines().any(|line| line == needle) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the sink never recorded {needle:?}; got: {text:?}"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn hold_is_released_after_the_greeting() {
    // Mutation captured: never answering HOLD leaves openvpn parked forever.
    let mut openvpn = Openvpn::connect(FakeToken::default());
    openvpn.say(">HOLD:Waiting for hold release:0\n");
    assert_eq!(openvpn.hear(), "hold release\n");
}

#[test]
fn certificate_request_is_answered_with_the_token_certificate() {
    let mut openvpn = Openvpn::connect(FakeToken::default());
    openvpn.say(">NEED-CERTIFICATE:vpnt\n");
    assert_eq!(
        openvpn.hear_block(),
        "certificate\n-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\nEND\n"
    );
}

#[test]
fn hold_is_released_after_down() {
    let mut vpn = Openvpn::connect(FakeToken::default());
    vpn.say(">UPDOWN:DOWN\n>UPDOWN:ENV,END\n>HOLD:Waiting for hold release:0\n");
    assert_eq!(vpn.hear(), management::HOLD_RELEASE);
    let (_, progress) = vpn.hang_up();
    assert_eq!(progress, [Progress::Down]);
}

#[test]
fn a_missing_certificate_stops_openvpn_and_says_why() {
    let token = FakeToken {
        no_certificate: true,
        ..FakeToken::default()
    };
    let mut openvpn = Openvpn::connect(token);
    openvpn.say(">NEED-CERTIFICATE:vpnt\n");
    assert_eq!(openvpn.hear(), "signal SIGTERM\n");
    let (_, progress) = openvpn.hang_up();
    assert_eq!(progress, [Progress::Refused(SignError::Unavailable)]);
}

#[test]
fn pss_request_reaches_the_token_with_its_hash() {
    let token = FakeToken::default();
    let mut openvpn = Openvpn::connect(token.clone());
    openvpn.say(&pss_request(32));
    assert_eq!(openvpn.hear_block(), "pk-sig\nCQkJCQ==\nEND\n");
    assert_eq!(
        *token.requests.lock().unwrap(),
        [(Padding::Pss(Hash::Sha256), 32)]
    );
}

#[test]
fn the_wait_for_approval_is_announced_before_the_token_is_asked() {
    // Mutation captured: announcing after `sign` leaves the user staring at
    // "connecting" while the phone waits for an approval.
    let (open, gate) = mpsc::channel();
    let token = FakeToken {
        gate: Some(Arc::new(Mutex::new(gate))),
        ..FakeToken::default()
    };
    let mut openvpn = Openvpn::connect(token);
    openvpn.say(&pss_request(32));
    let announced = openvpn.progress.recv_timeout(Duration::from_secs(2));
    open.send(()).unwrap();
    assert_eq!(announced, Ok(Progress::AwaitingApproval));
    assert_eq!(openvpn.hear_block(), "pk-sig\nCQkJCQ==\nEND\n");
}

#[test]
fn unsupported_unreadable_or_oversized_requests_leave_without_asking_the_user() {
    // Mutation captured: skipping validation would prompt the user and sign
    // data openvpn cannot have produced; ignoring an unreadable request would
    // leave openvpn waiting for an answer.
    for request in [
        ">PK_SIGN:AAEC,RSA_NO_PADDING\n".to_owned(),
        ">PK_SIGN:%%%,RSA_PKCS1_PADDING\n".to_owned(),
        pss_request(48),
    ] {
        let token = FakeToken::default();
        let mut openvpn = Openvpn::connect(token.clone());
        openvpn.say(&request);
        assert_eq!(openvpn.hear(), "signal SIGTERM\n", "{request}");
        assert!(token.requests.lock().unwrap().is_empty());
        // After the first refusal the session stays closed to the signer: a
        // valid request and an unreadable one must neither reach the token,
        // announce an approval nor publish another refusal.
        openvpn.say(&pss_request(32));
        assert_eq!(openvpn.hear(), "signal SIGTERM\n", "{request}");
        openvpn.say(">PK_SIGN:%%%,RSA_PKCS1_PADDING\n");
        assert_eq!(openvpn.hear(), "signal SIGTERM\n", "{request}");
        assert!(token.requests.lock().unwrap().is_empty(), "{request}");
        let (_, progress) = openvpn.hang_up();
        assert_eq!(
            progress,
            [Progress::Refused(SignError::Unsupported)],
            "{request}"
        );
    }
}

#[test]
fn a_declined_approval_stops_openvpn_and_says_why() {
    let token = FakeToken {
        refusal: Some(SignError::Canceled),
        ..FakeToken::default()
    };
    let mut openvpn = Openvpn::connect(token);
    openvpn.say(&pss_request(32));
    assert_eq!(openvpn.hear(), "signal SIGTERM\n");
    let (_, progress) = openvpn.hang_up();
    assert_eq!(
        progress,
        [
            Progress::AwaitingApproval,
            Progress::Refused(SignError::Canceled)
        ]
    );
}

#[test]
fn a_second_signature_request_after_a_refusal_is_not_signed_again() {
    // The peer delivers a second request after the refusal, before the
    // stream closes, and proves the signer is called exactly once. The same
    // arm is reached by a cancelled approval and by a generic terminal
    // refusal, so both are covered.
    for refusal in [SignError::Canceled, SignError::Unavailable] {
        let token = FakeToken {
            refusal: Some(refusal),
            ..FakeToken::default()
        };
        let mut openvpn = Openvpn::connect(token.clone());
        openvpn.say(&pss_request(32));
        assert_eq!(openvpn.hear(), "signal SIGTERM\n", "{refusal:?}");
        assert_eq!(
            token.requests.lock().unwrap().len(),
            1,
            "{refusal:?}: the first request already reached the token"
        );
        // A second valid request and an unreadable message after the refusal:
        // neither the signer nor the approval may be asked again, and the
        // reply keeps the same idempotent refusal so openvpn closes the
        // connection. The peer waits for each reply it gets, so nothing is
        // left to pass by timing out.
        openvpn.say(&pss_request(32));
        assert_eq!(openvpn.hear(), "signal SIGTERM\n", "{refusal:?}");
        openvpn.say(">PK_SIGN:%%%,RSA_PKCS1_PADDING\n");
        assert_eq!(openvpn.hear(), "signal SIGTERM\n", "{refusal:?}");
        // Events after the refusal are still read: the connection closes and
        // the exit cause is kept.
        openvpn.say(">UPDOWN:DOWN\n");
        openvpn.say(">STATE:5,EXITING,auth-failure,,,,,\n");
        let (reason, progress) = openvpn.hang_up();
        assert_eq!(
            token.requests.lock().unwrap().len(),
            1,
            "{refusal:?}: the signer was called again for the second request"
        );
        assert_eq!(
            reason,
            Some(Reason::AuthFailure),
            "{refusal:?}: the exit cause was not kept"
        );
        assert_eq!(
            progress,
            [
                Progress::AwaitingApproval,
                Progress::Refused(refusal),
                Progress::Down,
                Progress::State(State {
                    phase: management::Phase::Exiting,
                    reason: Some(Reason::AuthFailure),
                    tunnel_ipv4: None,
                    remote_ipv4: None,
                }),
            ],
            "{refusal:?}: cleanup events were not read after the refusal"
        );
    }
}

#[test]
fn a_new_connection_starts_with_no_refusal_of_the_previous_session() {
    // The refused flag is local to the one driver loop of a session: a
    // refusal in the first connection never reaches a fresh connection,
    // whose requests are answered normally.
    let refusing = FakeToken {
        refusal: Some(SignError::Canceled),
        ..FakeToken::default()
    };
    let mut first = Openvpn::connect(refusing);
    first.say(&pss_request(32));
    assert_eq!(first.hear(), "signal SIGTERM\n");
    let (_, _) = first.hang_up();

    let accepting = FakeToken::default();
    let mut second = Openvpn::connect(accepting.clone());
    second.say(&pss_request(32));
    assert_eq!(second.hear_block(), "pk-sig\nCQkJCQ==\nEND\n");
    assert_eq!(
        *accepting.requests.lock().unwrap(),
        [(Padding::Pss(Hash::Sha256), 32)]
    );
    let (_, progress) = second.hang_up();
    assert_eq!(progress, [Progress::AwaitingApproval]);
}

#[test]
fn the_exit_reason_survives_until_openvpn_hangs_up() {
    // Mutation captured: not keeping the reason reports a refused profile as
    // an ordinary disconnect.
    let mut openvpn = Openvpn::connect(FakeToken::default());
    openvpn.say(">STATE:1,GET_CONFIG,,,,,,\n");
    openvpn.say(">STATE:2,EXITING,auth-failure,,,,,\n");
    let (reason, progress) = openvpn.hang_up();
    assert_eq!(reason, Some(Reason::AuthFailure));
    assert_eq!(progress.len(), 2);
}

#[test]
fn a_fatal_error_is_the_exit_reason() {
    let mut openvpn = Openvpn::connect(FakeToken::default());
    openvpn.say(">FATAL:cannot allocate TUN/TAP dev dynamically\n");
    let (reason, _) = openvpn.hang_up();
    assert_eq!(reason, Some(Reason::Fatal));
}

#[test]
fn an_overlong_line_ends_the_conversation() {
    // Mutation captured: an unbounded read would wait for a newline forever.
    let mut openvpn = Openvpn::connect(FakeToken::default());
    openvpn.say(&"x".repeat(management::MAX_LINE + 1));
    let deadline = Instant::now() + Duration::from_secs(5);
    while !openvpn.worker.is_finished() {
        assert!(Instant::now() < deadline, "driver kept reading");
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn the_socket_directory_is_private_and_removed() {
    // Mutation captured: a group- or world-readable directory lets another
    // local user reach the socket and request signatures.
    let directory = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let mode = fs::metadata(&directory.path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
    let path = directory.path.clone();
    drop(directory);
    assert!(!path.exists());
}

fn session_base() -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        PathBuf::from("/tmp")
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::env::temp_dir()
    }
}

fn test_policy() -> RestartPolicy {
    #[cfg(target_os = "linux")]
    {
        RestartPolicy::Caller
    }
    #[cfg(not(target_os = "linux"))]
    {
        RestartPolicy::Immediate
    }
}

fn launch(openvpn: &Path) -> Launch<ConfigSource> {
    #[cfg(target_os = "linux")]
    let config = ConfigSource::Path(PathBuf::from("/dev/null"));
    #[cfg(not(target_os = "linux"))]
    let config = ConfigSource::private(b"");
    Launch {
        openvpn: openvpn.to_path_buf(),
        config,
        dev: None,
        signatures: Signatures::Any,
        extra: Vec::new(),
        env: Vec::new(),
        log: None,
    }
}

/// A stand-in openvpn: connects to the management socket it is given, sends
/// `lines`, lingers `linger` seconds and exits. python3 is on both CI runners
/// and required here: a missing interpreter fails these tests, not skips them.
fn scripted_openvpn(directory: &Path, lines: &str, linger: f32) -> PathBuf {
    let python = std::process::Command::new("python3").arg("-V").output();
    assert!(
        python.is_ok_and(|output| output.status.success()),
        "python3 is required for the scripted openvpn tests"
    );
    let path = directory.join("openvpn");
    let script = format!(
        "#!/usr/bin/env python3\nimport socket, sys, time\n\
         if '--version' in sys.argv: print('OpenVPN 2.6.19'); sys.exit(0)\n\
         path = sys.argv[sys.argv.index('--management') + 1]\n\
         s = socket.socket(socket.AF_UNIX)\ns.connect(path)\n\
         s.sendall({lines:?}.encode())\ntime.sleep({linger})\n"
    );
    write_script_with_mode(&path, &script, 0o755);
    path
}

/// Starts a session on a script written by a child process
/// (`write_script_with_mode`): no test thread can hold a write descriptor
/// into it, so the exec cannot fail with "Text file busy" and there is
/// nothing to retry.
fn start_scripted(openvpn: &Path, token: FakeToken) -> Session {
    start_scripted_with_policy(openvpn, token, test_policy())
}

fn start_scripted_with_policy(openvpn: &Path, token: FakeToken, policy: RestartPolicy) -> Session {
    Session::start_with(launch(openvpn), token.clone(), &session_base(), policy).unwrap()
}

/// Scripted openvpn that also prints on stdout/stderr and records in
/// `marker` whether fds 1 and 2 are FIFOs (piped) or character devices
/// (`/dev/null`), which is how a test tells `Stdio::piped()` from `null()`.
fn scripted_openvpn_with_output(
    directory: &Path,
    stdout_lines: &str,
    stderr_lines: &str,
    marker: &Path,
) -> PathBuf {
    let python = std::process::Command::new("python3").arg("-V").output();
    assert!(
        python.is_ok_and(|output| output.status.success()),
        "python3 is required for the scripted openvpn tests"
    );
    let path = directory.join("openvpn");
    let script = format!(
        "#!/usr/bin/env python3\nimport os, socket, stat, sys, time\n\
         if '--version' in sys.argv: print('OpenVPN 2.6.19'); sys.exit(0)\n\
         path = sys.argv[sys.argv.index('--management') + 1]\n\
         s = socket.socket(socket.AF_UNIX)\ns.connect(path)\n\
         sys.stdout.write({stdout_lines:?}); sys.stdout.flush()\n\
         sys.stderr.write({stderr_lines:?}); sys.stderr.flush()\n\
         with open({marker:?}, 'w') as marker_file:\n\
         \tmarker_file.write(str(stat.S_ISFIFO(os.fstat(1).st_mode)) + ' ' + str(stat.S_ISFIFO(os.fstat(2).st_mode)))\n\
         time.sleep(0.2)\n"
    );
    write_script_with_mode(&path, &script, 0o755);
    path
}

/// Like `scripted_openvpn_with_output` but exits as soon as it has written:
/// no sleep leaves the log writer no idle time to catch up, so a
/// `Session::wait` that does not flush the diagnostic pipe can return
/// before the last lines reach the file.
fn scripted_openvpn_exiting_immediately(
    directory: &Path,
    stdout_lines: &str,
    marker: &Path,
) -> PathBuf {
    let path = directory.join("openvpn");
    let script = format!(
        "#!/usr/bin/env python3\nimport os, socket, stat, sys\n\
         if '--version' in sys.argv: print('OpenVPN 2.6.19'); sys.exit(0)\n\
         path = sys.argv[sys.argv.index('--management') + 1]\n\
         s = socket.socket(socket.AF_UNIX)\ns.connect(path)\n\
         sys.stdout.write({stdout_lines:?}); sys.stdout.flush()\n\
         with open({marker:?}, 'w') as marker_file:\n\
         \tmarker_file.write(str(stat.S_ISFIFO(os.fstat(1).st_mode)) + ' ' + str(stat.S_ISFIFO(os.fstat(2).st_mode)))\n"
    );
    write_script_with_mode(&path, &script, 0o755);
    path
}

fn start_scripted_with_log(openvpn: &Path, token: FakeToken, log: Option<LogTarget>) -> Session {
    let mut settings = launch(openvpn);
    settings.log = log.clone();
    Session::start_with(settings, token.clone(), &session_base(), test_policy()).unwrap()
}

#[test]
fn an_openvpn_that_exits_early_fails_the_start_promptly() {
    let started = Instant::now();
    let error = Session::start(launch(Path::new("/usr/bin/false")), FakeToken::default())
        .err()
        .expect("start must fail");
    assert!(
        error.to_string().contains("version check failed"),
        "{error}"
    );
    assert!(started.elapsed() < CONNECT_TIMEOUT);
}

#[test]
fn an_unreadable_version_never_opens_openvpn_and_is_not_cached() {
    // The stand-in answers `--version` with garbage until a control file
    // appears, then with a real version. Every invocation is counted, and a
    // connect invocation leaves a marker the refused attempts must not make.
    let scratch = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let count = scratch.path.join("calls");
    let marker = scratch.path.join("connected");
    let control = scratch.path.join("good");
    let executable = scratch.path.join("openvpn");
    write_script_with_mode(
        &executable,
        &format!(
            "#!/usr/bin/env python3\nimport os, socket, sys, time\n\
             open({count:?}, 'a').write('x')\n\
             if '--version' in sys.argv:\n\
             \tprint('OpenVPN 2.7.8' if os.path.exists({control:?}) else 'garbage')\n\
             \tsys.exit(0)\n\
             open({marker:?}, 'w').write('connect')\n\
             s = socket.socket(socket.AF_UNIX)\n\
             s.connect(sys.argv[sys.argv.index('--management') + 1])\n\
             time.sleep(.2)\n",
            count = count.display().to_string(),
            control = control.display().to_string(),
            marker = marker.display().to_string(),
        ),
        0o755,
    );
    assert!(
        Session::start(launch(&executable), FakeToken::default()).is_err(),
        "an unreadable version must refuse the session"
    );
    assert_eq!(
        fs::read(&count).unwrap(),
        b"x",
        "only the version check ran"
    );
    assert!(!marker.exists(), "openvpn was opened for a connection");
    assert!(
        Session::start(launch(&executable), FakeToken::default()).is_err(),
        "the unreadable version must be read again, not cached"
    );
    assert_eq!(fs::read(&count).unwrap(), b"xx");
    assert!(!marker.exists());
    fs::write(&control, b"").unwrap();
    let session = Session::start(launch(&executable), FakeToken::default()).unwrap();
    assert!(marker.exists(), "a readable version must connect");
    session.wait().unwrap();
}

#[test]
fn dns_updown_disable_is_the_last_word_for_2_7() {
    let scratch = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let executable = scratch.path.join("openvpn");
    write_script_with_mode(
        &executable,
        "#!/usr/bin/env python3\nimport socket, sys, time\na = sys.argv\n\
         if '--version' in a: print('OpenVPN 2.7.8'); sys.exit(0)\n\
         at = a.index('--dns-updown')\n\
         assert a[at + 1] == 'disable' and a.index('--remote-cert-tls') > at, a\n\
         s = socket.socket(socket.AF_UNIX)\ns.connect(a[a.index('--management') + 1])\ntime.sleep(.2)\n",
        0o755,
    );
    let session = Session::start(launch(&executable), FakeToken::default()).unwrap();
    session.wait().unwrap();
}

#[test]
fn dns_updown_is_absent_for_2_6() {
    let scratch = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let executable = scratch.path.join("openvpn");
    write_script_with_mode(
        &executable,
        "#!/usr/bin/env python3\nimport socket, sys, time\na = sys.argv\n\
         if '--version' in a: print('OpenVPN 2.6.19'); sys.exit(0)\n\
         assert '--dns-updown' not in a, a\n\
         s = socket.socket(socket.AF_UNIX)\ns.connect(a[a.index('--management') + 1])\ntime.sleep(.2)\n",
        0o755,
    );
    let session = Session::start(launch(&executable), FakeToken::default()).unwrap();
    session.wait().unwrap();
}

#[test]
fn a_refusal_reported_just_before_exit_reaches_the_outcome() {
    // Mutation captured: reading the reason as soon as openvpn is reaped,
    // before its last lines are parsed, reports a refused profile as an
    // ordinary disconnect. openvpn here exits while the token is still busy.
    let scratch = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let lines = format!("{}>STATE:2,EXITING,auth-failure,,,,,\n", pss_request(32));
    let openvpn = scripted_openvpn(&scratch.path, &lines, 0.0);
    let token = FakeToken {
        delay: Duration::from_millis(300),
        ..FakeToken::default()
    };
    let session = start_scripted(&openvpn, token);
    assert_eq!(session.wait().unwrap().reason, Some(Reason::AuthFailure));
}

#[test]
fn a_signature_pending_approval_does_not_hold_up_wait() {
    // Mutation captured: joining the management thread unconditionally keeps
    // a disconnect waiting until the token gives up on the approval.
    let scratch = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let openvpn = scripted_openvpn(&scratch.path, &pss_request(32), 0.2);
    let token = FakeToken {
        delay: Duration::from_secs(4),
        ..FakeToken::default()
    };
    let session = start_scripted(&openvpn, token);
    let started = Instant::now();
    session.wait().unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn session_approval_pending_tracks_a_blocked_signature_until_success_or_refusal() {
    for refusal in [None, Some(SignError::Canceled)] {
        let scratch = PrivateDir::create(&std::env::temp_dir()).unwrap();
        let lines = format!("{}>UPDOWN:DOWN\n>UPDOWN:ENV,END\n", pss_request(32));
        let openvpn = scripted_openvpn(&scratch.path, &lines, 1.0);
        let (entered, signing) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        let token = FakeToken {
            refusal,
            signing: Some(entered),
            gate: Some(Arc::new(Mutex::new(gate))),
            ..FakeToken::default()
        };
        let session = start_scripted(&openvpn, token);
        let timeout = Duration::from_secs(3);
        let started = signing.recv_timeout(timeout);
        let pending_during = session.approval_pending();
        drop(release);
        let mut expected = vec![Progress::AwaitingApproval];
        if let Some(refusal) = refusal {
            expected.push(Progress::Refused(refusal));
        }
        expected.push(Progress::Down);
        let progress: Vec<_> = expected
            .iter()
            .map(|_| session.progress().recv_timeout(timeout))
            .collect();
        let pending_after = session.approval_pending();
        let outcome = session.wait().unwrap();

        assert_eq!(started, Ok(()), "{refusal:?}");
        assert!(pending_during, "approval missing during sign: {refusal:?}");
        assert_eq!(progress, expected.into_iter().map(Ok).collect::<Vec<_>>());
        assert!(!pending_after, "approval remained after sign: {refusal:?}");
        assert!(outcome.status.success());
    }
}

#[test]
fn up_down_and_block_boundaries() {
    let mut vpn = Openvpn::connect(FakeToken::default());
    vpn.say(">UPDOWN:UP\n>UPDOWN:ENV,ifconfig_local=10.81.0.2\n>UPDOWN:ENV,ifconfig_netmask=255.255.255.0\n>UPDOWN:ENV,END\n>UPDOWN:DOWN\n>UPDOWN:ENV,ignored=value\n>UPDOWN:ENV,END\n");
    let (_, progress) = vpn.hang_up();
    assert!(
        matches!(&progress[..], [Progress::Up(c), Progress::Down] if c.prefix == 24 && c.address == std::net::Ipv4Addr::new(10,81,0,2))
    );
}

#[test]
fn invalid_network_stops_and_reports() {
    let mut vpn = Openvpn::connect(FakeToken::default());
    vpn.say(">UPDOWN:UP\n>UPDOWN:ENV,ifconfig_netmask=255.255.255.0\n>UPDOWN:ENV,END\n");
    assert_eq!(vpn.hear(), management::TERMINATE);
    let (_, progress) = vpn.hang_up();
    assert_eq!(
        progress,
        [Progress::BadNetwork(NetworkError::MissingAddress)]
    );
}

#[test]
fn oversized_network_stops_and_reports() {
    let mut vpn = Openvpn::connect(FakeToken::default());
    vpn.say(">UPDOWN:UP\n");
    for _ in 0..1025 {
        vpn.say(">UPDOWN:ENV,k=v\n");
    }
    assert_eq!(vpn.hear(), management::TERMINATE);
    let (_, progress) = vpn.hang_up();
    assert_eq!(progress, [Progress::BadNetwork(NetworkError::TooLarge)]);
}

#[test]
fn refused_up_block_records_the_refusal_line_in_the_sink() {
    // A pushed route covering `trusted_ip` refuses the block with
    // RouteCoversServer; the exact refusal line — error plus the bounded UP
    // summary — must reach the sink, not only stderr.
    let (log, diagnostics) = observed_sink();
    let mut vpn = Openvpn::connect_with(FakeToken::default(), diagnostics);
    vpn.say(">UPDOWN:UP\n>UPDOWN:ENV,trusted_ip=10.8.0.1\n>UPDOWN:ENV,ifconfig_local=10.81.0.2\n>UPDOWN:ENV,ifconfig_netmask=255.255.255.0\n>UPDOWN:ENV,route_network_1=10.0.0.0\n>UPDOWN:ENV,route_netmask_1=255.0.0.0\n>UPDOWN:ENV,END\n");
    assert_eq!(vpn.hear(), management::TERMINATE);
    let (_, progress) = vpn.hang_up();
    assert_eq!(
        progress,
        [Progress::BadNetwork(NetworkError::RouteCoversServer)]
    );
    wait_for_sink_line(
        &log,
        "vpnt: ovpn up refused: RouteCoversServer trusted_ip=10.8.0.1 \
         ifconfig_local=10.81.0.2 ifconfig_netmask=255.255.255.0 \
         route_1=10.0.0.0/255.0.0.0",
    );
}

#[test]
fn accepted_up_block_records_the_accepted_line_in_the_sink() {
    // One line per accepted UP block, with the same bounded summary the
    // refused line carries, so the successful attempt's values can be
    // compared against the failed ones.
    let (log, diagnostics) = observed_sink();
    let mut vpn = Openvpn::connect_with(FakeToken::default(), diagnostics);
    vpn.say(">UPDOWN:UP\n>UPDOWN:ENV,trusted_ip=10.8.0.1\n>UPDOWN:ENV,ifconfig_local=10.81.0.2\n>UPDOWN:ENV,ifconfig_netmask=255.255.255.0\n>UPDOWN:ENV,END\n>UPDOWN:DOWN\n");
    let (_, progress) = vpn.hang_up();
    assert!(
        matches!(&progress[..], [Progress::Up(c), Progress::Down] if c.prefix == 24),
        "{progress:?}"
    );
    wait_for_sink_line(
        &log,
        "vpnt: ovpn up accepted trusted_ip=10.8.0.1 \
         ifconfig_local=10.81.0.2 ifconfig_netmask=255.255.255.0",
    );
}

#[test]
fn oversized_up_records_the_refusal_line_in_the_sink() {
    let (log, diagnostics) = observed_sink();
    let mut vpn = Openvpn::connect_with(FakeToken::default(), diagnostics);
    vpn.say(">UPDOWN:UP\n");
    for _ in 0..1025 {
        vpn.say(">UPDOWN:ENV,k=v\n");
    }
    assert_eq!(vpn.hear(), management::TERMINATE);
    let (_, progress) = vpn.hang_up();
    assert_eq!(progress, [Progress::BadNetwork(NetworkError::TooLarge)]);
    wait_for_sink_line(&log, "vpnt: ovpn up refused: TooLarge fields=1024");
}

#[test]
fn malformed_up_line_records_the_refusal_line_in_the_sink() {
    let (log, diagnostics) = observed_sink();
    let mut vpn = Openvpn::connect_with(FakeToken::default(), diagnostics);
    vpn.say(">UPDOWN:UP\n>UPDOWN:ENV,ifconfig_local=10.81.0.2\n>UPDOWN:ENV,broken\n");
    assert_eq!(vpn.hear(), management::TERMINATE);
    let (_, progress) = vpn.hang_up();
    assert_eq!(progress, [Progress::BadNetwork(NetworkError::Malformed)]);
    wait_for_sink_line(&log, "vpnt: ovpn up refused: Malformed malformed_line");
}

#[test]
fn incomplete_up_block_records_the_refusal_line_in_the_sink() {
    // Any line other than an ENV record or END inside an open UP block
    // rejects it; the block's pairs are never published.
    let (log, diagnostics) = observed_sink();
    let mut vpn = Openvpn::connect_with(FakeToken::default(), diagnostics);
    vpn.say(">UPDOWN:UP\n>UPDOWN:ENV,ifconfig_local=10.81.0.2\n>UPDOWN:ENV,ifconfig_netmask=255.255.255.0\n>UPDOWN:DOWN\n");
    assert_eq!(vpn.hear(), management::TERMINATE);
    let (_, progress) = vpn.hang_up();
    // The closing line is refused, then handled normally: a Down follows.
    assert_eq!(
        progress,
        [
            Progress::BadNetwork(NetworkError::Malformed),
            Progress::Down
        ]
    );
    wait_for_sink_line(&log, "vpnt: ovpn up refused: Malformed incomplete_block");
}

#[test]
fn launch_passes_device_and_management_up_down() {
    let directory = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let executable = directory.path.join("openvpn");
    write_script_with_mode(
        &executable,
        "#!/usr/bin/env python3\nimport socket,sys,time\na=sys.argv\nif '--version' in a: print('OpenVPN 2.6.19'); sys.exit(0)\ni=a.index('--dev')\nassert a[i:i+5] == ['--dev','vpnt0','--dev-type','tun','--disable-dco']\nassert '--management-up-down' in a\nc=a.index('--config')\nr=a.index('--remote-cert-tls')\nassert r > c+1 and a[r+1] == 'server'\ns=socket.socket(socket.AF_UNIX)\ns.connect(a[a.index('--management')+1])\ntime.sleep(.2)\n",
        0o755,
    );
    let mut settings = launch(&executable);
    settings.dev = Some("vpnt0".into());
    let session = Session::start(settings, FakeToken::default()).unwrap();
    session.wait().unwrap();
}

#[test]
fn up_block_without_end_is_rejected_and_the_line_still_handled() {
    // Every line other than ENV records and END inside an open UP block
    // rejects it, even well-formed ones; the line is then processed as usual.
    for (line, reply) in [
        (">HOLD:waiting\n", Some(management::HOLD_RELEASE)),
        (">STATE:1,CONNECTED,SUCCESS,10.81.0.2,,,,\n", None),
        (
            ">PK_SIGN:%%%,RSA_PKCS1_PADDING\n",
            Some(management::TERMINATE),
        ),
        (">UPDOWN:UP\n", None),
        (">UPDOWN:DOWN\n", None),
    ] {
        let mut vpn = Openvpn::connect(FakeToken::default());
        vpn.say(">UPDOWN:UP\n>UPDOWN:ENV,ifconfig_local=10.81.0.2\n>UPDOWN:ENV,ifconfig_netmask=255.255.255.0\n");
        vpn.say(line);
        assert_eq!(vpn.hear(), management::TERMINATE, "{line}");
        if let Some(reply) = reply {
            assert_eq!(vpn.hear(), reply, "{line}");
        }
        let (_, progress) = vpn.hang_up();
        assert!(
            !progress.iter().any(|p| matches!(p, Progress::Up(_))),
            "{line}: {progress:?}"
        );
        assert!(
            progress.contains(&Progress::BadNetwork(NetworkError::Malformed)),
            "{line}: {progress:?}"
        );
    }
}

#[test]
fn openvpn_version_parsing() {
    assert_eq!(
        parse_version(b"OpenVPN 2.7.8 [git:example]\n"),
        Some((2, 7))
    );
    assert_eq!(parse_version(b"OpenVPN 2.6.19 x86_64\n"), Some((2, 6)));
    assert_eq!(parse_version(b"OpenVPN 3.0.0\n"), Some((3, 0)));
    assert_eq!(parse_version(b"garbage\n"), None);
    assert_eq!(parse_version(b"OpenVPN bad\n"), None);
    assert_eq!(parse_version(b"\xff"), None);
}

#[test]
fn dns_updown_follows_extra_options_only_for_supported_versions() {
    for (version, expected) in [
        (
            (2, 7),
            vec!["--dns-updown", "other", "--dns-updown", "disable"],
        ),
        (
            (3, 0),
            vec!["--dns-updown", "other", "--dns-updown", "disable"],
        ),
        ((2, 6), vec!["--dns-updown", "other"]),
    ] {
        let mut command = Command::new("openvpn");
        add_extra_options(
            &mut command,
            &["--dns-updown".into(), "other".into()],
            version,
        );
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            expected
                .iter()
                .map(std::ffi::OsStr::new)
                .collect::<Vec<_>>()
        );
    }
}

#[test]
fn version_detection_caches_and_times_out() {
    let dir = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let executable = dir.path.join("version");
    let marker = dir.path.join("calls");
    write_script_with_mode(
        &executable,
        &format!(
            "#!/bin/sh\nprintf x >> '{}'\nprintf 'OpenVPN 2.7.8 test\\n'\n",
            marker.display()
        ),
        0o755,
    );
    assert_eq!(
        version_for(&executable, &Diagnostics::Engine).unwrap(),
        (2, 7)
    );
    assert_eq!(
        version_for(&executable, &Diagnostics::Engine).unwrap(),
        (2, 7)
    );
    assert_eq!(fs::read(&marker).unwrap(), b"x");
    let slow = dir.path.join("slow");
    write_script_with_mode(&slow, "#!/bin/sh\nexec /bin/sleep 30\n", 0o755);
    let start = Instant::now();
    assert_eq!(
        version_for(&slow, &Diagnostics::Engine).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert!(start.elapsed() < Duration::from_secs(7));
}

#[test]
fn unreadable_version_is_not_cached_and_is_logged() {
    // First call: garbage on stdout, exit 0. Second call: a real version.
    // The first result must not be cached, and the refusal must reach the
    // diagnostic sink without any path.
    let dir = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let executable = dir.path.join("version");
    let marker = dir.path.join("calls");
    let flag = dir.path.join("seen");
    write_script_with_mode(
        &executable,
        &format!(
            "#!/bin/sh\nprintf x >> '{}'\nif [ ! -f '{}' ]; then touch '{}'; printf 'garbage\\n'; exit 0; fi\nprintf 'OpenVPN 2.7.8 test\\n'\n",
            marker.display(),
            flag.display(),
            flag.display()
        ),
        0o755,
    );
    let (log, diagnostics) = observed_sink();
    assert!(version_for(&executable, &diagnostics).is_err());
    wait_for_sink_line(&log, "vpnt: openvpn version could not be read");
    assert_eq!(version_for(&executable, &diagnostics).unwrap(), (2, 7));
    // The readable version is cached: a third call does not run the script.
    assert_eq!(version_for(&executable, &diagnostics).unwrap(), (2, 7));
    assert_eq!(fs::read(&marker).unwrap(), b"xx");
}

#[test]
fn a_failed_version_check_is_not_cached() {
    // First call: exit 1. Second call: a real version.
    let dir = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let executable = dir.path.join("version");
    let marker = dir.path.join("calls");
    let flag = dir.path.join("seen");
    write_script_with_mode(
        &executable,
        &format!(
            "#!/bin/sh\nprintf x >> '{}'\nif [ ! -f '{}' ]; then touch '{}'; exit 1; fi\nprintf 'OpenVPN 2.6.19 test\\n'\n",
            marker.display(),
            flag.display(),
            flag.display()
        ),
        0o755,
    );
    assert!(version_for(&executable, &Diagnostics::Engine).is_err());
    assert_eq!(
        version_for(&executable, &Diagnostics::Engine).unwrap(),
        (2, 6)
    );
}

#[test]
fn malformed_up_environment_rejects_block_and_terminates() {
    for invalid in [
        ">UPDOWN:ENV,broken\n",
        ">UPDOWN:ENV,=value\n",
        ">UPDOWN:ENV,key=\u{fffd}\n",
        ">UPDOWN:ENV\n",
        ">UPDOWN:UNKNOWN\n",
        ">STATE:not-a-number\n",
    ] {
        let mut vpn = Openvpn::connect(FakeToken::default());
        vpn.say(">UPDOWN:UP\n>UPDOWN:ENV,ifconfig_local=10.81.0.2\n>UPDOWN:ENV,ifconfig_netmask=255.255.255.0\n");
        if invalid.contains('\u{fffd}') {
            vpn.writer.write_all(b">UPDOWN:ENV,key=\xff\n").unwrap();
        } else {
            vpn.say(invalid);
        }
        vpn.say(">UPDOWN:ENV,END\n");
        assert_eq!(vpn.hear(), management::TERMINATE);
        let (_, progress) = vpn.hang_up();
        assert_eq!(progress, [Progress::BadNetwork(NetworkError::Malformed)]);
    }
}

#[test]
fn malformed_environment_outside_up_and_in_down_is_ignored() {
    let mut vpn = Openvpn::connect(FakeToken::default());
    vpn.say(
        ">UPDOWN:ENV,broken\n>UPDOWN:DOWN\n>UPDOWN:ENV,=invalid\n>UPDOWN:ENV,END\n>HOLD:waiting\n",
    );
    assert_eq!(vpn.hear(), management::HOLD_RELEASE);
    let (_, progress) = vpn.hang_up();
    assert_eq!(progress, [Progress::Down]);
}

#[test]
fn stop_times_out_when_management_does_not_read() {
    let scratch = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let executable = scratch.path.join("openvpn");
    write_script_with_mode(
        &executable,
        "#!/usr/bin/python3\nimport socket,sys,time\nif '--version' in sys.argv: print('OpenVPN 2.6.19'); sys.exit(0)\ns=socket.socket(socket.AF_UNIX)\ns.connect(sys.argv[sys.argv.index('--management')+1])\nb=b''\nwhile b.count(b'\\n') < 2: b+=s.recv(1024)\ns.sendall(b'>STATE:1,CONNECTING,,,,,,,\\n')\ntime.sleep(20)\n",
        0o755,
    );
    let session = start_scripted(&executable, FakeToken::default());
    assert!(matches!(
        session
            .progress()
            .recv_timeout(Duration::from_secs(2))
            .unwrap(),
        Progress::State(_)
    ));
    assert_eq!(
        session.control.lock().unwrap().write_timeout().unwrap(),
        Some(Duration::from_secs(2))
    );
    let mut fill = session.control.lock().unwrap().try_clone().unwrap();
    fill.set_nonblocking(true).unwrap();
    loop {
        match fill.write(&[0u8; 8192]) {
            Ok(0) => panic!("management socket closed while filling"),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("filling management socket: {e}"),
        }
    }
    fill.set_nonblocking(false).unwrap();
    let control = Arc::clone(&session.control);
    let held = control.lock().unwrap();
    let (send, recv) = mpsc::channel();
    let worker = thread::spawn(move || {
        let start = Instant::now();
        let result = session.stop();
        let _ = send.send((result, start.elapsed()));
    });
    thread::sleep(Duration::from_millis(1300));
    drop(held);
    let outcome = recv.recv_timeout(Duration::from_millis(1600));
    let _ = fill.shutdown(Shutdown::Both);
    // Expect before joining: on timeout the panic drops the JoinHandle
    // detached and fails fast instead of joining a stuck worker forever.
    let (result, elapsed) = outcome.expect("stop blocked for more than 3 seconds");
    worker.join().unwrap();
    assert!(result.is_err(), "full socket should time out");
    assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
}

#[test]
fn stop_times_out_waiting_for_control_lock() {
    let scratch = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let executable = scripted_openvpn(&scratch.path, "", 20.0);
    let session = start_scripted(&executable, FakeToken::default());
    let control = Arc::clone(&session.control);
    let held = control.lock().unwrap();
    let (send, recv) = mpsc::channel();
    let worker = thread::spawn(move || {
        let started = Instant::now();
        let result = session.stop();
        let _ = send.send((result, started.elapsed()));
    });
    let observed = recv.recv_timeout(Duration::from_secs(3));
    drop(held);
    let (result, elapsed) = observed.expect("stop waited over 3 seconds for control lock");
    worker.join().unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
}

#[cfg(target_os = "linux")]
#[test]
fn observed_exit_has_a_total_management_drain_budget() {
    let scratch = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let executable = scripted_openvpn(&scratch.path, &pss_request(32), 0.0);
    let (release, gate) = mpsc::channel();
    let session = start_scripted(
        &executable,
        FakeToken {
            gate: Some(Arc::new(Mutex::new(gate))),
            ..FakeToken::default()
        },
    );
    assert_eq!(
        session
            .progress()
            .recv_timeout(Duration::from_secs(2))
            .unwrap(),
        Progress::AwaitingApproval
    );
    let records = session.exit_seen_drain_records();
    let start = Instant::now();
    let mut observed = None;
    while start.elapsed() < Duration::from_millis(1500) {
        observed = session.exited();
        if observed.is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    let elapsed = start.elapsed();
    let again = session.exited();
    let _ = release.send(());
    session.wait().unwrap();
    assert!(
        observed.is_some(),
        "dead child remained running after {elapsed:?}"
    );
    assert!(elapsed < Duration::from_millis(1500), "{elapsed:?}");
    assert!(again.is_some());
    // Clock-free proof of the total budget: every `exited` records the
    // decision it made, so the second call must reuse the first call's
    // `first` and end its wait within that one budget — no wall-clock
    // threshold between the calls.
    let recorded = lock(&records).clone();
    assert!(
        recorded.len() >= 2,
        "each exited() must record its drain decision: {recorded:?}"
    );
    let (first_decision, again_decision) = (recorded[0], *recorded.last().unwrap());
    assert_eq!(
        again_decision.first, first_decision.first,
        "second exited() restarted the drain clock: {recorded:?}"
    );
    // Every call, not only the second, ends its wait within the one budget
    // that starts at the first observation.
    for (index, decision) in recorded.iter().enumerate() {
        assert_eq!(
            decision.first, first_decision.first,
            "exited() call {index} restarted the drain clock: {recorded:?}"
        );
        assert!(
            decision.drain_end <= decision.first + DRAIN_TIMEOUT
                || decision.drain_end <= decision.decided_at,
            "exited() call {index} spent a drain beyond the budget: {recorded:?}"
        );
    }
}

struct RestartPeer {
    session: Session,
    wire: BufReader<UnixStream>,
    _scratch: PrivateDir,
    signing: mpsc::Receiver<()>,
}

impl RestartPeer {
    const RECONNECTING: &'static str = ">STATE:2,RECONNECTING,ping-restart,,,,,\n";
    const HOLD: &'static str = ">HOLD:Waiting for hold release:0\n";
    #[cfg(target_os = "linux")]
    const CONNECTED: &'static str = ">STATE:3,CONNECTED,SUCCESS,192.0.2.2\n";

    #[cfg(target_os = "linux")]
    fn start() -> Self {
        Self::start_with(FakeToken::default(), test_policy())
    }

    fn start_with(token: FakeToken, policy: RestartPolicy) -> Self {
        Self::start_with_stall(token, policy, StallRestart::disabled())
    }

    fn start_with_stall(mut token: FakeToken, policy: RestartPolicy, stall: StallRestart) -> Self {
        let (entered, signing) = mpsc::channel();
        token.signing = Some(entered);
        let scratch = PrivateDir::create(&std::env::temp_dir()).unwrap();
        let relay = scratch.path.join("relay");
        let listener = UnixListener::bind(&relay).unwrap();
        listener.set_nonblocking(true).unwrap();
        let executable = scratch.path.join("openvpn");
        write_script_with_mode(
            &executable,
            r#"#!/usr/bin/env python3
import select, socket, sys
if "--version" in sys.argv:
    print("OpenVPN 2.6.19")
    sys.exit(0)
with socket.socket(socket.AF_UNIX) as management, socket.socket(socket.AF_UNIX) as test:
    management.connect(sys.argv[sys.argv.index("--management") + 1])
    test.connect(sys.argv[0].rsplit("/", 1)[0] + "/relay")
    peers = {management: test, test: management}
    while True:
        ready, _, _ = select.select(list(peers), [], [], 15)
        assert ready, "relay idle"
        for source in ready:
            data = source.recv(4096)
            if not data:
                sys.exit(0)
            peers[source].sendall(data)
"#,
            0o700,
        );
        let session =
            Session::start_with_stall(launch(&executable), token, &session_base(), policy, stall)
                .unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        let wire = loop {
            match listener.accept() {
                // BSD accept inherits O_NONBLOCK from the listener; Linux does not.
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    break BufReader::new(stream);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < until, "relay did not connect");
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("{error}"),
            }
        };
        let mut peer = Self {
            session,
            wire,
            _scratch: scratch,
            signing,
        };
        let timeout = Duration::from_secs(2);
        assert_eq!(peer.reply(timeout).unwrap(), management::VERSION);
        assert_eq!(peer.reply(timeout).unwrap(), management::STATE_ON);
        peer.say(Self::HOLD);
        assert_eq!(peer.reply(timeout).unwrap(), management::HOLD_RELEASE);
        peer
    }

    fn say(&mut self, lines: &str) {
        self.wire.get_mut().write_all(lines.as_bytes()).unwrap();
    }

    fn reply(&mut self, timeout: Duration) -> io::Result<String> {
        self.wire.get_ref().set_read_timeout(Some(timeout))?;
        let mut line = String::new();
        self.wire.read_line(&mut line)?;
        Ok(line)
    }

    fn reconnect(&mut self) -> u64 {
        self.say(Self::RECONNECTING);
        let event = self
            .session
            .progress()
            .recv_timeout(Duration::from_secs(2))
            .unwrap();
        let Progress::Restarting { state, epoch } = event else {
            panic!("expected restarting, got {event:?}");
        };
        assert_eq!(state.phase, management::Phase::Reconnecting);
        epoch
    }

    fn expect_held(&mut self) {
        let reply = self.reply(Duration::from_millis(150));
        assert!(
            matches!(&reply, Err(error) if error.kind() == io::ErrorKind::WouldBlock),
            "restart hold released before acknowledgement: {reply:?}"
        );
    }

    /// Waits until the session itself says it is parked before the
    /// withdrawal. The limit only keeps a session that never parks from
    /// hanging the test; it proves nothing.
    fn await_parked(&self) {
        let limit = Instant::now() + Duration::from_secs(30);
        while !lock(&self.session.restart_hold.0.state).parked {
            assert!(
                Instant::now() < limit,
                "the session never said it was waiting for the withdrawal"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Proves the session sent nothing that is still unread: a marker written
    /// to the session's own socket must be the next line to arrive, because
    /// anything sent before it would come first through the relay.
    fn expect_nothing_sent(&mut self, message: &str) {
        const MARKER: &str = "test-marker\n";
        lock(&self.session.control)
            .write_all(MARKER.as_bytes())
            .unwrap();
        let line = self.reply(Duration::from_secs(30)).unwrap();
        assert_eq!(line, MARKER, "{message}");
    }

    fn reply_block(&mut self, timeout: Duration) -> io::Result<String> {
        // macOS refuses SO_RCVTIMEO on an already-shutdown peer; the read
        // below still reports EOF.
        if let Err(error) = self.wire.get_ref().set_read_timeout(Some(timeout))
            && error.raw_os_error() != Some(libc::EINVAL)
        {
            return Err(error);
        }
        let mut text = String::new();
        loop {
            let mut line = String::new();
            if self.wire.read_line(&mut line)? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "signature reply ended before END",
                ));
            }
            text.push_str(&line);
            if line == "END\n" {
                return Ok(text);
            }
        }
    }

    fn finish(self) -> Outcome {
        let Self { session, wire, .. } = self;
        // Close the test end instead of only shutting it down, so the
        // relay sees a persistent EOF rather than a shutdown wake-up.
        drop(wire);
        session.wait().unwrap()
    }
}

#[cfg(target_os = "linux")]
#[test]
fn restart_hold_rejects_the_acknowledgement_of_an_older_epoch() {
    let mut peer = RestartPeer::start();
    let timeout = Duration::from_secs(2);
    let first_epoch = peer.reconnect();
    peer.say(RestartPeer::HOLD);
    peer.session.release_restart_hold(first_epoch);
    assert_eq!(peer.reply(timeout).unwrap(), management::HOLD_RELEASE);
    peer.say(RestartPeer::CONNECTED);
    assert!(matches!(
        peer.session.progress().recv_timeout(timeout),
        Ok(Progress::State(s)) if s.phase == management::Phase::Connected
    ));

    let second_epoch = peer.reconnect();
    // An out-of-order CONNECTED must not acknowledge the new restart.
    peer.say(RestartPeer::CONNECTED);
    peer.say(RestartPeer::HOLD);
    assert!(matches!(
        peer.session.progress().recv_timeout(timeout),
        Ok(Progress::State(s)) if s.phase == management::Phase::Connected
    ));
    peer.expect_held();
    assert_ne!(first_epoch, second_epoch);
    peer.session.release_restart_hold(first_epoch);
    peer.say(RestartPeer::HOLD);
    peer.expect_held();
    peer.session.release_restart_hold(second_epoch);
    // Both HOLD records share the second restart's acknowledgement.
    assert_eq!(peer.reply(timeout).unwrap(), management::HOLD_RELEASE);
    assert_eq!(peer.reply(timeout).unwrap(), management::HOLD_RELEASE);
    assert!(peer.finish().status.success());
}

#[test]
fn restart_hold_stop_wakes_the_management_thread() {
    // The reviewer's stop probe, now portable: with Caller the hold must be
    // released by stop() on macOS too, before EXITING can be read.
    let mut peer = RestartPeer::start_with(FakeToken::default(), RestartPolicy::Caller);
    peer.reconnect();
    peer.say(RestartPeer::HOLD);
    peer.expect_held();
    peer.session.stop().unwrap();
    assert_eq!(
        peer.reply(Duration::from_secs(1)).unwrap(),
        management::TERMINATE
    );
    peer.say(">STATE:5,EXITING,auth-failure,,,,,\n");
    // Prove the reader advanced past HOLD before Session::wait can wake it.
    let event = peer.session.progress().recv_timeout(Duration::from_secs(1));
    assert!(matches!(event, Ok(Progress::State(s)) if s.reason == Some(Reason::AuthFailure)));
    assert_eq!(peer.finish().reason, Some(Reason::AuthFailure));
}

#[cfg(target_os = "linux")]
#[test]
fn restart_hold_timeout_releases_the_hold() {
    let mut peer = RestartPeer::start();
    let start = Instant::now();
    peer.reconnect();
    peer.say(RestartPeer::HOLD);
    assert_eq!(
        peer.reply(Duration::from_secs(12)).unwrap(),
        management::HOLD_RELEASE
    );
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_secs(10),
        "hold timed out early: {elapsed:?}"
    );
    peer.say(RestartPeer::HOLD);
    assert_eq!(
        peer.reply(Duration::from_secs(1)).unwrap(),
        management::HOLD_RELEASE
    );
    assert!(peer.finish().status.success());
}

#[cfg(target_os = "linux")]
#[test]
fn restart_hold_acknowledgement_is_unique_to_the_session() {
    let mut old = RestartPeer::start();
    let old_epoch = old.reconnect();
    let mut current = RestartPeer::start();
    let current_epoch = current.reconnect();
    current.say(RestartPeer::HOLD);
    current.session.release_restart_hold(old_epoch);
    current.expect_held();
    current.session.release_restart_hold(current_epoch);
    assert_eq!(
        current.reply(Duration::from_secs(2)).unwrap(),
        management::HOLD_RELEASE
    );
    assert!(current.finish().status.success());
    assert!(old.finish().status.success());
}

#[cfg(target_os = "linux")]
#[test]
fn invalid_signature_is_refused_while_a_restart_waits() {
    // Validation comes before the wait for the withdrawal: an invalid request
    // is refused at once even while the restart is unacknowledged.
    let mut peer = RestartPeer::start();
    peer.reconnect();
    peer.say(">PK_SIGN:AAEC,unknown-algorithm\n");
    let result = peer.reply(Duration::from_secs(2));
    assert_eq!(
        result.ok().as_deref(),
        Some(management::TERMINATE),
        "the invalid request must be refused while the restart is unacknowledged"
    );
    assert!(matches!(
        peer.session.progress().recv_timeout(Duration::from_secs(1)),
        Ok(Progress::Refused(SignError::Unsupported))
    ));
    assert!(peer.finish().status.success());
}

#[test]
fn restart_policy_immediate_answers_hold_without_an_acknowledgement() {
    // Mutation captured: holding the macOS restart for the caller costs ten
    // seconds on every reconnect while VPT-19 does not exist yet.
    let mut peer = RestartPeer::start_with(FakeToken::default(), RestartPolicy::Immediate);
    let started = Instant::now();
    let epoch = peer.reconnect();
    assert!(epoch > 0);
    peer.say(RestartPeer::HOLD);
    assert_eq!(
        peer.reply(Duration::from_secs(2)).unwrap(),
        management::HOLD_RELEASE
    );
    assert!(started.elapsed() < Duration::from_secs(2), "{started:?}");
    peer.say(RestartPeer::HOLD);
    assert_eq!(
        peer.reply(Duration::from_secs(1)).unwrap(),
        management::HOLD_RELEASE
    );
    assert!(peer.finish().status.success());
}

#[test]
fn restart_policy_caller_waits_for_the_acknowledgement_and_times_out() {
    let mut peer = RestartPeer::start_with(FakeToken::default(), RestartPolicy::Caller);
    let started = Instant::now();
    let epoch = peer.reconnect();
    peer.say(RestartPeer::HOLD);
    peer.expect_held();
    peer.session.release_restart_hold(epoch);
    assert_eq!(
        peer.reply(Duration::from_secs(2)).unwrap(),
        management::HOLD_RELEASE
    );

    let second = peer.reconnect();
    peer.say(RestartPeer::HOLD);
    assert_eq!(
        peer.reply(Duration::from_secs(12)).unwrap(),
        management::HOLD_RELEASE
    );
    assert!(
        started.elapsed() >= Duration::from_secs(10),
        "hold timed out early: {:?}",
        started.elapsed()
    );
    peer.session.release_restart_hold(second);
    assert!(peer.finish().status.success());
}

#[test]
fn restart_policy_caller_or_stop_terminates_without_releasing_the_hold() {
    let mut peer = RestartPeer::start_with(FakeToken::default(), RestartPolicy::CallerOrStop);
    let acknowledged = peer.reconnect();
    peer.say(RestartPeer::HOLD);
    peer.expect_held();
    peer.session.release_restart_hold(acknowledged);
    assert_eq!(
        peer.reply(Duration::from_secs(2)).unwrap(),
        management::HOLD_RELEASE
    );

    let epoch = peer.reconnect();
    let started = Instant::now();
    peer.say(RestartPeer::HOLD);
    assert_eq!(
        peer.reply(RESTART_HOLD_TIMEOUT + Duration::from_secs(2))
            .unwrap(),
        management::TERMINATE
    );
    assert!(started.elapsed() >= RESTART_HOLD_TIMEOUT);
    peer.session.stop().unwrap();
    peer.session.release_restart_hold(epoch);
    peer.say(RestartPeer::HOLD);
    peer.expect_held();
    assert!(peer.finish().status.success());
}

#[test]
fn restart_policy_caller_or_stop_rejects_acknowledgement_at_the_deadline() {
    let hold = RestartHold::new(RestartPolicy::CallerOrStop);
    let epoch = hold.begin();
    let (peer, management) = UnixStream::pair().unwrap();
    let mut peer = BufReader::new(peer);
    peer.get_ref()
        .set_read_timeout(Some(Duration::from_millis(150)))
        .unwrap();
    let control = Mutex::new(management);

    // Let the acknowledgement get the state lock first, just as the
    // management wait is due to wake. The expired deadline must still win.
    lock(&hold.state).deadline = Some(Instant::now());
    hold.release(epoch);
    hold.send_release(&control);
    let mut reply = String::new();
    peer.read_line(&mut reply).unwrap();
    assert_eq!(reply, management::TERMINATE);

    hold.release(epoch);
    hold.send_release(&control);
    assert!(peer.read_line(&mut reply).is_err());

    let hold = RestartHold::new(RestartPolicy::CallerOrStop);
    let epoch = hold.begin();
    let mut state = lock(&hold.state);
    state.deadline = Some(Instant::now());
    thread::scope(|threads| {
        let (ready, contenders) = mpsc::channel();
        let caller = ready.clone();
        let hold = &hold;
        let control = &control;
        threads.spawn(move || {
            caller.send(()).unwrap();
            hold.release(epoch);
        });
        threads.spawn(move || {
            ready.send(()).unwrap();
            hold.send_release(control);
        });
        contenders
            .recv_timeout(Duration::from_secs(30))
            .expect("contender thread did not start");
        contenders
            .recv_timeout(Duration::from_secs(30))
            .expect("contender thread did not start");
        drop(state);
    });
    reply.clear();
    peer.read_line(&mut reply).unwrap();
    assert_eq!(reply, management::TERMINATE);
    assert!(peer.read_line(&mut reply).is_err());
}

#[test]
fn restart_policy_caller_or_stop_preserves_the_failed_timeout_stop() {
    let mut peer = RestartPeer::start_with(FakeToken::default(), RestartPolicy::CallerOrStop);
    peer.reconnect();
    let (broken, disconnected) = UnixStream::pair().unwrap();
    drop(disconnected);
    let writer = std::mem::replace(&mut *lock(&peer.session.control), broken);
    lock(&peer.session.restart_hold.0.state).deadline = Some(Instant::now());
    peer.say(RestartPeer::HOLD);
    peer.say(">UPDOWN:DOWN\n");
    assert_eq!(
        peer.session
            .progress()
            .recv_timeout(Duration::from_secs(2))
            .unwrap(),
        Progress::Down
    );
    assert!(lock(&peer.session.restart_hold.0.state).timed_out);
    *lock(&peer.session.control) = writer;

    let error = peer.session.stop().unwrap_err();
    let repeated = peer.session.stop().unwrap_err();
    assert_eq!(repeated.kind(), error.kind());
    assert_eq!(repeated.raw_os_error(), error.raw_os_error());
    peer.expect_held();
    assert!(peer.finish().status.success());
}

#[test]
fn signature_waits_for_withdrawal_after_validation() {
    // Validation, then withdrawal, then the signer: each boundary has its own
    // assertion so a mutant that moves any of them is caught. The request is
    // valid: after a refused request the signer stays out of the session, so
    // the invalid-request boundary is covered by
    // invalid_signature_is_refused_while_a_restart_waits and by the
    // second-request refusal test.
    let (release, gate) = mpsc::channel();
    let token = FakeToken {
        gate: Some(Arc::new(Mutex::new(gate))),
        ..FakeToken::default()
    };
    let mut peer = RestartPeer::start_with(token, RestartPolicy::Caller);
    let epoch = peer.reconnect();

    peer.say(&pss_request(32));
    // The session runs validation, approval, signer and reply on one thread.
    // Once it says that thread is parked, whatever it did before the
    // withdrawal is already visible, so the checks below need no wait.
    peer.await_parked();
    assert_eq!(
        peer.signing.try_recv(),
        Err(mpsc::TryRecvError::Empty),
        "the signer was called before the withdrawal"
    );
    peer.expect_nothing_sent("a signature was sent before the withdrawal");
    assert!(
        peer.session.progress().try_recv().is_err(),
        "approval was announced before the withdrawal"
    );
    assert!(
        !peer.session.approval_pending(),
        "approval was marked pending before the withdrawal"
    );

    peer.session.release_restart_hold(epoch);
    assert_eq!(peer.signing.recv_timeout(Duration::from_secs(2)), Ok(()));
    let _ = release.send(());
    assert_eq!(
        peer.reply_block(Duration::from_secs(2)).unwrap(),
        "pk-sig\nCQkJCQ==\nEND\n"
    );
    assert_eq!(
        peer.session.progress().recv_timeout(Duration::from_secs(2)),
        Ok(Progress::AwaitingApproval)
    );
    assert!(peer.finish().status.success());
}

#[cfg(not(target_os = "linux"))]
#[test]
fn private_config_is_verified_and_refuses_planted_files() {
    let scratch = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let bytes = b"client\n";
    let path = write_private_config(&scratch.path, bytes).unwrap();
    assert_eq!(path, scratch.path.join("config"));
    let metadata = fs::metadata(&path).unwrap();
    assert_eq!(metadata.mode() & 0o7777, 0o600);
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    assert_eq!(fs::read(&path).unwrap(), bytes.as_slice());
    assert!(verify_private_config(&path, bytes).is_ok());

    // O_EXCL: a file or symlink planted under the config name is never reused.
    assert_eq!(
        write_private_config(&scratch.path, bytes)
            .unwrap_err()
            .kind(),
        io::ErrorKind::AlreadyExists
    );
    fs::remove_file(&path).unwrap();
    let outside = scratch.path.join("outside");
    fs::write(&outside, bytes).unwrap();
    std::os::unix::fs::symlink(&outside, &path).unwrap();
    assert!(verify_private_config(&path, bytes).is_err());
    assert!(write_private_config(&scratch.path, bytes).is_err());
    fs::remove_file(&path).unwrap();

    let path = write_private_config(&scratch.path, bytes).unwrap();
    fs::write(&path, b"changed\n").unwrap();
    assert_eq!(
        verify_private_config(&path, bytes).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(verify_private_config(&path, bytes).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::hard_link(&path, scratch.path.join("alias")).unwrap();
    assert!(verify_private_config(&path, bytes).is_err());
}

#[cfg(not(target_os = "linux"))]
#[test]
fn session_start_passes_the_private_config_to_openvpn() {
    // Mutation captured: passing a path or a different file to --config loses
    // the identity guarantee; the stand-in reads exactly what openvpn is given.
    let scratch = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let bytes = b"dev null\n";
    let marker = scratch.path.join("config-evidence");
    let executable = scratch.path.join("openvpn");
    write_script_with_mode(
        &executable,
        &format!(
            "#!/usr/bin/env python3\nimport os, socket, sys, time\n\
             if '--version' in sys.argv: print('OpenVPN 2.6.19'); sys.exit(0)\n\
             a=sys.argv\np=a[a.index('--config')+1]\n\
             assert oct(os.stat(p).st_mode & 0o777) == '0o600'\n\
             assert open(p,'rb').read() == bytes({:?})\n\
             open({:?},'w').write(p)\n\
             s=socket.socket(socket.AF_UNIX)\ns.connect(a[a.index('--management')+1])\n\
             time.sleep(.2)\n",
            bytes.to_vec(),
            marker.display().to_string()
        ),
        0o755,
    );
    let mut settings = launch(&executable);
    settings.config = ConfigSource::private(bytes);
    let session = Session::start_with(
        settings,
        FakeToken::default(),
        &session_base(),
        RestartPolicy::Immediate,
    )
    .unwrap();
    session.wait().unwrap();
    let used = fs::read_to_string(&marker).unwrap();
    assert!(
        Path::new(&used).starts_with(session_base().canonicalize().unwrap()),
        "{used}"
    );
}

#[cfg(not(target_os = "linux"))]
#[test]
fn an_unsafe_or_overlong_session_base_is_refused_before_spawn() {
    let writable = PrivateDir::create(&std::env::temp_dir()).unwrap();
    fs::set_permissions(&writable.path, fs::Permissions::from_mode(0o775)).unwrap();
    let settings = launch(Path::new("/nonexistent-openvpn"));
    let error = Session::start_with(
        settings,
        FakeToken::default(),
        &writable.path,
        RestartPolicy::Immediate,
    )
    .err()
    .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
    assert!(error.to_string().contains("unsafe session base"), "{error}");
    assert_eq!(fs::read_dir(&writable.path).unwrap().count(), 0);

    let base = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let mut long = base.path.clone();
    for _ in 0..4 {
        long.push("segment0123456789abcdef");
        fs::create_dir(&long).unwrap();
    }
    assert!(crate::connection::ovpn::private_dir::check_socket_limit(&long).is_err());
    let settings = launch(Path::new("/nonexistent-openvpn"));
    let error = Session::start_with(
        settings,
        FakeToken::default(),
        &long,
        RestartPolicy::Immediate,
    )
    .err()
    .unwrap();
    assert!(error.to_string().contains("socket path"), "{error}");
}

#[cfg(not(target_os = "linux"))]
struct TestDir(PathBuf);

#[cfg(not(target_os = "linux"))]
impl TestDir {
    fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(not(target_os = "linux"))]
const SHORT_NAMES: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

#[cfg(not(target_os = "linux"))]
fn short_name_offset() -> usize {
    std::process::id() as usize % SHORT_NAMES.len()
}

/// One-character names keep the worst-case socket path under 104 bytes.
/// The pid chooses the first candidate; `create` decides the winner, so two
/// test binaries sharing TMPDIR never claim the same entry.
#[cfg(not(target_os = "linux"))]
fn reserve_short_dir(parent: &Path, prefix: &str) -> (TestDir, char) {
    for step in 0..SHORT_NAMES.len() {
        let name = SHORT_NAMES[(short_name_offset() + step) % SHORT_NAMES.len()] as char;
        let path = parent.join(format!("{prefix}{name}"));
        match fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => return (TestDir(path), name),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => panic!("reserving {}: {error}", path.display()),
        }
    }
    panic!("no free short fixture name under {}", parent.display());
}

#[cfg(not(target_os = "linux"))]
fn reserve_short_symlink(parent: &Path, target: &Path, avoid: char) -> TestDir {
    for step in 0..SHORT_NAMES.len() {
        let name = SHORT_NAMES[(short_name_offset() + step) % SHORT_NAMES.len()] as char;
        if name == avoid {
            continue;
        }
        let path = parent.join(name.to_string());
        match std::os::unix::fs::symlink(target, &path) {
            Ok(()) => return TestDir(path),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => panic!("reserving {}: {error}", path.display()),
        }
    }
    panic!("no free short symlink name under {}", parent.display());
}

#[cfg(not(target_os = "linux"))]
impl Drop for TestDir {
    fn drop(&mut self) {
        let Ok(metadata) = fs::symlink_metadata(&self.0) else {
            return;
        };
        if metadata.file_type().is_symlink() {
            let _ = fs::remove_file(&self.0);
        } else {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn recording_openvpn(directory: &Path, marker: &Path) -> PathBuf {
    let executable = directory.join("openvpn");
    write_script_with_mode(
        &executable,
        &format!(
            "#!/usr/bin/env python3\nimport socket, sys, time\n\
             if '--version' in sys.argv: print('OpenVPN 2.6.19'); sys.exit(0)\n\
             a=sys.argv\nopen({:?},'w').write(a[a.index('--config')+1])\n\
             s=socket.socket(socket.AF_UNIX)\ns.connect(a[a.index('--management')+1])\n\
             time.sleep(.2)\n",
            marker.display().to_string()
        ),
        0o755,
    );
    executable
}

#[cfg(not(target_os = "linux"))]
#[test]
fn path_launch_consumes_the_private_copy() {
    let scratch = PrivateDir::create(&session_base()).unwrap();
    let marker = scratch.path.join("config-evidence");
    let executable = recording_openvpn(&scratch.path, &marker);
    let original = scratch.path.join("input.ovpn");
    let bytes = b"remote 127.0.0.1 1194\n<ca>\nfixture\n</ca>\n";
    fs::write(&original, bytes).unwrap();
    fs::set_permissions(&original, fs::Permissions::from_mode(0o600)).unwrap();
    let mut settings = launch(&executable);
    settings.config = ConfigSource::Path(original.clone());
    let session = Session::start_with(
        settings,
        FakeToken::default(),
        &session_base(),
        RestartPolicy::Immediate,
    )
    .unwrap();
    let used = PathBuf::from(fs::read_to_string(&marker).unwrap());
    assert_ne!(used, original, "child used the original profile path");
    assert!(
        used.starts_with(session_base().canonicalize().unwrap()),
        "{used:?}"
    );
    assert_eq!(fs::read(&used).unwrap(), bytes.as_slice());
    session.wait().unwrap();
}

#[cfg(not(target_os = "linux"))]
#[test]
fn validated_canonical_base_is_the_one_used_for_the_session() {
    let scratch = PrivateDir::create(&session_base()).unwrap();
    let (real, real_name) = reserve_short_dir(&session_base(), "");
    let alias = reserve_short_symlink(&session_base(), real.path(), real_name);
    let marker = scratch.path.join("config-evidence");
    let executable = recording_openvpn(&scratch.path, &marker);
    let session = Session::start_with(
        launch(&executable),
        FakeToken::default(),
        alias.path(),
        RestartPolicy::Immediate,
    )
    .unwrap();
    session.wait().unwrap();
    let used = PathBuf::from(fs::read_to_string(&marker).unwrap());
    assert!(
        used.starts_with(real.path().canonicalize().unwrap()),
        "alias escaped the validated chain: {used:?}"
    );
}

#[cfg(not(target_os = "linux"))]
#[test]
fn production_base_fits_the_socket_and_spaces_reach_argv() {
    let production = crate::helper::paths::ovpn_sessions_directory();
    assert!(production.to_string_lossy().contains(' '));
    assert!(crate::connection::ovpn::private_dir::check_socket_limit(&production).is_ok());

    let scratch = PrivateDir::create(&session_base()).unwrap();
    // HOME is short enough for a unique name that still contains a space.
    let home = PathBuf::from(
        std::env::var_os("HOME").expect("HOME is required for the short spaced fixture"),
    );
    let (spaced, _) = reserve_short_dir(&home, "vp ");
    assert!(spaced.path().to_string_lossy().contains(' '));
    assert!(crate::connection::ovpn::private_dir::check_socket_limit(spaced.path()).is_ok());
    let marker = scratch.path.join("config-evidence");
    let executable = recording_openvpn(&scratch.path, &marker);
    let session = Session::start_with(
        launch(&executable),
        FakeToken::default(),
        spaced.path(),
        RestartPolicy::Immediate,
    )
    .unwrap();
    session.wait().unwrap();
    let used = PathBuf::from(fs::read_to_string(&marker).unwrap());
    assert!(
        used.starts_with(spaced.path().canonicalize().unwrap()),
        "{used:?}"
    );
}

#[cfg(not(target_os = "linux"))]
#[test]
fn socket_limit_reserves_two_digits_for_the_attempt() {
    let base = Path::new("/").join("a".repeat(59));
    assert_eq!(base.as_os_str().as_bytes().len(), 60);
    assert!(
        crate::connection::ovpn::private_dir::check_socket_limit(&base).is_err(),
        "a two-digit attempt must push the worst-case socket over the limit"
    );
}

#[test]
fn reply_block_ends_at_eof() {
    let mut peer = RestartPeer::start_with(FakeToken::default(), RestartPolicy::Immediate);
    peer.wire.get_mut().shutdown(Shutdown::Both).unwrap();
    let error = peer.reply_block(Duration::from_secs(2)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "{error}");
}

#[test]
fn pid_identity_is_available_only_before_the_reap() {
    let scratch = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let executable = scripted_openvpn(&scratch.path, "", 2.0);
    let mut session = start_scripted(&executable, FakeToken::default());
    assert_eq!(session.pid(), Some(session.openvpn.child.id()));
    // `wait` consumes the session; this is the same reap path it calls.
    let status = session.reap().unwrap();
    assert!(status.success());
    assert_eq!(session.pid(), None);
    let _ = session.stop();
}

#[test]
fn wait_clears_the_pid_identity_it_owned() {
    let scratch = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let executable = scripted_openvpn(&scratch.path, "", 0.0);
    let session = start_scripted(&executable, FakeToken::default());
    let identity = Arc::clone(&session.pid);
    assert!(session.pid().is_some());
    let outcome = session.wait().unwrap();
    assert!(outcome.status.success());
    assert_eq!(identity.load(Ordering::Acquire), 0);
}

#[test]
fn drop_reaps_and_invalidates_the_shared_identity() {
    let scratch = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let executable = scripted_openvpn(&scratch.path, "", 0.0);
    let session = start_scripted(&executable, FakeToken::default());
    let identity = Arc::clone(&session.pid);
    let pid = session.pid().unwrap();
    drop(session);
    let result = unsafe { libc::waitpid(pid as libc::pid_t, std::ptr::null_mut(), 0) };
    assert_eq!(result, -1, "drop did not reap the child");
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD)
    );
    assert_eq!(
        identity.load(Ordering::Acquire),
        0,
        "drop reaped PID {pid} but retained the identity"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_exited_observes_the_exit_without_reaping_it() {
    let scratch = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let executable = scripted_openvpn(&scratch.path, "", 0.5);
    let session = start_scripted(&executable, FakeToken::default());
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut observed = None;
    while observed.is_none() && Instant::now() < deadline {
        observed = session.exited();
        if observed.is_none() {
            thread::sleep(Duration::from_millis(10));
        }
    }
    assert!(
        observed.is_some(),
        "the child exited without being observed"
    );
    assert!(session.pid().is_some(), "exited must not reap the child");
    let outcome = session.wait().unwrap();
    assert!(outcome.status.success(), "wait lost the child status");
}

#[test]
fn openvpn_log_redacts_rotates_and_stays_private() {
    #[cfg(target_os = "linux")]
    use std::os::unix::fs::MetadataExt;
    let scratch = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let state = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let owner = unsafe { libc::geteuid() };
    let log_path = crate::helper::paths::openvpn_log(&state.path);
    assert_eq!(log_path, state.path.join("logs").join("openvpn.log"));
    let marker = scratch.path.join("marker");
    let executable = scripted_openvpn_with_output(
        &scratch.path,
        "plain stdout one\npassword=hunter2\n",
        "plain stderr one\ntoken=abcdef\n",
        &marker,
    );
    let target = LogTarget::File {
        state: state.path.clone(),
        owner,
    };
    let session = start_scripted_with_log(&executable, FakeToken::default(), Some(target.clone()));
    let outcome = session.wait().unwrap();
    assert!(outcome.status.success(), "{outcome:?}");
    assert_eq!(fs::read_to_string(&marker).unwrap(), "True True");
    let text = fs::read_to_string(&log_path).unwrap();
    assert!(text.contains("plain stdout one"), "{text}");
    assert!(text.contains("plain stderr one"), "{text}");
    assert!(!text.contains("hunter2"), "{text}");
    assert!(!text.contains("abcdef"), "{text}");
    assert_eq!(text.matches("[linha redigida]").count(), 2, "{text}");
    let meta = fs::symlink_metadata(&log_path).unwrap();
    assert_eq!(meta.uid(), owner);
    assert_eq!(meta.mode() & 0o7777, 0o600);
    assert_eq!(meta.nlink(), 1);
    let directory = fs::symlink_metadata(log_path.parent().unwrap()).unwrap();
    assert_eq!(directory.uid(), owner);
    assert_eq!(directory.mode() & 0o7777, 0o700);
    // Second attempt: the first attempt's lines rotate to `.previous.log`
    // and the current file starts empty of them.
    let executable =
        scripted_openvpn_with_output(&scratch.path, "second attempt plain\n", "", &marker);
    let session = start_scripted_with_log(&executable, FakeToken::default(), Some(target));
    let outcome = session.wait().unwrap();
    assert!(outcome.status.success(), "{outcome:?}");
    let current = fs::read_to_string(&log_path).unwrap();
    assert!(current.contains("second attempt plain"), "{current}");
    assert!(!current.contains("plain stdout one"), "{current}");
    let previous = fs::read_to_string(log_path.with_file_name("openvpn.previous.log")).unwrap();
    assert!(previous.contains("plain stdout one"), "{previous}");
    assert!(previous.contains("[linha redigida]"), "{previous}");
    assert!(!previous.contains("hunter2"), "{previous}");
}

#[test]
fn openvpn_log_is_flushed_before_session_wait_returns() {
    // F1 (VPT-73 review): the fixture writes and exits without sleeping, so
    // the only thing that can put the tail lines in the file before the
    // read below is `DiagnosticPipe::finish` flushing its writer inside
    // `Session::wait`. No polling after `wait`.
    let scratch = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let state = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let owner = unsafe { libc::geteuid() };
    let log_path = crate::helper::paths::openvpn_log(&state.path);
    let marker = scratch.path.join("marker");
    let mut stdout_lines = String::new();
    for index in 0..40 {
        stdout_lines.push_str(&format!("tail line {index}\n"));
    }
    stdout_lines.push_str("last-line-before-exit\n");
    let executable = scripted_openvpn_exiting_immediately(&scratch.path, &stdout_lines, &marker);
    let session = start_scripted_with_log(
        &executable,
        FakeToken::default(),
        Some(LogTarget::File {
            state: state.path.clone(),
            owner,
        }),
    );
    let outcome = session.wait().unwrap();
    assert!(outcome.status.success(), "{outcome:?}");
    let text = fs::read_to_string(&log_path).unwrap();
    assert!(
        text.contains("tail line 0\n") || text.contains("tail line 0"),
        "{text}"
    );
    assert!(text.contains("last-line-before-exit"), "{text}");
}

#[test]
fn openvpn_session_starts_without_writing_when_the_log_is_a_symlink() {
    let scratch = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let state = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let owner = unsafe { libc::geteuid() };
    let logs = state.path.join("logs");
    fs::create_dir(&logs).unwrap();
    fs::set_permissions(&logs, fs::Permissions::from_mode(0o700)).unwrap();
    let sentinel = state.path.join("sentinel");
    fs::write(&sentinel, "unchanged").unwrap();
    std::os::unix::fs::symlink(&sentinel, logs.join("openvpn.log")).unwrap();
    let marker = scratch.path.join("marker");
    let executable = scripted_openvpn_with_output(
        &scratch.path,
        "plain stdout one\npassword=hunter2\n",
        "",
        &marker,
    );
    let session = start_scripted_with_log(
        &executable,
        FakeToken::default(),
        Some(LogTarget::File {
            state: state.path.clone(),
            owner,
        }),
    );
    let outcome = session.wait().unwrap();
    assert!(outcome.status.success(), "{outcome:?}");
    // Pipes were drained (FIFO) even though nothing reached the target.
    assert_eq!(fs::read_to_string(&marker).unwrap(), "True True");
    assert_eq!(fs::read_to_string(&sentinel).unwrap(), "unchanged");
    assert!(
        fs::symlink_metadata(logs.join("openvpn.log"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

const STALL_CONNECTED: &str = ">STATE:3,CONNECTED,SUCCESS,10.8.0.2,198.51.100.7\n";
const STALL_RECONNECTING: &str = ">STATE:2,RECONNECTING,ping-restart\n";
const STALL_AUTH: &str = ">STATE:2,AUTH\n";
const STALL: Duration = Duration::from_millis(300);
/// Long enough for a due clock to have fired and looked again.
const STALL_QUIET: Duration = Duration::from_millis(700);

/// A stall rule with a short clock whose local address towards the server
/// follows `hosts`, one look at a time, and stays at the last one. The driver
/// looks once when a negotiation starts and again when the clock is due.
/// `None` is a moment without any route.
fn stall_rule(hosts: &[Option<u8>]) -> StallRestart {
    let hosts = hosts.to_vec();
    let looks = std::sync::atomic::AtomicUsize::new(0);
    StallRestart(Some(StallRule {
        timeout: STALL,
        recheck: Duration::from_millis(50),
        egress: Arc::new(move |server| {
            assert_eq!(server, Ipv4Addr::new(198, 51, 100, 7));
            let look = looks.fetch_add(1, Ordering::SeqCst);
            hosts[look.min(hosts.len() - 1)].map(|host| Ipv4Addr::new(192, 0, 2, host).into())
        }),
        now: Arc::new(Instant::now),
    }))
}

/// The same rule, counting in the time of `clock`.
fn stall_rule_at(clock: &TestClock, hosts: &[Option<u8>]) -> StallRestart {
    let StallRestart(rule) = stall_rule(hosts);
    let clock = clock.clone();
    StallRestart(rule.map(|rule| StallRule {
        now: Arc::new(move || *clock.0.lock().unwrap()),
        ..rule
    }))
}

/// Waits until the driver has taken an `AUTH`, clock included.
fn wait_auth(openvpn: &Openvpn) {
    let until = Instant::now() + Duration::from_secs(5);
    while !matches!(
        openvpn.progress.recv_timeout(until.saturating_duration_since(Instant::now())),
        Ok(Progress::State(state)) if state.phase == management::Phase::Auth
    ) {
        assert!(Instant::now() < until, "AUTH was not reported");
    }
}

/// The way out changes after every negotiation starts.
const SWAPPED: [Option<u8>; 4] = [Some(1), Some(2), Some(1), Some(2)];

fn stall_openvpn(token: FakeToken, hosts: &[Option<u8>]) -> Openvpn {
    Openvpn::connect_with_stall(token, Diagnostics::Engine, stall_rule(hosts))
}

fn reconnect_into_auth(openvpn: &mut Openvpn) {
    openvpn.say(STALL_CONNECTED);
    openvpn.say(STALL_RECONNECTING);
    openvpn.say(STALL_AUTH);
}

#[test]
fn stall_restart_fires_once_when_a_reconnect_stalls_in_auth() {
    let (log, diagnostics) = observed_sink();
    let mut openvpn =
        Openvpn::connect_with_stall(FakeToken::default(), diagnostics, stall_rule(&SWAPPED));
    reconnect_into_auth(&mut openvpn);
    assert_eq!(openvpn.hear(), management::SIGNAL_USR1);
    // The restart announces itself; a second stall in the same return gets
    // no second restart.
    openvpn.say(">STATE:2,RECONNECTING,SIGUSR1\n");
    openvpn.say(STALL_AUTH);
    openvpn.expect_nothing(STALL_QUIET);
    let recorded = log.lock().unwrap().clone();
    assert!(
        recorded.lines().any(|line| line
            == "vpnt: ovpn negotiation stalled on a new route: restart requested after 0s"),
        "{recorded:?}"
    );
    openvpn.hang_up();
}

#[test]
fn stall_restart_leaves_a_silent_negotiation_on_the_same_route_alone() {
    // Lost packets: openvpn retransmits and recovers without a new approval.
    let mut openvpn = stall_openvpn(FakeToken::default(), &[Some(1)]);
    reconnect_into_auth(&mut openvpn);
    openvpn.expect_nothing(STALL_QUIET);
    openvpn.hang_up();
}

#[test]
fn stall_restart_waits_for_a_route_before_restarting() {
    // Two looks find no route, a third the first address again, and only the
    // fourth a new one.
    let hosts = [Some(1), None, None, Some(1), Some(2)];
    let mut openvpn = stall_openvpn(FakeToken::default(), &hosts);
    let started = Instant::now();
    reconnect_into_auth(&mut openvpn);
    assert_eq!(openvpn.hear(), management::SIGNAL_USR1);
    let elapsed = started.elapsed();
    assert!(
        elapsed >= STALL + 3 * Duration::from_millis(50),
        "{elapsed:?}"
    );
    openvpn.hang_up();
}

#[test]
fn stall_restart_never_fires_without_a_known_server_or_first_route() {
    // An openvpn that does not say where it connected.
    let mut openvpn = stall_openvpn(FakeToken::default(), &SWAPPED);
    openvpn.say(">STATE:3,CONNECTED\n");
    openvpn.say(STALL_RECONNECTING);
    openvpn.say(STALL_AUTH);
    openvpn.expect_nothing(STALL_QUIET);
    openvpn.hang_up();
    // No route when the negotiation started: nothing to compare with.
    let mut openvpn = stall_openvpn(FakeToken::default(), &[None, Some(2)]);
    reconnect_into_auth(&mut openvpn);
    openvpn.expect_nothing(STALL_QUIET);
    openvpn.hang_up();
}

#[test]
fn stall_restart_never_fires_outside_a_reconnect() {
    let mut openvpn = stall_openvpn(FakeToken::default(), &SWAPPED);
    openvpn.say(STALL_AUTH);
    openvpn.expect_nothing(STALL_QUIET);
    openvpn.say(STALL_CONNECTED);
    openvpn.say(STALL_AUTH);
    openvpn.expect_nothing(STALL_QUIET);
    openvpn.hang_up();
}

#[test]
fn stall_restart_waits_out_a_signature_then_restarts_from_its_delivery() {
    let clock = TestClock::new();
    let token = FakeToken {
        moves: Some((clock.clone(), 3 * STALL)),
        ..FakeToken::default()
    };
    let rule = stall_rule_at(&clock, &SWAPPED);
    let mut openvpn = Openvpn::connect_with_stall(token, Diagnostics::Engine, rule);
    reconnect_into_auth(&mut openvpn);
    openvpn.say(&pss_request(32));
    // The signature is delivered before any restart: the reply is the
    // signature block, not a signal, and the clock restarts from it.
    let _ = openvpn.hear_block();
    openvpn.expect_nothing(STALL_QUIET);
    clock.advance(STALL);
    assert_eq!(openvpn.hear(), management::SIGNAL_USR1);
    openvpn.hang_up();
}

#[test]
fn stall_restart_counts_from_the_delivery_of_a_slow_certificate() {
    let clock = TestClock::new();
    let token = FakeToken {
        moves: Some((clock.clone(), 3 * STALL)),
        ..FakeToken::default()
    };
    let rule = stall_rule_at(&clock, &SWAPPED);
    let mut openvpn = Openvpn::connect_with_stall(token, Diagnostics::Engine, rule);
    reconnect_into_auth(&mut openvpn);
    openvpn.say(">NEED-CERTIFICATE:vpnt\n");
    let _ = openvpn.hear_block();
    openvpn.expect_nothing(STALL_QUIET);
    clock.advance(STALL);
    assert_eq!(openvpn.hear(), management::SIGNAL_USR1);
    openvpn.hang_up();
}

#[test]
fn stall_restart_never_follows_a_refusal() {
    let refused = FakeToken {
        refusal: Some(SignError::Canceled),
        ..FakeToken::default()
    };
    let missing = FakeToken {
        no_certificate: true,
        ..FakeToken::default()
    };
    for (token, request) in [
        (refused, pss_request(32)),
        (missing, ">NEED-CERTIFICATE:vpnt\n".to_owned()),
        (FakeToken::default(), ">PK_SIGN:%%%,RSA\n".to_owned()),
    ] {
        let clock = TestClock::new();
        let rule = stall_rule_at(&clock, &SWAPPED);
        let mut openvpn = Openvpn::connect_with_stall(token, Diagnostics::Engine, rule);
        reconnect_into_auth(&mut openvpn);
        openvpn.say(&request);
        assert_eq!(openvpn.hear(), management::TERMINATE, "{request}");
        clock.advance(2 * STALL);
        openvpn.expect_nothing(STALL_QUIET);
        openvpn.hang_up();
    }
}

#[test]
fn stall_restart_never_follows_a_stop() {
    let clock = TestClock::new();
    let mut peer = RestartPeer::start_with_stall(
        FakeToken::default(),
        RestartPolicy::Immediate,
        stall_rule_at(&clock, &SWAPPED),
    );
    peer.say(STALL_CONNECTED);
    peer.say(STALL_RECONNECTING);
    peer.say(STALL_AUTH);
    let until = Instant::now() + Duration::from_secs(2);
    while !matches!(
        peer.session.progress().recv_timeout(until.saturating_duration_since(Instant::now())),
        Ok(Progress::State(state)) if state.phase == management::Phase::Auth
    ) {
        assert!(Instant::now() < until, "AUTH was not reported");
    }
    peer.session.stop().unwrap();
    assert_eq!(
        peer.reply(Duration::from_secs(2)).unwrap(),
        management::TERMINATE
    );
    clock.advance(2 * STALL);
    let extra = peer.reply(STALL_QUIET);
    assert!(extra.is_err(), "unexpected reply after stop: {extra:?}");
    assert!(peer.finish().status.success());
}

#[test]
fn stall_restart_resets_on_each_state_event() {
    let clock = TestClock::new();
    let rule = stall_rule_at(&clock, &SWAPPED);
    let mut openvpn = Openvpn::connect_with_stall(FakeToken::default(), Diagnostics::Engine, rule);
    reconnect_into_auth(&mut openvpn);
    wait_auth(&openvpn);
    clock.advance(STALL * 2 / 3);
    openvpn.say(STALL_AUTH);
    wait_auth(&openvpn);
    clock.advance(STALL * 2 / 3);
    openvpn.expect_nothing(STALL_QUIET);
    clock.advance(STALL * 2 / 3);
    assert_eq!(openvpn.hear(), management::SIGNAL_USR1);
    openvpn.hang_up();
}

#[test]
fn stall_restart_only_waits_in_auth() {
    let clock = TestClock::new();
    let rule = stall_rule_at(&clock, &SWAPPED);
    let mut openvpn = Openvpn::connect_with_stall(FakeToken::default(), Diagnostics::Engine, rule);
    reconnect_into_auth(&mut openvpn);
    wait_auth(&openvpn);
    openvpn.say(">STATE:2,GET_CONFIG\n");
    // The driver has taken the line once it reports the next state.
    assert!(matches!(
        openvpn.progress.recv_timeout(Duration::from_secs(5)),
        Ok(Progress::State(_))
    ));
    clock.advance(2 * STALL);
    openvpn.expect_nothing(STALL_QUIET);
    openvpn.hang_up();
}

#[test]
fn stall_restart_arms_again_after_connected() {
    let mut openvpn = stall_openvpn(FakeToken::default(), &SWAPPED);
    for _ in 0..2 {
        reconnect_into_auth(&mut openvpn);
        assert_eq!(openvpn.hear(), management::SIGNAL_USR1);
    }
    openvpn.hang_up();
}

#[test]
fn stall_restart_survives_a_line_split_across_the_deadline() {
    let mut openvpn = stall_openvpn(FakeToken::default(), &SWAPPED);
    reconnect_into_auth(&mut openvpn);
    openvpn.say(">STATE:3,CONN");
    assert_eq!(openvpn.hear(), management::SIGNAL_USR1);
    openvpn.say("ECTED\n");
    let until = Instant::now() + Duration::from_secs(2);
    let mut connected = 0;
    while connected < 2 {
        let left = until.saturating_duration_since(Instant::now());
        match openvpn.progress.recv_timeout(left) {
            Ok(Progress::State(state)) if state.phase == management::Phase::Connected => {
                connected += 1;
            }
            Ok(_) => {}
            Err(error) => panic!("the split line was lost: {error}"),
        }
    }
    openvpn.hang_up();
}

#[test]
fn egress_address_is_the_local_end_of_the_route() {
    assert_eq!(
        egress_address(Ipv4Addr::LOCALHOST),
        Some(Ipv4Addr::LOCALHOST.into())
    );
}

#[test]
fn openvpn_launch_without_log_keeps_stdio_null_and_creates_no_file() {
    let scratch = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let state = PrivateDir::create(&std::env::temp_dir()).unwrap();
    let marker = scratch.path.join("marker");
    let executable = scripted_openvpn_with_output(
        &scratch.path,
        "plain stdout one\npassword=hunter2\n",
        "plain stderr one\n",
        &marker,
    );
    let session = start_scripted_with_log(&executable, FakeToken::default(), None);
    let outcome = session.wait().unwrap();
    assert!(outcome.status.success(), "{outcome:?}");
    // Character devices, not pipes: stdout/stderr stayed `Stdio::null()`.
    assert_eq!(fs::read_to_string(&marker).unwrap(), "False False");
    assert!(!crate::helper::paths::openvpn_log(&state.path).exists());
}
