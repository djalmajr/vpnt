//! Runs openvpn as a management client and answers its certificate and
//! signature requests from a Signer. The management socket lives in a private
//! directory: over loopback TCP any local process could connect first and use
//! the driver as a signing oracle for the user's certificate.
//!
//! openvpn never configures the network itself (`--ifconfig-noexec`,
//! `--route-noexec`): the address, routes and DNS it receives are applied by
//! the vpnt helper, so a `Connected` state alone does not mean traffic flows.
use super::{
    management::{self, Event, Reason, State},
    network::{self, NetworkConfig, NetworkError},
    private_dir::PrivateDir,
    signing::Padding,
};
use std::{
    collections::HashMap,
    ffi::OsString,
    fs,
    io::{self, BufReader, Read, Write},
    net::{IpAddr, Ipv4Addr, Shutdown, UdpSocket},
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc, Condvar, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
        mpsc::{self, RecvTimeoutError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
#[cfg(target_os = "macos")]
use std::{
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    ptr,
};

type Version = (u64, u64);
static VERSIONS: OnceLock<Mutex<HashMap<PathBuf, Version>>> = OnceLock::new();
const VERSION_TIMEOUT: Duration = Duration::from_secs(5);

fn parse_version(output: &[u8]) -> Option<Version> {
    let line = std::str::from_utf8(output).ok()?.lines().next()?;
    let mut words = line.split_whitespace();
    if words.next()? != "OpenVPN" {
        return None;
    }
    let mut numbers = words.next()?.split('.');
    let major = numbers.next()?.parse().ok()?;
    let minor = numbers.next()?.parse().ok()?;
    Some((major, minor))
}

/// Reads the OpenVPN version once per path, caching only a version that was
/// read. An unreadable version is an error and is not cached, so the next
/// attempt reads it again; the failure is recorded without any path, which
/// the app log keeps next to the connection that was refused.
fn version_for(path: &Path, diagnostics: &Diagnostics) -> io::Result<Version> {
    match version_for_inner(path) {
        Ok(version) => Ok(version),
        Err(error) => {
            diagnostics.record("vpnt: openvpn version could not be read".to_owned());
            Err(error)
        }
    }
}

fn version_for_inner(path: &Path) -> io::Result<Version> {
    let mut cache = lock(VERSIONS.get_or_init(|| Mutex::new(HashMap::new())));
    if let Some(version) = cache.get(path) {
        return Ok(*version);
    }
    let mut child = Openvpn::new(
        Command::new(path)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let mut output = child
        .child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("version output unavailable"))?;
    use std::os::fd::AsRawFd;
    let fd = output.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        return Err(io::Error::last_os_error());
    }
    let deadline = Instant::now() + VERSION_TIMEOUT;
    let mut captured = Vec::new();
    let mut buffer = [0u8; 1024];
    loop {
        for _ in 0..4 {
            match output.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    let remaining = 4096usize.saturating_sub(captured.len());
                    captured.extend_from_slice(&buffer[..n.min(remaining)]);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        if let Some(status) = child.try_reap()? {
            if !status.success() {
                return Err(io::Error::other("openvpn version check failed"));
            }
            while captured.len() < 4096 {
                match output.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(n) => {
                        let remaining = 4096 - captured.len();
                        captured.extend_from_slice(&buffer[..n.min(remaining)]);
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
            }
            let Some(version) = parse_version(&captured) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "could not read OpenVPN version",
                ));
            };
            cache.insert(path.to_owned(), version);
            return Ok(version);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "openvpn version check timed out",
            ));
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn add_extra_options(command: &mut Command, extra: &[OsString], version: Version) {
    command.args(extra);
    if version >= (2, 7) {
        command.args(["--dns-updown", "disable"]);
    }
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long `wait` lets the management thread read openvpn's last lines.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

/// The drain budget `wait` spends on openvpn's last lines, read by the Linux
/// controller's cleanup test, which proves the cleanup does not spend it a
/// second time on an exit already observed.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn drain_timeout() -> Duration {
    DRAIN_TIMEOUT
}

/// What a drain decision is: the budget a call gives the drain of openvpn's
/// last lines, recorded only under `cfg(test)` so the tests can prove a
/// second drain is not spent on an exit already observed without a
/// wall-clock threshold. `wait` records its decision in `drain_record`; each
/// `exit_seen` call records its own in `exit_seen_drain_records`. The record
/// is shared through an `Arc` handed out while the session is still held:
/// these run on the controller's `vpnt-ovpn-wait` thread or on whichever
/// thread asked for the observation, not on the thread that reads the
/// record, so a thread-local would be written where the test cannot read
/// it.
#[cfg(all(test, target_os = "linux"))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct DrainDecision {
    /// The first moment the exit was seen: the `exit_observed` value the
    /// call used as the start of the drain.
    pub first: Instant,
    /// When the call computed the budget.
    pub decided_at: Instant,
    /// When the drain wait ends at the latest: `first + DRAIN_TIMEOUT` while
    /// the budget is open, `decided_at` once it was already spent (the drain
    /// ends at once).
    pub drain_end: Instant,
}

pub trait Signer: Send + 'static {
    /// DER certificate whose key answers `sign`.
    fn certificate(&mut self) -> Result<Vec<u8>, SignError>;
    fn sign(&mut self, padding: Padding, data: &[u8]) -> Result<Vec<u8>, SignError>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignError {
    /// The user declined, or did not approve in time.
    Canceled,
    /// openvpn asked for a padding or input the driver does not sign.
    Unsupported,
    /// The token needs a PIN, which this driver does not collect yet.
    PinRequired,
    Unavailable,
}

#[derive(Debug)]
pub enum ConfigSource {
    Path(PathBuf),
    #[cfg(target_os = "linux")]
    Sealed(std::os::fd::OwnedFd),
    /// Already inspected and normalized profile bytes. Outside Linux the
    /// session writes them to its private directory before spawning openvpn.
    #[cfg(not(target_os = "linux"))]
    Private(Vec<u8>),
}
impl From<PathBuf> for ConfigSource {
    fn from(path: PathBuf) -> Self {
        Self::Path(path)
    }
}
impl From<&str> for ConfigSource {
    fn from(path: &str) -> Self {
        Self::Path(path.into())
    }
}
impl ConfigSource {
    /// Immutable bytes retained until the child inherits its config descriptor.
    #[cfg(target_os = "linux")]
    pub fn sealed(text: &[u8]) -> io::Result<Self> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let fd = unsafe {
            libc::memfd_create(
                c"vpnt-ovpn".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut file = unsafe { fs::File::from_raw_fd(fd) };
        file.write_all(text)?;
        let seals =
            libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self::Sealed(OwnedFd::from(file)))
    }

    /// Takes ownership of normalized bytes; the caller has already admitted
    /// the profile and must not keep a path openvpn could read instead.
    #[cfg(not(target_os = "linux"))]
    pub fn private(text: &[u8]) -> Self {
        Self::Private(text.to_vec())
    }
}

/// Opt-in destination for the redacted openvpn diagnostic log.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LogTarget {
    /// `state/logs/openvpn.log` (rotated to `openvpn.previous.log` per
    /// attempt), written only when the directory and file match `owner`
    /// exactly.
    File { state: PathBuf, owner: u32 },
}

pub struct Launch<C = PathBuf> {
    pub openvpn: PathBuf,
    pub config: C,
    pub dev: Option<String>,
    pub signatures: Signatures,
    pub extra: Vec<OsString>,
    pub env: Vec<(OsString, OsString)>,
    /// `Some` pipes openvpn's stdout/stderr through the bounded redacted
    /// diagnostic writer; `None` keeps them discarded (`Stdio::null()`).
    pub log: Option<LogTarget>,
}

/// Signature schemes the token may be asked for in the TLS handshake.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Signatures {
    /// PKCS#1 v1.5 or RSA-PSS, so TLS 1.3 can be negotiated.
    Any,
    /// PKCS#1 v1.5 only, which caps TLS at 1.2: for tokens whose PSS
    /// signatures servers do not accept (seen with a cloud PKCS#11 token).
    Pkcs1Only,
}

/// openvpn does not limit TLS to the paddings it advertises: a server that
/// offers PSS gets picked and the handshake fails before any signature is
/// requested. OpenSSL itself is therefore told to offer only PKCS#1 v1.5.
/// This replaces the system OpenSSL configuration (and its policy) for
/// openvpn alone; `SignatureAlgorithms` also limits the server's own
/// signature, which suits the RSA servers this is meant for.
const PKCS1_ONLY: &str = "openssl_conf = vpnt\n[vpnt]\nssl_conf = vpnt_ssl\n\
    [vpnt_ssl]\nsystem_default = vpnt_tls\n[vpnt_tls]\nMaxProtocol = TLSv1.2\n\
    SignatureAlgorithms = RSA+SHA256:RSA+SHA384:RSA+SHA512\n\
    ClientSignatureAlgorithms = RSA+SHA256:RSA+SHA384:RSA+SHA512\n";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Progress {
    Up(NetworkConfig),
    Down,
    BadNetwork(NetworkError),
    AwaitingApproval,
    State(State),
    Restarting { state: State, epoch: u64 },
    Refused(SignError),
}

/// Who acknowledges a management restart before openvpn may sign again.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RestartPolicy {
    /// Release the hold as soon as `Restarting` is published. This keeps the
    /// pre-VPT-19 macOS behavior (`>HOLD` answered at once).
    #[default]
    Immediate,
    /// The controller withdraws the network and calls
    /// `Session::release_restart_hold(epoch)`; Linux uses this policy.
    Caller,
    /// Stop the session if the caller does not acknowledge the withdrawal.
    CallerOrStop,
}

const RESTART_HOLD_TIMEOUT: Duration = Duration::from_secs(10);
const MANAGEMENT_STOP_TIMEOUT: Duration = Duration::from_secs(2);

/// Whether a reconnect that stalls in `AUTH` gets one restart request.
///
/// The server knows a negotiation by the address its first packets came from.
/// When the way out changes after that, as on a swap from Wi-Fi to cable, it
/// discards everything else and openvpn waits the whole `hand-window`. Lost
/// packets alone also leave `AUTH` silent, but openvpn recovers from them, and
/// a restart would only ask the user for one more approval. So the restart
/// needs both: the silence, and a local address towards the server that is not
/// the one the negotiation started with.
///
/// The Linux controller enables it; every other caller leaves it disabled.
#[derive(Clone)]
pub struct StallRestart(Option<StallRule>);

#[derive(Clone)]
struct StallRule {
    timeout: Duration,
    /// How often to look again once the silence is long enough.
    recheck: Duration,
    egress: Arc<dyn Fn(Ipv4Addr) -> Option<IpAddr> + Send + Sync>,
    /// The time the rule counts in, so a test does not depend on how fast the
    /// machine is.
    now: Arc<dyn Fn() -> Instant + Send + Sync>,
}

impl StallRestart {
    /// No restart is ever requested.
    pub fn disabled() -> Self {
        Self(None)
    }

    /// One restart request per reconnect, after 15 s without progress.
    pub fn enabled() -> Self {
        Self(Some(StallRule {
            timeout: Duration::from_secs(15),
            recheck: Duration::from_secs(1),
            egress: Arc::new(egress_address),
            now: Arc::new(Instant::now),
        }))
    }
}

/// The local address the system uses now to reach `server`. Connecting a UDP
/// socket only asks for the route; no packet leaves.
fn egress_address(server: Ipv4Addr) -> Option<IpAddr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((server, 9)).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

/// The negotiation of a reconnect while it is in `AUTH`.
struct Negotiation {
    from: IpAddr,
    progress: Instant,
    check_at: Instant,
}

/// The stall clock inside `drive_with_approval`. It never runs while the user
/// approves a signature: the management loop spends that time in the signer.
struct StallState {
    rule: Option<StallRule>,
    /// Where the last established connection went.
    server: Option<Ipv4Addr>,
    reconnecting: bool,
    used: bool,
    negotiation: Option<Negotiation>,
}

impl StallState {
    fn new(StallRestart(rule): StallRestart) -> Self {
        Self {
            rule,
            server: None,
            reconnecting: false,
            used: false,
            negotiation: None,
        }
    }

    /// How long the next read may block before the clock must wake the
    /// loop: `None` blocks without a deadline.
    fn read_timeout(&self) -> Option<Duration> {
        let check_at = self.negotiation.as_ref()?.check_at;
        let now = (self.rule.as_ref()?.now)();
        let remaining = check_at.saturating_duration_since(now);
        Some(remaining.max(Duration::from_millis(1)))
    }

    /// Spends the one restart and returns the whole seconds without progress,
    /// when the clock is due and the way to the server has changed.
    fn fire_due(&mut self) -> Option<u64> {
        let (rule, server) = (self.rule.as_ref()?, self.server?);
        let negotiation = self.negotiation.as_mut()?;
        let now = (rule.now)();
        if now < negotiation.check_at {
            return None;
        }
        // Without a route there is nothing to restart into yet.
        if (rule.egress)(server).is_none_or(|from| from == negotiation.from) {
            negotiation.check_at = now + rule.recheck;
            return None;
        }
        let silence = now.duration_since(negotiation.progress).as_secs();
        self.used = true;
        self.negotiation = None;
        Some(silence)
    }

    fn on_state(&mut self, state: &State) {
        match state.phase {
            management::Phase::Auth if self.negotiation.is_some() => self.on_progress(),
            management::Phase::Auth => self.negotiation = self.begin(),
            phase => {
                self.negotiation = None;
                match phase {
                    management::Phase::Connected => {
                        self.server = state.remote_ipv4;
                        self.reconnecting = false;
                        self.used = false;
                    }
                    management::Phase::Reconnecting => self.reconnecting = true,
                    _ => {}
                }
            }
        }
    }

    fn begin(&self) -> Option<Negotiation> {
        let (rule, server) = (self.rule.as_ref()?, self.server?);
        if !self.reconnecting || self.used {
            return None;
        }
        let from = (rule.egress)(server)?;
        let progress = (rule.now)();
        Some(Negotiation {
            from,
            progress,
            check_at: progress + rule.timeout,
        })
    }

    /// The token answered: the silence counts from here.
    fn on_progress(&mut self) {
        if let (Some(rule), Some(negotiation)) = (&self.rule, &mut self.negotiation) {
            negotiation.progress = (rule.now)();
            negotiation.check_at = negotiation.progress + rule.timeout;
        }
    }

    /// The driver asked openvpn to leave: nothing may restart it any more.
    fn end(&mut self) {
        self.rule = None;
        self.negotiation = None;
    }
}

struct RestartHold {
    policy: RestartPolicy,
    state: Mutex<RestartHoldState>,
    changed: Condvar,
    deadline_stop: OnceLock<io::Result<()>>,
}

#[derive(Default)]
struct RestartHoldState {
    pending: Option<u64>,
    stopped: bool,
    deadline: Option<Instant>,
    timed_out: bool,
    /// Test seam: the management thread is parked in `await_withdrawal` under
    /// `RestartPolicy::Caller`. Written under this lock, which the wait gives
    /// up only by parking, so a test that reads `true` knows the thread has
    /// done everything it does before the withdrawal. `CallerOrStop` does not
    /// write it: `deadline` already tells when that wait started.
    #[cfg(test)]
    parked: bool,
}

impl RestartHold {
    fn new(policy: RestartPolicy) -> Self {
        Self {
            policy,
            state: Mutex::new(RestartHoldState::default()),
            changed: Condvar::new(),
            deadline_stop: OnceLock::new(),
        }
    }

    fn progress(&self, state: State) -> Progress {
        match state.phase {
            management::Phase::Reconnecting => {
                let epoch = self.begin();
                if self.policy == RestartPolicy::Immediate {
                    self.release(epoch);
                }
                Progress::Restarting { state, epoch }
            }
            _ => Progress::State(state),
        }
    }

    fn begin(&self) -> u64 {
        // A notification from a retired session must not match a new session's hold.
        static NEXT_EPOCH: AtomicU64 = AtomicU64::new(1);
        let epoch = NEXT_EPOCH.fetch_add(1, Ordering::Relaxed);
        let mut state = lock(&self.state);
        state.pending = Some(epoch);
        state.deadline = None;
        epoch
    }

    fn release(&self, epoch: u64) {
        let mut state = lock(&self.state);
        if state.pending == Some(epoch)
            && (self.policy != RestartPolicy::CallerOrStop
                || !state.stopped
                    && state
                        .deadline
                        .is_none_or(|deadline| Instant::now() < deadline))
        {
            state.pending = None;
            self.changed.notify_one();
        }
    }

    fn stop(&self) -> bool {
        let mut state = lock(&self.state);
        state.stopped = true;
        self.changed.notify_one();
        state.timed_out
    }

    /// Waits until the pending restart, if any, has its routes withdrawn.
    /// Returns false when the session is stopping.
    fn await_withdrawal(&self, control: &Mutex<UnixStream>) -> bool {
        if self.policy == RestartPolicy::CallerOrStop {
            return self.await_withdrawal_or_stop(control);
        }
        let (mut state, _) = self
            .changed
            .wait_timeout_while(lock(&self.state), RESTART_HOLD_TIMEOUT, |state| {
                let held = !state.stopped && state.pending.is_some();
                #[cfg(test)]
                {
                    state.parked = held;
                }
                held
            })
            .unwrap_or_else(|error| error.into_inner());
        // The timeout ends the wait with the condition still true.
        #[cfg(test)]
        {
            state.parked = false;
        }
        if state.stopped {
            return false;
        }
        // Duplicate HOLD records for this epoch share its result, including timeout.
        state.pending = None;
        true
    }

    fn await_withdrawal_or_stop(&self, control: &Mutex<UnixStream>) -> bool {
        let mut state = lock(&self.state);
        loop {
            if state.stopped || state.pending.is_none() {
                return !state.stopped;
            }
            let deadline = *state
                .deadline
                .get_or_insert_with(|| Instant::now() + RESTART_HOLD_TIMEOUT);
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                // Resolve the deadline and acknowledgements under the same lock.
                state.stopped = true;
                state.timed_out = true;
                drop(state);
                if let Err(error) =
                    self.stop_after_timeout(control, Instant::now() + MANAGEMENT_STOP_TIMEOUT)
                {
                    eprintln!("ovpn_restart_stop_failed: {:?}", error.kind());
                }
                return false;
            }
            (state, _) = self
                .changed
                .wait_timeout(state, remaining)
                .unwrap_or_else(|error| error.into_inner());
        }
    }

    fn stop_after_timeout(&self, control: &Mutex<UnixStream>, deadline: Instant) -> io::Result<()> {
        // The management thread and any concurrent stop share one bounded write.
        match self
            .deadline_stop
            .get_or_init(|| terminate_with_deadline(control, deadline))
        {
            Ok(()) => Ok(()),
            Err(error) => Err(error
                .raw_os_error()
                .map_or_else(|| error.kind().into(), io::Error::from_raw_os_error)),
        }
    }

    fn send_release(&self, control: &Mutex<UnixStream>) {
        if self.await_withdrawal(control) {
            self.send_unless_stopped(control, management::HOLD_RELEASE);
        }
    }

    /// Orders the write with TERMINATE without holding the gate during I/O.
    fn send_unless_stopped(&self, control: &Mutex<UnixStream>, text: &str) {
        let mut writer = lock(control);
        let stopped = lock(&self.state).stopped;
        if !stopped {
            let _ = writer.write_all(text.as_bytes());
        }
    }
}

struct RestartHoldOwner(Arc<RestartHold>);

impl Drop for RestartHoldOwner {
    fn drop(&mut self) {
        self.0.stop();
    }
}

#[derive(Debug)]
pub struct Outcome {
    /// Last reason openvpn gave for leaving or restarting the session.
    pub reason: Option<Reason>,
    pub status: ExitStatus,
}

pub struct Session {
    openvpn: Openvpn,
    /// Child identity, zeroed as soon as this session reaps the child.
    pid: Arc<AtomicU32>,
    control: Arc<Mutex<UnixStream>>,
    reason: Arc<Mutex<Option<Reason>>>,
    worker: JoinHandle<()>,
    /// Disconnects when the management thread ends.
    finished: mpsc::Receiver<()>,
    progress: mpsc::Receiver<Progress>,
    approval_pending: Arc<AtomicBool>,
    log_pipe: Option<crate::connection::ssl_output::DiagnosticPipe>,
    restart_hold: RestartHoldOwner,
    _directory: PrivateDir,
    exit_observed: Mutex<Option<Instant>>,
    /// Test seam: the drain decision `wait` makes (see `DrainDecision`),
    /// shared with the holder of the session so the record outlives `wait`,
    /// which consumes the session.
    #[cfg(all(test, target_os = "linux"))]
    drain_record: Arc<Mutex<Option<DrainDecision>>>,
    /// Test seam: the drain decision each `exit_seen` call makes (see
    /// `DrainDecision`), one entry per call, shared with the holder so the
    /// records outlive the calls.
    #[cfg(all(test, target_os = "linux"))]
    exit_seen_drain_records: Arc<Mutex<Vec<DrainDecision>>>,
    #[cfg(target_os = "macos")]
    exit_watch: Mutex<Option<ExitWatch>>,
}

/// macOS exit observation without a reap: a one-shot kqueue registration on
/// the child's PID. `Session::wait` remains the only owner of the final status.
#[cfg(target_os = "macos")]
struct ExitWatch {
    fd: OwnedFd,
    pid: u32,
    exited: bool,
}
#[cfg(target_os = "macos")]
impl ExitWatch {
    fn new(pid: u32) -> Option<Self> {
        // SAFETY: kqueue creates a descriptor with no pointer arguments.
        let fd = unsafe { libc::kqueue() };
        if fd < 0 {
            return None;
        }
        // SAFETY: transfer the fresh descriptor to exactly one owner.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let event = libc::kevent {
            ident: pid as usize,
            filter: libc::EVFILT_PROC,
            flags: libc::EV_ADD | libc::EV_ONESHOT,
            fflags: libc::NOTE_EXIT,
            data: 0,
            udata: ptr::null_mut(),
        };
        // SAFETY: one valid registration, no output buffer or wait requested.
        if unsafe { libc::kevent(fd.as_raw_fd(), &event, 1, ptr::null_mut(), 0, ptr::null()) } < 0 {
            // This PID belongs to a child this session has not reaped: ESRCH
            // means it is already a zombie, so its exit has happened.
            return (io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)).then_some(
                Self {
                    fd,
                    pid,
                    exited: true,
                },
            );
        }
        Some(Self {
            fd,
            pid,
            exited: false,
        })
    }
    fn exited(&mut self) -> Option<bool> {
        if self.exited {
            return Some(true);
        }
        // SAFETY: an all-zero kevent is a valid output buffer.
        let mut event: libc::kevent = unsafe { std::mem::zeroed() };
        let timeout = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: one valid output event and a nonblocking timeout.
        let count =
            unsafe { libc::kevent(self.fd.as_raw_fd(), ptr::null(), 0, &mut event, 1, &timeout) };
        if count < 0 {
            return (io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH))
                .then_some(true);
        }
        if count == 1
            && (event.ident != self.pid as usize
                || event.flags & libc::EV_ERROR != 0
                || event.fflags & libc::NOTE_EXIT == 0)
        {
            return None;
        }
        self.exited = count == 1;
        Some(self.exited)
    }
}

impl Session {
    /// Compatibility entry point: on Linux the child receives SIGTERM when the
    /// thread calling this method dies, and the caller acknowledges restarts.
    /// Elsewhere it uses the temp directory and the immediate-release policy.
    pub fn start<C: Into<ConfigSource>>(
        launch: Launch<C>,
        signer: impl Signer,
    ) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        let (base, policy) = (PathBuf::from("/tmp"), RestartPolicy::Caller);
        #[cfg(not(target_os = "linux"))]
        let (base, policy) = (std::env::temp_dir(), RestartPolicy::default());
        Self::start_with(launch, signer, &base, policy)
    }

    /// Starts a session with the base directory and restart policy chosen by
    /// the caller. Both are kept out of `Launch` so existing launchers compile.
    /// The stall restart stays disabled.
    pub fn start_with<C: Into<ConfigSource>>(
        launch: Launch<C>,
        signer: impl Signer,
        base: &Path,
        restart_policy: RestartPolicy,
    ) -> io::Result<Self> {
        Self::start_with_stall(
            launch,
            signer,
            base,
            restart_policy,
            StallRestart::disabled(),
        )
    }

    /// Like `start_with`, with the stall restart the caller enables.
    pub fn start_with_stall<C: Into<ConfigSource>>(
        launch: Launch<C>,
        signer: impl Signer,
        base: &Path,
        restart_policy: RestartPolicy,
        stall: StallRestart,
    ) -> io::Result<Self> {
        let config = launch.config.into();
        let log_target = launch.log.clone();
        #[cfg(not(target_os = "linux"))]
        let base = {
            let canonical = super::private_dir::validate_base(base)?;
            super::private_dir::check_socket_limit(&canonical)?;
            canonical
        };
        // Before any socket, process or profile file is created: without a
        // known version the session must not open OpenVPN at all.
        let version = version_for(&launch.openvpn, &Diagnostics::Engine)?;
        #[cfg(target_os = "linux")]
        let directory = PrivateDir::create(base)?;
        #[cfg(not(target_os = "linux"))]
        let directory = PrivateDir::create(&base)?;
        #[cfg(not(target_os = "linux"))]
        let config_path = match &config {
            // Legacy path callers still get the private, verified file; Linux
            // keeps its sealed descriptor and never reaches this branch.
            ConfigSource::Path(path) => {
                write_private_config(&directory.path, &inspect_path_bytes(path)?)?
            }
            ConfigSource::Private(bytes) => write_private_config(&directory.path, bytes)?,
        };
        let socket = directory.path.join("management");
        let listener = UnixListener::bind(&socket)?;
        let mut command = Command::new(&launch.openvpn);
        command.arg("--config");
        #[cfg(target_os = "linux")]
        match &config {
            ConfigSource::Path(path) => {
                command.arg(path);
            }
            ConfigSource::Sealed(_) => {
                command.arg("/dev/fd/3");
            }
        }
        // Both macOS branches hand the child the file this session wrote and
        // verified; the original profile path never reaches the argv.
        #[cfg(not(target_os = "linux"))]
        command.arg(&config_path);
        if let Some(dev) = &launch.dev {
            command.args(["--dev", dev, "--dev-type", "tun", "--disable-dco"]);
        }
        command
            .arg("--management")
            .arg(&socket)
            .arg("unix")
            .args([
                "--management-client",
                "--management-hold",
                "--management-up-down",
            ])
            .args(["--management-external-cert", "vpnt"])
            .args(["--route-noexec", "--ifconfig-noexec"])
            .envs(launch.env.iter().map(|(key, value)| (key, value)))
            .stdin(Stdio::null())
            .stdout(if log_target.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stderr(if log_target.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            });
        add_extra_options(&mut command, &launch.extra, version);
        command.args(["--remote-cert-tls", "server"]);
        match launch.signatures {
            Signatures::Any => {
                command.args(["--management-external-key", "pkcs1", "pss"]);
            }
            Signatures::Pkcs1Only => {
                let config = directory.path.join("openssl.cnf");
                fs::write(&config, PKCS1_ONLY)?;
                // After the profile and the extras, so a profile asking for
                // TLS 1.3 cannot bring back the PSS handshake.
                command
                    .args(["--management-external-key", "pkcs1"])
                    .args(["--tls-version-max", "1.2"])
                    .env("OPENSSL_CONF", config);
            }
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            use std::os::unix::process::CommandExt;
            let config_fd = match &config {
                ConfigSource::Path(_) => None,
                ConfigSource::Sealed(fd) => {
                    let seals = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GET_SEALS) };
                    let required = libc::F_SEAL_WRITE
                        | libc::F_SEAL_GROW
                        | libc::F_SEAL_SHRINK
                        | libc::F_SEAL_SEAL;
                    if seals < 0 || seals & required != required {
                        return Err(io::ErrorKind::InvalidInput.into());
                    }
                    Some(fd.as_raw_fd())
                }
            };
            let parent = unsafe { libc::getpid() };
            // With pre_exec, spawn waits for fork/exec via its CLOEXEC pipe,
            // keeping this calling thread alive through prctl. getppid checks
            // process death between fork and prctl.
            unsafe {
                command.pre_exec(move || {
                    if let Some(fd) = config_fd
                        && (libc::dup2(fd, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0)
                    {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::getppid() != parent {
                        return Err(io::Error::other("parent exited"));
                    }
                    Ok(())
                });
            }
        }
        // No PDEATHSIG outside Linux: the macOS controller owns the Child and
        // supervises it; this session only spawns and keeps it (VPT-19).
        // Logging never fails setup: a refused log keeps the pipes drained
        // and discarded, and the session proceeds exactly as without a log.
        let mut log_pipe = log_target.as_ref().map(|target| {
            let LogTarget::File { state, owner } = target;
            let _ = crate::connection::ssl_output::prepare_openvpn_log(state, *owner);
            crate::connection::ssl_output::DiagnosticPipe::open(
                state,
                *owner,
                crate::connection::ssl_output::OPENVPN_LOG_NAMES,
            )
        });
        let mut openvpn = Openvpn::new(command.spawn()?);
        if let Some(pipe) = &mut log_pipe {
            if let Some(stdout) = openvpn.child.stdout.take() {
                let _ = pipe.attach(stdout);
            }
            if let Some(stderr) = openvpn.child.stderr.take() {
                let _ = pipe.attach(stderr);
            }
        }
        let pid = Arc::clone(&openvpn.identity);
        let stream = accept(&listener, &mut openvpn)?;
        drop(listener);
        let _ = fs::remove_file(&socket);
        let control_stream = stream.try_clone()?;
        // macOS refuses SO_SNDTIMEO with EINVAL once openvpn has already
        // closed its end; writes to such a peer fail at once, so the session
        // goes on and reports the exit. Any other error still aborts.
        if let Err(error) = control_stream.set_write_timeout(Some(Duration::from_secs(2)))
            && error.raw_os_error() != Some(libc::EINVAL)
        {
            return Err(error);
        }
        let control = Arc::new(Mutex::new(control_stream));
        let reason = Arc::default();
        let (sender, progress) = mpsc::channel();
        let (writer, last_reason) = (Arc::clone(&control), Arc::clone(&reason));
        let (done, finished) = mpsc::channel();
        let approval_pending = Arc::new(AtomicBool::new(false));
        let approval = Arc::clone(&approval_pending);
        let restart_hold = RestartHoldOwner(Arc::new(RestartHold::new(restart_policy)));
        let management_hold = Arc::clone(&restart_hold.0);
        let worker = thread::Builder::new()
            .name("vpnt-ovpn-management".into())
            .spawn(move || {
                let _done = done;
                drive_with_approval(
                    stream,
                    &writer,
                    signer,
                    &sender,
                    &last_reason,
                    &approval,
                    Some(&management_hold),
                    &Diagnostics::Engine,
                    stall,
                );
            })?;
        Ok(Self {
            openvpn,
            pid,
            control,
            reason,
            worker,
            finished,
            progress,
            approval_pending,
            log_pipe,
            restart_hold,
            _directory: directory,
            exit_observed: Mutex::new(None),
            #[cfg(all(test, target_os = "linux"))]
            drain_record: Arc::new(Mutex::new(None)),
            #[cfg(all(test, target_os = "linux"))]
            exit_seen_drain_records: Arc::new(Mutex::new(Vec::new())),
            #[cfg(target_os = "macos")]
            exit_watch: Mutex::new(None),
        })
    }

    /// The private directory owned by this session, for the macOS journal.
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn directory(&self) -> &Path {
        &self._directory.path
    }

    /// Identity of the openvpn child until this session reaps it. Read it
    /// only to identify the process (PID, start and executable) before the
    /// reap: signalling and killing stay with `Session`, and no caller may
    /// signal through this PID.
    pub fn pid(&self) -> Option<u32> {
        let pid = self.pid.load(Ordering::Acquire);
        (pid != 0).then_some(pid)
    }

    fn exit_seen(&self) -> Option<Option<Reason>> {
        let first = *lock(&self.exit_observed).get_or_insert_with(Instant::now);
        self.restart_hold.0.stop();
        let decided_at = Instant::now();
        let remaining = (first + DRAIN_TIMEOUT).saturating_duration_since(decided_at);
        // Record the budget actually handed to the recv_timeout below, not a
        // copy of the formula, like `wait` does.
        #[cfg(all(test, target_os = "linux"))]
        lock(&self.exit_seen_drain_records).push(DrainDecision {
            first,
            decided_at,
            drain_end: decided_at + remaining,
        });
        let _ = self.finished.recv_timeout(remaining);
        Some(*lock(&self.reason))
    }

    /// Observe exit without reaping; `wait` still owns the final status.
    #[cfg(target_os = "linux")]
    pub fn exited(&self) -> Option<Option<Reason>> {
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                self.openvpn.child.id(),
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if result == 0 && unsafe { info.si_pid() } != 0 {
            self.exit_seen()
        } else {
            None
        }
    }

    /// Observe exit without reaping; `wait` still owns the final status.
    #[cfg(target_os = "macos")]
    pub fn exited(&self) -> Option<Option<Reason>> {
        let pid = self.pid()?;
        let mut watch = lock(&self.exit_watch);
        if watch.is_none() {
            *watch = ExitWatch::new(pid);
        }
        match watch.as_mut()?.exited()? {
            true => self.exit_seen(),
            false => None,
        }
    }

    /// Reap the child through its owner, which invalidates `pid()` on every
    /// successful reap, including the ones in `accept` and `Drop`.
    fn reap(&mut self) -> io::Result<ExitStatus> {
        self.openvpn.reap()
    }

    pub fn progress(&self) -> &mpsc::Receiver<Progress> {
        &self.progress
    }

    pub fn approval_pending(&self) -> bool {
        self.approval_pending.load(Ordering::Acquire)
    }

    /// Acknowledges the withdrawal for one management restart notification.
    /// A caller using `RestartPolicy::Immediate` has nothing to acknowledge.
    pub fn release_restart_hold(&self, epoch: u64) {
        self.restart_hold.0.release(epoch);
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn restart_hold_expired(&self) -> bool {
        lock(&self.restart_hold.0.state).timed_out
    }

    /// Asks openvpn to leave, notifying the server.
    pub fn stop(&self) -> io::Result<()> {
        let deadline = Instant::now() + MANAGEMENT_STOP_TIMEOUT;
        // A pending withdrawal must not keep the management thread parked
        // while TERMINATE is written, on any platform.
        if self.restart_hold.0.stop() {
            return self
                .restart_hold
                .0
                .stop_after_timeout(&self.control, deadline);
        }
        terminate_with_deadline(&self.control, deadline)
    }

    /// Returns once openvpn has exited and its last lines were read, so a
    /// refusal reported just before the exit is not lost. A signature still
    /// waiting for the user does not hold this up: that thread is cut off and
    /// finishes on its own, while its C_Sign stays pending in the module until
    /// the token gives up (cryptoki exposes no C_SessionCancel).
    pub fn wait(mut self) -> io::Result<Outcome> {
        let status = self.reap()?;
        // The drain budget counts from the first time the exit was seen, so an
        // exit already observed (and waited for) by `exited` is not waited
        // for again here.
        let (first, decided_at, drain) = {
            let first = *lock(&self.exit_observed).get_or_insert_with(Instant::now);
            let decided_at = Instant::now();
            let remaining = (first + DRAIN_TIMEOUT).saturating_duration_since(decided_at);
            (first, decided_at, remaining)
        };
        // Record the budget actually handed to the wait below, not a copy of
        // the formula, so the cleanup proof checks what `wait` really waits.
        #[cfg(all(test, target_os = "linux"))]
        {
            *lock(&self.drain_record) = Some(DrainDecision {
                first,
                decided_at,
                drain_end: decided_at + drain,
            });
        }
        #[cfg(not(all(test, target_os = "linux")))]
        let _ = (first, decided_at);
        self.restart_hold.0.stop();
        match self.finished.recv_timeout(drain) {
            Err(RecvTimeoutError::Timeout) => {
                let _ = lock(&self.control).shutdown(Shutdown::Both);
            }
            _ => {
                let _ = self.worker.join();
            }
        }
        if let Some(log) = self.log_pipe.as_mut() {
            log.finish();
        }
        let reason = *lock(&self.reason);
        Ok(Outcome { reason, status })
    }

    /// Test seam: the shared record of the drain decision `wait` makes, for
    /// the cleanup proof (see `DrainDecision`).
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn drain_record(&self) -> Arc<Mutex<Option<DrainDecision>>> {
        Arc::clone(&self.drain_record)
    }

    /// Test seam: the shared records of the drain decisions each `exit_seen`
    /// call made, one entry per call (see `DrainDecision`).
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn exit_seen_drain_records(&self) -> Arc<Mutex<Vec<DrainDecision>>> {
        Arc::clone(&self.exit_seen_drain_records)
    }
}

/// Owns the openvpn child and the identity shared with `Session`. All reaps
/// go through this owner so a collected PID is never left in `pid()`: the OS
/// may reuse it, and identity reads must never act on a different process.
struct Openvpn {
    child: Child,
    identity: Arc<AtomicU32>,
}

impl Openvpn {
    fn new(child: Child) -> Self {
        let identity = Arc::new(AtomicU32::new(child.id()));
        Self { child, identity }
    }

    /// The single point that reaps the child and invalidates its identity.
    fn reap(&mut self) -> io::Result<ExitStatus> {
        let status = self.child.wait()?;
        self.identity.store(0, Ordering::Release);
        Ok(status)
    }

    fn try_reap(&mut self) -> io::Result<Option<ExitStatus>> {
        let status = self.child.try_wait()?;
        if status.is_some() {
            self.identity.store(0, Ordering::Release);
        }
        Ok(status)
    }
}

/// Kills and reaps openvpn unless it already exited, on every early return.
impl Drop for Openvpn {
    fn drop(&mut self) {
        if let Ok(None) = self.try_reap() {
            let _ = self.child.kill();
            let _ = self.reap();
        }
    }
}

/// Compatibility path for callers that only have a profile path: admit and
/// normalize it here, then let `write_private_config` own the openvpn copy.
#[cfg(not(target_os = "linux"))]
fn inspect_path_bytes(path: &Path) -> io::Result<Vec<u8>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    const LIMIT: u64 = 256 * 1024;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "OVPN profile failed the owner, mode or link check",
        ));
    }
    let mut bytes = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "OVPN profile is too large",
        ));
    }
    let inspected = super::profile::inspect(&bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "OVPN profile rejected by inspection",
        )
    })?;
    Ok(inspected.normalized.into_bytes())
}

/// Writes inspected bytes once into the private session directory. The file is
/// re-opened without following links and checked before its path reaches
/// `--config`; nothing outside this directory is ever used as the config.
#[cfg(not(target_os = "linux"))]
fn write_private_config(directory: &Path, bytes: &[u8]) -> io::Result<PathBuf> {
    use std::os::unix::fs::OpenOptionsExt;
    let path = directory.join("config");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(&path)?;
    file.write_all(bytes)?;
    drop(file);
    verify_private_config(&path, bytes)?;
    Ok(path)
}

#[cfg(not(target_os = "linux"))]
fn verify_private_config(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "private config failed the owner, mode or link check",
        ));
    }
    let mut content = Vec::new();
    file.take(bytes.len() as u64 + 1)
        .read_to_end(&mut content)?;
    if content != bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "private config content changed",
        ));
    }
    Ok(())
}

fn accept(listener: &UnixListener, openvpn: &mut Openvpn) -> io::Result<UnixStream> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                return Ok(stream);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if let Some(status) = openvpn.try_reap()? {
                    return Err(io::Error::other(format!(
                        "openvpn exited before connecting ({status})"
                    )));
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "openvpn did not connect",
                    ));
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => return Err(error),
        }
    }
}

/// Where the driver's diagnostic lines go. Production records through the
/// engine's `ENGINE` sink — the same sink the engine prepares for
/// `<app_dir>/logs/helper.log` (the fallback is stderr) — so the UP lines
/// arrive in helper.log like the engine's own lines. Tests inject a sink
/// they prepared, because the global is shared by parallel tests: the same
/// seam the Linux controller's `Diagnostics` uses
/// (`controller/linux/ovpn.rs`).
enum Diagnostics {
    /// The engine's shared `ENGINE` sink.
    Engine,
    /// A prepared sink injected by a test.
    #[cfg(test)]
    Injected(Mutex<crate::diagnostic_sink::StderrSink>),
}

impl Diagnostics {
    /// Records one diagnostic line. Never blocks the driver: the sink drops
    /// a line it cannot admit.
    fn record(&self, line: String) {
        match self {
            Self::Engine => {
                let mut sink = &crate::diagnostic_sink::ENGINE;
                crate::diagnostic_sink::Sink::record(&mut sink, line);
            }
            #[cfg(test)]
            Self::Injected(sink) => {
                let sink = sink.lock().unwrap_or_else(|error| error.into_inner());
                let mut reference: &crate::diagnostic_sink::StderrSink = &sink;
                crate::diagnostic_sink::Sink::record(&mut reference, line);
            }
        }
    }
}

#[cfg(test)]
fn drive_with_stall(
    stream: UnixStream,
    control: &Mutex<UnixStream>,
    signer: impl Signer,
    progress: &mpsc::Sender<Progress>,
    reason: &Mutex<Option<Reason>>,
    diagnostics: &Diagnostics,
    stall: StallRestart,
) {
    drive_with_approval(
        stream,
        control,
        signer,
        progress,
        reason,
        &AtomicBool::new(false),
        None,
        diagnostics,
        stall,
    );
}

// The management loop carries the session's whole conversation state; the
// diagnostics sink is one more piece of it, as in the engine's dispatch.
#[allow(clippy::too_many_arguments)]
fn drive_with_approval(
    stream: UnixStream,
    control: &Mutex<UnixStream>,
    mut signer: impl Signer,
    progress: &mpsc::Sender<Progress>,
    reason: &Mutex<Option<Reason>>,
    approval_pending: &AtomicBool,
    restart_hold: Option<&RestartHold>,
    diagnostics: &Diagnostics,
    stall: StallRestart,
) {
    let mut reader = BufReader::new(stream);
    let mut line = Vec::new();
    let mut stall = StallState::new(stall);
    // A refused signature is terminal for this session: a remaining request
    // must not reach the signer, announce a second approval or start another
    // approval. The flag lives here, in the one driver loop of the session,
    // and a new connection starts with it clear.
    let mut signature_refused = false;
    // A failed write means openvpn is gone; its last lines are still worth
    // reading, so writes never end the loop, only the end of the stream does.
    let _ = send(control, management::VERSION).and_then(|()| send(control, management::STATE_ON));
    let mut block: Option<Option<Vec<(String, String)>>> = None;
    loop {
        // Wake at the stall deadline only when the clock is armed; any
        // other wait blocks. A partial line stays in `line` across a wake,
        // and the next read completes it.
        let _ = reader.get_ref().set_read_timeout(stall.read_timeout());
        match management::read_line(&mut reader, &mut line) {
            Ok(management::ReadLine::Line) => {}
            Ok(management::ReadLine::Timeout) => {
                if let Some(seconds) = stall.fire_due() {
                    diagnostics.record(format!(
                        "vpnt: ovpn negotiation stalled on a new route: restart requested after {seconds}s"
                    ));
                    match restart_hold {
                        Some(hold) => hold.send_unless_stopped(control, management::SIGNAL_USR1),
                        None => drop(send(control, management::SIGNAL_USR1)),
                    }
                }
                continue;
            }
            _ => break,
        }
        let event = management::parse(&line);
        // Only a completed line is consumed; a timeout above kept the
        // partial bytes in `line` for the next read.
        line.clear();
        if let Event::Env { key, value } = event {
            if let Some(Some(pairs)) = &mut block {
                if pairs.len() == 1024 {
                    diagnostics.record("vpnt: ovpn up refused: TooLarge fields=1024".to_owned());
                    let _ = progress.send(Progress::BadNetwork(NetworkError::TooLarge));
                    stall.end();
                    let _ = send(control, management::TERMINATE);
                    block = Some(None);
                } else {
                    pairs.push((key, value));
                }
            }
            continue;
        }
        // Inside an UP block only well-formed lines may close it; anything
        // malformed (a broken UPDOWN record or any unparsable line) rejects it.
        if matches!(event, Event::MalformedEnv | Event::Malformed) {
            if matches!(block, Some(Some(_))) {
                // The line itself is never logged: it is unparsed peer input.
                diagnostics.record("vpnt: ovpn up refused: Malformed malformed_line".to_owned());
                let _ = progress.send(Progress::BadNetwork(NetworkError::Malformed));
                stall.end();
                let _ = send(control, management::TERMINATE);
                block = Some(None);
            }
            continue;
        }
        if let Some(Some(pairs)) = block.take() {
            // openvpn ends every UP block with >UPDOWN:ENV,END. Any other line
            // before it means the block is incomplete or forged: never publish
            // the pairs read so far. The line itself is then handled normally.
            if event == Event::EnvEnd {
                match network::from_env(&pairs) {
                    Ok(config) => {
                        // One line per accepted UP block, with the same
                        // bounded summary the refused line carries, so a
                        // successful attempt can be compared against the
                        // failed ones.
                        diagnostics.record(format!(
                            "vpnt: ovpn up accepted {}",
                            network::up_summary(&pairs)
                        ));
                        let _ = progress.send(Progress::Up(config));
                    }
                    Err(error) => {
                        diagnostics.record(format!(
                            "vpnt: ovpn up refused: {error:?} {}",
                            network::up_summary(&pairs)
                        ));
                        let _ = progress.send(Progress::BadNetwork(error));
                        stall.end();
                        let _ = send(control, management::TERMINATE);
                    }
                }
            } else {
                diagnostics.record("vpnt: ovpn up refused: Malformed incomplete_block".to_owned());
                let _ = progress.send(Progress::BadNetwork(NetworkError::Malformed));
                stall.end();
                let _ = send(control, management::TERMINATE);
            }
        }
        let reply = match event {
            Event::Up => {
                block = Some(Some(Vec::new()));
                None
            }
            Event::Down => {
                let _ = progress.send(Progress::Down);
                block = Some(None);
                None
            }
            Event::EnvEnd => None,
            Event::Env { .. } | Event::MalformedEnv | Event::Malformed => unreachable!(),
            Event::Hold => {
                if let Some(hold) = restart_hold {
                    hold.send_release(control);
                    continue;
                }
                Some(management::HOLD_RELEASE.to_owned())
            }
            Event::NeedCertificate => Some(match signer.certificate() {
                Ok(der) => {
                    stall.on_progress();
                    management::certificate(&der)
                }
                Err(error) => refuse(progress, error),
            }),
            Event::Sign { .. } | Event::UnreadableSign if signature_refused => {
                // Repeat the termination request while still reading shutdown events.
                Some(management::TERMINATE.to_owned())
            }
            Event::Sign { data, algorithm } => Some(match request(algorithm.as_deref(), &data) {
                Ok(padding) => {
                    // A HOLD may arrive before the restart state. The token is
                    // still called only after that restart's routes are withdrawn.
                    if let Some(hold) = restart_hold
                        && !hold.await_withdrawal(control)
                    {
                        continue;
                    }
                    approval_pending.store(true, Ordering::Release);
                    let _ = progress.send(Progress::AwaitingApproval);
                    let signature = signer.sign(padding, &data);
                    approval_pending.store(false, Ordering::Release);
                    match signature {
                        Ok(signature) => {
                            stall.on_progress();
                            management::signature(&signature)
                        }
                        Err(error) => {
                            signature_refused = true;
                            refuse(progress, error)
                        }
                    }
                }
                Err(error) => {
                    signature_refused = true;
                    refuse(progress, error)
                }
            }),
            Event::UnreadableSign => {
                signature_refused = true;
                Some(refuse(progress, SignError::Unsupported))
            }
            Event::State(state) => {
                stall.on_state(&state);
                if state.reason.is_some() {
                    *lock(reason) = state.reason;
                }
                let update = match restart_hold {
                    Some(hold) => hold.progress(state),
                    None => Progress::State(state),
                };
                let _ = progress.send(update);
                None
            }
            Event::Fatal => {
                *lock(reason) = Some(Reason::Fatal);
                None
            }
            Event::Ignored => None,
        };
        if let Some(reply) = reply {
            if reply == management::TERMINATE {
                stall.end();
            }
            let _ = send(control, &reply);
        }
    }
}

/// Validated before the user is asked to approve anything.
fn request(algorithm: Option<&str>, data: &[u8]) -> Result<Padding, SignError> {
    let padding = Padding::from_request(algorithm).map_err(|_| SignError::Unsupported)?;
    if !padding.accepts(data) {
        return Err(SignError::Unsupported);
    }
    Ok(padding)
}

/// Without a signature the handshake cannot finish, so leave instead of
/// letting openvpn retry against a token that already said no.
fn refuse(progress: &mpsc::Sender<Progress>, error: SignError) -> String {
    let _ = progress.send(Progress::Refused(error));
    management::TERMINATE.to_owned()
}

fn send(control: &Mutex<UnixStream>, text: &str) -> io::Result<()> {
    lock(control).write_all(text.as_bytes())
}

fn terminate_with_deadline(control: &Mutex<UnixStream>, deadline: Instant) -> io::Result<()> {
    loop {
        let mut control = match control.try_lock() {
            Ok(control) => control,
            Err(std::sync::TryLockError::Poisoned(error)) => error.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                    return Err(io::ErrorKind::TimedOut.into());
                };
                if remaining.is_zero() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                thread::sleep(remaining.min(Duration::from_millis(10)));
                continue;
            }
        };
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(io::ErrorKind::TimedOut.into());
        };
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        control.set_write_timeout(Some(remaining))?;
        let result = control.write_all(management::TERMINATE.as_bytes());
        drop(control);
        return result;
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
