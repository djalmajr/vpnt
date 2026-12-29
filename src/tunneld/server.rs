//! Linux socket activation, bounded admission, and versioned dialogues.
use super::admin::PolicyStore;
use super::backend::{Launch, Launcher, RUNTIME_DIRECTORY, Running, retry_cleanup};
use super::cleanup::{Reservation, Store};
use super::network::SetupCancellation;
#[cfg(test)]
use super::protocol::Prepare;
use super::protocol::{
    CLEANUP_VERSION, CleanupState, Command, ErrorCode, FrameError, InitialRequest,
    MAX_CONFIRMATION, Request, Response, ServerDecoder, State, decode_request, monotonic_ms,
    read_control, timed, write_control,
};
use crate::{helper::local_socket::peer_uid, netd::iproute::IpRoute};
use std::{
    collections::HashMap,
    ffi::OsString,
    fs::File,
    io,
    net::Shutdown,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::net::{UnixListener, UnixStream},
    },
    path::Path,
    sync::{Arc, Condvar, Mutex},
    thread,
    time::{Duration, Instant},
};

const FRAME_TIMEOUT: Duration = Duration::from_secs(5);
const RECOVERY_REPLY_TIMEOUT: Duration = Duration::from_millis(100);
const RECOVERY_RECHECK_WINDOW: Duration = Duration::from_millis(50);
const SESSION_IDLE_MS: libc::c_int = 24 * 60 * 60 * 1000;
const MAX_PER_UID: usize = 2;
const MAX_CONNECTIONS: usize = 8;
const LISTEN_FD: RawFd = 3;
const RECONCILE_MIN: Duration = Duration::from_secs(1);
const RECONCILE_MAX: Duration = Duration::from_secs(8);

enum StartupRecoveryWait {
    Ready,
    Deadline,
    PeerClosed,
}

struct Server {
    connections: Mutex<Connections>,
    policy: PolicyStore,
    launcher: Arc<dyn Launch>,
    cleanup: Option<Arc<Store>>,
    recovered: Arc<StartupRecovery>,
}

struct StartupRecovery {
    completed_at: Mutex<Option<Instant>>,
    completed: Condvar,
}

impl StartupRecovery {
    fn new(ready: bool) -> Self {
        Self {
            completed_at: Mutex::new(ready.then(Instant::now)),
            completed: Condvar::new(),
        }
    }

    fn is_ready(&self) -> bool {
        self.completed_at
            .lock()
            .expect("startup recovery")
            .is_some()
    }

    fn mark_ready(&self) {
        *self.completed_at.lock().expect("startup recovery") = Some(Instant::now());
        self.completed.notify_all();
    }

    /// Wait for startup recovery to complete, the deadline to expire, or the
    /// peer to close. The Condvar stays as the immediate recovery wake-up;
    /// the poll below only reads close indicators and never consumes data.
    fn wait_until_ready_or_closed(
        &self,
        deadline: Instant,
        stream: &UnixStream,
    ) -> StartupRecoveryWait {
        let mut completed = self.completed_at.lock().expect("startup recovery");
        loop {
            let mut peer = libc::pollfd {
                fd: stream.as_raw_fd(),
                events: libc::POLLRDHUP,
                revents: 0,
            };
            // SAFETY: poll updates one initialized descriptor owned by stream.
            let ready = unsafe { libc::poll(&mut peer, 1, 0) };
            // Queued bytes do not mean the peer closed; do not consume input.
            if ready > 0
                && peer.revents & (libc::POLLHUP | libc::POLLRDHUP | libc::POLLERR | libc::POLLNVAL)
                    != 0
            {
                return StartupRecoveryWait::PeerClosed;
            }
            if completed.is_some_and(|completed| completed < deadline) {
                return StartupRecoveryWait::Ready;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return StartupRecoveryWait::Deadline;
            }
            let wait = remaining.min(RECOVERY_RECHECK_WINDOW);
            let (guard, _) = self
                .completed
                .wait_timeout_while(completed, wait, |completed| completed.is_none())
                .expect("startup recovery");
            completed = guard;
        }
    }
}

#[derive(Default)]
struct Connections {
    active: HashMap<u32, usize>,
    rejecting: bool,
}

enum Admission {
    Session(u32),
    Busy,
}

struct Slot {
    server: Arc<Server>,
    admission: Admission,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut connections = self.server.connections.lock().expect("connection slots");
        match self.admission {
            Admission::Session(uid) => {
                let count = connections.active.get_mut(&uid).expect("reserved UID");
                *count -= 1;
                if *count == 0 {
                    connections.active.remove(&uid);
                }
            }
            Admission::Busy => connections.rejecting = false,
        }
    }
}

#[cfg(test)]
impl Default for Server {
    fn default() -> Self {
        Self::with_launcher(
            PolicyStore::unavailable_for_test(),
            Box::new(policy_dialogue_tests::Unavailable),
        )
    }
}

impl Server {
    fn new(policy: PolicyStore) -> io::Result<Self> {
        let cleanup = Arc::new(Store::open(Path::new(RUNTIME_DIRECTORY))?);
        let launcher = Arc::new(Launcher::system(IpRoute::system(), cleanup.clone()));
        let recovered = Arc::new(StartupRecovery::new(false));
        let worker = (launcher.clone(), cleanup.clone(), recovered.clone());
        thread::Builder::new()
            .name("vpnt-tunneld-recovery".into())
            .spawn(move || {
                let (launcher, cleanup, recovered) = worker;
                reconcile(
                    &recovered,
                    || launcher.recover_and_prune(Some(&cleanup)),
                    || cleanup.republish(),
                    |delay| {
                        thread::sleep(delay);
                        true
                    },
                );
            })?;
        Ok(Self {
            connections: Mutex::default(),
            policy,
            launcher,
            cleanup: Some(cleanup),
            recovered,
        })
    }

    #[cfg(test)]
    fn with_launcher(policy: PolicyStore, launcher: Box<dyn Launch>) -> Self {
        Self {
            connections: Mutex::default(),
            policy,
            launcher: Arc::from(launcher),
            cleanup: None,
            recovered: Arc::new(StartupRecovery::new(true)),
        }
    }

    fn reserve(self: &Arc<Self>, uid: u32) -> Option<Slot> {
        let mut connections = self.connections.lock().expect("connection slots");
        let count = connections.active.get(&uid).copied().unwrap_or_default();
        let admission = if count < MAX_PER_UID
            && connections.active.values().sum::<usize>() < MAX_CONNECTIONS
        {
            *connections.active.entry(uid).or_default() += 1;
            Admission::Session(uid)
        } else {
            // A separate slot lets one over-limit peer finish its hello without
            // occupying the listener or starting unbounded refusal workers.
            if connections.rejecting {
                return None;
            }
            connections.rejecting = true;
            Admission::Busy
        };
        Some(Slot {
            server: Arc::clone(self),
            admission,
        })
    }

    fn dispatch(
        self: &Arc<Self>,
        stream: UnixStream,
        identify: impl FnOnce(&UnixStream) -> io::Result<u32>,
    ) -> Option<thread::JoinHandle<()>> {
        let accepted = Instant::now();
        let uid = identify(&stream).ok()?;
        if uid == 0 {
            return None;
        }
        let slot = self.reserve(uid)?;
        match thread::Builder::new().spawn(move || {
            // Peers can close either phase or fail to send a complete frame.
            let _ = serve(
                stream,
                &slot.admission,
                &slot.server.policy,
                &*slot.server.launcher,
                slot.server.cleanup.as_deref(),
                &slot.server.recovered,
                accepted,
            );
            drop(slot);
        }) {
            Ok(worker) => Some(worker),
            Err(error) => {
                eprintln!("vpnt-tunneld: could not start connection worker: {error}");
                None
            }
        }
    }
}

/// A single worker owns startup recovery. After admission opens it only
/// retries publication of already-proved results, never live network teardown.
fn reconcile(
    recovered: &StartupRecovery,
    mut recover: impl FnMut() -> io::Result<()>,
    mut publish: impl FnMut() -> io::Result<()>,
    mut wait: impl FnMut(Duration) -> bool,
) {
    let mut delay = RECONCILE_MIN;
    let mut reporting_failure = false;
    loop {
        let ready = recovered.is_ready();
        let result = if ready { publish() } else { recover() };
        match result {
            Ok(()) => {
                if !ready {
                    recovered.mark_ready();
                }
                reporting_failure = false;
                delay = RECONCILE_MIN;
                if !wait(delay) {
                    return;
                }
            }
            Err(error) => {
                if !reporting_failure {
                    let stage = if ready {
                        "cleanup publication"
                    } else {
                        "startup recovery"
                    };
                    eprintln!("vpnt-tunneld: {stage} will be retried: {error}");
                    reporting_failure = true;
                }
                if !wait(delay) {
                    return;
                }
                delay = delay.saturating_mul(2).min(RECONCILE_MAX);
            }
        }
    }
}

/// A policy that was never written is approved with `policy apply`. Any other
/// read error is not: the same command refuses a damaged or insecure store.
fn policy_read_refusal(error: &io::Error) -> ErrorCode {
    if error.kind() == io::ErrorKind::NotFound {
        return ErrorCode::PolicyReapprovalRequired;
    }
    eprintln!(
        "vpnt-tunneld: network policy could not be read: {}",
        error.kind()
    );
    ErrorCode::PermissionDenied
}

fn serve(
    stream: UnixStream,
    admission: &Admission,
    policy: &PolicyStore,
    launcher: &dyn Launch,
    cleanup: Option<&Store>,
    recovered: &StartupRecovery,
    accepted: Instant,
) -> Result<(), FrameError> {
    let hello_deadline = accepted + FRAME_TIMEOUT;
    let Admission::Session(uid) = *admission else {
        let mut hello_io = timed(&stream, hello_deadline)?;
        let code = match read_control(&mut hello_io, decode_request) {
            Ok(Request::Hello { .. }) => ErrorCode::Busy,
            Err(FrameError::Protocol(ErrorCode::UnsupportedVersion)) => {
                ErrorCode::UnsupportedVersion
            }
            Ok(_) | Err(FrameError::Protocol(_)) => ErrorCode::BadRequest,
            Err(error) => return Err(error),
        };
        return write_control(&mut hello_io, &Response::Error { code });
    };

    // Keep a handle for the D1b typed errors when the v1 decoder has already
    // consumed its handle. Both handles are scoped to this connection.
    let mut decoder = ServerDecoder::new(stream.try_clone()?);
    match decoder.hello(hello_deadline) {
        Err(FrameError::Protocol(ErrorCode::BadRequest)) => {
            return reply_error(&stream, ErrorCode::BadRequest, hello_deadline);
        }
        result => result?,
    }

    let prepare_deadline = Instant::now() + FRAME_TIMEOUT;
    let v2 = decoder.version() == CLEANUP_VERSION;
    let offer = match decoder.initial_request(prepare_deadline) {
        Ok(InitialRequest::Prepare(offer)) => offer,
        Ok(InitialRequest::CleanupStatus(generation)) => {
            let status = cleanup.map_or(CleanupState::Unknown, |store| {
                store.status(uid, &generation)
            });
            return decoder.reply_cleanup(status, prepare_deadline);
        }
        Err(FrameError::Protocol(_)) => {
            return reply_error(&stream, ErrorCode::BadRequest, prepare_deadline);
        }
        Err(error) => return Err(error),
    };
    match recovered.wait_until_ready_or_closed(prepare_deadline, &stream) {
        StartupRecoveryWait::Ready => {}
        StartupRecoveryWait::PeerClosed => {
            // The peer left during the wait: release the slot through the
            // drop path and never attempt the terminal reply.
            return Ok(());
        }
        StartupRecoveryWait::Deadline => {
            eprintln!("vpnt-tunneld: admission ended: startup recovery still running");
            // The prepare budget has expired. Give only the terminal reply a
            // short write budget so the peer can still receive the typed error.
            return decoder.reject(ErrorCode::Busy, Instant::now() + RECOVERY_REPLY_TIMEOUT);
        }
    }
    let read_policy = || {
        let directory = policy.open()?;
        let _lock = directory.lock_shared()?;
        directory.read()
    };
    let previous = match read_policy() {
        Ok(snapshot) => snapshot,
        Err(error) => return decoder.reject(policy_read_refusal(&error), prepare_deadline),
    };
    let Some(grant) = previous.policy().authorize(uid, &offer) else {
        return decoder.reject(ErrorCode::PolicyReapprovalRequired, prepare_deadline);
    };
    let mut reservation = if v2 {
        match cleanup.map(|store| store.reserve(uid)) {
            Some(Ok(reservation)) => Some(reservation),
            Some(Err(error)) => {
                eprintln!("vpnt-tunneld: could not reserve cleanup receipt: {error}");
                return decoder.reject(ErrorCode::Busy, prepare_deadline);
            }
            None => return decoder.reject(ErrorCode::Backend, prepare_deadline),
        }
    } else {
        None
    };
    let generation = reservation
        .as_ref()
        .map(|record| record.generation().clone());
    decoder.acknowledge(generation.clone(), prepare_deadline)?;

    let credential_deadline = Instant::now() + FRAME_TIMEOUT;
    let credentials = decoder.credentials(credential_deadline)?;
    let current = (|| -> io::Result<Option<File>> {
        let directory = policy.open()?;
        let lock = directory.lock_shared()?;
        let current = directory.read()?;
        // Lock order is policy, then network. The launcher retains the
        // policy guard through lease registration and the unit start request.
        // Administrative changes take only the policy lock.
        Ok((previous.unchanged(&current)?
            && current.policy().authorize(uid, &offer) == Some(grant))
        .then_some(lock))
    })();
    let authorization = match current {
        Ok(Some(authorization)) => authorization,
        Ok(None) => {
            return decoder.reject(ErrorCode::PolicyReapprovalRequired, credential_deadline);
        }
        Err(error) => return decoder.reject(policy_read_refusal(&error), credential_deadline),
    };
    let (completion, done) = UnixStream::pair()?;
    let cancel = Arc::new(SetupCancellation::default());
    let (commands, result) = thread::scope(|scope| -> Result<_, FrameError> {
        let launch_cancel = &cancel;
        let worker = thread::Builder::new().spawn_scoped(scope, || {
            let _signal_on_drop = done;
            if let Some(record) = reservation.as_mut() {
                if let Err(error) = record.begin_network() {
                    eprintln!("vpnt-tunneld: could not record network preparation: {error}");
                    return Err(ErrorCode::Backend);
                }
                launcher.launch_v2(
                    &offer,
                    grant,
                    credentials,
                    authorization,
                    launch_cancel,
                    record,
                )
            } else {
                launcher.launch(&offer, grant, credentials, authorization, launch_cancel)
            }
        })?;
        let commands = watch_setup(&stream, &completion, &mut decoder, &cancel, v2);
        if !matches!(commands, Ok((_, false))) {
            cancel.cancel();
        }
        let result = worker
            .join()
            .map_err(|_| io::Error::other("setup worker panicked"))?;
        Ok((commands, result))
    })?;
    if let Some(record) = reservation {
        return match result {
            Ok(session) if matches!(commands, Ok((_, false))) => {
                dialogue_v2(&stream, decoder, session, &record)
            }
            Ok(session) => {
                let _ = stream.shutdown(Shutdown::Both);
                finish_v2(session, &record);
                commands.map(|_| ())
            }
            Err(code) => {
                if code != ErrorCode::CleanupPending {
                    record_stopped(&record);
                }
                if matches!(commands, Ok((_, false))) {
                    decoder.reject(code, Instant::now() + FRAME_TIMEOUT)
                } else {
                    commands.map(|_| ())
                }
            }
        };
    }
    let (statuses, stop) = commands?;
    let mut session = match result {
        Ok(session) => session,
        Err(code) if stop => {
            let state = if code == ErrorCode::CleanupPending {
                State::CleanupPending
            } else {
                State::Stopped
            };
            return reply_setup_statuses(&mut decoder, statuses + 1, state);
        }
        Err(code) => return decoder.reject(code, Instant::now() + FRAME_TIMEOUT),
    };
    if stop && matches!(session.state(), State::Starting | State::NetworkReady) {
        session.stop();
    }
    let mut deadline = None;
    for _ in 0..statuses + usize::from(stop) {
        let result = poll_session(None, &*session, 0, None)?;
        if result.ended() {
            let cleanup_started = Instant::now();
            session.stop();
            // Preserve the remaining write budget if earlier statuses were sent.
            deadline = deadline.map(|deadline| deadline + cleanup_started.elapsed());
        }
        let write_deadline = *deadline.get_or_insert_with(|| Instant::now() + FRAME_TIMEOUT);
        decoder.reply_status(session.state(), write_deadline)?;
    }
    dialogue(&stream, decoder, session)
}

// Preserve the first Status as a report of the launch result. Keep reading
// while it is pending so a queued Stop or a disconnect can overtake setup.
fn watch_setup(
    client: &UnixStream,
    completion: &UnixStream,
    decoder: &mut ServerDecoder,
    cancel: &SetupCancellation,
    v2: bool,
) -> Result<(usize, bool), FrameError> {
    let mut statuses = 0;
    loop {
        let mut fds = [
            libc::pollfd {
                fd: client.as_raw_fd(),
                events: libc::POLLIN | libc::POLLRDHUP,
                revents: 0,
            },
            libc::pollfd {
                fd: completion.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: poll updates the initialized array of live descriptors.
        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, -1) } < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error.into());
            }
            continue;
        }
        if fds[0].revents != 0 {
            match decoder.command(Instant::now() + FRAME_TIMEOUT)? {
                Command::Status if v2 => {
                    decoder.reply_status(State::Starting, Instant::now() + FRAME_TIMEOUT)?;
                }
                Command::Status => statuses += 1,
                Command::Confirm(_) => return Err(ErrorCode::BadRequest.into()),
                Command::Stop => {
                    if v2 {
                        cancel.cancel();
                        let result =
                            decoder.reply_status(State::Stopping, Instant::now() + FRAME_TIMEOUT);
                        let _ = client.shutdown(Shutdown::Both);
                        result?;
                    }
                    return Ok((statuses, true));
                }
            }
            // A half-close can follow the last queued Status. Read EOF
            // before releasing the setup worker's result to the client.
            if fds[0].revents & libc::POLLRDHUP != 0 {
                continue;
            }
        }
        if fds[1].revents != 0 {
            return Ok((statuses, false));
        }
    }
}

fn reply_setup_statuses(
    decoder: &mut ServerDecoder,
    count: usize,
    state: State,
) -> Result<(), FrameError> {
    let deadline = Instant::now() + FRAME_TIMEOUT;
    for _ in 0..count {
        decoder.reply_status(state, deadline)?;
    }
    Ok(())
}

// Internal polling outcome. "Client ready" is the only outcome that waits
// for the client, "backend ended" carries whether the client was ready too so
// the v1 dialogue keeps stopping the session first and still answering a
// queued command with the state obtained, and "quiet" (no event, including a
// 0 ms probe with nothing pending) is distinct from a backend that ended.
// A passive observer wake and a proof-completion wake ride along in the same
// poll and never change the class of the outcome.
struct PollOutcome {
    client_ready: bool,
    ended: bool,
    observer_ready: bool,
    observer_bad: bool,
    completion_ready: bool,
}

impl PollOutcome {
    fn ended(&self) -> bool {
        self.ended
    }
}

fn classify_poll(client_ready: bool, ended: bool, observer: i16, completion: bool) -> PollOutcome {
    let observer_bad = observer & (libc::POLLNVAL | libc::POLLERR | libc::POLLHUP) != 0;
    PollOutcome {
        client_ready,
        ended,
        observer_ready: !observer_bad && observer != 0,
        observer_bad,
        completion_ready: completion,
    }
}

// Internal data is read only by the authenticated backend. The same
// liveness signals take precedence over queued and live client commands.
fn poll_session(
    client: Option<&UnixStream>,
    session: &dyn Running,
    timeout: libc::c_int,
    retry_until: Option<Instant>,
) -> io::Result<PollOutcome> {
    let mut fds = [
        libc::pollfd {
            fd: client.map_or(-1, AsRawFd::as_raw_fd),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: session.peer().map_or(-1, |peer| peer.as_raw_fd()),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: session
                .channel_fd()
                .map_or(-1, |channel| channel.as_raw_fd()),
            events: libc::POLLRDHUP,
            revents: 0,
        },
        libc::pollfd {
            fd: session
                .watch_fd()
                .map_or(-1, |observer| observer.as_raw_fd()),
            events: libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL,
            revents: 0,
        },
        libc::pollfd {
            fd: session.completion_fd().map_or(-1, |c| c.as_raw_fd()),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    loop {
        // SAFETY: poll updates the initialized array of live or ignored descriptors.
        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, timeout) } >= 0 {
            let observer = fds[3].revents;
            return Ok(classify_poll(
                fds[0].revents != 0,
                fds[1].revents != 0 || fds[2].revents != 0,
                observer,
                fds[4].revents != 0,
            ));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
        super::network::check_deadline(retry_until)?;
    }
}

pub(super) fn probe_session_ended(session: &dyn Running, deadline: Instant) -> io::Result<bool> {
    poll_session(None, session, 0, Some(deadline)).map(|result| result.ended())
}

/// The bound for the next poll: the idle window is absolute (private signals
/// never renew it), and the fallback tick is absolute too — 8 s without a
/// proof round, a plain 2 s re-check while a round is in flight. A poll that
/// returns early never moves either deadline.
fn poll_timeout(proof_pending: bool, idle_left: Duration, fallback_left: Duration) -> libc::c_int {
    let timeout = if proof_pending {
        idle_left.min(super::observer::PEND_RECHECK)
    } else {
        idle_left.min(fallback_left)
    };
    timeout.as_millis().min(i32::MAX as u128) as i32
}

/// Whether a fallback round may be launched now: only on the due tick, never
/// on a wake carrying observation or completion work, never while a round is
/// in flight, and never in the wake that processed a completion.
fn fallback_launch_due(
    tick_left: Duration,
    proof_pending: bool,
    completion_wake: bool,
    observer_wake: bool,
) -> bool {
    tick_left.is_zero() && !proof_pending && !completion_wake && !observer_wake
}

/// When the next proof round may be launched, from the scheduling state
/// alone. A pending restart — a stale round, or a launch deferred by the
/// minimum spacing — is due at the minimum interval after the last
/// launch, however long ago that was; anything else waits for the quiet
/// fallback cadence. `PEND_RECHECK` is not used here: it only bounds
/// how often an in-flight round is re-evaluated (`poll_timeout`).
fn next_proof_due(
    now: Instant,
    last_launch: Option<Instant>,
    restart_pending: bool,
    fallback_tick: Duration,
) -> Instant {
    if restart_pending {
        match last_launch {
            Some(last) => last
                .checked_add(super::observer::PROOF_MIN_INTERVAL)
                .unwrap_or(now),
            None => now,
        }
    } else {
        now.checked_add(fallback_tick).unwrap_or(now)
    }
}

/// The one session-ended line the v2 dialogue writes, once per session, on
/// a teardown the service itself decides. It carries only the reason tag
/// and the counters that decided it: no address, profile name, user or
/// generation. A stop requested by the app, or an app that went away, writes
/// nothing. `observer` includes a round that could not start on an event,
/// and `binding` is a tunnel that no longer matches what was approved.
fn session_ended_line(reason: &str, counts: (u32, u32, u64)) -> String {
    format!(
        "vpnt-tunneld: session ended: reason={reason} failed={} stale={} since_valid={}",
        counts.0, counts.1, counts.2
    )
}

fn log_session_ended(session: &dyn Running, reason: &str, now: Instant) {
    eprintln!("{}", session_ended_line(reason, session.proof_counts(now)));
}

/// Whether the backend ended before a command could be answered. It logs the
/// ending, because the caller tears the session down on `true` and on an error.
fn backend_gone(session: &dyn Running, deadline: Instant) -> io::Result<bool> {
    let ended = probe_session_ended(session, deadline)
        .inspect_err(|_| log_session_ended(session, "poll", Instant::now()))?;
    let gone = ended || session.state() != State::NetworkReady;
    if gone {
        log_session_ended(session, "backend_ended", Instant::now());
    }
    Ok(gone)
}

/// The reason for a completion teardown: the negative cap when it was
/// reached, the proof window otherwise.
fn completion_reason(session: &dyn Running) -> &'static str {
    if session.proof_cap_reached() {
        "proof_failed"
    } else {
        "proof_window"
    }
}

/// Answer the client's commands for one admitted session. A stop, a closed
/// client, a malformed command or a failed reply all end in the same teardown,
/// which dropping the session runs when no stop already did.
fn dialogue(
    stream: &UnixStream,
    decoder: ServerDecoder,
    session: Box<dyn Running + '_>,
) -> Result<(), FrameError> {
    dialogue_with_budget(
        stream,
        decoder,
        session,
        Duration::from_millis(SESSION_IDLE_MS as u64),
        super::observer::QUIET_FALLBACK,
    )
}

/// The v1 dialogue, with the idle budget explicit so tests can control it.
/// The idle deadline is re-armed only by real, valid commands; ticks, watcher
/// and worker wakes never extend it. Observation-driven requests are read
/// after the client is serviced; a teardown after a wake or a failure writes
/// no unsolicited final frame — the completion contract is the teardown
/// itself, and the response contract is the reply to each command.
fn dialogue_with_budget(
    stream: &UnixStream,
    mut decoder: ServerDecoder,
    mut session: Box<dyn Running + '_>,
    budget: Duration,
    fallback_tick: Duration,
) -> Result<(), FrameError> {
    let mut idle_deadline = Instant::now() + budget;
    // The fallback tick is absolute: it is anchored when the dialogue starts
    // and re-anchored only when a fallback round is launched or a completion
    // is processed. Commands, polls and private wakes never move it.
    let mut fallback_due = Instant::now() + fallback_tick;
    let mut ended = matches!(
        session.state(),
        State::Stopped | State::CleanupPending | State::Stopping
    );
    loop {
        // Refresh the clock: the window, the idle deadline and the fallback
        // tick are read from the freshest instant, even under heavy client
        // traffic.
        let now = Instant::now();
        if now >= idle_deadline {
            return Err(io::Error::from(io::ErrorKind::TimedOut).into());
        }
        if !ended && session.proof_window_expired(now) {
            // Before tearing down, harvest without blocking any verdict that
            // is already ready: a completion that finished inside the window
            // renews it and keeps the session alive, exactly as the regular
            // collection point would judge it. The wake is non-blocking — no
            // byte, no change — so the teardown below is the same as before
            // when there is nothing to harvest.
            let teardown = session.proof_pending() && session.process_completion_wake(now);
            if teardown || session.proof_window_expired(now) {
                // Teardown without authorization and without an unsolicited frame.
                session.stop();
                return Ok(());
            }
        }
        let idle_left = idle_deadline.saturating_duration_since(now);
        let fallback_left = fallback_due.saturating_duration_since(now);
        let timeout = if ended {
            // After a stop, only the client keeps the dialogue alive.
            idle_left.as_millis().min(i32::MAX as u128) as i32
        } else {
            poll_timeout(session.proof_pending(), idle_left, fallback_left)
        };
        let result = poll_session(Some(stream), &*session, timeout, None)?;
        // The clock is taken after the poll: the tick's absolute bound and the
        // idle deadline are measured from the freshest instant, even under
        // heavy client traffic.
        let now = Instant::now();
        // A backend end takes priority: stop the session before anything else.
        if result.ended || ended {
            if !ended {
                ended = true;
                session.stop();
            }
            if !result.client_ready {
                // v1 keeps waiting on the client with a stopped session.
                continue;
            }
        }
        // Client readiness has priority over more observation reading.
        if result.client_ready {
            let state = match decoder.command(Instant::now() + FRAME_TIMEOUT) {
                Ok(Command::Status) => {
                    idle_deadline = Instant::now() + budget;
                    session.state()
                }
                Ok(Command::Stop) => {
                    // v1 cancels and reaps the in-flight round without waiting
                    // for the rest of the round before teardown.
                    idle_deadline = Instant::now() + budget;
                    session.stop()
                }
                Ok(Command::Confirm(_)) => return Err(ErrorCode::BadRequest.into()),
                Err(error) => return Err(error),
            };
            decoder.reply_status(state, Instant::now() + FRAME_TIMEOUT)?;
            if matches!(
                session.state(),
                State::Stopped | State::CleanupPending | State::Stopping
            ) {
                ended = true;
            }
            if ended {
                // After a stop, only the client keeps the dialogue alive.
                continue;
            }
        }
        // The command was serviced first; the observation below runs in the
        // same wake, and the tick is never re-anchored by the command.
        if result.observer_ready || result.observer_bad {
            if session.process_observer_wake(now, result.observer_bad) {
                session.stop();
                return Ok(());
            }
            // A launch deferred by the minimum spacing retries at the
            // minimum interval after the last launch, never later than
            // already scheduled.
            if session.proof_restart_pending() {
                fallback_due = fallback_due.min(next_proof_due(
                    now,
                    session.proof_last_launch(),
                    true,
                    fallback_tick,
                ));
            }
        }
        if result.completion_ready {
            if session.process_completion_wake(now) {
                session.stop();
                return Ok(());
            }
            // A completed round is judged here, not re-launched; no
            // periodic proof is launched on this wake. A stale round
            // retries at the minimum interval after the last launch,
            // not on the quiet cadence.
            fallback_due = next_proof_due(
                now,
                session.proof_last_launch(),
                session.proof_restart_pending(),
                fallback_tick,
            );
        }
        // Only the due tick launches a fallback round: a command wake, a
        // still-pending wake or a wake that just judged a completion never
        // starts a new round. A spawn or pipe failure is explicit and takes
        // the same conservative no-authorization path as a completed teardown.
        let tick_left = fallback_due.saturating_duration_since(now);
        if fallback_launch_due(
            tick_left,
            session.proof_pending(),
            result.completion_ready,
            result.observer_ready || result.observer_bad,
        ) {
            match session.launch_proof(now) {
                Err(_) => {
                    session.stop();
                    return Ok(());
                }
                Ok(_) => {
                    fallback_due = next_proof_due(
                        now,
                        session.proof_last_launch(),
                        session.proof_restart_pending(),
                        fallback_tick,
                    );
                }
            }
        }
    }
}

fn record_stopped(record: &Reservation<'_>) {
    if let Err(error) = record.stopped() {
        eprintln!("vpnt-tunneld: could not publish completed cleanup: {error}");
    }
}

fn finish_v2(mut session: Box<dyn Running + '_>, record: &Reservation<'_>) {
    if retry_cleanup(|| session.stop() == State::Stopped) {
        record_stopped(record);
    }
}

fn dialogue_v2(
    stream: &UnixStream,
    decoder: ServerDecoder,
    session: Box<dyn Running + '_>,
    record: &Reservation<'_>,
) -> Result<(), FrameError> {
    dialogue_v2_with_budget(
        stream,
        decoder,
        session,
        record,
        Duration::from_millis(SESSION_IDLE_MS as u64),
        super::observer::QUIET_FALLBACK,
    )
}

fn dialogue_v2_with_budget(
    stream: &UnixStream,
    mut decoder: ServerDecoder,
    mut session: Box<dyn Running + '_>,
    record: &Reservation<'_>,
    budget: Duration,
    fallback_tick: Duration,
) -> Result<(), FrameError> {
    let mut idle_deadline = Instant::now() + budget;
    // The fallback tick is absolute: it is anchored when the dialogue starts
    // and re-anchored only when a fallback round is launched or a completion
    // is processed. Commands, polls and private wakes never move it.
    let mut fallback_due = Instant::now() + fallback_tick;
    let result = (|| {
        loop {
            // Refresh the clock: the window, the idle deadline and the
            // fallback tick are read from the freshest instant, even under
            // heavy client traffic.
            let now = Instant::now();
            if now >= idle_deadline {
                // Idle expiry: the quiet contract of v2 is unchanged,
                // except for the session-ended line.
                log_session_ended(&*session, "idle", now);
                return Ok(());
            }
            if session.proof_window_expired(now) {
                // Before tearing down, harvest without blocking any verdict
                // that is already ready: a completion that finished inside
                // the window renews it and keeps the session alive, exactly
                // as the regular collection point would judge it. The wake
                // is non-blocking — no byte, no change — so the teardown
                // below is the same as before when there is nothing to
                // harvest.
                let teardown = session.proof_pending() && session.process_completion_wake(now);
                if teardown || session.proof_window_expired(now) {
                    // Teardown without authorization and without an unsolicited frame.
                    log_session_ended(&*session, completion_reason(&*session), now);
                    session.stop();
                    return Ok(());
                }
            }
            let idle_left = idle_deadline.saturating_duration_since(now);
            let fallback_left = fallback_due.saturating_duration_since(now);
            let timeout = poll_timeout(session.proof_pending(), idle_left, fallback_left);
            let result =
                poll_session(Some(stream), &*session, timeout, None).inspect_err(|_| {
                    log_session_ended(&*session, "poll", Instant::now());
                })?;
            // A backend end ends the session immediately, with any queued
            // command discarded as before.
            if result.ended {
                log_session_ended(&*session, "backend_ended", Instant::now());
                session.stop();
                return Ok(());
            }
            // Client readiness has priority over more observation reading.
            if result.client_ready {
                let deadline = Instant::now() + FRAME_TIMEOUT;
                match decoder.command(deadline)? {
                    // Reply first, then handle the observation from this poll.
                    Command::Confirm(_)
                        if session.proof_pending()
                            || result.observer_ready
                            || result.observer_bad
                            || result.completion_ready =>
                    {
                        idle_deadline = Instant::now() + budget;
                        decoder.reply_unconfirmed(deadline)?;
                    }
                    Command::Confirm(expires_ms) => {
                        idle_deadline = Instant::now() + budget;
                        let now = Instant::now();
                        let remaining =
                            Duration::from_millis(expires_ms.saturating_sub(monotonic_ms()?));
                        let confirm_by = now + remaining.min(MAX_CONFIRMATION);
                        if backend_gone(&*session, deadline)? {
                            return decoder
                                .reply_status(State::Stopping, Instant::now() + FRAME_TIMEOUT);
                        }
                        let binding = if remaining.is_zero() {
                            Err(io::ErrorKind::TimedOut.into())
                        } else {
                            session.probe_binding(confirm_by)
                        };
                        let write_by = Instant::now() + FRAME_TIMEOUT;
                        if backend_gone(&*session, write_by)? {
                            return decoder.reply_status(State::Stopping, write_by);
                        }
                        match binding {
                            Ok(binding) if binding.generation() == record.generation() => {
                                if Instant::now() < confirm_by {
                                    decoder.reply_ready(binding, write_by)?;
                                } else {
                                    decoder.reply_unconfirmed(write_by)?;
                                }
                            }
                            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                                decoder.reply_unconfirmed(write_by)?;
                            }
                            _ => {
                                log_session_ended(&*session, "binding", Instant::now());
                                return decoder.reject(ErrorCode::Backend, write_by);
                            }
                        }
                    }
                    Command::Status if session.state() == State::NetworkReady => {
                        // A well-formed Status is a real command: it renews the idle window.
                        idle_deadline = Instant::now() + budget;
                        let binding = match session.probe_binding(deadline) {
                            Ok(binding) if binding.generation() == record.generation() => binding,
                            _ => {
                                log_session_ended(&*session, "binding", Instant::now());
                                let _ = decoder.reject(ErrorCode::Backend, deadline);
                                return Ok(());
                            }
                        };
                        if backend_gone(&*session, deadline)? {
                            return decoder.reply_status(State::Stopping, deadline);
                        }
                        decoder.reply_ready(binding, deadline)?;
                    }
                    Command::Status => {
                        // A well-formed Status is a real command: it renews the idle window.
                        idle_deadline = Instant::now() + budget;
                        decoder.reply_status(session.state(), deadline)?
                    }
                    Command::Stop => {
                        // A well-formed Stop is a real command: it renews the idle window.
                        idle_deadline = Instant::now() + budget;
                        return decoder.reply_status(State::Stopping, deadline);
                    }
                }
            }
            // The private descriptors are judged from the instant the client
            // was actually serviced, never from the pre-command snapshot: the
            // clock is re-taken here and reused for the observation, the
            // completion and the tick.
            let now = Instant::now();
            // Only then observation: an already-pending wake keeps its queue.
            if result.observer_ready || result.observer_bad {
                if session.process_observer_wake(now, result.observer_bad) {
                    log_session_ended(&*session, "observer", now);
                    session.stop();
                    return Ok(());
                }
                // A launch deferred by the minimum spacing retries at
                // the minimum interval after the last launch, never
                // later than already scheduled.
                if session.proof_restart_pending() {
                    fallback_due = fallback_due.min(next_proof_due(
                        now,
                        session.proof_last_launch(),
                        true,
                        fallback_tick,
                    ));
                }
            }
            if result.completion_ready {
                if session.process_completion_wake(now) {
                    log_session_ended(&*session, completion_reason(&*session), now);
                    session.stop();
                    return Ok(());
                }
                // A completed round is judged here, not re-launched; no
                // periodic proof is launched on the same wake. A stale
                // round retries at the minimum interval after the last
                // launch, not on the quiet cadence.
                fallback_due = next_proof_due(
                    now,
                    session.proof_last_launch(),
                    session.proof_restart_pending(),
                    fallback_tick,
                );
            }
            // Only the due tick launches a fallback round: a command wake, a
            // still-pending wake or a wake that just judged a completion never
            // starts a new round. A spawn or pipe failure is explicit and takes
            // the same conservative no-authorization path.
            let tick_left = fallback_due.saturating_duration_since(now);
            if fallback_launch_due(
                tick_left,
                session.proof_pending(),
                result.completion_ready,
                result.observer_ready || result.observer_bad,
            ) {
                match session.launch_proof(now) {
                    Err(_) => {
                        log_session_ended(&*session, "proof_launch", now);
                        session.stop();
                        return Ok(());
                    }
                    Ok(_) => {
                        fallback_due = next_proof_due(
                            now,
                            session.proof_last_launch(),
                            session.proof_restart_pending(),
                            fallback_tick,
                        );
                    }
                }
            }
        }
    })();
    let _ = stream.shutdown(Shutdown::Both);
    finish_v2(session, record);
    result
}

#[cfg(test)]
pub(super) fn serve_fixture(
    stream: UnixStream,
    policy: &PolicyStore,
    launcher: &dyn Launch,
) -> Result<(), FrameError> {
    serve(
        stream,
        &Admission::Session(1000),
        policy,
        launcher,
        None,
        &StartupRecovery::new(true),
        Instant::now(),
    )
}

#[cfg(test)]
pub(super) fn serve_cleanup_fixture(
    stream: UnixStream,
    uid: u32,
    policy: &PolicyStore,
    launcher: &dyn Launch,
    cleanup: &Store,
) -> Result<(), FrameError> {
    serve(
        stream,
        &Admission::Session(uid),
        policy,
        launcher,
        Some(cleanup),
        &StartupRecovery::new(true),
        Instant::now(),
    )
}

#[cfg(test)]
pub(super) fn serve_recovery_fixture<N, A>(
    stream: UnixStream,
    uid: u32,
    policy: &PolicyStore,
    launcher: &Launcher<N, A>,
    cleanup: &Store,
) -> Result<(), FrameError>
where
    N: crate::netd::iproute::Backend,
    A: super::handshake::UnitAttestor + Send + Sync,
{
    let recovered = StartupRecovery::new(false);
    reconcile(
        &recovered,
        || launcher.recover_and_prune(Some(cleanup)),
        || cleanup.republish(),
        |_| false,
    );
    serve(
        stream,
        &Admission::Session(uid),
        policy,
        launcher,
        Some(cleanup),
        &recovered,
        Instant::now(),
    )
}

fn reply_error(stream: &UnixStream, code: ErrorCode, deadline: Instant) -> Result<(), FrameError> {
    write_control(&mut timed(stream, deadline)?, &Response::Error { code })
}

fn activation_requested() -> bool {
    std::env::var("LISTEN_PID")
        .ok()
        .and_then(|pid| pid.parse::<u32>().ok())
        == Some(std::process::id())
        && std::env::var("LISTEN_FDS").as_deref() == Ok("1")
}

fn check_listener(fd: RawFd) -> io::Result<()> {
    for (option, expected) in [
        (libc::SO_DOMAIN, libc::AF_UNIX),
        (libc::SO_TYPE, libc::SOCK_STREAM),
        (libc::SO_ACCEPTCONN, 1),
    ] {
        let mut value: libc::c_int = 0;
        let mut size = std::mem::size_of_val(&value) as libc::socklen_t;
        // SAFETY: value and size point to writable storage for this socket option.
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                option,
                (&mut value as *mut libc::c_int).cast(),
                &mut size,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if value != expected || size as usize != std::mem::size_of_val(&value) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
    }
    Ok(())
}

/// Run the standalone daemon on its inherited systemd socket.
///
/// # Safety
/// Call only from standalone main before starting threads. If activation is
/// valid, this call takes exclusive ownership of descriptor 3.
pub unsafe fn run_linux(args: &[OsString]) -> i32 {
    let activated = activation_requested();
    // SAFETY: the caller guarantees standalone, single-threaded startup.
    unsafe {
        std::env::remove_var("LISTEN_PID");
        std::env::remove_var("LISTEN_FDS");
        std::env::remove_var("LISTEN_FDNAMES");
    }
    if !args.is_empty() || !activated || check_listener(LISTEN_FD).is_err() {
        return 64;
    }
    // SAFETY: descriptor 3 is validated above and is exclusively ours.
    let listener = unsafe { UnixListener::from_raw_fd(LISTEN_FD) };
    // SAFETY: the listener owns the validated descriptor.
    if unsafe { libc::fcntl(LISTEN_FD, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        eprintln!(
            "vpnt-tunneld: could not set close-on-exec: {}",
            io::Error::last_os_error()
        );
        return 1;
    }

    let server = match Server::new(PolicyStore::default()) {
        Ok(server) => Arc::new(server),
        Err(error) => {
            eprintln!("vpnt-tunneld: startup recovery is unproven: {error}");
            return 1;
        }
    };
    for connection in listener.incoming() {
        match connection {
            Ok(stream) => {
                server.dispatch(stream, peer_uid);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                eprintln!("vpnt-tunneld: could not accept connection: {error}");
                return 1;
            }
        }
    }
    0
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;

#[cfg(test)]
use super::protocol::VERSION;

#[cfg(test)]
mod policy_dialogue_tests {
    use super::*;
    use crate::tunneld::{
        admin::{PolicyFixture, acquire_eventually},
        handshake::Backend,
        protocol::{Credentials, State},
    };
    use std::{
        fs::{self, File, Permissions},
        io::{BufRead, BufReader, Read, Write},
        os::unix::fs::PermissionsExt,
        process::{Child, Command as Process, Stdio},
        sync::atomic::{AtomicUsize, Ordering},
    };

    /// A launcher that refuses with `Backend`: reaching it means admission
    /// was authorized by the policy.
    pub(super) struct Unavailable;

    impl Launch for Unavailable {
        fn launch<'a>(
            &'a self,
            _: &Prepare,
            _: &super::super::policy::Entry,
            _: super::super::protocol::Credentials,
            _: File,
            _: &Arc<SetupCancellation>,
        ) -> Result<Box<dyn Running + 'a>, ErrorCode> {
            Err(ErrorCode::Backend)
        }
    }

    fn run(
        policy: &PolicyFixture,
        port: u16,
        network: &str,
        after_prepared: impl FnOnce(),
    ) -> ErrorCode {
        let server = Arc::new(Server::with_launcher(
            policy.store.clone(),
            Box::new(Unavailable),
        ));
        let (mut client, stream) = UnixStream::pair().unwrap();
        let worker = server.dispatch(stream, |_| Ok(1000)).unwrap();
        client
            .write_all(b"{\"op\":\"hello\",\"version\":1}\n")
            .unwrap();
        assert!(matches!(tests_receive(&client), Response::Version { .. }));
        writeln!(client, r#"{{"op":"prepare_ipsec","endpoint":{{"host":"vpn.example","port":{port}}},"username":"fixture","networks":[{{"network":"{network}","prefix":16}}]}}"#).unwrap();
        let mut response = tests_receive(&client);
        if matches!(response, Response::Prepared { generation: None }) {
            after_prepared();
            Credentials::ipsec("fixture-password", "fixture-psk")
                .unwrap()
                .write(&mut client)
                .unwrap();
            response = tests_receive(&client);
        }
        let Response::Error { code } = response else {
            panic!("unexpected {response:?}")
        };
        assert_eq!(
            timed(&client, Instant::now() + FRAME_TIMEOUT)
                .unwrap()
                .read(&mut [0])
                .unwrap(),
            0
        );
        worker.join().unwrap();
        code
    }

    fn receive_by(stream: &UnixStream, deadline: Instant) -> Result<Response, FrameError> {
        read_control(
            &mut timed(stream, deadline)?,
            super::super::protocol::decode_response,
        )
    }

    fn tests_receive(stream: &UnixStream) -> Response {
        receive_by(stream, Instant::now() + FRAME_TIMEOUT).unwrap()
    }

    fn open_dialogue(server: &Arc<Server>, version: u32) -> (UnixStream, thread::JoinHandle<()>) {
        let (mut client, stream) = UnixStream::pair().unwrap();
        let worker = server.dispatch(stream, |_| Ok(1000)).unwrap();
        writeln!(client, r#"{{"op":"hello","version":{version}}}"#).unwrap();
        assert!(
            matches!(tests_receive(&client), Response::Version { version: received } if received == version)
        );
        (client, worker)
    }

    fn send_recovery_offer(client: &mut UnixStream) {
        writeln!(client, r#"{{"op":"prepare_ipsec","endpoint":{{"host":"vpn.example","port":500}},"username":"fixture","networks":[{{"network":"10.20.0.0","prefix":16}}]}}"#).unwrap();
    }

    #[test]
    fn startup_recovery_timeout_replies_busy_and_logs() {
        const CHILD: &str = "VPNT_TEST_STARTUP_RECOVERY_TIMEOUT";
        if std::env::var_os(CHILD).is_none() {
            let output = Process::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tunneld::server::policy_dialogue_tests::startup_recovery_timeout_replies_busy_and_logs",
                    "--nocapture",
                ])
                .env_clear()
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert!(
                stderr.lines().any(|line| {
                    line == "vpnt-tunneld: admission ended: startup recovery still running"
                }),
                "{stderr}"
            );
            return;
        }

        let server = Arc::new(Server {
            recovered: Arc::new(StartupRecovery::new(false)),
            ..Server::default()
        });
        let started = Instant::now();
        let (mut client, worker) = open_dialogue(&server, VERSION);
        send_recovery_offer(&mut client);
        let response = receive_by(
            &client,
            Instant::now() + FRAME_TIMEOUT + Duration::from_secs(1),
        );
        drop(client);
        worker.join().unwrap();
        assert!(matches!(
            response.unwrap(),
            Response::Error {
                code: ErrorCode::Busy
            }
        ));
        assert!(started.elapsed() >= FRAME_TIMEOUT);
    }

    #[test]
    fn startup_recovery_checks_when_it_finished_and_whether_the_peer_is_live() {
        let (client, stream) = UnixStream::pair().unwrap();
        let recovery = StartupRecovery::new(false);
        let deadline = Instant::now() - Duration::from_millis(100);
        *recovery.completed_at.lock().unwrap() = Some(deadline - Duration::from_millis(1));
        assert!(matches!(
            recovery.wait_until_ready_or_closed(deadline, &stream),
            StartupRecoveryWait::Ready
        ));
        // Publish closure to the peer even if a concurrent test is spawning a child.
        client.shutdown(Shutdown::Both).unwrap();
        drop(client);
        assert!(matches!(
            recovery.wait_until_ready_or_closed(deadline, &stream),
            StartupRecoveryWait::PeerClosed
        ));
    }

    #[test]
    fn startup_recovery_peer_close_releases_slot_before_the_deadline() {
        for version in [VERSION, CLEANUP_VERSION] {
            let server = Arc::new(Server {
                recovered: Arc::new(StartupRecovery::new(false)),
                ..Server::default()
            });
            let (mut client, worker) = open_dialogue(&server, version);
            send_recovery_offer(&mut client);
            // The server consumed the Prepare and is parked in the recovery
            // wait: no reply arrives within a short window.
            assert!(matches!(
                receive_by(&client, Instant::now() + Duration::from_millis(100)),
                Err(FrameError::Io(io::ErrorKind::TimedOut))
            ));
            let started = Instant::now();
            drop(client);
            worker.join().unwrap();
            let elapsed = started.elapsed();
            assert!(
                elapsed < FRAME_TIMEOUT - Duration::from_secs(1),
                "v{version}: slot was not released at close ({elapsed:?})"
            );
            assert!(
                server
                    .connections
                    .lock()
                    .expect("connection slots")
                    .active
                    .is_empty(),
                "v{version}: slot leaked after close"
            );
        }
    }

    #[test]
    fn background_recovery_keeps_status_available_and_retries_until_proved() {
        let policy = PolicyFixture::new();
        policy.install();
        let mut server = Server::with_launcher(policy.store.clone(), Box::new(Unavailable));
        server.recovered = Arc::new(StartupRecovery::new(false));
        let store = Arc::new(Store::open(policy.path().parent().unwrap()).unwrap());
        let reservation = store.reserve(1000).unwrap();
        let id = reservation.generation().clone();
        drop(reservation);
        server.cleanup = Some(store);
        let server = Arc::new(server);
        let (observed, next) = std::sync::mpsc::channel();
        thread::scope(|scope| {
            let (resume, continued) = std::sync::mpsc::channel();
            let recovered = &server.recovered;
            let scheduler = scope.spawn(move || {
                let mut attempts = 0;
                reconcile(
                    recovered,
                    || {
                        attempts += 1;
                        if attempts <= 5 {
                            Err(io::ErrorKind::WouldBlock.into())
                        } else {
                            Ok(())
                        }
                    },
                    || Ok(()),
                    |delay| {
                        observed.send(delay).unwrap();
                        continued
                            .recv_timeout(Duration::from_secs(5))
                            .unwrap_or(false)
                    },
                );
                attempts
            });
            let backoff = [1, 2, 4, 8, 8];
            for (attempt, seconds) in backoff.into_iter().enumerate() {
                assert_eq!(
                    next.recv_timeout(Duration::from_secs(5)).unwrap(),
                    Duration::from_secs(seconds)
                );
                let (mut client, worker) = open_dialogue(&server, CLEANUP_VERSION);
                write_control(
                    &mut client,
                    &Request::CleanupStatus {
                        generation: id.clone(),
                    },
                )
                .unwrap();
                assert!(matches!(
                    tests_receive(&client),
                    Response::CleanupStatus {
                        state: CleanupState::Stopped
                    }
                ));
                worker.join().unwrap();

                if attempt + 1 < backoff.len() {
                    resume.send(true).unwrap();
                }
            }
            let mut sessions = Vec::new();
            for version in [VERSION, CLEANUP_VERSION] {
                let (mut client, worker) = open_dialogue(&server, version);
                send_recovery_offer(&mut client);
                sessions.push((version, client, worker));
            }
            let pending = sessions
                .iter()
                .map(|(_, client, _)| {
                    receive_by(client, Instant::now() + Duration::from_millis(100))
                })
                .collect::<Vec<_>>();
            resume.send(true).unwrap();
            assert_eq!(
                next.recv_timeout(Duration::from_secs(5)).unwrap(),
                RECONCILE_MIN
            );
            let deadline = Instant::now() + Duration::from_secs(2);
            let admitted = sessions
                .into_iter()
                .map(|(version, client, worker)| {
                    let response = receive_by(&client, deadline);
                    drop(client);
                    worker.join().unwrap();
                    (version, response)
                })
                .collect::<Vec<_>>();
            resume.send(false).unwrap();
            assert_eq!(scheduler.join().unwrap(), 6);
            for response in pending {
                assert!(
                    matches!(response, Err(FrameError::Io(io::ErrorKind::TimedOut))),
                    "unexpected admission reply before recovery: {response:?}"
                );
            }
            for (version, response) in admitted {
                assert!(
                    matches!(&response, Ok(Response::Prepared { generation }) if generation.is_some() == (version == CLEANUP_VERSION)),
                    "unexpected admission reply after recovery for v{version}: {response:?}"
                );
            }
        });
    }

    #[test]
    fn policy_without_dedicated_lock_is_denied_before_prepared() {
        let fixture = PolicyFixture::new();
        let snapshot =
            super::super::policy::canonical_snapshot(super::super::admin::IPSEC_SNAPSHOT).unwrap();
        fs::write(fixture.path(), snapshot).unwrap();
        fs::set_permissions(fixture.path(), Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            run(&fixture, 500, "10.20.0.0", || panic!(
                "reached Prepared without a lock"
            )),
            ErrorCode::PolicyReapprovalRequired
        );
        assert!(!fixture.lock_path().exists());
    }

    #[test]
    fn directory_lock_in_another_process_does_not_block_policy() {
        const FIXTURE_DIR: &str = "VPNT_TEST_POLICY_LOCK_DIRECTORY";
        if let Some(path) = std::env::var_os(FIXTURE_DIR) {
            let directory = File::open(path).unwrap();
            acquire_eventually(|| directory.try_lock().map_err(io::Error::from)).unwrap();
            println!("fixture directory locked");
            io::stdout().flush().unwrap();
            io::stdin().read_to_end(&mut Vec::new()).unwrap();
            return;
        }

        struct DirectoryLockProcess(Child);
        impl Drop for DirectoryLockProcess {
            fn drop(&mut self) {
                drop(self.0.stdin.take());
                self.0.wait().expect("reap directory lock fixture");
            }
        }

        let fixture = PolicyFixture::new();
        let path = fixture.path();
        let directory = path.parent().unwrap();
        fs::set_permissions(directory, Permissions::from_mode(0o755)).unwrap();
        let mut holder = DirectoryLockProcess(
            Process::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tunneld::server::policy_dialogue_tests::directory_lock_in_another_process_does_not_block_policy",
                    "--nocapture",
                ])
                .env_clear()
                .env(FIXTURE_DIR, directory)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut stdout = BufReader::new(holder.0.stdout.take().unwrap());
        assert!(
            (&mut stdout)
                .lines()
                .any(|line| line.unwrap().ends_with("fixture directory locked")),
            "child did not acquire the fixture directory lock"
        );

        fixture.install();
        let policy_directory = fixture.store.open().unwrap();
        drop(acquire_eventually(|| policy_directory.lock_shared()).unwrap());
        assert_eq!(run(&fixture, 500, "10.20.0.0", || {}), ErrorCode::Backend);
        drop(holder.0.stdin.take());
        assert!(holder.0.wait().unwrap().success());
    }

    #[test]
    fn unavailable_dedicated_lock_denies_policy_at_each_read() {
        let fixture = PolicyFixture::new();
        fixture.install();
        let lock = File::open(fixture.lock_path()).unwrap();
        acquire_eventually(|| lock.try_lock().map_err(io::Error::from)).unwrap();
        assert_eq!(
            run(&fixture, 500, "10.20.0.0", || panic!(
                "reached Prepared with a contended lock"
            )),
            ErrorCode::PermissionDenied
        );
        drop(lock);
        let directory = fixture.store.open().unwrap();
        drop(acquire_eventually(|| directory.lock_shared()).unwrap());
        assert_eq!(
            run(&fixture, 500, "10.20.0.0", || {
                fs::set_permissions(fixture.lock_path(), Permissions::from_mode(0o640)).unwrap();
            }),
            ErrorCode::PermissionDenied
        );
    }

    #[test]
    fn policy_before_prepared_and_after_credentials() {
        let fixture = PolicyFixture::new();
        let denied = || panic!("an unauthorized request reached Prepared");
        assert_eq!(
            run(&fixture, 500, "10.20.0.0", denied),
            ErrorCode::PolicyReapprovalRequired
        );
        fixture.install();
        std::fs::write(fixture.path(), b"invalid").unwrap();
        assert_eq!(
            run(&fixture, 500, "10.20.0.0", denied),
            ErrorCode::PermissionDenied
        );
        std::fs::remove_file(fixture.path()).unwrap();
        fixture.install();
        let directory = fixture.store.open().unwrap();
        drop(acquire_eventually(|| directory.lock_shared()).unwrap());
        assert_eq!(
            run(&fixture, 501, "10.20.0.0", denied),
            ErrorCode::PolicyReapprovalRequired
        );
        assert_eq!(
            run(&fixture, 500, "10.22.0.0", denied),
            ErrorCode::PolicyReapprovalRequired
        );
        assert_eq!(run(&fixture, 500, "10.20.0.0", || {}), ErrorCode::Backend);
        assert_eq!(
            run(&fixture, 500, "10.20.0.0", || {
                fixture.revoke();
                fixture.install();
                drop(acquire_eventually(|| directory.lock_shared()).unwrap());
            }),
            ErrorCode::PolicyReapprovalRequired
        );
        assert_eq!(
            run(&fixture, 500, "10.20.0.0", || {
                fixture.revoke();
                drop(acquire_eventually(|| directory.lock_shared()).unwrap());
            }),
            ErrorCode::PolicyReapprovalRequired
        );
    }
    #[derive(Clone, Default)]
    struct Counters {
        launches: Arc<AtomicUsize>,
        stops: Arc<AtomicUsize>,
        drops: Arc<AtomicUsize>,
        backends: Arc<Mutex<Vec<Backend>>>,
    }

    struct Fake {
        counters: Counters,
        refuse: Option<ErrorCode>,
        stop_result: State,
        stop_delay: Duration,
        ended: Option<(UnixStream, bool)>,
    }

    struct FakeSession {
        counters: Counters,
        state: State,
        stop_result: State,
        stop_delay: Duration,
        ended: Option<(UnixStream, bool)>,
    }

    impl Launch for Fake {
        fn launch<'a>(
            &'a self,
            offer: &Prepare,
            _: &super::super::policy::Entry,
            _: super::super::protocol::Credentials,
            _: File,
            _: &Arc<SetupCancellation>,
        ) -> Result<Box<dyn Running + 'a>, ErrorCode> {
            let backend = offer.backend();
            self.counters.launches.fetch_add(1, Ordering::SeqCst);
            self.counters.backends.lock().unwrap().push(backend);
            match self.refuse {
                Some(code) => Err(code),
                None => Ok(Box::new(FakeSession {
                    counters: self.counters.clone(),
                    state: if self.ended.is_some() {
                        State::NetworkReady
                    } else {
                        State::Starting
                    },
                    stop_result: self.stop_result,
                    stop_delay: self.stop_delay,
                    ended: self
                        .ended
                        .as_ref()
                        .map(|(fd, peer)| (fd.try_clone().unwrap(), *peer)),
                })),
            }
        }
    }

    impl Running for FakeSession {
        fn state(&self) -> State {
            self.state
        }
        fn peer(&self) -> Option<std::os::fd::BorrowedFd<'_>> {
            use std::os::fd::AsFd;
            self.ended
                .as_ref()
                .filter(|(_, peer)| *peer)
                .map(|(fd, _)| fd.as_fd())
        }
        fn channel_fd(&self) -> Option<std::os::fd::BorrowedFd<'_>> {
            use std::os::fd::AsFd;
            self.ended
                .as_ref()
                .filter(|(_, peer)| !*peer)
                .map(|(fd, _)| fd.as_fd())
        }
        fn stop(&mut self) -> State {
            self.ended.take();
            self.counters.stops.fetch_add(1, Ordering::SeqCst);
            thread::sleep(self.stop_delay);
            self.state = self.stop_result;
            self.state
        }
    }

    impl Drop for FakeSession {
        fn drop(&mut self) {
            self.counters.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Run the dialogue through the credentials and return the open client.
    fn admitted_client(policy: &PolicyFixture, fake: Fake) -> (UnixStream, thread::JoinHandle<()>) {
        admitted_client_with_queued_status(policy, fake, false)
    }

    fn admitted_client_with_queued_status(
        policy: &PolicyFixture,
        fake: Fake,
        queue_status: bool,
    ) -> (UnixStream, thread::JoinHandle<()>) {
        let server = Arc::new(Server::with_launcher(policy.store.clone(), Box::new(fake)));
        let (mut client, stream) = UnixStream::pair().unwrap();
        let worker = server.dispatch(stream, |_| Ok(1000)).unwrap();
        client
            .write_all(b"{\"op\":\"hello\",\"version\":1}\n")
            .unwrap();
        assert!(matches!(tests_receive(&client), Response::Version { .. }));
        writeln!(client, r#"{{"op":"prepare_ipsec","endpoint":{{"host":"vpn.example","port":500}},"username":"fixture","networks":[{{"network":"10.20.0.0","prefix":16}}]}}"#).unwrap();
        assert!(matches!(
            tests_receive(&client),
            Response::Prepared { generation: None }
        ));
        let mut credentials = Vec::new();
        Credentials::ipsec("fixture-password", "fixture-psk")
            .unwrap()
            .write(&mut credentials)
            .unwrap();
        if queue_status {
            credentials.extend_from_slice(b"{\"op\":\"status\"}\n");
        }
        client.write_all(&credentials).unwrap();
        (client, worker)
    }

    fn installed() -> PolicyFixture {
        let fixture = PolicyFixture::new();
        fixture.install();
        let directory = fixture.store.open().unwrap();
        drop(acquire_eventually(|| directory.lock_shared()).unwrap());
        fixture
    }

    fn command(client: &mut UnixStream, op: &str) -> Response {
        writeln!(client, r#"{{"op":"{op}"}}"#).unwrap();
        tests_receive(client)
    }

    fn fake(refuse: Option<ErrorCode>, stop_result: State) -> (Fake, Counters) {
        let counters = Counters::default();
        let fake = Fake {
            counters: counters.clone(),
            refuse,
            stop_result,
            stop_delay: Duration::ZERO,
            ended: None,
        };
        (fake, counters)
    }

    #[test]
    fn queued_status_checks_peer_and_channel_before_publication() {
        let fixture = installed();
        for (peer, stop_result) in [(true, State::Stopped), (false, State::CleanupPending)] {
            let (mut fake, counters) = fake(None, stop_result);
            let (fd, other) = UnixStream::pair().unwrap();
            let _live_peer = if peer {
                (&other).write_all(b"ready").unwrap();
                Some(other)
            } else {
                drop(other);
                None
            };
            fake.ended = Some((fd, peer));
            let (client, worker) = admitted_client_with_queued_status(&fixture, fake, true);
            let response = tests_receive(&client);
            drop(client);
            worker.join().unwrap();
            assert!(
                matches!(response, Response::Status { state } if state == stop_result),
                "peer={peer}: unexpected queued status {response:?}"
            );
            assert_eq!(counters.stops.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn queued_status_survives_cleanup_longer_than_the_write_timeout() {
        let fixture = installed();
        let (mut fake, counters) = fake(None, State::Stopped);
        let (channel, peer) = UnixStream::pair().unwrap();
        drop(peer);
        fake.ended = Some((channel, false));
        fake.stop_delay = FRAME_TIMEOUT + Duration::from_millis(100);

        let (client, worker) = admitted_client_with_queued_status(&fixture, fake, true);
        let response = timed(&client, Instant::now() + FRAME_TIMEOUT * 3).and_then(|mut stream| {
            read_control(&mut stream, super::super::protocol::decode_response)
        });
        drop(client);
        worker.join().unwrap();

        assert_eq!(counters.stops.load(Ordering::SeqCst), 1);
        assert!(
            matches!(
                response,
                Ok(Response::Status {
                    state: State::Stopped
                })
            ),
            "expected Stopped after slow cleanup, got {response:?}"
        );
    }

    #[test]
    fn admitted_session_reports_starting_and_stops_once() {
        let fixture = installed();
        let (fake, counters) = fake(None, State::Stopped);
        let (mut client, worker) = admitted_client(&fixture, fake);
        assert!(matches!(
            command(&mut client, "status"),
            Response::Status {
                state: State::Starting
            }
        ));
        assert_eq!(counters.stops.load(Ordering::SeqCst), 0);
        assert!(matches!(
            command(&mut client, "stop"),
            Response::Status {
                state: State::Stopped
            }
        ));
        assert!(matches!(
            command(&mut client, "status"),
            Response::Status {
                state: State::Stopped
            }
        ));
        drop(client);
        worker.join().unwrap();
        assert_eq!(counters.launches.load(Ordering::SeqCst), 1);
        assert_eq!(*counters.backends.lock().unwrap(), [Backend::Ipsec]);
        assert_eq!(counters.stops.load(Ordering::SeqCst), 1);
        assert_eq!(counters.drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn stop_reports_cleanup_pending_when_removal_is_unproven() {
        let fixture = installed();
        let (fake, counters) = fake(None, State::CleanupPending);
        let (mut client, worker) = admitted_client(&fixture, fake);
        for _ in 0..2 {
            assert!(matches!(
                command(&mut client, "stop"),
                Response::Status {
                    state: State::CleanupPending
                }
            ));
        }
        drop(client);
        worker.join().unwrap();
        // Each stop is a retry of the cleanup.
        assert_eq!(counters.stops.load(Ordering::SeqCst), 2);
        assert_eq!(counters.drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_closed_client_ends_the_session() {
        let fixture = installed();
        let (fake, counters) = fake(None, State::Stopped);
        let (mut client, worker) = admitted_client(&fixture, fake);
        assert!(matches!(
            command(&mut client, "status"),
            Response::Status {
                state: State::Starting
            }
        ));
        drop(client);
        worker.join().unwrap();
        assert_eq!(counters.drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_malformed_command_ends_the_session() {
        let fixture = installed();
        let (fake, counters) = fake(None, State::Stopped);
        let (mut client, worker) = admitted_client(&fixture, fake);
        writeln!(client, r#"{{"op":"hello","version":1}}"#).unwrap();
        worker.join().unwrap();
        assert_eq!(counters.drops.load(Ordering::SeqCst), 1);
        assert_eq!(
            timed(&client, Instant::now() + FRAME_TIMEOUT)
                .unwrap()
                .read(&mut [0])
                .unwrap(),
            0
        );
    }

    #[test]
    fn a_refused_admission_replies_with_its_code_and_closes() {
        for code in [
            ErrorCode::Busy,
            ErrorCode::Timeout,
            ErrorCode::Backend,
            ErrorCode::CleanupPending,
        ] {
            let fixture = installed();
            let (fake, counters) = fake(Some(code), State::Stopped);
            let (client, worker) = admitted_client(&fixture, fake);
            let Response::Error { code: replied } = tests_receive(&client) else {
                panic!("expected an error")
            };
            assert_eq!(replied, code);
            assert_eq!(
                timed(&client, Instant::now() + FRAME_TIMEOUT)
                    .unwrap()
                    .read(&mut [0])
                    .unwrap(),
                0
            );
            worker.join().unwrap();
            assert_eq!(counters.launches.load(Ordering::SeqCst), 1);
            assert_eq!(counters.drops.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn a_revoked_grant_never_reaches_the_launcher() {
        let fixture = installed();
        let (fake, counters) = fake(None, State::Stopped);
        let server = Arc::new(Server::with_launcher(fixture.store.clone(), Box::new(fake)));
        let (mut client, stream) = UnixStream::pair().unwrap();
        let worker = server.dispatch(stream, |_| Ok(1000)).unwrap();
        client
            .write_all(b"{\"op\":\"hello\",\"version\":1}\n")
            .unwrap();
        tests_receive(&client);
        writeln!(client, r#"{{"op":"prepare_ipsec","endpoint":{{"host":"vpn.example","port":500}},"username":"fixture","networks":[{{"network":"10.20.0.0","prefix":16}}]}}"#).unwrap();
        assert!(matches!(
            tests_receive(&client),
            Response::Prepared { generation: None }
        ));
        fixture.revoke();
        let directory = fixture.store.open().unwrap();
        drop(acquire_eventually(|| directory.lock_shared()).unwrap());
        Credentials::ipsec("fixture-password", "fixture-psk")
            .unwrap()
            .write(&mut client)
            .unwrap();
        assert!(matches!(
            tests_receive(&client),
            Response::Error {
                code: ErrorCode::PolicyReapprovalRequired
            }
        ));
        worker.join().unwrap();
        assert_eq!(counters.launches.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn poll_result_distinguishes_the_four_readiness_combinations() {
        // Same poll data the fds report: client ready x backend ended. The
        // four combinations must classify by readiness and ending.
        let client = classify_poll(true, false, 0, false);
        assert!(
            client.client_ready
                && !client.ended
                && !client.observer_ready
                && !client.observer_bad
                && !client.completion_ready
        );
        let quiet = classify_poll(false, false, 0, false);
        assert!(!quiet.client_ready && !quiet.ended);
        let ended_ready = classify_poll(true, true, 0, false);
        assert!(ended_ready.client_ready && ended_ready.ended);
        let ended_quiet = classify_poll(false, true, 0, false);
        assert!(!ended_quiet.client_ready && ended_quiet.ended);
        // A 0 ms probe with nothing pending is quiet, distinct from a
        // backend that ended, and a session that ended is ended even with a
        // ready client.
        assert!(classify_poll(false, true, 0, false).ended());
        assert!(!classify_poll(true, false, 0, false).ended());
        assert!(classify_poll(true, true, 0, false).ended());
        assert!(!classify_poll(false, false, 0, false).ended());
    }

    #[test]
    fn observer_wake_and_completion_wake_are_carried_along_without_changing_the_outcome() {
        // The private signals ride in the same poll, classified separately.
        let wake = classify_poll(false, false, libc::POLLIN, true);
        assert!(
            !wake.client_ready
                && !wake.ended
                && wake.observer_ready
                && !wake.observer_bad
                && wake.completion_ready
        );
        let bad = classify_poll(false, false, libc::POLLNVAL, false);
        assert!(!bad.observer_ready && bad.observer_bad);
        let both = classify_poll(true, false, libc::POLLIN, true);
        assert!(
            both.client_ready && both.observer_ready && !both.observer_bad && both.completion_ready
        );
    }
}

#[cfg(test)]
mod cadence_fixture_tests {
    use super::super::observer::QUIET_FALLBACK;
    use super::super::protocol::{CidrV4, Credentials, Generation, ProbeBinding};
    use super::*;
    use std::{
        io::{Read, Write},
        os::{fd::AsFd, unix::fs::DirBuilderExt},
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
            mpsc,
        },
        thread,
    };

    /// Synthetic local frames and fixture credentials already used by the
    /// existing server tests (see `server_tests.rs`): HELLO + the ipsec
    /// prepare request, and the fixture ipsec password/psk pair.
    const HELLO_FRAME: &[u8] = b"{\"op\":\"hello\",\"version\":1}\n";
    const HELLO_V2_FRAME: &[u8] = b"{\"op\":\"hello\",\"version\":2}\n";
    const PREPARE_FRAME: &[u8] = b"{\"op\":\"prepare_ipsec\",\"endpoint\":{\"host\":\"vpn.example\",\"port\":500},\"username\":\"fixture\",\"networks\":[{\"network\":\"10.20.0.0\",\"prefix\":16}]}\n";
    const STATUS_FRAME: &str = "{\"op\":\"status\"}\n";

    fn fixture_credentials() -> Credentials {
        Credentials::ipsec("fixture-password", "fixture-psk").unwrap()
    }

    /// A Running whose watch fd is a real stream and whose stop/launch are
    /// counted: used by the v1 cadence fixtures, which drive the dialogue
    /// directly and never touch a netlink socket.
    struct ManualFake {
        state: State,
        window_expired: bool,
        watch_fd: Option<UnixStream>,
        stops: Arc<AtomicUsize>,
        observer_processed: Arc<AtomicBool>,
        launches: Arc<AtomicUsize>,
        observer_seen_at_state: Arc<AtomicBool>,
    }

    impl Running for ManualFake {
        fn state(&self) -> State {
            if self.observer_processed.load(Ordering::SeqCst) {
                // The status snapshot observed a private wake already handled.
                self.observer_seen_at_state.store(true, Ordering::SeqCst);
            }
            self.state
        }
        fn watch_fd(&self) -> Option<std::os::fd::BorrowedFd<'_>> {
            self.watch_fd.as_ref().map(|stream| stream.as_fd())
        }
        fn proof_window_expired(&self, _now: Instant) -> bool {
            self.window_expired
        }
        fn launch_proof(&mut self, _now: Instant) -> io::Result<bool> {
            self.launches.fetch_add(1, Ordering::SeqCst);
            Ok(false)
        }
        fn process_observer_wake(&mut self, _now: Instant, _bad_revents: bool) -> bool {
            self.observer_processed.store(true, Ordering::SeqCst);
            false
        }
        fn stop(&mut self) -> State {
            self.stops.fetch_add(1, Ordering::SeqCst);
            self.state = State::Stopped;
            self.state
        }
    }

    type ManualFakeParts = (
        Box<dyn Running>,
        Arc<AtomicUsize>,
        Arc<AtomicBool>,
        Arc<AtomicUsize>,
        Arc<AtomicBool>,
    );

    fn manual_fake(window_expired: bool, watch_fd: Option<UnixStream>) -> ManualFakeParts {
        let stops = Arc::new(AtomicUsize::new(0));
        let observer_processed = Arc::new(AtomicBool::new(false));
        let launches = Arc::new(AtomicUsize::new(0));
        let observer_seen_at_state = Arc::new(AtomicBool::new(false));
        let session = Box::new(ManualFake {
            state: State::Starting,
            window_expired,
            watch_fd,
            stops: stops.clone(),
            observer_processed: observer_processed.clone(),
            launches: launches.clone(),
            observer_seen_at_state: observer_seen_at_state.clone(),
        });
        (
            session,
            stops,
            observer_processed,
            launches,
            observer_seen_at_state,
        )
    }

    fn receive_response(client: &UnixStream, deadline: Instant) -> Response {
        read_control(
            &mut timed(client, deadline).unwrap(),
            super::super::protocol::decode_response,
        )
        .unwrap()
    }

    /// The worker side of an Active-phase dialogue: the normal handshake steps
    /// on its own clone of the server stream (hello → prepare → prepared →
    /// credentials), then a barrier, then the dialogue. The client writes the
    /// matching frames with `handshake_client`. The decoder never reaches the
    /// Active phase without these steps: the test never exposes a shortcut to
    /// build it.
    fn spawn_active_dialogue(
        stream: &UnixStream,
        session: Box<dyn Running>,
        budget: Duration,
        queued: Option<mpsc::Receiver<()>>,
    ) -> (mpsc::Receiver<()>, thread::JoinHandle<()>) {
        let (active_tx, active_rx) = mpsc::channel();
        let mut decoder = ServerDecoder::new(stream.try_clone().unwrap());
        let worker_stream = stream.try_clone().unwrap();
        let worker = thread::spawn(move || {
            let deadline = Instant::now() + FRAME_TIMEOUT;
            decoder.hello(deadline).unwrap();
            decoder.prepare(deadline).unwrap();
            decoder.prepared(deadline).unwrap();
            decoder.credentials(deadline).unwrap();
            if let Some(queued) = queued {
                queued
                    .recv_timeout(FRAME_TIMEOUT)
                    .expect("the queued command must reach the worker before the poll");
            }
            let _ = active_tx.send(());
            let _ = dialogue_with_budget(&worker_stream, decoder, session, budget, QUIET_FALLBACK);
        });
        (active_rx, worker)
    }

    /// The client half of the Active-phase handshake. The ack contract forbids
    /// queued bytes between the acknowledge and the credentials, so the client
    /// reads the Version and Prepared frames before writing the fixture
    /// credentials, and only then may it queue a command.
    fn handshake_client(client: &mut UnixStream, queued_command: Option<&str>) {
        client.write_all(HELLO_FRAME).unwrap();
        client.write_all(PREPARE_FRAME).unwrap();
        assert!(
            matches!(
                receive_response(client, Instant::now() + FRAME_TIMEOUT),
                Response::Version { .. }
            ),
            "expected a Version response to the hello frame"
        );
        assert!(
            matches!(
                receive_response(client, Instant::now() + FRAME_TIMEOUT),
                Response::Prepared { generation: None }
            ),
            "expected a generationless Prepared ack"
        );
        fixture_credentials().write(client).unwrap();
        if let Some(command) = queued_command {
            client.write_all(command.as_bytes()).unwrap();
        }
    }

    #[test]
    fn the_idle_deadline_renews_only_after_a_real_command() {
        let budget = Duration::from_millis(300);
        let (mut client, stream) = UnixStream::pair().unwrap();
        let (session, _stops, _observer_processed, _launches, _observer_seen_at_state) =
            manual_fake(false, None);
        let (active_rx, worker) = spawn_active_dialogue(&stream, session, budget, None);
        handshake_client(&mut client, None);
        // The Active barrier marks where the idle deadline is anchored. The
        // first command lands well inside the renewed window so the second
        // command can be sent after the initial deadline has passed.
        let t0 = Instant::now();
        active_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
        let initial_deadline = t0 + budget;
        thread::sleep(Duration::from_millis(150));
        writeln!(client, "{}", STATUS_FRAME.trim_end()).unwrap();
        let first = receive_response(&client, Instant::now() + FRAME_TIMEOUT);
        assert!(
            matches!(
                first,
                Response::Status {
                    state: State::Starting
                }
            ),
            "the first command must be serviced, got {first:?}"
        );
        // Wait until the initial deadline has clearly passed (margin past it),
        // then send the second command: the renewed deadline is the only
        // thing that can keep the dialogue alive there.
        let wait_until = initial_deadline + Duration::from_millis(20);
        let cap = Instant::now() + Duration::from_secs(5);
        while Instant::now() < wait_until {
            assert!(Instant::now() < cap, "the initial deadline never passed");
            thread::sleep(Duration::from_millis(1));
        }
        writeln!(client, "{}", STATUS_FRAME.trim_end()).unwrap();
        let second = receive_response(&client, Instant::now() + Duration::from_secs(5));
        assert!(
            matches!(
                second,
                Response::Status {
                    state: State::Starting
                }
            ),
            "the second command after the initial deadline must be serviced when the deadline was renewed, got {second:?}"
        );
        drop(client);
        worker.join().unwrap();

        // Absence of a command wins even while a private observer wake keeps
        // firing: no command arrives, the pending watch byte is pending from the
        // start, and the dialogue must still exit at the idle deadline.
        let budget_expiry = Duration::from_millis(120);
        let (_client, stream_expiry) = UnixStream::pair().unwrap();
        let (fake_read_expiry, mut fake_write_expiry) = UnixStream::pair().unwrap();
        fake_write_expiry.write_all(b"x").unwrap();
        let (
            session_expiry,
            _stops_expiry,
            observer_processed_expiry,
            _launches_expiry,
            _seen_at_state,
        ) = manual_fake(false, Some(fake_read_expiry));
        let (done_tx_expiry, done_rx_expiry) = mpsc::channel::<Result<(), FrameError>>();
        let worker_expiry = thread::spawn(move || {
            let result = dialogue_with_budget(
                &stream_expiry,
                ServerDecoder::new(stream_expiry.try_clone().unwrap()),
                session_expiry,
                budget_expiry,
                QUIET_FALLBACK,
            );
            let _ = done_tx_expiry.send(result);
        });
        let result_expiry = done_rx_expiry.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(
            result_expiry.is_err(),
            "absence of a command must expire despite the pending private wake, got {result_expiry:?}"
        );
        assert!(
            observer_processed_expiry.load(Ordering::SeqCst),
            "the pending private wake must have fired while the dialogue waited"
        );
        worker_expiry.join().unwrap();
    }

    #[test]
    fn an_idle_deadline_expires_without_any_command() {
        let budget = Duration::from_millis(120);
        let (_client, stream) = UnixStream::pair().unwrap();
        let (session, _stops, _observer_processed, _launches, _observer_seen_at_state) =
            manual_fake(false, None);
        let (done_tx, done_rx) = mpsc::channel::<bool>();
        let worker = thread::spawn(move || {
            let result = dialogue_with_budget(
                &stream,
                ServerDecoder::new(stream.try_clone().unwrap()),
                session,
                budget,
                QUIET_FALLBACK,
            );
            let _ = done_tx.send(result.is_err());
        });
        // No command: the dialogue exits via the idle deadline.
        let timed_out = done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(timed_out, "idle expiry must end the dialogue");
        worker.join().unwrap();
    }

    #[test]
    fn a_window_expiry_tears_down_without_an_unsolicited_frame() {
        let (client, stream) = UnixStream::pair().unwrap();
        // The test holds its own clone so it can close the server side once
        // the worker has exited, delivering EOF to the client.
        let test_side = stream.try_clone().unwrap();
        let worker_stream = stream.try_clone().unwrap();
        drop(stream);
        let (session, stops, _observer_processed, _launches, _observer_seen_at_state) =
            manual_fake(true, None);
        let (done_tx, done_rx) = mpsc::channel::<Result<(), FrameError>>();
        let worker = thread::spawn(move || {
            let result = dialogue_with_budget(
                &worker_stream,
                ServerDecoder::new(worker_stream.try_clone().unwrap()),
                session,
                Duration::from_secs(1),
                QUIET_FALLBACK,
            );
            let _ = done_tx.send(result);
        });
        let result = done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(
            result.is_ok(),
            "window expiry must return Ok, got {result:?}"
        );
        assert_eq!(stops.load(Ordering::SeqCst), 1, "the session must stop");
        // No unsolicited final frame is written by the window-expiry path;
        // once the worker exits, the server side is closed and EOF is delivered.
        drop(test_side);
        worker.join().unwrap();
        let mut client_read = timed(&client, Instant::now() + FRAME_TIMEOUT).unwrap();
        let mut byte = [0u8; 1];
        let read = client_read.read(&mut byte).unwrap();
        assert_eq!(
            read, 0,
            "a window-expiry teardown writes no spontaneous frame"
        );
    }

    /// VPT-54 (b): the window expired while a round was in flight and the
    /// completion finished inside it. The top-of-loop check harvests the
    /// ready verdict before it tears down: the valid verdict (byte 1)
    /// renews the window and the session lives — the queued Status is
    /// serviced.
    #[test]
    fn a_ready_completion_inside_the_window_is_harvested_before_the_v1_teardown() {
        let (mut client, stream) = UnixStream::pair().unwrap();
        let (completion_read, mut completion_write) = UnixStream::pair().unwrap();
        // A valid verdict is ready before the dialogue starts.
        completion_write.write_all(b"\x01").unwrap();
        let (event_tx, _event_rx) = mpsc::sync_channel::<DialogueEvent>(EVENT_CAPACITY);
        let counters = Arc::new(DialogueCounters::new());
        let window_expired = Arc::new(AtomicBool::new(true));
        let session = Box::new(DialogueFake::new(
            State::NetworkReady,
            None,
            None,
            Some(completion_read),
            Arc::new(AtomicBool::new(true)),
            Arc::clone(&window_expired),
            counters.clone(),
            event_tx,
            false,
            false,
        ));
        let (active_rx, _done_rx, worker) =
            spawn_v1_dialogue(stream, session, Duration::from_secs(5), QUIET_FALLBACK);
        handshake_client(&mut client, None);
        active_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
        // The first top-of-loop check harvests the ready completion and the
        // session lives: a queued Status is serviced.
        client.write_all(STATUS_FRAME.as_bytes()).unwrap();
        assert!(matches!(
            receive_response(&client, Instant::now() + FRAME_TIMEOUT),
            Response::Status {
                state: State::NetworkReady
            }
        ));
        assert!(
            !window_expired.load(Ordering::SeqCst),
            "the harvested valid verdict must renew the window"
        );
        assert_eq!(
            counters.completion_processed.load(Ordering::SeqCst),
            1,
            "the completion must be harvested before the teardown check"
        );
        drop(client);
        worker.join().unwrap();
    }

    /// VPT-54 (b) control: the ready completion does not renew the window (a
    /// non-valid verdict — the fake's mirror of a completion outside the
    /// window). The dialogue must still tear down: harvesting must not turn
    /// an expired window into life on its own.
    #[test]
    fn a_ready_completion_that_does_not_renew_the_window_still_tears_down_in_v1() {
        let (mut client, stream) = UnixStream::pair().unwrap();
        let (completion_read, mut completion_write) = UnixStream::pair().unwrap();
        // A failed verdict is ready: it never renews the window.
        completion_write.write_all(b"\x00").unwrap();
        let (event_tx, _event_rx) = mpsc::sync_channel::<DialogueEvent>(EVENT_CAPACITY);
        let counters = Arc::new(DialogueCounters::new());
        let session = Box::new(DialogueFake::new(
            State::NetworkReady,
            None,
            None,
            Some(completion_read),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(true)),
            counters.clone(),
            event_tx,
            false,
            false,
        ));
        let (_active_rx, done_rx, worker) =
            spawn_v1_dialogue(stream, session, Duration::from_secs(5), QUIET_FALLBACK);
        handshake_client(&mut client, None);
        // The teardown must happen at the window check — promptly — not at
        // the idle deadline: a dialogue that ignored the expired window would
        // only end at the 5 s idle budget.
        let result = done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(
            result.is_ok(),
            "the window-expiry teardown must end the dialogue cleanly, got {result:?}"
        );
        assert_eq!(
            counters.completion_processed.load(Ordering::SeqCst),
            1,
            "the harvest still consumed the ready completion"
        );
        assert_eq!(
            counters.stops.load(Ordering::SeqCst),
            1,
            "the session must stop exactly once"
        );
        worker.join().unwrap();
        let mut client_read = timed(&client, Instant::now() + FRAME_TIMEOUT).unwrap();
        let mut byte = [0u8; 1];
        assert_eq!(
            client_read.read(&mut byte).unwrap(),
            0,
            "the teardown writes no unsolicited frame"
        );
    }

    #[test]
    fn a_queued_command_is_serviced_before_the_private_observer_wake() {
        let (mut client, stream) = UnixStream::pair().unwrap();
        let (fake_read, mut fake_write) = UnixStream::pair().unwrap();
        // The private wake is pending before the dialogue starts, so the
        // first poll observes the queued command and the watch byte
        // simultaneously, regardless of scheduling.
        fake_write.write_all(b"x").unwrap();
        let (session, _stops, observer_processed, _launches, observer_seen_at_state) =
            manual_fake(false, Some(fake_read));
        let (queued_tx, queued_rx) = mpsc::channel();
        let (_active_rx, worker) =
            spawn_active_dialogue(&stream, session, Duration::from_secs(1), Some(queued_rx));
        // Release the worker only once Status and the watch byte are both queued.
        handshake_client(&mut client, Some(STATUS_FRAME));
        queued_tx.send(()).unwrap();
        let response = receive_response(&client, Instant::now() + FRAME_TIMEOUT);
        assert!(
            matches!(
                response,
                Response::Status {
                    state: State::Starting
                }
            ),
            "the queued command must be serviced, got {response:?}"
        );
        assert!(
            !observer_seen_at_state.load(Ordering::SeqCst),
            "the private observer wake must not have run before the status snapshot"
        );
        // The private wake really fired (the dialogue keeps processing it),
        // just after the client command was serviced.
        let wake_deadline = Instant::now() + FRAME_TIMEOUT;
        while !observer_processed.load(Ordering::SeqCst) {
            assert!(
                Instant::now() < wake_deadline,
                "the queued watch byte must fire the private observer wake"
            );
            thread::yield_now();
        }
        drop(client);
        worker.join().unwrap();
    }

    /// A Running that carries no netlink descriptor and counts the fallback
    /// proof launches: the v2 dialogue drives it through the real handshake
    /// on a local pair.
    struct V2Fake {
        binding: ProbeBinding,
        watch: Option<UnixStream>,
        launches: Arc<AtomicUsize>,
        launched_at: Arc<Mutex<Option<Instant>>>,
        stop_count: Arc<AtomicUsize>,
    }

    impl Running for V2Fake {
        fn state(&self) -> State {
            State::NetworkReady
        }

        fn probe_binding(&self, _: Instant) -> io::Result<ProbeBinding> {
            Ok(self.binding.clone())
        }

        fn watch_fd(&self) -> Option<std::os::fd::BorrowedFd<'_>> {
            self.watch.as_ref().map(|s| s.as_fd())
        }

        fn launch_proof(&mut self, now: Instant) -> io::Result<bool> {
            self.launches.fetch_add(1, Ordering::SeqCst);
            *self.launched_at.lock().unwrap() = Some(now);
            Ok(false)
        }

        fn process_observer_wake(&mut self, _now: Instant, _bad_revents: bool) -> bool {
            // Mimic the real observer's drain: read the pending byte.
            if let Some(watch) = self.watch.as_mut() {
                let mut sink = [0u8; 256];
                let _ = watch.read(&mut sink);
            }
            false
        }

        fn stop(&mut self) -> State {
            self.stop_count.fetch_add(1, Ordering::SeqCst);
            State::Stopped
        }
    }

    fn v2_binding(generation: &Generation) -> ProbeBinding {
        ProbeBinding::new(
            generation.clone(),
            7,
            "10.99.0.2".parse().unwrap(),
            vec![CidrV4::new("10.20.0.0".parse().unwrap(), 16).unwrap()],
        )
        .unwrap()
    }

    /// The v2 handshake for one test: hello v2, the ipsec prepare request, the
    /// generation-carrying ack, then the fixture credentials.
    fn v2_handshake_client(client: &mut UnixStream) {
        client.write_all(HELLO_V2_FRAME).unwrap();
        client.write_all(PREPARE_FRAME).unwrap();
        assert!(
            matches!(
                receive_response(client, Instant::now() + FRAME_TIMEOUT),
                Response::Version { .. }
            ),
            "expected a Version response to the hello frame"
        );
        assert!(
            matches!(
                receive_response(client, Instant::now() + FRAME_TIMEOUT),
                Response::Prepared {
                    generation: Some(_)
                }
            ),
            "expected a generation-carrying Prepared ack"
        );
        fixture_credentials().write(client).unwrap();
    }

    macro_rules! v2_worker {
        ($scope:ident, $stream:ident, $record_ref:ident, $session:expr, $budget:expr, $tick:expr) => {{
            let worker_stream = $stream.try_clone().unwrap();
            let mut decoder = ServerDecoder::new(worker_stream.try_clone().unwrap());
            let record_generation = $record_ref.generation().clone();
            let (active_tx, active_rx) = mpsc::channel();
            let worker = $scope.spawn(move || {
                let deadline = Instant::now() + FRAME_TIMEOUT;
                decoder.hello(deadline).unwrap();
                decoder.prepare(deadline).unwrap();
                decoder
                    .acknowledge(Some(record_generation), deadline)
                    .unwrap();
                decoder.credentials(deadline).unwrap();
                let _ = active_tx.send(());
                let _ = dialogue_v2_with_budget(
                    &worker_stream,
                    decoder,
                    $session,
                    $record_ref,
                    $budget,
                    $tick,
                );
            });
            (worker, active_rx)
        }};
    }

    #[test]
    fn a_status_before_the_tick_launches_no_round_on_the_v2_dialogue() {
        let tick = Duration::from_millis(300);
        let budget = Duration::from_secs(5);
        let root = std::env::temp_dir().join(format!("vpt44-v2-tick-{}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let store = Store::open(&root).unwrap();
        let record = store.reserve(1000).unwrap();
        let launches = Arc::new(AtomicUsize::new(0));
        let launched_at = Arc::new(Mutex::new(None));
        let (client, server_side) = UnixStream::pair().unwrap();
        let mut client = client;
        thread::scope(|scope| {
            let record_ref = &record;
            let session = Box::new(V2Fake {
                binding: v2_binding(record_ref.generation()),
                watch: None,
                launches: launches.clone(),
                launched_at: launched_at.clone(),
                stop_count: Arc::new(AtomicUsize::new(0)),
            });
            let (worker, active_rx) =
                v2_worker!(scope, server_side, record_ref, session, budget, tick);
            v2_handshake_client(&mut client);
            active_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
            client.write_all(STATUS_FRAME.as_bytes()).unwrap();
            let reply = receive_response(&client, Instant::now() + FRAME_TIMEOUT);
            assert!(
                matches!(reply, Response::NetworkReady { .. }),
                "expected NetworkReady, got {reply:?}"
            );
            // The fallback tick is anchored at dialogue start and does not
            // restart on the answered command: wait well past the reply
            // point a spurious launch would fire, then assert no launch.
            thread::sleep(Duration::from_millis(150));
            assert_eq!(
                launches.load(Ordering::SeqCst),
                0,
                "a status command before the fallback tick must not launch a round"
            );
            drop(client);
            worker.join().unwrap();
        });
        drop(record);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_repeated_command_does_not_delay_the_tick() {
        let tick = Duration::from_millis(400);
        let budget = Duration::from_secs(5);
        let root = std::env::temp_dir().join(format!("vpt44-v2-repeat-{}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let store = Store::open(&root).unwrap();
        let record = store.reserve(1000).unwrap();
        let launches = Arc::new(AtomicUsize::new(0));
        let launched_at = Arc::new(Mutex::new(None));
        let (client, server_side) = UnixStream::pair().unwrap();
        let mut client = client;
        thread::scope(|scope| {
            let record_ref = &record;
            let session = Box::new(V2Fake {
                binding: v2_binding(record_ref.generation()),
                watch: None,
                launches: launches.clone(),
                launched_at: launched_at.clone(),
                stop_count: Arc::new(AtomicUsize::new(0)),
            });
            let (worker, active_rx) =
                v2_worker!(scope, server_side, record_ref, session, budget, tick);
            v2_handshake_client(&mut client);
            active_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
            let t_start = Instant::now();
            // A burst of commands, each answered before the next is sent,
            // spread close to the anchored tick.
            for _ in 0..4 {
                client.write_all(STATUS_FRAME.as_bytes()).unwrap();
                assert!(matches!(
                    receive_response(&client, Instant::now() + FRAME_TIMEOUT),
                    Response::NetworkReady { .. }
                ));
                thread::sleep(Duration::from_millis(50));
            }
            assert_eq!(
                launches.load(Ordering::SeqCst),
                0,
                "a burst of commands before the fallback tick must not launch a round"
            );
            // The tick fires at its anchored deadline, not after the last
            // command: a bounded wait, then check the launch instant.
            let deadline = Instant::now() + Duration::from_secs(5);
            while launches.load(Ordering::SeqCst) == 0 {
                assert!(Instant::now() < deadline, "the fallback tick never fired");
                thread::sleep(Duration::from_millis(5));
            }
            let launched = launched_at.lock().unwrap().unwrap();
            assert!(
                launched >= t_start + tick - Duration::from_millis(100)
                    && launched <= t_start + tick + Duration::from_millis(150),
                "the fallback fired at {launched:?}, outside [tick-100ms, tick+150ms] of {:?}",
                t_start + tick
            );
            drop(client);
            worker.join().unwrap();
        });
        drop(record);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_pending_private_wake_does_not_renew_the_idle_deadline() {
        let budget = Duration::from_millis(250);
        let tick = Duration::from_millis(5_000);
        let root = std::env::temp_dir().join(format!("vpt44-v2-idle-{}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let store = Store::open(&root).unwrap();
        let record = store.reserve(1000).unwrap();
        let (watch_read, mut watch_write) = UnixStream::pair().unwrap();
        // The private wake is pending before the dialogue starts.
        watch_write.write_all(b"x").unwrap();
        let launches = Arc::new(AtomicUsize::new(0));
        let (client_side, stream) = UnixStream::pair().unwrap();
        thread::scope(|scope| {
            let record_ref = &record;
            let session = Box::new(V2Fake {
                binding: v2_binding(record_ref.generation()),
                watch: Some(watch_read),
                launches: launches.clone(),
                launched_at: Arc::new(Mutex::new(None)),
                stop_count: Arc::new(AtomicUsize::new(0)),
            });
            let worker_stream = stream.try_clone().unwrap();
            let (done_tx, done_rx) = mpsc::channel::<Result<(), FrameError>>();
            let worker = scope.spawn(move || {
                let decoder = ServerDecoder::new(worker_stream.try_clone().unwrap());
                let result = dialogue_v2_with_budget(
                    &worker_stream,
                    decoder,
                    session,
                    record_ref,
                    budget,
                    tick,
                );
                let _ = done_tx.send(result);
            });
            let t0 = Instant::now();
            let result = done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let elapsed = t0.elapsed();
            assert!(result.is_ok(), "idle expiry must return Ok, got {result:?}");
            assert!(
                elapsed >= budget - Duration::from_millis(50),
                "the dialogue exited at {elapsed:?} despite the idle deadline {budget:?}"
            );
            assert!(
                elapsed <= Duration::from_secs(2),
                "the dialogue exited too late at {elapsed:?}"
            );
            assert_eq!(
                launches.load(Ordering::SeqCst),
                0,
                "a private wake must not arm a fallback round before the tick"
            );
            drop(client_side);
            worker.join().unwrap();
        });
        drop(record);
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Ordered events the fake sends on its bounded channel while the
    /// dialogue thread is running: the order test receives them in delivery
    /// order (observer before completion), and the re-anchor test keys its
    /// negative/positive waits on them. Capacity is generous and the fake
    /// never blocks a send, so a slow test can never park the dialogue.
    #[derive(Debug, Clone, Copy)]
    enum DialogueEvent {
        ObserverProcessed,
        CompletionProcessed(Instant),
        Launched(Instant),
    }

    const EVENT_CAPACITY: usize = 16;

    /// Shared counters for a dialogue fixture session. The ordered wakes and
    /// launches flow through the event channel; the counts stay here because
    /// negative and exact-count assertions read them.
    struct DialogueCounters {
        observer_processed: AtomicUsize,
        completion_processed: AtomicUsize,
        launches: AtomicUsize,
        launches_at_completion: AtomicUsize,
        stops: AtomicUsize,
        state_read_at: Mutex<Option<Instant>>,
        first_observation: Mutex<Option<(Instant, bool)>>,
    }

    impl DialogueCounters {
        fn new() -> Self {
            Self {
                observer_processed: AtomicUsize::new(0),
                completion_processed: AtomicUsize::new(0),
                launches: AtomicUsize::new(0),
                launches_at_completion: AtomicUsize::new(0),
                stops: AtomicUsize::new(0),
                state_read_at: Mutex::new(None),
                first_observation: Mutex::new(None),
            }
        }
    }

    /// A test-only session carrying two independent UnixStream descriptors:
    /// a passive observer (watch) and a proof-completion pipe, plus a
    /// controllable proof_pending flag, a controlled completion teardown verdict
    /// and a controlled launch failure. The descriptor pair is independent even
    /// when only one side is armed. Both streams are set non-blocking at
    /// construction, so a read can never park the dialogue thread — including
    /// when a mutation swaps the fd slots in a guarded copy.
    struct DialogueFake {
        state: State,
        binding: Option<ProbeBinding>,
        watch: Option<UnixStream>,
        completion: Option<UnixStream>,
        proof_pending: Arc<AtomicBool>,
        /// The window-expiry flag the dialogue's top-of-loop check reads. A
        /// ready completion judged valid (verdict byte 1) clears it, mirroring
        /// the backend renewal.
        window_expired: Arc<AtomicBool>,
        counters: Arc<DialogueCounters>,
        events: mpsc::SyncSender<DialogueEvent>,
        completion_teardown: bool,
        launch_error: bool,
        /// Completions judged stale by the backend: no teardown, but a
        /// restart request at the minimum interval after the last launch.
        stale_completion: bool,
        restart_pending: Arc<AtomicBool>,
        observer_teardown: bool,
        /// The channel of the instance that runs the tunnel.
        channel: Option<UnixStream>,
        proof_counts_override: Option<(u32, u32, u64)>,
        cap_reached: bool,
        last_launch: Option<Instant>,
    }

    impl DialogueFake {
        /// Judge every completion stale: the dialogue must retry at the
        /// minimum interval after the last launch, not on the quiet
        /// fallback cadence.
        fn with_stale_completion(mut self) -> Self {
            self.stale_completion = true;
            self
        }

        fn with_observer_teardown(mut self) -> Self {
            self.observer_teardown = true;
            self
        }

        fn with_channel(mut self, channel: UnixStream) -> Self {
            self.channel = Some(channel);
            self
        }

        fn with_proof_counts(mut self, counts: (u32, u32, u64), cap_reached: bool) -> Self {
            self.proof_counts_override = Some(counts);
            self.cap_reached = cap_reached;
            self
        }
        #[allow(
            clippy::too_many_arguments,
            reason = "the test fixture constructor mirrors the fake's fields"
        )]
        fn new(
            state: State,
            binding: Option<ProbeBinding>,
            watch: Option<UnixStream>,
            completion: Option<UnixStream>,
            proof_pending: Arc<AtomicBool>,
            window_expired: Arc<AtomicBool>,
            counters: Arc<DialogueCounters>,
            events: mpsc::SyncSender<DialogueEvent>,
            completion_teardown: bool,
            launch_error: bool,
        ) -> Self {
            if let Some(watch) = watch.as_ref() {
                watch.set_nonblocking(true).unwrap();
            }
            if let Some(completion) = completion.as_ref() {
                completion.set_nonblocking(true).unwrap();
            }
            Self {
                state,
                binding,
                watch,
                completion,
                proof_pending,
                window_expired,
                counters,
                events,
                completion_teardown,
                launch_error,
                stale_completion: false,
                restart_pending: Arc::new(AtomicBool::new(false)),
                observer_teardown: false,
                channel: None,
                proof_counts_override: None,
                cap_reached: false,
                last_launch: None,
            }
        }

        fn send_event(&self, event: DialogueEvent) {
            // Never block the dialogue: a full queue means a slow test, not a
            // reason to stop the session here.
            let _ = self.events.try_send(event);
        }
    }

    impl Running for DialogueFake {
        fn state(&self) -> State {
            // The command's state read is recorded as a monotonic observation:
            // the witness compares it against the private processing instant.
            *self.counters.state_read_at.lock().unwrap() = Some(Instant::now());
            self.state
        }

        fn probe_binding(&self, _: Instant) -> io::Result<ProbeBinding> {
            Ok(self
                .binding
                .clone()
                .expect("probe_binding requires a binding"))
        }

        fn channel_fd(&self) -> Option<std::os::fd::BorrowedFd<'_>> {
            self.channel.as_ref().map(|stream| stream.as_fd())
        }

        fn watch_fd(&self) -> Option<std::os::fd::BorrowedFd<'_>> {
            self.watch.as_ref().map(|stream| stream.as_fd())
        }

        fn completion_fd(&self) -> Option<std::os::fd::BorrowedFd<'_>> {
            self.completion.as_ref().map(|stream| stream.as_fd())
        }

        fn proof_pending(&self) -> bool {
            self.proof_pending.load(Ordering::SeqCst)
        }

        fn proof_window_expired(&self, _now: Instant) -> bool {
            self.window_expired.load(Ordering::SeqCst)
        }

        fn launch_proof(&mut self, now: Instant) -> io::Result<bool> {
            self.counters.launches.fetch_add(1, Ordering::SeqCst);
            self.send_event(DialogueEvent::Launched(now));
            if self.launch_error {
                return Err(io::Error::other("fixture launch failure"));
            }
            self.last_launch = Some(now);
            self.restart_pending.store(false, Ordering::SeqCst);
            self.proof_pending.store(true, Ordering::SeqCst);
            Ok(true)
        }

        fn proof_restart_pending(&self) -> bool {
            self.restart_pending.load(Ordering::SeqCst)
        }

        fn proof_last_launch(&self) -> Option<Instant> {
            self.last_launch
        }

        fn proof_cap_reached(&self) -> bool {
            self.cap_reached
        }

        fn proof_counts(&self, _now: Instant) -> (u32, u32, u64) {
            self.proof_counts_override.unwrap_or((0, 0, 0))
        }

        fn process_observer_wake(&mut self, now: Instant, _bad_revents: bool) -> bool {
            let command_seen = self.counters.state_read_at.lock().unwrap().is_some();
            self.counters
                .first_observation
                .lock()
                .unwrap()
                .get_or_insert((now, command_seen));
            self.counters
                .observer_processed
                .fetch_add(1, Ordering::SeqCst);
            self.send_event(DialogueEvent::ObserverProcessed);
            if let Some(watch) = self.watch.as_mut() {
                let mut sink = [0u8; 256];
                let _ = watch.read(&mut sink);
            }
            self.observer_teardown
        }

        fn process_completion_wake(&mut self, now: Instant) -> bool {
            self.counters.launches_at_completion.store(
                self.counters.launches.load(Ordering::SeqCst),
                Ordering::SeqCst,
            );
            self.counters
                .completion_processed
                .fetch_add(1, Ordering::SeqCst);
            self.send_event(DialogueEvent::CompletionProcessed(now));
            if self.stale_completion {
                // Consume the verdict byte, as the real backend does, so
                // the poll does not re-fire on the unconsumed byte.
                if let Some(completion) = self.completion.as_mut() {
                    let mut sink = [0u8; 1];
                    let _ = completion.read(&mut sink);
                }
                self.restart_pending.store(true, Ordering::SeqCst);
                self.proof_pending.store(false, Ordering::SeqCst);
                return false;
            }
            if let Some(completion) = self.completion.as_mut() {
                // Mirror the backend's decision: a valid verdict (byte 1)
                // renews the window; any other byte — or no byte at all —
                // leaves it as it is.
                let mut byte = [0u8; 1];
                if completion.read(&mut byte).unwrap_or(0) == 1 && byte[0] == 1 {
                    self.window_expired.store(false, Ordering::SeqCst);
                }
            }
            self.proof_pending.store(false, Ordering::SeqCst);
            self.completion_teardown
        }

        fn stop(&mut self) -> State {
            self.counters.stops.fetch_add(1, Ordering::SeqCst);
            self.state = State::Stopped;
            self.state
        }
    }

    /// Per-process scratch root (mode 700) for the v2 fixture's store; the
    /// caller drops the record and opens no other handles before removing it.
    fn test_root(tag: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("vpt44-{tag}-{}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        root
    }

    fn cleanup_root(root: &std::path::Path) {
        std::fs::remove_dir_all(root).unwrap();
    }

    /// The v2 dialogue on the shared handshake scaffold, carrying the result
    /// back on a channel so teardown and launch-error tests assert it; the
    /// other tests ignore the channel. The handshake and the barrier are the
    /// ones the pre-existing v2 tests use (v2_worker!).
    macro_rules! v2_worker_result {
        ($scope:ident, $stream:ident, $record_ref:ident, $session:expr, $budget:expr, $tick:expr) => {{
            let worker_stream = $stream.try_clone().unwrap();
            let mut decoder = ServerDecoder::new(worker_stream.try_clone().unwrap());
            let record_generation = $record_ref.generation().clone();
            let (done_tx, done_rx) = mpsc::channel();
            let (active_tx, active_rx) = mpsc::channel();
            let worker = $scope.spawn(move || {
                let deadline = Instant::now() + FRAME_TIMEOUT;
                decoder.hello(deadline).unwrap();
                decoder.prepare(deadline).unwrap();
                decoder
                    .acknowledge(Some(record_generation), deadline)
                    .unwrap();
                decoder.credentials(deadline).unwrap();
                let _ = active_tx.send(());
                let result = dialogue_v2_with_budget(
                    &worker_stream,
                    decoder,
                    $session,
                    $record_ref,
                    $budget,
                    $tick,
                );
                let _ = done_tx.send(result);
            });
            (worker, active_rx, done_rx)
        }};
    }

    /// VPT-54 (b) over the v2 dialogue: the window expired while a round was
    /// in flight and the completion finished inside it. The top-of-loop check
    /// harvests the ready verdict before it tears down: the valid verdict
    /// (byte 1) renews the window and the session lives — the queued Status
    /// is serviced.
    #[test]
    fn a_ready_completion_inside_the_window_is_harvested_before_the_v2_teardown() {
        let tick = Duration::from_secs(5);
        let budget = Duration::from_secs(5);
        let root = test_root("v2-harvest");
        let store = Store::open(&root).unwrap();
        let record = store.reserve(1000).unwrap();
        let (client, stream) = UnixStream::pair().unwrap();
        let mut client = client;
        let (completion_read, mut completion_write) = UnixStream::pair().unwrap();
        // A valid verdict is ready before the dialogue starts.
        completion_write.write_all(b"\x01").unwrap();
        let (event_tx, _event_rx) = mpsc::sync_channel::<DialogueEvent>(EVENT_CAPACITY);
        let counters = Arc::new(DialogueCounters::new());
        let window_expired = Arc::new(AtomicBool::new(true));
        thread::scope(|scope| {
            let record_ref = &record;
            let session = Box::new(DialogueFake::new(
                State::NetworkReady,
                Some(v2_binding(record_ref.generation())),
                None,
                Some(completion_read),
                Arc::new(AtomicBool::new(true)),
                Arc::clone(&window_expired),
                counters.clone(),
                event_tx,
                false,
                false,
            ));
            let (worker, active_rx, _done_rx) =
                v2_worker_result!(scope, stream, record_ref, session, budget, tick);
            v2_handshake_client(&mut client);
            active_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
            // The first top-of-loop check harvests the ready completion and
            // the session lives: a queued Status is serviced.
            client.write_all(STATUS_FRAME.as_bytes()).unwrap();
            let reply = receive_response(&client, Instant::now() + FRAME_TIMEOUT);
            assert!(
                matches!(reply, Response::NetworkReady { .. }),
                "a completion ready inside the window must keep the session alive, got {reply:?}"
            );
            assert!(
                !window_expired.load(Ordering::SeqCst),
                "the harvested valid verdict must renew the window"
            );
            assert_eq!(
                counters.completion_processed.load(Ordering::SeqCst),
                1,
                "the completion must be harvested before the teardown check"
            );
            drop(client);
            worker.join().unwrap();
        });
        drop(record);
        cleanup_root(&root);
    }

    /// VPT-54 (b) control over the v2 dialogue: the ready completion does not
    /// renew the window (a non-valid verdict — the fake's mirror of a
    /// completion outside the window). The dialogue must still tear down:
    /// harvesting must not turn an expired window into life on its own.
    #[test]
    fn a_ready_completion_that_does_not_renew_the_window_still_tears_down_in_v2() {
        let tick = Duration::from_secs(5);
        let budget = Duration::from_secs(5);
        let root = test_root("v2-harvest-control");
        let store = Store::open(&root).unwrap();
        let record = store.reserve(1000).unwrap();
        let (client, stream) = UnixStream::pair().unwrap();
        let mut client = client;
        let (completion_read, mut completion_write) = UnixStream::pair().unwrap();
        // A failed verdict is ready: it never renews the window.
        completion_write.write_all(b"\x00").unwrap();
        let (event_tx, _event_rx) = mpsc::sync_channel::<DialogueEvent>(EVENT_CAPACITY);
        let counters = Arc::new(DialogueCounters::new());
        thread::scope(|scope| {
            let record_ref = &record;
            let session = Box::new(DialogueFake::new(
                State::NetworkReady,
                Some(v2_binding(record_ref.generation())),
                None,
                Some(completion_read),
                Arc::new(AtomicBool::new(true)),
                Arc::new(AtomicBool::new(true)),
                counters.clone(),
                event_tx,
                false,
                false,
            ));
            let (worker, active_rx, done_rx) =
                v2_worker_result!(scope, stream, record_ref, session, budget, tick);
            v2_handshake_client(&mut client);
            active_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
            // The teardown must happen at the window check — promptly — not
            // at the idle deadline: a dialogue that ignored the expired
            // window would only end at the 5 s idle budget.
            let result = done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(
                result.is_ok(),
                "the window-expiry teardown must end the dialogue cleanly, got {result:?}"
            );
            assert_eq!(
                counters.completion_processed.load(Ordering::SeqCst),
                1,
                "the harvest still consumed the ready completion"
            );
            assert!(
                counters.stops.load(Ordering::SeqCst) >= 1,
                "the session must stop"
            );
            worker.join().unwrap();
            let mut client_read = timed(&client, Instant::now() + FRAME_TIMEOUT).unwrap();
            let mut byte = [0u8; 1];
            assert_eq!(
                client_read.read(&mut byte).unwrap(),
                0,
                "the teardown writes no unsolicited frame"
            );
        });
        drop(record);
        cleanup_root(&root);
    }

    /// Run the v1 handshake and report the active dialogue's result.
    fn spawn_v1_dialogue(
        stream: UnixStream,
        session: Box<dyn Running>,
        budget: Duration,
        fallback_tick: Duration,
    ) -> (
        mpsc::Receiver<()>,
        mpsc::Receiver<Result<(), FrameError>>,
        thread::JoinHandle<()>,
    ) {
        let (active_tx, active_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let deadline = Instant::now() + FRAME_TIMEOUT;
            let mut decoder = ServerDecoder::new(stream.try_clone().unwrap());
            decoder.hello(deadline).unwrap();
            decoder.prepare(deadline).unwrap();
            decoder.prepared(deadline).unwrap();
            decoder.credentials(deadline).unwrap();
            let _ = active_tx.send(());
            let result = dialogue_with_budget(&stream, decoder, session, budget, fallback_tick);
            let _ = done_tx.send(result);
        });
        (active_rx, done_rx, worker)
    }

    /// Negative wait with recv_timeout over the fake's event channel: assert
    /// that no event arrives inside the window, and panic if one does.
    fn assert_no_event_within(event_rx: &mpsc::Receiver<DialogueEvent>, window: Duration) {
        match event_rx.recv_timeout(window) {
            Ok(event) => {
                panic!("an event arrived {window:?} before the expected boundary: {event:?}")
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                panic!("the event channel disconnected before the boundary")
            }
        }
    }

    /// The first event after the session started: the completion processing.
    fn expect_completion_processed(event_rx: &mpsc::Receiver<DialogueEvent>) -> Instant {
        match event_rx.recv_timeout(FRAME_TIMEOUT).unwrap() {
            DialogueEvent::CompletionProcessed(at) => at,
            event => panic!("expected a completion processing event, got {event:?}"),
        }
    }

    /// The next launch after the completion was processed.
    fn expect_launched(event_rx: &mpsc::Receiver<DialogueEvent>) -> Instant {
        match event_rx.recv_timeout(FRAME_TIMEOUT).unwrap() {
            DialogueEvent::Launched(at) => at,
            event => panic!("expected the next launch, got {event:?}"),
        }
    }

    fn assert_reanchored_completion(
        completion: &mut UnixStream,
        events: &mpsc::Receiver<DialogueEvent>,
        counters: &DialogueCounters,
        tick: Duration,
    ) {
        // The caller observed a reply from the active dialogue. Leave the
        // round pending past the original tick before writing its result.
        assert_no_event_within(events, tick + Duration::from_millis(25));
        completion.write_all(b"x").unwrap();
        let processed_at = expect_completion_processed(events);
        assert_eq!(counters.observer_processed.load(Ordering::SeqCst), 0);
        assert_eq!(counters.launches_at_completion.load(Ordering::SeqCst), 0);
        assert_no_event_within(events, tick / 2);
        let launched = expect_launched(events);
        let earliest = processed_at + tick - Duration::from_millis(150);
        assert!(
            launched >= earliest,
            "the next proof launched at {launched:?} before the re-anchored interval {earliest:?}"
        );
    }

    /// A round in flight must answer Confirm with a typed Timeout, not with
    /// NetworkReady. The same fixture serves the fresh control: after the
    /// round is consumed, Confirm answers NetworkReady.
    #[test]
    fn a_round_in_flight_makes_confirm_answer_a_typed_timeout_instead_of_network_ready() {
        let budget = Duration::from_secs(5);
        // Larger than the idle window: the tick is not what this test tests,
        // so a host pause at/outside the interval must not launch a round
        // and break the fresh control.
        let tick = Duration::from_secs(10);
        let root = test_root("v2-inflight");
        let store = Store::open(&root).unwrap();
        let record = store.reserve(1000).unwrap();
        let (client, stream) = UnixStream::pair().unwrap();
        let mut client = client;
        let (completion_read, _completion_write) = UnixStream::pair().unwrap();
        let (event_tx, _event_rx) = mpsc::sync_channel::<DialogueEvent>(EVENT_CAPACITY);
        let counters = Arc::new(DialogueCounters::new());
        let proof_pending = Arc::new(AtomicBool::new(true));
        thread::scope(|scope| {
            let record_ref = &record;
            let session = Box::new(DialogueFake::new(
                State::NetworkReady,
                Some(v2_binding(record_ref.generation())),
                None,
                Some(completion_read),
                proof_pending.clone(),
                Arc::new(AtomicBool::new(false)),
                counters.clone(),
                event_tx,
                false,
                false,
            ));
            let (worker, active_rx, _done_rx) =
                v2_worker_result!(scope, stream, record_ref, session, budget, tick);
            v2_handshake_client(&mut client);
            active_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
            // Round in flight: Confirm must answer the typed Timeout.
            let expires_ms = monotonic_ms().unwrap() + 60_000;
            write_control(&mut client, &Request::Confirm { expires_ms }).unwrap();
            let reply = receive_response(&client, Instant::now() + FRAME_TIMEOUT);
            assert!(
                matches!(
                    reply,
                    Response::Error {
                        code: ErrorCode::Timeout
                    }
                ),
                "a round in flight must answer Confirm with the typed Timeout, got {reply:?}"
            );
            assert!(
                !matches!(reply, Response::NetworkReady { .. }),
                "a round in flight must not answer Confirm with NetworkReady, got {reply:?}"
            );
            assert!(
                proof_pending.load(Ordering::SeqCst),
                "the fake session must report proof_pending while the round is in flight"
            );
            // Control: with the round consumed, Confirm answers NetworkReady —
            // the Fresh proof the suite already covers.
            proof_pending.store(false, Ordering::SeqCst);
            let expires_ms = monotonic_ms().unwrap() + 60_000;
            write_control(&mut client, &Request::Confirm { expires_ms }).unwrap();
            let fresh = receive_response(&client, Instant::now() + FRAME_TIMEOUT);
            assert!(
                matches!(fresh, Response::NetworkReady { .. }),
                "with no round in flight Confirm must answer NetworkReady, got {fresh:?}"
            );
            drop(client);
            worker.join().unwrap();
        });
        drop(record);
        cleanup_root(&root);
    }

    /// A reservation whose generation differs from the session's binding is
    /// the deep defense behind the session/receipt link: `Confirm` must
    /// answer the typed Backend error, not `NetworkReady`, and the dialogue
    /// ends on the rejection — so no `NetworkReady` frame is published at
    /// any point. The same fixture with the reserved generation answers
    /// `NetworkReady` in the neighboring in-flight test, pinning the
    /// generation as the only difference.
    #[test]
    fn a_confirm_with_another_generation_rejects_with_backend() {
        let budget = Duration::from_secs(5);
        let tick = Duration::from_secs(10);
        let root = test_root("v2-confirm-gen");
        let store = Store::open(&root).unwrap();
        let record = store.reserve(1000).unwrap();
        let (client, stream) = UnixStream::pair().unwrap();
        let mut client = client;
        let (event_tx, _event_rx) = mpsc::sync_channel::<DialogueEvent>(EVENT_CAPACITY);
        thread::scope(|scope| {
            let record_ref = &record;
            let foreign =
                Generation::parse("0123456789abcdef0123456789abcdef".to_string()).unwrap();
            assert_ne!(
                &foreign,
                record_ref.generation(),
                "the fixture generation must differ from the reserved one"
            );
            let session = Box::new(DialogueFake::new(
                State::NetworkReady,
                Some(v2_binding(&foreign)),
                None,
                None,
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(false)),
                Arc::new(DialogueCounters::new()),
                event_tx,
                false,
                false,
            ));
            let (worker, active_rx, done_rx) =
                v2_worker_result!(scope, stream, record_ref, session, budget, tick);
            v2_handshake_client(&mut client);
            active_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
            write_control(
                &mut client,
                &Request::Confirm {
                    expires_ms: monotonic_ms().unwrap() + 60_000,
                },
            )
            .unwrap();
            let reply = receive_response(&client, Instant::now() + FRAME_TIMEOUT);
            assert!(
                matches!(
                    reply,
                    Response::Error {
                        code: ErrorCode::Backend
                    }
                ),
                "a Confirm with another generation must answer the typed Backend error, got {reply:?}"
            );
            drop(client);
            let done = done_rx
                .recv_timeout(FRAME_TIMEOUT)
                .expect("the dialogue ends on the rejection");
            assert!(
                done.is_ok(),
                "the rejection must end the dialogue cleanly, got {done:?}"
            );
            worker.join().unwrap();
        });
        drop(record);
        cleanup_root(&root);
    }

    /// The same generation guard on `Status`: a binding from another
    /// reservation rejects with the typed Backend error and the dialogue
    /// returns without ever answering `NetworkReady`. Only the generation
    /// diverges; the binding keeps the shape the neighboring v2 fixtures
    /// answer with `NetworkReady`.
    #[test]
    fn a_status_with_another_generation_rejects_with_backend() {
        let budget = Duration::from_secs(5);
        let tick = Duration::from_secs(10);
        let root = test_root("v2-status-gen");
        let store = Store::open(&root).unwrap();
        let record = store.reserve(1000).unwrap();
        let (client, stream) = UnixStream::pair().unwrap();
        let mut client = client;
        let (event_tx, _event_rx) = mpsc::sync_channel::<DialogueEvent>(EVENT_CAPACITY);
        thread::scope(|scope| {
            let record_ref = &record;
            let foreign =
                Generation::parse("0123456789abcdef0123456789abcdef".to_string()).unwrap();
            assert_ne!(
                &foreign,
                record_ref.generation(),
                "the fixture generation must differ from the reserved one"
            );
            let session = Box::new(DialogueFake::new(
                State::NetworkReady,
                Some(v2_binding(&foreign)),
                None,
                None,
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(false)),
                Arc::new(DialogueCounters::new()),
                event_tx,
                false,
                false,
            ));
            let (worker, active_rx, done_rx) =
                v2_worker_result!(scope, stream, record_ref, session, budget, tick);
            v2_handshake_client(&mut client);
            active_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
            client.write_all(STATUS_FRAME.as_bytes()).unwrap();
            let reply = receive_response(&client, Instant::now() + FRAME_TIMEOUT);
            assert!(
                matches!(
                    reply,
                    Response::Error {
                        code: ErrorCode::Backend
                    }
                ),
                "a Status with another generation must answer the typed Backend error, got {reply:?}"
            );
            drop(client);
            let done = done_rx
                .recv_timeout(FRAME_TIMEOUT)
                .expect("the dialogue ends on the rejection");
            assert!(
                done.is_ok(),
                "the rejection must end the dialogue cleanly, got {done:?}"
            );
            worker.join().unwrap();
        });
        drop(record);
        cleanup_root(&root);
    }

    /// The real re-anchoring proof: start with a pending proof, let the
    /// original tick pass, and only then enqueue the completion. The next
    /// launch must wait the full interval from the completion — not the
    /// original tick — so a mutant that drops the re-anchor fires the launch
    /// inside the negative window.
    #[test]
    fn a_completion_wake_re_anchors_the_tick_from_the_completion_in_v2() {
        let tick = Duration::from_millis(700);
        let budget = Duration::from_secs(5);
        let root = test_root("v2-reanchor");
        let store = Store::open(&root).unwrap();
        let record = store.reserve(1000).unwrap();
        let (client, stream) = UnixStream::pair().unwrap();
        let mut client = client;
        let (completion_read, mut completion_write) = UnixStream::pair().unwrap();
        let (event_tx, event_rx) = mpsc::sync_channel::<DialogueEvent>(EVENT_CAPACITY);
        let counters = Arc::new(DialogueCounters::new());
        let proof_pending = Arc::new(AtomicBool::new(true));
        thread::scope(|scope| {
            let record_ref = &record;
            let session = Box::new(DialogueFake::new(
                State::NetworkReady,
                Some(v2_binding(record_ref.generation())),
                None,
                Some(completion_read),
                proof_pending.clone(),
                Arc::new(AtomicBool::new(false)),
                counters.clone(),
                event_tx,
                false,
                false,
            ));
            let (worker, active_rx, _done_rx) =
                v2_worker_result!(scope, stream, record_ref, session, budget, tick);
            v2_handshake_client(&mut client);
            // The active event proves the session started.
            active_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
            write_control(
                &mut client,
                &Request::Confirm {
                    expires_ms: monotonic_ms().unwrap() + 60_000,
                },
            )
            .unwrap();
            assert!(matches!(
                receive_response(&client, Instant::now() + FRAME_TIMEOUT),
                Response::Error {
                    code: ErrorCode::Timeout
                }
            ));
            assert_reanchored_completion(&mut completion_write, &event_rx, &counters, tick);
            drop(client);
            worker.join().unwrap();
        });
        drop(record);
        cleanup_root(&root);
    }

    /// [E4] A stale completion does not wait for the quiet cadence: the
    /// next round starts at the minimum interval after the last launch,
    /// not 2 s later. The first launch comes from the tick; the retry
    /// must land at the first launch plus `PROOF_MIN_INTERVAL`.
    #[test]
    fn a_stale_completion_retries_at_the_minimum_interval_in_v2() {
        let tick = Duration::from_millis(100);
        let budget = Duration::from_secs(10);
        let root = test_root("v2-stale-min-interval");
        let store = Store::open(&root).unwrap();
        let record = store.reserve(1000).unwrap();
        let (client, stream) = UnixStream::pair().unwrap();
        let mut client = client;
        let (completion_read, mut completion_write) = UnixStream::pair().unwrap();
        let (event_tx, event_rx) = mpsc::sync_channel::<DialogueEvent>(EVENT_CAPACITY);
        let counters = Arc::new(DialogueCounters::new());
        let proof_pending = Arc::new(AtomicBool::new(false));
        thread::scope(|scope| {
            let record_ref = &record;
            let session = Box::new(
                DialogueFake::new(
                    State::NetworkReady,
                    Some(v2_binding(record_ref.generation())),
                    None,
                    Some(completion_read),
                    proof_pending.clone(),
                    Arc::new(AtomicBool::new(false)),
                    counters.clone(),
                    event_tx,
                    false,
                    false,
                )
                .with_stale_completion(),
            );
            let (worker, active_rx, _done_rx) =
                v2_worker_result!(scope, stream, record_ref, session, budget, tick);
            v2_handshake_client(&mut client);
            active_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
            let first = expect_launched(&event_rx);
            completion_write.write_all(b"x").unwrap();
            let _processed_at = expect_completion_processed(&event_rx);
            let launched = expect_launched(&event_rx);
            let interval = crate::tunneld::observer::PROOF_MIN_INTERVAL;
            assert!(
                launched >= first + interval - Duration::from_millis(100),
                "the retry after a stale round must respect the minimum interval: launched {launched:?} after first launch {first:?}"
            );
            assert!(
                launched <= first + interval + Duration::from_secs(1),
                "the retry after a stale round must come at the minimum interval, not 2 s later: launched {launched:?} after first launch {first:?}"
            );
            drop(client);
            worker.join().unwrap();
        });
        drop(record);
        cleanup_root(&root);
    }

    /// [E1] The real 29/12 burst pattern (event offsets in ms from the
    /// first event, copied from `.tmp/vpt202-ritmo/ev.txt`), repeated
    /// every 5 s for 60 simulated seconds, against the real
    /// `ProofTracker` and the real `next_proof_due` scheduling rule.
    /// Every round takes `round_ms`; a round crossed by an event is
    /// stale, otherwise it is valid. The session must survive and the
    /// longest gap without a valid proof must stay below 10 s. With a
    /// 2 s restart the 300 ms case must fail.
    const BURST_OFFSETS_MS: &[u32] = &[
        0, 0, 0, 0, 1, 18, 18, 18, 18, 18, 80, 80, 94, 112, 112, 112, 112, 2139, 2140, 2140, 2140,
        2140, 2151, 2151, 2151, 2151, 2151, 2211, 2211, 2231, 2245, 2246, 2246, 2246, 2910, 2910,
        2910, 2910, 2910, 2919, 2919, 2920, 2921, 2921, 2970, 2970, 2983, 2999, 3000, 3000, 3000,
        3684, 3685, 3685, 3685, 3685, 3696, 3696, 3696, 3696, 3697, 3750, 3750, 3765, 3784, 3785,
        3785, 3785, 3892, 4000, 4251, 4480, 4481, 4480, 4482, 4482, 4492, 4492, 4492, 4493, 4493,
        4566, 4570, 4586, 4605, 4605, 4605, 4605,
    ];

    #[derive(Clone, Copy, PartialEq)]
    enum RestartMode {
        MinimumInterval,
        TwoSeconds,
    }

    struct BurstResult {
        ended: bool,
        max_valid_gap: Duration,
    }

    fn simulate_burst(round_ms: u64, mode: RestartMode) -> BurstResult {
        use crate::tunneld::observer::{PEND_RECHECK, ProofTracker, QUIET_FALLBACK};
        let anchor = Instant::now();
        let at = |offset: Duration| anchor + offset;
        let mut tracker = ProofTracker::new("g", anchor);
        let events: Vec<Duration> = (0..12u64)
            .flat_map(|rep| {
                BURST_OFFSETS_MS.iter().map(move |offset| {
                    Duration::from_secs(5 * rep) + Duration::from_millis(u64::from(*offset))
                })
            })
            .collect();
        let round = Duration::from_millis(round_ms);
        let restart_due = |now: Duration, tracker: &ProofTracker| -> Duration {
            match mode {
                RestartMode::MinimumInterval => {
                    super::next_proof_due(at(now), tracker.last_launch(), true, QUIET_FALLBACK)
                        - anchor
                }
                RestartMode::TwoSeconds => now + PEND_RECHECK,
            }
        };
        let mut ei = 0usize;
        let mut now = Duration::ZERO;
        let mut last_valid = Duration::ZERO;
        let mut max_valid_gap = Duration::ZERO;
        let mut pending: Option<(Duration, Duration)> = None;
        let mut next_due = QUIET_FALLBACK;
        let mut ended = false;
        loop {
            if now >= Duration::from_secs(60) {
                break;
            }
            let event_due = ei < events.len() && events[ei] <= now;
            let completion_due = pending
                .map(|(_, completion)| completion <= now)
                .unwrap_or(false);
            if !event_due && !completion_due && pending.is_none() && next_due <= now {
                // Fallback tick: launch, or defer on the minimum spacing.
                if tracker.launch_too_soon(at(now)) {
                    tracker.mark_restart_pending();
                    next_due = restart_due(now, &tracker);
                } else {
                    pending = Some((now, now + round));
                    tracker.record_launch(at(now));
                    next_due = now + QUIET_FALLBACK;
                }
                continue;
            }
            while ei < events.len() && events[ei] <= now {
                // Observer wake: launch only when no round is in flight.
                if pending.is_none() {
                    if tracker.launch_too_soon(at(now)) {
                        tracker.mark_restart_pending();
                        next_due = next_due.min(restart_due(now, &tracker));
                    } else {
                        pending = Some((now, now + round));
                        tracker.record_launch(at(now));
                    }
                }
                ei += 1;
            }
            if let Some((launch, completion)) = pending
                && completion <= now
            {
                pending = None;
                let crossed = events
                    .iter()
                    .any(|event| *event > launch && *event <= completion);
                if crossed {
                    if tracker.note_stale(at(now)) {
                        ended = true;
                        break;
                    }
                    next_due = restart_due(now, &tracker);
                } else {
                    tracker.mark_valid_proof(at(now));
                    max_valid_gap = max_valid_gap.max(now.saturating_sub(last_valid));
                    last_valid = now;
                    next_due = now + QUIET_FALLBACK;
                }
            }
            if tracker.window_expired(at(now)) {
                ended = true;
                break;
            }
            // A restart due at or before now (the last launch is already
            // 250 ms behind) fires on the next loop turn, not on the
            // next event.
            if pending.is_none() && next_due <= now {
                continue;
            }
            let next = [
                events.get(ei).copied(),
                pending.map(|(_, completion)| completion),
                Some(next_due),
            ]
            .into_iter()
            .flatten()
            .filter(|candidate| *candidate > now)
            .min();
            match next {
                Some(next) => now = next,
                None => break,
            }
        }
        BurstResult {
            ended,
            max_valid_gap,
        }
    }

    #[test]
    fn burst_pattern_keeps_the_session_for_sixty_simulated_seconds() {
        assert_eq!(BURST_OFFSETS_MS.len(), 88);
        for round_ms in [20u64, 100, 300] {
            let result = simulate_burst(round_ms, RestartMode::MinimumInterval);
            assert!(
                !result.ended,
                "round {round_ms} ms: the burst must not end the session"
            );
            assert!(
                result.max_valid_gap < Duration::from_secs(10),
                "round {round_ms} ms: longest gap without a valid proof was {:?}",
                result.max_valid_gap
            );
        }
        // The 2 s restart this amendment replaces must fail the 300 ms
        // case: the window expires, or the gap reaches 10 s.
        let result = simulate_burst(300, RestartMode::TwoSeconds);
        assert!(
            result.ended || result.max_valid_gap >= Duration::from_secs(10),
            "a 2 s restart must fail the 300 ms burst case, got ended={} gap={:?}",
            result.ended,
            result.max_valid_gap
        );
        // The 30 s window the simulation relies on is the real one.
        assert_eq!(crate::tunneld::observer::WINDOW, Duration::from_secs(30));
        assert_eq!(
            crate::tunneld::observer::PROOF_MIN_INTERVAL,
            Duration::from_millis(250)
        );
    }

    /// The same real re-anchoring control over the v1 dialogue.
    #[test]
    fn a_completion_wake_re_anchors_the_tick_from_the_completion_in_v1() {
        let tick = Duration::from_millis(700);
        let (mut client, stream) = UnixStream::pair().unwrap();
        let (completion_read, mut completion_write) = UnixStream::pair().unwrap();
        let (event_tx, event_rx) = mpsc::sync_channel::<DialogueEvent>(EVENT_CAPACITY);
        let counters = Arc::new(DialogueCounters::new());
        let proof_pending = Arc::new(AtomicBool::new(true));
        let session = Box::new(DialogueFake::new(
            State::NetworkReady,
            None,
            None,
            Some(completion_read),
            proof_pending,
            Arc::new(AtomicBool::new(false)),
            counters.clone(),
            event_tx,
            false,
            false,
        ));
        let (active_rx, _done_rx, worker) =
            spawn_v1_dialogue(stream, session, Duration::from_secs(5), tick);
        handshake_client(&mut client, None);
        // The active event proves the session started.
        active_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
        client.write_all(STATUS_FRAME.as_bytes()).unwrap();
        assert!(matches!(
            receive_response(&client, Instant::now() + FRAME_TIMEOUT),
            Response::Status {
                state: State::NetworkReady
            }
        ));
        assert_reanchored_completion(&mut completion_write, &event_rx, &counters, tick);
        drop(client);
        worker.join().unwrap();
    }

    /// Watch and completion ready in the same poll: the observer must be
    /// processed before the completion. Both bytes are queued before the
    /// dialogue starts.
    ///
    /// The Status command is queued in the same wake as the ready private
    /// descriptors, so the real command state read has to happen before the
    /// private processing of this poll: the fixture's monotonic witness
    /// (the state read vs. the first observation callback and the completion
    /// instant) discriminates the inversion. A Confirm would not — its guard
    /// answers the same reply from the poll result alone.
    #[test]
    fn watch_and_completion_ready_in_one_poll_process_the_observer_first_in_v2() {
        let tick = Duration::from_millis(400);
        let budget = Duration::from_secs(5);
        let root = test_root("v2-order");
        let store = Store::open(&root).unwrap();
        let record = store.reserve(1000).unwrap();
        let (client, stream) = UnixStream::pair().unwrap();
        let mut client = client;
        let (watch_read, mut watch_write) = UnixStream::pair().unwrap();
        let (completion_read, mut completion_write) = UnixStream::pair().unwrap();
        // Enqueue both bytes before the dialogue can poll.
        watch_write.write_all(b"x").unwrap();
        completion_write.write_all(b"x").unwrap();
        let (event_tx, event_rx) = mpsc::sync_channel::<DialogueEvent>(EVENT_CAPACITY);
        let counters = Arc::new(DialogueCounters::new());
        thread::scope(|scope| {
            let record_ref = &record;
            let session = Box::new(DialogueFake::new(
                State::NetworkReady,
                Some(v2_binding(record_ref.generation())),
                Some(watch_read),
                Some(completion_read),
                Arc::new(AtomicBool::new(true)),
                Arc::new(AtomicBool::new(false)),
                counters.clone(),
                event_tx,
                false,
                false,
            ));
            // The barrier: the command, the watch byte and the completion
            // byte are all queued before the worker enters the dialogue, so
            // the first poll carries the command and both private wakes
            // together.
            let (go_tx, go_rx) = mpsc::channel::<()>();
            let worker_stream = stream.try_clone().unwrap();
            let record_generation = record_ref.generation().clone();
            let worker = scope.spawn(move || {
                let deadline = Instant::now() + FRAME_TIMEOUT;
                let mut decoder = ServerDecoder::new(worker_stream.try_clone().unwrap());
                decoder.hello(deadline).unwrap();
                decoder.prepare(deadline).unwrap();
                decoder
                    .acknowledge(Some(record_generation), deadline)
                    .unwrap();
                decoder.credentials(deadline).unwrap();
                go_rx
                    .recv_timeout(FRAME_TIMEOUT)
                    .expect("the client must release the dialogue");
                let _ = dialogue_v2_with_budget(
                    &worker_stream,
                    decoder,
                    session,
                    record_ref,
                    budget,
                    tick,
                );
            });
            v2_handshake_client(&mut client);
            // The command must be queued with the descriptors before the first
            // poll: the state read happens in this poll's wake.
            client.write_all(STATUS_FRAME.as_bytes()).unwrap();
            go_tx.send(()).unwrap();
            // The real Status is serviced: it answers NetworkReady.
            let reply = receive_response(&client, Instant::now() + FRAME_TIMEOUT);
            assert!(
                matches!(reply, Response::NetworkReady { .. }),
                "the Status command must answer NetworkReady, got {reply:?}"
            );
            // The witness: the state read is registered at the service, and
            // the private processing must be posterior to it — the first
            // observation callback and the completion instant both.
            let state_read_at = counters
                .state_read_at
                .lock()
                .unwrap()
                .expect("the command's state read must be registered");
            let first = event_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
            assert!(
                matches!(first, DialogueEvent::ObserverProcessed),
                "the observer must be processed before the completion, got {first:?}"
            );
            let (observer_at, command_seen) = counters
                .first_observation
                .lock()
                .unwrap()
                .expect("the first observation callback must be recorded");
            assert!(
                command_seen,
                "the first observation callback must see the command's state read already registered"
            );
            assert!(
                observer_at >= state_read_at,
                "the first observation callback must be posterior to the command state read: {observer_at:?} >= {state_read_at:?}"
            );
            let second = event_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
            let processed_at = match second {
                DialogueEvent::CompletionProcessed(at) => at,
                event => panic!("expected a completion processing event, got {event:?}"),
            };
            assert!(
                processed_at >= state_read_at,
                "the private processing instant must be posterior to the command state read: {processed_at:?} >= {state_read_at:?}"
            );
            assert_eq!(counters.observer_processed.load(Ordering::SeqCst), 1);
            assert_eq!(counters.completion_processed.load(Ordering::SeqCst), 1);
            drop(client);
            worker.join().unwrap();
        });
        drop(record);
        cleanup_root(&root);
    }

    /// The same order discipline over the v1 dialogue.
    #[test]
    fn watch_and_completion_ready_in_one_poll_process_the_observer_first_in_v1() {
        let (mut client, stream) = UnixStream::pair().unwrap();
        let (watch_read, mut watch_write) = UnixStream::pair().unwrap();
        let (completion_read, mut completion_write) = UnixStream::pair().unwrap();
        // Enqueue both bytes before the dialogue can poll.
        watch_write.write_all(b"x").unwrap();
        completion_write.write_all(b"x").unwrap();
        let (event_tx, event_rx) = mpsc::sync_channel::<DialogueEvent>(EVENT_CAPACITY);
        let counters = Arc::new(DialogueCounters::new());
        let session = Box::new(DialogueFake::new(
            State::NetworkReady,
            None,
            Some(watch_read),
            Some(completion_read),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(false)),
            counters.clone(),
            event_tx,
            false,
            false,
        ));
        let (active_rx, _done_rx, worker) =
            spawn_v1_dialogue(stream, session, Duration::from_secs(5), QUIET_FALLBACK);
        handshake_client(&mut client, None);
        active_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
        let first = event_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
        let second = event_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
        assert!(
            matches!(first, DialogueEvent::ObserverProcessed),
            "the observer must be processed before the completion, got {first:?}"
        );
        assert!(
            matches!(second, DialogueEvent::CompletionProcessed(_)),
            "the completion must be processed after the observer, got {second:?}"
        );
        assert_eq!(counters.observer_processed.load(Ordering::SeqCst), 1);
        assert_eq!(counters.completion_processed.load(Ordering::SeqCst), 1);
        drop(client);
        worker.join().unwrap();
    }

    /// A completion result that requires teardown ends with stop and no
    /// unsolicited frame.
    #[test]
    fn a_completion_wake_with_a_teardown_verdict_ends_with_stop_and_no_unsolicited_frame_in_v2() {
        let tick = Duration::from_secs(5);
        let budget = Duration::from_secs(5);
        let root = test_root("v2-teardown");
        let store = Store::open(&root).unwrap();
        let record = store.reserve(1000).unwrap();
        let (client, stream) = UnixStream::pair().unwrap();
        let mut client = client;
        let (completion_read, mut completion_write) = UnixStream::pair().unwrap();
        // Enqueue the completion byte before the dialogue can poll.
        completion_write.write_all(b"x").unwrap();
        let (event_tx, _event_rx) = mpsc::sync_channel::<DialogueEvent>(EVENT_CAPACITY);
        let counters = Arc::new(DialogueCounters::new());
        thread::scope(|scope| {
            let record_ref = &record;
            let session = Box::new(DialogueFake::new(
                State::NetworkReady,
                Some(v2_binding(record_ref.generation())),
                None,
                Some(completion_read),
                Arc::new(AtomicBool::new(true)),
                Arc::new(AtomicBool::new(false)),
                counters.clone(),
                event_tx,
                true,
                false,
            ));
            let (worker, active_rx, done_rx) =
                v2_worker_result!(scope, stream, record_ref, session, budget, tick);
            v2_handshake_client(&mut client);
            active_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
            let result = done_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
            assert!(
                result.is_ok(),
                "a teardown wake must end the dialogue cleanly, got {result:?}"
            );
            assert!(
                counters.stops.load(Ordering::SeqCst) >= 1,
                "the teardown must stop the session"
            );
            worker.join().unwrap();
            let mut client_read = timed(&client, Instant::now() + FRAME_TIMEOUT).unwrap();
            let mut byte = [0u8; 1];
            let read = client_read.read(&mut byte).unwrap();
            assert_eq!(read, 0, "a teardown wake writes no unsolicited frame");
        });
        drop(record);
        cleanup_root(&root);
    }

    /// The same teardown discipline over the v1 dialogue.
    #[test]
    fn a_completion_wake_with_a_teardown_verdict_ends_with_stop_and_no_unsolicited_frame_in_v1() {
        let (mut client, stream) = UnixStream::pair().unwrap();
        let (completion_read, mut completion_write) = UnixStream::pair().unwrap();
        // Enqueue the completion byte before the dialogue can poll.
        completion_write.write_all(b"x").unwrap();
        let (event_tx, _event_rx) = mpsc::sync_channel::<DialogueEvent>(EVENT_CAPACITY);
        let counters = Arc::new(DialogueCounters::new());
        let session = Box::new(DialogueFake::new(
            State::NetworkReady,
            None,
            None,
            Some(completion_read),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(false)),
            counters.clone(),
            event_tx,
            true,
            false,
        ));
        let (_active_rx, done_rx, worker) =
            spawn_v1_dialogue(stream, session, Duration::from_secs(5), QUIET_FALLBACK);
        handshake_client(&mut client, None);
        let result = done_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
        assert!(
            result.is_ok(),
            "a teardown wake must end the dialogue cleanly, got {result:?}"
        );
        assert_eq!(
            counters.stops.load(Ordering::SeqCst),
            1,
            "the teardown must stop the session exactly once"
        );
        worker.join().unwrap();
        let mut client_read = timed(&client, Instant::now() + FRAME_TIMEOUT).unwrap();
        let mut byte = [0u8; 1];
        let read = client_read.read(&mut byte).unwrap();
        assert_eq!(read, 0, "a teardown wake writes no unsolicited frame");
    }

    /// A failed fallback launch takes the same conservative no-authorization
    /// path: stop and no unsolicited frame.
    #[test]
    fn a_failed_fallback_launch_ends_with_stop_and_no_unsolicited_frame_in_v2() {
        let tick = Duration::from_millis(150);
        let budget = Duration::from_secs(5);
        let root = test_root("v2-launch-error");
        let store = Store::open(&root).unwrap();
        let record = store.reserve(1000).unwrap();
        let (client, stream) = UnixStream::pair().unwrap();
        let mut client = client;
        let (event_tx, _event_rx) = mpsc::sync_channel::<DialogueEvent>(EVENT_CAPACITY);
        let counters = Arc::new(DialogueCounters::new());
        thread::scope(|scope| {
            let record_ref = &record;
            let session = Box::new(DialogueFake::new(
                State::NetworkReady,
                Some(v2_binding(record_ref.generation())),
                None,
                None,
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(false)),
                counters.clone(),
                event_tx,
                false,
                true,
            ));
            let (worker, active_rx, done_rx) =
                v2_worker_result!(scope, stream, record_ref, session, budget, tick);
            v2_handshake_client(&mut client);
            active_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
            let result = done_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
            assert!(
                result.is_ok(),
                "a failed launch must end the dialogue cleanly, got {result:?}"
            );
            assert_eq!(
                counters.launches.load(Ordering::SeqCst),
                1,
                "the fallback launch must be attempted exactly once"
            );
            assert!(
                counters.stops.load(Ordering::SeqCst) >= 1,
                "a failed launch must stop the session"
            );
            worker.join().unwrap();
            let mut client_read = timed(&client, Instant::now() + FRAME_TIMEOUT).unwrap();
            let mut byte = [0u8; 1];
            let read = client_read.read(&mut byte).unwrap();
            assert_eq!(read, 0, "a failed launch writes no unsolicited frame");
        });
        drop(record);
        cleanup_root(&root);
    }

    /// The same failure discipline over the v1 dialogue.
    #[test]
    fn a_failed_fallback_launch_ends_with_stop_and_no_unsolicited_frame_in_v1() {
        let (mut client, stream) = UnixStream::pair().unwrap();
        let (event_tx, _event_rx) = mpsc::sync_channel::<DialogueEvent>(EVENT_CAPACITY);
        let counters = Arc::new(DialogueCounters::new());
        let session = Box::new(DialogueFake::new(
            State::NetworkReady,
            None,
            None,
            None,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            counters.clone(),
            event_tx,
            false,
            true,
        ));
        let (_active_rx, done_rx, worker) = spawn_v1_dialogue(
            stream,
            session,
            Duration::from_secs(5),
            Duration::from_millis(150),
        );
        handshake_client(&mut client, None);
        let result = done_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
        assert!(
            result.is_ok(),
            "a failed launch must end the dialogue cleanly, got {result:?}"
        );
        assert_eq!(
            counters.launches.load(Ordering::SeqCst),
            1,
            "the fallback launch must be attempted exactly once"
        );
        assert_eq!(
            counters.stops.load(Ordering::SeqCst),
            1,
            "the failed launch must stop the session exactly once"
        );
        worker.join().unwrap();
        let mut client_read = timed(&client, Instant::now() + FRAME_TIMEOUT).unwrap();
        let mut byte = [0u8; 1];
        let read = client_read.read(&mut byte).unwrap();
        assert_eq!(read, 0, "a failed launch writes no unsolicited frame");
    }

    /// The Core change ("Handle proof completion after replying to Confirm"):
    /// two normal Confirm frames and a ready completion are queued before the
    /// first poll — the barrier releases the worker only when everything is
    /// queued — and the completion is consumed in the same wake that answers
    /// the first Confirm. The first Confirm answers the typed Timeout; the
    /// processing of the completion lets the second Confirm answer Fresh.
    /// A Fresh reply here is what distinguishes the fixed order from the
    /// temporary branch that replies and skips every poll descriptor.
    #[test]
    fn a_completion_consumed_in_the_same_wake_allows_the_next_confirm_to_be_fresh() {
        let budget = Duration::from_secs(5);
        let tick = Duration::from_secs(10);
        let root = test_root("v2-two-confirms");
        let store = Store::open(&root).unwrap();
        let record = store.reserve(1000).unwrap();
        let (client, stream) = UnixStream::pair().unwrap();
        let mut client = client;
        let (completion_read, mut completion_write) = UnixStream::pair().unwrap();
        let (event_tx, _event_rx) = mpsc::sync_channel::<DialogueEvent>(EVENT_CAPACITY);
        let counters = Arc::new(DialogueCounters::new());
        thread::scope(|scope| {
            let record_ref = &record;
            let session = Box::new(DialogueFake::new(
                State::NetworkReady,
                Some(v2_binding(record_ref.generation())),
                None,
                Some(completion_read),
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(false)),
                counters.clone(),
                event_tx,
                false,
                false,
            ));
            // The barrier: the worker waits on the client's release before
            // entering the dialogue, so the frames and the completion are
            // queued before the first poll.
            let (go_tx, go_rx) = mpsc::channel::<()>();
            let worker_stream = stream.try_clone().unwrap();
            let record_generation = record_ref.generation().clone();
            let worker = scope.spawn(move || {
                let deadline = Instant::now() + FRAME_TIMEOUT;
                let mut decoder = ServerDecoder::new(worker_stream.try_clone().unwrap());
                decoder.hello(deadline).unwrap();
                decoder.prepare(deadline).unwrap();
                decoder
                    .acknowledge(Some(record_generation), deadline)
                    .unwrap();
                decoder.credentials(deadline).unwrap();
                go_rx
                    .recv_timeout(FRAME_TIMEOUT)
                    .expect("the client must release the dialogue");
                let _ = dialogue_v2_with_budget(
                    &worker_stream,
                    decoder,
                    session,
                    record_ref,
                    budget,
                    tick,
                );
            });
            v2_handshake_client(&mut client);
            // Both Confirm frames and the ready completion before the barrier.
            let expires_ms = monotonic_ms().unwrap() + 60_000;
            write_control(&mut client, &Request::Confirm { expires_ms }).unwrap();
            write_control(&mut client, &Request::Confirm { expires_ms }).unwrap();
            completion_write.write_all(b"x").unwrap();
            go_tx.send(()).unwrap();
            let first = receive_response(&client, Instant::now() + FRAME_TIMEOUT);
            assert!(
                matches!(
                    first,
                    Response::Error {
                        code: ErrorCode::Timeout
                    }
                ),
                "the first Confirm must answer the typed Timeout with the completion ready in the same poll, got {first:?}"
            );
            let second = receive_response(&client, Instant::now() + FRAME_TIMEOUT);
            assert!(
                matches!(second, Response::NetworkReady { .. }),
                "the completion processed in the same wake must let the second Confirm answer Fresh, got {second:?}"
            );
            assert_eq!(
                counters.completion_processed.load(Ordering::SeqCst),
                1,
                "the completion must be consumed in the same wake that answered the first Confirm"
            );
            drop(client);
            worker.join().unwrap();
        });
        drop(record);
        cleanup_root(&root);
    }

    #[test]
    fn session_ended_line_carries_only_the_reason_and_the_counters() {
        assert_eq!(
            super::session_ended_line("proof_failed", (8, 3, 12)),
            "vpnt-tunneld: session ended: reason=proof_failed failed=8 stale=3 since_valid=12"
        );
        assert_eq!(
            super::session_ended_line("idle", (0, 0, 0)),
            "vpnt-tunneld: session ended: reason=idle failed=0 stale=0 since_valid=0"
        );
    }

    /// Child-process harness for [E5]: runs one v2 dialogue ending and
    /// lets the parent test read the stderr the dialogue wrote. With no
    /// `VPNT_SESSION_ENDED_SCENARIO` it is a no-op, so the normal suite
    /// runs it harmlessly.
    #[test]
    fn session_ended_log_harness() {
        let Some(scenario) = std::env::var("VPNT_SESSION_ENDED_SCENARIO").ok() else {
            return;
        };
        let (budget, tick) = match scenario.as_str() {
            "idle" => (Duration::from_millis(200), Duration::from_secs(10)),
            "proof_launch" => (Duration::from_secs(5), Duration::from_millis(20)),
            _ => (Duration::from_secs(5), Duration::from_secs(10)),
        };
        let root = test_root(&format!("vpt202-log-{scenario}"));
        let store = Store::open(&root).unwrap();
        let record = store.reserve(1000).unwrap();
        let (client, stream) = UnixStream::pair().unwrap();
        let mut client = client;
        let (watch, mut watch_write) = if scenario == "observer" {
            let (read, write) = UnixStream::pair().unwrap();
            (Some(read), Some(write))
        } else {
            (None, None)
        };
        let (completion, mut completion_write) = if scenario == "proof_failed" {
            let (read, write) = UnixStream::pair().unwrap();
            (Some(read), Some(write))
        } else {
            (None, None)
        };
        let (event_tx, _event_rx) = mpsc::sync_channel::<DialogueEvent>(EVENT_CAPACITY);
        let counters = Arc::new(DialogueCounters::new());
        let proof_pending = Arc::new(AtomicBool::new(scenario == "proof_failed"));
        let window_expired = Arc::new(AtomicBool::new(scenario == "proof_window"));
        thread::scope(|scope| {
            let record_ref = &record;
            let other = Generation::parse("0".repeat(32)).unwrap();
            let generation = if scenario.ends_with("_binding") {
                &other
            } else {
                record_ref.generation()
            };
            let state = if scenario == "confirm_gone" {
                State::Stopping
            } else {
                State::NetworkReady
            };
            let mut session = DialogueFake::new(
                state,
                Some(v2_binding(generation)),
                watch,
                completion,
                proof_pending.clone(),
                window_expired.clone(),
                counters.clone(),
                event_tx,
                scenario == "proof_failed",
                scenario == "proof_launch",
            );
            if scenario == "proof_failed" {
                session = session.with_proof_counts((8, 3, 12), true);
            }
            if scenario == "observer" {
                session = session.with_observer_teardown();
            }
            let (channel, instance) = UnixStream::pair().unwrap();
            session = session.with_channel(channel);
            let (worker, active_rx, done_rx) =
                v2_worker_result!(scope, stream, record_ref, Box::new(session), budget, tick);
            v2_handshake_client(&mut client);
            active_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
            match scenario.as_str() {
                "backend_ended" => instance.shutdown(Shutdown::Both).unwrap(),
                "proof_failed" => completion_write
                    .as_mut()
                    .expect("completion write")
                    .write_all(b"x")
                    .unwrap(),
                "observer" => watch_write
                    .as_mut()
                    .expect("watch write")
                    .write_all(b"x")
                    .unwrap(),
                "status_binding" => {
                    write_control(&mut client, &Request::Status {}).unwrap();
                }
                "confirm_binding" | "confirm_gone" => {
                    let expires_ms = monotonic_ms().unwrap() + 5_000;
                    write_control(&mut client, &Request::Confirm { expires_ms }).unwrap();
                }
                "closed" => client.shutdown(Shutdown::Both).unwrap(),
                "stop" => {
                    write_control(&mut client, &Request::Stop {}).unwrap();
                    assert!(matches!(
                        receive_response(&client, Instant::now() + FRAME_TIMEOUT),
                        Response::Status {
                            state: State::Stopping
                        }
                    ));
                }
                _ => {}
            }
            let done = done_rx.recv_timeout(FRAME_TIMEOUT).unwrap();
            assert_eq!(
                done.is_ok(),
                scenario != "closed",
                "scenario {scenario} dialogue result: {done:?}"
            );
            drop(client);
            worker.join().unwrap();
        });
        drop(record);
        cleanup_root(&root);
    }

    /// [E5] Each service-decided ending writes its session-ended line
    /// exactly once; a stop requested by the app writes nothing.
    #[test]
    fn session_ended_lines_appear_once_per_reason_in_v2() {
        for (scenario, expected) in [
            (
                "idle",
                Some("vpnt-tunneld: session ended: reason=idle failed=0 stale=0 since_valid=0"),
            ),
            (
                "proof_window",
                Some(
                    "vpnt-tunneld: session ended: reason=proof_window failed=0 stale=0 since_valid=0",
                ),
            ),
            (
                "proof_failed",
                Some(
                    "vpnt-tunneld: session ended: reason=proof_failed failed=8 stale=3 since_valid=12",
                ),
            ),
            (
                "observer",
                Some("vpnt-tunneld: session ended: reason=observer failed=0 stale=0 since_valid=0"),
            ),
            (
                "proof_launch",
                Some(
                    "vpnt-tunneld: session ended: reason=proof_launch failed=0 stale=0 since_valid=0",
                ),
            ),
            (
                "backend_ended",
                Some(
                    "vpnt-tunneld: session ended: reason=backend_ended failed=0 stale=0 since_valid=0",
                ),
            ),
            (
                "status_binding",
                Some("vpnt-tunneld: session ended: reason=binding failed=0 stale=0 since_valid=0"),
            ),
            (
                "confirm_binding",
                Some("vpnt-tunneld: session ended: reason=binding failed=0 stale=0 since_valid=0"),
            ),
            (
                "confirm_gone",
                Some(
                    "vpnt-tunneld: session ended: reason=backend_ended failed=0 stale=0 since_valid=0",
                ),
            ),
            ("closed", None),
            ("stop", None),
        ] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg("tunneld::server::cadence_fixture_tests::session_ended_log_harness")
                .arg("--nocapture")
                .arg("--test-threads=1")
                .env("VPNT_SESSION_ENDED_SCENARIO", scenario)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "scenario {scenario} harness failed:\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let stderr = String::from_utf8_lossy(&output.stderr);
            let lines: Vec<&str> = stderr
                .lines()
                .filter(|line| line.starts_with("vpnt-tunneld: session ended:"))
                .collect();
            match expected {
                Some(expected_line) => assert_eq!(
                    lines,
                    vec![expected_line],
                    "scenario {scenario} must write exactly one session-ended line"
                ),
                None => assert!(
                    lines.is_empty(),
                    "scenario {scenario} (app-requested stop) must write nothing, got {lines:?}"
                ),
            }
        }
    }
}
