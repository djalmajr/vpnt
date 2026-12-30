mod dispatch;
mod metadata;
#[cfg(target_os = "macos")]
use super::native::remote_signer::RemoteSigners;
#[cfg(target_os = "linux")]
use super::ovpn_route_evidence::{Configuration, Observation};
use super::{
    worker::{self, ExitRequested, Finished, Progress, Signals},
    *,
};
#[cfg(test)]
use crate::model::VpnKind;
use crate::{
    helper::protocol::{
        Command, FAILURE_NOTE_ACK_SNAPSHOT_ID, FAILURE_NOTE_PROBE_SNAPSHOT_ID,
        FAILURE_NOTE_V2_ACK_SNAPSHOT_ID, FAILURE_NOTE_V2_PROBE_SNAPSHOT_ID,
        FAILURE_NOTE_V3_ACK_SNAPSHOT_ID, FAILURE_NOTE_V3_PROBE_SNAPSHOT_ID,
        FAILURE_NOTE_V4_ACK_SNAPSHOT_ID, FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID, FailureNote,
        FailureNoteLevel, Message, Request, TestResult, TunnelStatus, VERSION,
    },
    model::valid_profile_id,
};
use dispatch::dispatch;
#[cfg(target_os = "linux")]
use std::sync::OnceLock;
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Condvar, Mutex,
        atomic::Ordering,
        mpsc::{Receiver, SyncSender, TryRecvError, TrySendError},
    },
    thread::{self, Scope, ScopedJoinHandle},
};

/// Past the cleanup budget, the watchdog waits this long before `_exit`. The
/// deadline counts from the instant the engine loop records the request,
/// within one poll (50 ms) of EOF or SIGTERM while the loop runs: request +
/// 20 s + 5 s. A loop blocked before it records the request arms nothing.
const DEADLINE_MARGIN: Duration = Duration::from_secs(5);

/// The exit request and what the watchdog does once request + budget +
/// `margin` passes while the engine has not returned. `action` receives
/// `Factory::unjournaled`.
pub(super) struct Deadline {
    exit: Arc<ExitRequested>,
    margin: Duration,
    action: Box<dyn Fn(bool) + Send + Sync>,
}
impl Deadline {
    #[cfg(test)]
    pub(super) fn new(
        exit: Arc<ExitRequested>,
        margin: Duration,
        action: impl Fn(bool) + Send + Sync + 'static,
    ) -> Self {
        Self {
            exit,
            margin,
            action: Box::new(action),
        }
    }
    /// One diagnostic line, then `_exit(DEADLINE_EXIT)`.
    fn process(exit: Arc<ExitRequested>) -> Self {
        Self {
            exit,
            margin: DEADLINE_MARGIN,
            action: Box::new(|unjournaled| {
                crate::helper::runtime::cleanup::deadline(
                    std::path::Path::new(crate::helper::paths::STATE),
                    unjournaled,
                );
                crate::helper::fd_guard::deadline_exit()
            }),
        }
    }
}
#[derive(Default)]
struct Returned {
    done: Mutex<bool>,
    wake: Condvar,
}
/// Dropped when the engine's scope body returns or unwinds, before the scope
/// joins the watchdog.
struct Finish<'a>(&'a Returned);
impl Drop for Finish<'_> {
    fn drop(&mut self) {
        *self
            .0
            .done
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = true;
        self.0.wake.notify_all();
    }
}
/// Started at the first exit request. Without a request it returns at once.
/// The deadline is on the monotonic clock and never moves.
fn watch(deadline: &Deadline, returned: &Returned, unjournaled: impl FnOnce() -> bool) {
    let Some(requested) = deadline.exit.at() else {
        return;
    };
    let until = requested + deadline.exit.budget() + deadline.margin;
    let mut done = returned
        .done
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    while !*done {
        let now = Instant::now();
        if now >= until {
            drop(done);
            (deadline.action)(unjournaled());
            return;
        }
        done = returned
            .wake
            .wait_timeout(done, until - now)
            .unwrap_or_else(|error| error.into_inner())
            .0;
    }
}

struct Pending {
    request: String,
    credentials: Credentials,
}
struct Worker<'scope> {
    generation: u64,
    request: String,
    signals: Signals,
    /// The attempt's route-evidence cell, installed by the launch closure
    /// before the worker runs. The dispatcher reads it only for a query of
    /// this worker's own generation; `None` is unknown data.
    #[cfg(target_os = "linux")]
    evidence: Arc<OnceLock<Arc<Mutex<Observation>>>>,
    thread: ScopedJoinHandle<'scope, Finished>,
}
struct Slot<'scope> {
    profile: Profile,
    generation: u64,
    state: ConnectionState,
    failures: u32,
    cleaning: bool,
    /// Note of this generation's failed attempt; a new attempt clears it.
    failure: Option<FailureNote>,
    /// The result of a tunnel test the person asked for, read from the
    /// worker but not yet sent. `changed` takes it, so it goes out once,
    /// only at the V4 level; a generation change clears it.
    test: Option<TestResult>,
    /// Terminal classification of this generation's failed attempt, tagged
    /// with the generation; prefixes and interface never reach the slot and
    /// a generation change clears it.
    #[cfg(target_os = "linux")]
    evidence_terminal: Option<(u64, Configuration)>,
    interval: ProbeClock,
    worker: Option<Worker<'scope>>,
    pending: Option<Pending>,
}
impl Slot<'_> {
    fn cancel(&mut self) {
        if let Some(worker) = &self.worker {
            worker.signals.canceled.store(true, Ordering::Release);
        }
    }
    /// Hold sibling launches during setup or cleanup. A scoped Linux
    /// connection reports Verifying only after its daemon publishes the
    /// claim. Connected and Unresponsive follow that same transition.
    fn holds_launch(&self) -> bool {
        self.worker.is_some()
            && !matches!(
                self.state,
                ConnectionState::Verifying
                    | ConnectionState::Connected
                    | ConnectionState::Unresponsive
            )
    }
    fn worker_progress(&self) -> Option<Progress> {
        let worker = self.worker.as_ref()?;
        let mut latest = worker
            .signals
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let progress = latest.clone()?;
        let cleanup_unconfirmed = progress.state == ConnectionState::CleanupUnconfirmed
            && progress.failure.is_some()
            && worker.signals.canceled.load(Ordering::Acquire);
        if cleanup_unconfirmed {
            // The owner reports this once. Keep it available for another Disconnect.
            if self.state == ConnectionState::CleanupUnconfirmed {
                return None;
            }
        } else {
            latest.take();
        }
        let current = worker.generation == self.generation;
        let disconnect_cleanup = cleanup_unconfirmed
            && worker.generation < self.generation
            && self.state == ConnectionState::Disconnecting
            && self.pending.is_none();
        (current || disconnect_cleanup).then_some(progress)
    }
    /// Apply one progress the loop read from this slot's worker. Changed and
    /// Snapshot allow this state without a failure note.
    fn apply_progress(&mut self, progress: Progress) {
        self.state = progress.state;
        self.failures = progress.failures;
        self.cleaning = progress.cleaning;
        self.failure = progress
            .failure
            .filter(|_| progress.state != ConnectionState::CleanupUnconfirmed);
        // A status without a result keeps an unsent one; only a result
        // replaces it.
        if let Some(test) = progress.test {
            self.test = Some(test);
        }
    }
    /// `level`: the emission level announced by the peer's probe acks; the
    /// stored note is projected here, never when it was stored. A test
    /// result is taken on every emission, so it goes out once and only at
    /// V4; below V4 it is discarded, never held for a later `Changed`.
    fn changed(&mut self, level: FailureNoteLevel) -> Message {
        Message::Changed {
            profile_id: self.profile.id.clone(),
            generation: self.generation,
            state: self.state,
            failures: self.failures,
            cleaning: self.cleaning,
            failure: self
                .failure
                .clone()
                .and_then(|note| level.project_note(note)),
            test: (level == FailureNoteLevel::V4)
                .then_some(self.test.take())
                .flatten(),
        }
    }
}
/// A queued `Changed` that the slot already left behind is not worth sending,
/// unless it carries the result of a test the person asked for: that one goes
/// out while its generation is current, and the newer state follows it.
fn superseded(message: &Message, slots: &BTreeMap<String, Slot<'_>>) -> bool {
    let Message::Changed {
        profile_id,
        generation,
        state,
        failures,
        cleaning,
        test,
        ..
    } = message
    else {
        return false;
    };
    !slots.get(profile_id).is_some_and(|slot| {
        slot.generation == *generation
            && (test.is_some()
                || (slot.state == *state
                    && slot.failures == *failures
                    && slot.cleaning == *cleaning))
    })
}
fn launch<'scope, 'env: 'scope, F: Factory>(
    scope: &'scope Scope<'scope, 'env>,
    factory: &'env F,
    uid: u32,
    slot: &mut Slot<'scope>,
    timing: Timing,
    exit: &Arc<ExitRequested>,
) {
    let Some(pending) = slot.pending.take() else {
        return;
    };
    let canceled = Arc::new(AtomicBool::new(false));
    let probe = Arc::new(AtomicBool::new(false));
    let state = Arc::new(Mutex::new(None));
    let signals = Signals {
        canceled: canceled.clone(),
        probe: probe.clone(),
        state: state.clone(),
        exit: exit.clone(),
    };
    let profile = slot.profile.clone();
    let generation = slot.generation;
    let interval = slot.interval.clone();
    let worker_canceled = canceled.clone();
    // The evidence cell belongs to this launch: the attempt's observation is
    // installed before the worker runs, and the Worker carries the cell with
    // its generation, so a late thread can never answer a newer query.
    #[cfg(target_os = "linux")]
    let evidence = Arc::new(OnceLock::new());
    #[cfg(target_os = "linux")]
    let evidence_for_attempt = evidence.clone();
    let thread = scope.spawn(move || {
        let attempt = factory.create(
            profile,
            uid,
            generation,
            pending.credentials,
            worker_canceled,
        );
        #[cfg(target_os = "linux")]
        if let Some(observation) = attempt.route_evidence() {
            let _ = evidence_for_attempt.set(observation);
        }
        worker::run(attempt, signals, timing, interval)
    });
    slot.worker = Some(Worker {
        generation,
        request: pending.request,
        signals: Signals {
            canceled,
            probe,
            state,
            exit: exit.clone(),
        },
        #[cfg(target_os = "linux")]
        evidence,
        thread,
    });
}

#[cfg(any(not(target_os = "macos"), test))]
pub(super) fn run<F: Factory>(
    factory: F,
    uid: u32,
    profiles: Vec<Profile>,
    requests: Receiver<Request>,
    output: SyncSender<Message>,
    timing: Timing,
) -> Result<(), ErrorCode> {
    run_with_exit(
        factory,
        uid,
        profiles,
        requests,
        output,
        RunOptions::new(timing),
    )
}

#[cfg(target_os = "macos")]
pub(super) fn run_native<F: Factory>(
    factory: F,
    uid: u32,
    profiles: Vec<Profile>,
    requests: Receiver<Request>,
    output: SyncSender<Message>,
    timing: Timing,
    sign_replies: Arc<RemoteSigners>,
) -> Result<(), ErrorCode> {
    run_with_exit(
        factory,
        uid,
        profiles,
        requests,
        output,
        RunOptions {
            sign_replies: Some(sign_replies),
            ..RunOptions::new(timing)
        },
    )
}

struct RunOptions {
    timing: Timing,
    deadline: Deadline,
    /// Serialize Linux setup across profiles until the pending network claim
    /// is published or cleanup finishes.
    queue_launches: bool,
    #[cfg(target_os = "macos")]
    sign_replies: Option<Arc<RemoteSigners>>,
    #[cfg(test)]
    sink: Option<std::sync::Arc<crate::diagnostic_sink::StderrSink>>,
    /// Test fixture for the helper log: `(state directory, owner)` the
    /// ENGINE sink writes to instead of the production state/app directory.
    #[cfg(test)]
    helper_log: Option<(std::path::PathBuf, u32)>,
}

impl RunOptions {
    fn new(timing: Timing) -> Self {
        Self {
            timing,
            deadline: Deadline::process(Arc::new(ExitRequested::new(worker::CLEANUP_BUDGET))),
            // `engine::run` is the Linux helper's entry (`run_linux`); the
            // native entry owns its own initialization.
            queue_launches: cfg!(not(target_os = "macos")),
            #[cfg(target_os = "macos")]
            sign_replies: None,
            #[cfg(test)]
            sink: None,
            #[cfg(test)]
            helper_log: None,
        }
    }
}

/// Helper-log sink destination: `logs/helper.log` under the validated
/// state directory (macOS `paths::STATE`, Linux per-user app dir), rotated
/// once per prepared sink. A refused directory or file (symlink, foreign
/// owner, open mode) falls back to stderr — the pre-log behavior — and on
/// macOS one fixed-format syslog warning carries only the error kind: no
/// path, no line text. On Linux the refusal is not announced anywhere.
/// The helper keeps serving either way.
///
/// The file is opened (and rotated) eagerly, before `prepare`, so the
/// refusal fallback also settles before startup on both platforms.
///
/// A second engine start on an already prepared sink (Active or Disabled)
/// is a no-op: rotating or reopening here would rename the file the live
/// drain thread owns and discard the new writer, sending later lines to
/// `helper.previous.log`.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn prepare_engine_sink(
    sink: &crate::diagnostic_sink::StderrSink,
    state: &std::path::Path,
    owner: u32,
) {
    if sink.is_prepared() {
        return;
    }
    match crate::connection::ssl_output::open_helper_sink_writer(state, owner) {
        Ok(writer) => sink.prepare(move || writer),
        Err(error) => {
            #[cfg(target_os = "macos")]
            if let Ok(kind) = std::ffi::CString::new(format!("{:?}", error.kind())) {
                // SAFETY: fixed format with one %s, matched by a
                // NUL-terminated string that lives until the call returns.
                unsafe {
                    libc::syslog(
                        libc::LOG_WARNING,
                        c"vpnt: helper log refused: %s".as_ptr(),
                        kind.as_ptr(),
                    )
                };
            }
            #[cfg(not(target_os = "macos"))]
            let _ = &error;
            sink.prepare(std::io::stderr);
        }
    }
}

fn run_with_exit<F: Factory>(
    factory: F,
    uid: u32,
    profiles: Vec<Profile>,
    requests: Receiver<Request>,
    output: SyncSender<Message>,
    options: RunOptions,
) -> Result<(), ErrorCode> {
    let RunOptions {
        timing,
        deadline,
        queue_launches,
        #[cfg(target_os = "macos")]
        sign_replies,
        #[cfg(test)]
        sink,
        #[cfg(test)]
        helper_log,
    } = options;
    let exit = &deadline.exit;
    if uid == 0 {
        return Err(ErrorCode::UntrustedConfiguration);
    }
    let profiles = metadata::map(profiles)?;
    // Prime the diagnostic sink after uid and configuration validation,
    // before the engine serves requests.
    #[cfg(test)]
    let sink = sink.as_deref().unwrap_or(&crate::diagnostic_sink::ENGINE);
    #[cfg(not(test))]
    let sink = &crate::diagnostic_sink::ENGINE;
    // macOS: the ENGINE lines go to STATE/logs/helper.log (rotated once per
    // process); any refusal falls back to stderr with a kind-only syslog
    // note, never the path or the line text.
    #[cfg(target_os = "macos")]
    {
        #[cfg(not(test))]
        prepare_engine_sink(sink, std::path::Path::new(crate::helper::paths::STATE), 0);
        #[cfg(test)]
        match &helper_log {
            Some((state, owner)) => prepare_engine_sink(sink, state, *owner),
            None => sink.prepare(std::io::stderr),
        }
    }
    // Linux: the ENGINE lines go to `<app_dir>/logs/helper.log` under the
    // per-user XDG/VPNT data dir, resolved with the profile store's rules
    // and owned by the euid. Any refusal (invalid env, untrusted path,
    // symlink, foreign owner, open mode) falls back silently to stderr —
    // no syslog on Linux, and the refusal announces no path or line text.
    // The helper keeps serving either way; the journal stays for daemons.
    #[cfg(target_os = "linux")]
    {
        #[cfg(test)]
        match &helper_log {
            Some((state, owner)) => prepare_engine_sink(sink, state, *owner),
            None => sink.prepare(std::io::stderr),
        }
        #[cfg(not(test))]
        {
            let owner = unsafe { libc::geteuid() };
            match crate::storage::linux_app_dir_for_env(
                std::env::var_os("XDG_DATA_HOME"),
                std::env::var_os("HOME"),
                owner,
            ) {
                Ok(app_dir) => prepare_engine_sink(sink, &app_dir, owner),
                Err(_) => sink.prepare(std::io::stderr),
            }
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    sink.prepare(std::io::stderr);
    // The controller-wide preference; each slot starts from it and `Connect`
    // may set that generation's clock. `SetProbeInterval` updates the default
    // and every existing slot clock, so queued and live generations follow it.
    let interval = ProbeClock::new(timing.interval);
    let returned = Returned::default();
    thread::scope(|scope| {
        let _finish = Finish(&returned);
        let mut watching = false;
        let mut slots: BTreeMap<_, _> = profiles
            .into_iter()
            .map(|(id, profile)| {
                (
                    id,
                    Slot {
                        profile,
                        generation: 0,
                        state: ConnectionState::Off,
                        failures: 0,
                        cleaning: false,
                        failure: None,
                        test: None,
                        #[cfg(target_os = "linux")]
                        evidence_terminal: None,
                        interval: ProbeClock::new(interval.get()),
                        worker: None,
                        pending: None,
                    },
                )
            })
            .collect();
        let mut outgoing = VecDeque::new();
        let mut closing = false;
        let mut cleanup_capable = false;
        let mut note_level = FailureNoteLevel::None;
        // The route-evidence capability exists only on the Linux runtime; the
        // probe recognition below is the only way to set it.
        #[allow(unused_mut, reason = "the Linux capability gate mutates it")]
        let mut route_evidence_capable = false;
        let mut panicked = false;
        loop {
            if crate::helper::ppp_supervisor::signals::INTERRUPTED.load(Ordering::Acquire) {
                closing = true;
            }
            // Bound work per pass so pipe floods cannot starve cleanup/probes.
            for _ in 0..64 {
                if closing {
                    break;
                }
                match requests.try_recv() {
                    Ok(request) => {
                        #[cfg(target_os = "macos")]
                        let Some(request) = dispatch::dispatch_sign_reply(
                            request,
                            sign_replies.as_deref(),
                            &mut outgoing,
                        ) else {
                            continue;
                        };
                        let mut request = request;
                        if matches!(request.command, Command::Snapshot {})
                            && request.id == crate::helper::protocol::CLEANUP_PROBE_SNAPSHOT_ID
                        {
                            cleanup_capable = true;
                            request.id = crate::helper::protocol::CLEANUP_ACK_SNAPSHOT_ID.into();
                        }
                        #[cfg(target_os = "linux")]
                        let route_evidence_probe = matches!(request.command, Command::Snapshot {})
                            && request.id
                                == crate::helper::protocol::OVPN_ROUTE_EVIDENCE_PROBE_SNAPSHOT_ID;
                        #[cfg(target_os = "linux")]
                        if route_evidence_probe {
                            request.id =
                                crate::helper::protocol::OVPN_ROUTE_EVIDENCE_ACK_SNAPSHOT_ID.into();
                        }
                        let note_probe = if matches!(request.command, Command::Snapshot {}) {
                            match request.id.as_str() {
                                FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID => {
                                    Some((FailureNoteLevel::V4, FAILURE_NOTE_V4_ACK_SNAPSHOT_ID))
                                }
                                FAILURE_NOTE_V3_PROBE_SNAPSHOT_ID => {
                                    Some((FailureNoteLevel::V3, FAILURE_NOTE_V3_ACK_SNAPSHOT_ID))
                                }
                                FAILURE_NOTE_V2_PROBE_SNAPSHOT_ID => {
                                    Some((FailureNoteLevel::V2, FAILURE_NOTE_V2_ACK_SNAPSHOT_ID))
                                }
                                FAILURE_NOTE_PROBE_SNAPSHOT_ID => {
                                    Some((FailureNoteLevel::V1, FAILURE_NOTE_ACK_SNAPSHOT_ID))
                                }
                                _ => None,
                            }
                        } else {
                            None
                        };
                        if let Some((_, ack)) = note_probe {
                            request.id = ack.into();
                        }
                        let refreshed = if matches!(request.command, Command::Snapshot {}) {
                            factory.profiles().and_then(|profiles| {
                                if let Some(profiles) = profiles {
                                    metadata::refresh(&mut slots, profiles, &interval)?;
                                }
                                Ok(())
                            })
                        } else {
                            Ok(())
                        };
                        if let Err(error) = refreshed {
                            // The failure must not raise the level: no ack was
                            // sent, and the note capability stays at its previous
                            // level for the rest of the connection.
                            outgoing.push_back(Message::Failed {
                                id: request.id,
                                error: note_level.project_error(error),
                            });
                        } else {
                            // The broker turns the note on only when the ack
                            // snapshot arrives; a `Failed` keeps it off on
                            // both sides, so only a successful ack raises it.
                            // The level is monotonic within the connection.
                            if let Some((level, _)) = note_probe {
                                note_level = note_level.max(level);
                            }
                            #[cfg(target_os = "linux")]
                            if route_evidence_probe {
                                route_evidence_capable = true;
                            }
                            dispatch(
                                request,
                                &factory,
                                &mut slots,
                                &mut outgoing,
                                &interval,
                                cleanup_capable,
                                note_level,
                                route_evidence_capable,
                            );
                        }
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        closing = true;
                        break;
                    }
                }
            }
            if closing {
                exit.request();
                if !watching {
                    watching = true;
                    let (deadline, returned, factory) = (&deadline, &returned, &factory);
                    scope.spawn(move || watch(deadline, returned, || factory.unjournaled()));
                }
            }
            // Use the states from the previous pass. This pass can start at
            // most one worker even when several slots have queued requests.
            let mut holding = queue_launches && slots.values().any(Slot::holds_launch);
            for slot in slots.values_mut() {
                if !closing && let Some(progress) = slot.worker_progress() {
                    slot.apply_progress(progress);
                    outgoing.push_back(slot.changed(note_level));
                }
                if closing {
                    slot.pending = None; // drops queued secrets before waiting
                    slot.cancel();
                }
                if slot
                    .worker
                    .as_ref()
                    .is_some_and(|worker| worker.thread.is_finished())
                {
                    let worker = slot.worker.take().unwrap();
                    let finished = match worker.thread.join() {
                        Ok(finished) => finished,
                        Err(_) => {
                            closing = true;
                            panicked = true;
                            Finished {
                                state: ConnectionState::Dropped,
                                error: Some(ErrorCode::BackendFailure),
                                step: None,
                                conflict: None,
                            }
                        }
                    };
                    #[cfg(target_os = "linux")]
                    if finished.error.is_some() && slot.generation == worker.generation {
                        // The failed attempt of the current generation keeps
                        // only a legitimate refusal classification, tagged
                        // with the generation; prefixes and interface never
                        // reach the slot. Application or withdrawal
                        // certainties and cleanup inferences do not survive
                        // the join, and a stale or cancelled attempt
                        // publishes nothing.
                        if let Some(observation) = worker.evidence.get() {
                            let configuration = observation
                                .lock()
                                .unwrap_or_else(|error| error.into_inner())
                                .configuration;
                            if matches!(
                                configuration,
                                Configuration::ParserRejected
                                    | Configuration::LocalRejected
                                    | Configuration::HelperRejected
                            ) {
                                slot.evidence_terminal = Some((slot.generation, configuration));
                            }
                        }
                    }
                    if slot.pending.is_none() {
                        let current = slot.generation == worker.generation;
                        slot.state = if current {
                            finished.state
                        } else {
                            ConnectionState::Off
                        };
                        slot.failures = 0;
                        slot.cleaning = false;
                        let conflict = finished.conflict;
                        slot.failure = finished.error.zip(finished.step).filter(|_| current).map(
                            |(code, step)| FailureNote {
                                code,
                                step,
                                conflict,
                            },
                        );
                        if !closing {
                            outgoing.push_back(slot.changed(note_level));
                        }
                    }
                    if slot.generation == worker.generation
                        && let Some(error) = finished.error
                        && !closing
                    {
                        outgoing.push_back(Message::Failed {
                            id: worker.request,
                            error: note_level.project_error(error),
                        });
                    }
                }
                if !closing && slot.worker.is_none() && slot.pending.is_some() {
                    #[cfg(target_os = "macos")]
                    if sign_replies.is_some()
                        && slot.profile.kind == VpnKind::Ovpn
                        && let Some(pending) = &slot.pending
                        && outgoing.iter().any(
                            |message| matches!(message, Message::Accepted { id } if id == &pending.request),
                        )
                    {
                        // The app admits signing only after it sees this
                        // acknowledgement. A signer sends directly to output.
                        continue;
                    }
                    if holding {
                        continue;
                    }
                    if queue_launches {
                        holding = true;
                    }
                    launch(scope, &factory, uid, slot, timing, exit);
                }
            }
            if outgoing.len() > 256 {
                closing = true;
                outgoing.clear();
            }
            while let Some(message) = outgoing.pop_front() {
                if superseded(&message, &slots) {
                    continue;
                }
                match output.try_send(message) {
                    Ok(()) => {}
                    Err(TrySendError::Full(message)) => {
                        outgoing.push_front(message);
                        break;
                    }
                    Err(TrySendError::Disconnected(_)) => {
                        closing = true;
                        outgoing.clear();
                        break;
                    }
                }
            }
            // Never release the root lock just because the client pipe closed.
            if closing && slots.values().all(|slot| slot.worker.is_none()) && factory.idle() {
                return if panicked {
                    Err(ErrorCode::BackendFailure)
                } else {
                    Ok(())
                };
            }
            thread::sleep(timing.poll);
        }
    })
}

#[cfg(test)]
#[path = "engine/dispatch_tests.rs"]
mod dispatch_tests;
#[cfg(test)]
#[path = "engine_model_tests.rs"]
mod engine_model_tests;
#[cfg(test)]
#[path = "engine_race_tests.rs"]
mod engine_race_tests;
#[cfg(all(test, target_os = "linux"))]
#[path = "engine/linux_log_tests.rs"]
mod linux_log_tests;
#[cfg(test)]
mod metadata_tests;
#[cfg(test)]
#[path = "engine_tests.rs"]
mod tests;
