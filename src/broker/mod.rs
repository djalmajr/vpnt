//! Normal application state. Only the authenticated helper's current generation
//! may report a connected tunnel; demo schedules never enter this model.
#[cfg_attr(
    target_os = "linux",
    allow(
        dead_code,
        reason = "the component flow using the admin busy state is macOS-only"
    ),
    allow(
        clippy::large_enum_variant,
        reason = "keep the existing shared admin command representation"
    )
)]
mod admin;
mod approval_notice;
#[cfg(all(any(target_os = "macos", target_os = "linux"), feature = "desktop"))]
mod arrival;
mod automatic;
mod behavior;
mod commands;
#[cfg(target_os = "macos")]
mod component;
#[cfg(target_os = "macos")]
mod diagnostics;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod ovpn_route_evidence;
#[cfg(target_os = "linux")]
use linux::component;
mod quit;
mod retry;
pub use retry::Hold;
mod signer;
mod snapshot;
#[cfg(feature = "desktop")]
mod update;
use crate::{
    bridge::Command,
    diagnostic_sink::{self, Sink},
    helper::{
        client::{Client, Error},
        protocol::{self, Message, Request},
    },
    model::{FailureView, LogEntry, Snapshot, TunnelTest, VpnKind, VpnView},
    preferences::Preferences,
    secrets::{Credentials, SecretStore},
    session::ConnectionState as State,
};
#[cfg(test)]
thread_local! {
    static TEST_STARTUP: std::cell::RefCell<Option<(std::sync::Arc<diagnostic_sink::StderrSink>, retry::Retry)>> =
        const { std::cell::RefCell::new(None) };
}
// Linux tests inject the app-log directory and owner here; without an
// injection a test `runtime` keeps stderr and never touches the real
// user data directory.
#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static TEST_APP_LOG: std::cell::RefCell<Option<(std::path::PathBuf, u32)>> =
        const { std::cell::RefCell::new(None) };
}

pub use quit::{PendingQuit, QuitProgress, QuitTarget};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
#[cfg(feature = "desktop")]
pub(crate) use update::UpdateStop;

struct Pending {
    id: String,
    diagnostic_command: Option<&'static str>,
    /// Generation, state and note restored if the helper rejects the request.
    previous: (u64, State, Option<FailureView>),
    accepted: bool,
    /// The requests this one replaced that are still unanswered, oldest
    /// first. A refusal of one of them hands its `previous` to the next
    /// request in the queue; an acceptance takes it out of the queue.
    /// Answered requests never stay here, and an accepted request is
    /// never queued when a newer one replaces it.
    superseded: Vec<Pending>,
    /// The app sent it to bring a VPN back after an update: nobody waits for
    /// the answer.
    #[cfg(feature = "desktop")]
    is_return: bool,
}
struct CleanupVerify {
    request: String,
    profile: String,
    observed: BTreeMap<String, u64>,
}
struct Connection {
    view: VpnView,
    generation: u64,
    /// The token-module reason the app signer recorded for this generation,
    /// if any. The component reports only the generic tunnel failure; the
    /// broker swaps in this code for a `Dropped`/`tunnel` note of the same
    /// generation. Cleared whenever the generation changes.
    token_module: Option<(u64, protocol::ErrorCode)>,
    pending: Option<Pending>,
    failures: u32,
    policy: behavior::Policy,
    /// Counts real state transitions of this connection. Route-evidence
    /// answers record it so a later transition (a reconnect at the same
    /// generation included) invalidates them without reading the state name.
    transitions: u64,
    /// The app itself wrote why this VPN stays off. The helper knows only that
    /// it is off.
    is_note_local: bool,
    /// When the card's `test` (Running or a result) began, on the broker's
    /// clock; drives the 30 s Running and 10 s result expiries in `snapshot`.
    test_since: Option<Instant>,
}

/// A running manual tunnel test without a result goes away after this.
const TEST_RUNNING_TIMEOUT: Duration = Duration::from_secs(30);
/// A manual tunnel test result stays on the card for this long.
const TEST_RESULT_TTL: Duration = Duration::from_secs(10);

fn needs_credentials(kind: VpnKind) -> bool {
    !cfg!(any(target_os = "linux", target_os = "macos")) || kind != VpnKind::Ovpn
}

pub struct Broker<S: SecretStore> {
    diagnostic_output: Box<dyn Sink>,
    client: Option<Client>,
    retry: Option<retry::Retry>,
    secrets: S,
    connections: BTreeMap<String, Connection>,
    signing: signer::Signing,
    helper: &'static str,
    expected_build: Option<String>,
    ready: bool,
    dead: bool,
    next: u64,
    startup: Instant,
    waiting_previous: bool,
    administration: admin::Flow,
    component: component::Flow,
    #[cfg(target_os = "linux")]
    netd: Option<linux::NetdProbe>,
    #[cfg(target_os = "macos")]
    diagnostics: diagnostics::Flow,
    epoch: u64,
    preferences: Preferences,
    notifier: Box<dyn crate::notifications::Notifier>,
    /// Once-per-attempt approval notices, one tracker per profile id.
    approval_notices: BTreeMap<String, approval_notice::ApprovalNotices>,
    #[cfg(any(test, feature = "desktop"))]
    #[cfg_attr(
        target_os = "linux",
        allow(
            dead_code,
            reason = "the Linux desktop actor will consume automatic actions"
        )
    )]
    locale: crate::localization::Locale,
    automatic: std::collections::VecDeque<automatic::Action>,
    sent_interval: Option<crate::preferences::ProbeInterval>,
    cleanup_capable: bool,
    cleanup_probe: Option<BTreeMap<String, u64>>,
    /// The open `cleanup_probe` follows a refusal: some cleanup has not ended,
    /// and the answer says which.
    cleanup_refused: bool,
    cleanup_verify: Option<CleanupVerify>,
    /// The helper answered `FAILURE_NOTE_PROBE_SNAPSHOT_ID` with its ack.
    failure_capable: bool,
    /// The helper answered the V4 probe with its ack: a `Changed` may
    /// carry a tunnel test result. Only that ack sets it, and `lost`
    /// clears it.
    test_capable: bool,
    failure_probe: Option<BTreeMap<String, u64>>,
    /// The helper answered `OVPN_ROUTE_EVIDENCE_PROBE_SNAPSHOT_ID` with its ack.
    #[cfg(target_os = "linux")]
    route_evidence_capable: bool,
    #[cfg(target_os = "linux")]
    route_evidence_probe: Option<BTreeMap<String, u64>>,
    /// The single published slot: a well-formed request replaces it.
    #[cfg(target_os = "linux")]
    route_evidence: Option<ovpn_route_evidence::RouteEvidence>,
    /// A quit ran (or was pending) with an active session, a pending teardown,
    /// or a previous session the helper reported as finishing, and the helper
    /// was lost since: a complete, compatible, accepted initial snapshot is
    /// required before `begin_quit` may use the normal guards again. Never
    /// cleared on loss or reconnect; only the accepted initial snapshot clears it.
    quit_needs_snapshot: bool,
    /// The VPNs an update turned off that have to come back, each once.
    returning: BTreeSet<String>,
    /// VPNs that were waiting for an automatic attempt when the current
    /// `DisconnectAll` interrupted them. It never outlives that request.
    disconnect_all_waiting: Vec<String>,
    /// What the former version of the app left to do.
    #[cfg(all(any(target_os = "macos", target_os = "linux"), feature = "desktop"))]
    arrival: Option<arrival::Arrival>,
    preferences_host: Box<dyn crate::preferences::host::Host>,
    /// Tests move the clock of the waits after a drop without sleeping.
    #[cfg(test)]
    test_now: Option<Instant>,
    /// The same for the time since an update, which also counts the sleep.
    #[cfg(all(
        test,
        any(target_os = "macos", target_os = "linux"),
        feature = "desktop"
    ))]
    test_arrival_now: Option<Duration>,
}
impl<S: SecretStore> Broker<S> {
    /// The clock of the waits after a drop.
    fn now(&self) -> Instant {
        #[cfg(test)]
        if let Some(now) = self.test_now {
            return now;
        }
        Instant::now()
    }
    #[cfg(all(test, any(target_os = "macos", feature = "desktop")))]
    pub(crate) fn fixture(client: Client, secrets: S) -> Self {
        Self::new(Some(client), secrets)
    }
    pub fn runtime(secrets: S) -> Self {
        Self::runtime_when(secrets, None)
    }
    /// [`Self::runtime`], but the helper is not called before `may_start`.
    pub fn runtime_when(secrets: S, may_start: Option<Hold>) -> Self {
        #[cfg(test)]
        let startup = TEST_STARTUP.with(|startup| startup.borrow_mut().take());
        #[cfg(test)]
        let sink = startup
            .as_ref()
            .map(|(sink, _)| sink.as_ref())
            .unwrap_or(&diagnostic_sink::BROKER);
        #[cfg(not(test))]
        let sink = &diagnostic_sink::BROKER;
        // Prepare the diagnostic sink before the broker fires the retry/resume
        // path; record never spawns or allocates the queue. On Linux the
        // BROKER lines go to `<app_dir>/logs/app.log` (rotated once per
        // process); any refusal — invalid env, untrusted path, symlink,
        // foreign owner, open mode — falls back silently to stderr and the
        // app keeps starting. macOS keeps stderr, unchanged.
        #[cfg(target_os = "linux")]
        {
            #[cfg(test)]
            match TEST_APP_LOG.with(|log| log.borrow_mut().take()) {
                Some((state, owner)) => Self::prepare_broker_log_sink(sink, &state, owner),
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
                    Ok(app_dir) => Self::prepare_broker_log_sink(sink, &app_dir, owner),
                    Err(_) => sink.prepare(std::io::stderr),
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        sink.prepare(std::io::stderr);
        #[cfg(test)]
        let retry = startup
            .map(|(_, retry)| retry)
            .unwrap_or_else(retry::Retry::runtime);
        #[cfg(not(test))]
        let retry = retry::Retry::runtime();
        let mut broker = Self::reconnecting(retry.held(may_start), secrets);
        // Nobody asked for the component yet, so it is not missing: the former
        // app still ends its session there. "missing" would open the screen of
        // the first use, with a button that asks for the password.
        if broker.retry.as_ref().is_some_and(retry::Retry::is_held) {
            broker.helper = "previous_session_finishing";
        }
        broker
    }
    /// Linux: open `app.log` for the BROKER sink, eagerly and before
    /// `prepare`, so a refusal also settles before the retry path. A sink
    /// that is already prepared (Active or Disabled) is a no-op: rotating
    /// or reopening would rename the file the live drain thread owns. Any
    /// refusal falls back silently to stderr; the app keeps starting.
    #[cfg(target_os = "linux")]
    fn prepare_broker_log_sink(
        sink: &diagnostic_sink::StderrSink,
        state: &std::path::Path,
        owner: u32,
    ) {
        if sink.is_prepared() {
            return;
        }
        match crate::connection::ssl_output::open_app_sink_writer(state, owner) {
            Ok(writer) => sink.prepare(move || writer),
            Err(_) => sink.prepare(std::io::stderr),
        }
    }
    pub fn with_preferences_host(mut self, host: Box<dyn crate::preferences::host::Host>) -> Self {
        self.preferences = host.current();
        self.preferences_host = host;
        self
    }
    fn reconnecting(retry: retry::Retry, secrets: S) -> Self {
        let mut result = Self::new(None, secrets);
        result.retry = Some(retry);
        result.dead = true;
        result.resume();
        result
    }
    fn new(client: Option<Client>, secrets: S) -> Self {
        #[cfg(all(test, target_os = "macos"))]
        let fixture_build = client
            .as_ref()
            .and_then(Client::fixture_build)
            .map(str::to_owned);
        #[cfg(all(not(test), target_os = "macos"))]
        let fixture_build: Option<String> = None;
        #[cfg(target_os = "macos")]
        let expected_build = fixture_build.or_else(|| {
            crate::install::bundle::Component::current()
                .ok()
                .map(|component| component.metadata().build.clone())
        });
        #[cfg(target_os = "linux")]
        let expected_build = crate::helper::client::linux_build_identity();
        let mut result = Self {
            diagnostic_output: Box::new(&diagnostic_sink::BROKER),
            client,
            retry: None,
            secrets,
            connections: BTreeMap::new(),
            signing: signer::Signing::default(),
            helper: "missing",
            expected_build,
            ready: false,
            dead: false,
            next: 1,
            startup: Instant::now() + Duration::from_secs(5),
            waiting_previous: false,
            administration: admin::Flow::new(),
            component: component::Flow::new(),
            #[cfg(all(target_os = "linux", not(test)))]
            netd: Some(linux::NetdProbe::new(
                crate::netd::client::SOCKET_PATH.into(),
            )),
            #[cfg(all(target_os = "linux", test))]
            netd: None,
            #[cfg(target_os = "macos")]
            diagnostics: diagnostics::Flow::new(),
            epoch: 1,
            preferences: Preferences::default(),
            notifier: Box::new(crate::notifications::Noop),
            approval_notices: BTreeMap::new(),
            #[cfg(any(test, feature = "desktop"))]
            locale: crate::localization::Locale::default(),
            automatic: automatic::queue(),
            sent_interval: None,
            cleanup_capable: false,
            cleanup_probe: None,
            cleanup_refused: false,
            cleanup_verify: None,
            failure_capable: false,
            test_capable: false,
            failure_probe: None,
            #[cfg(target_os = "linux")]
            route_evidence_capable: false,
            #[cfg(target_os = "linux")]
            route_evidence_probe: None,
            #[cfg(target_os = "linux")]
            route_evidence: None,
            quit_needs_snapshot: false,
            disconnect_all_waiting: Vec::new(),
            returning: BTreeSet::new(),
            #[cfg(all(any(target_os = "macos", target_os = "linux"), feature = "desktop"))]
            arrival: None,
            preferences_host: Box::new(crate::preferences::host::Coordinator::memory()),
            #[cfg(test)]
            test_now: None,
            #[cfg(all(
                test,
                any(target_os = "macos", target_os = "linux"),
                feature = "desktop"
            ))]
            test_arrival_now: None,
        };
        result.begin();
        result
    }
    fn begin(&mut self) {
        if self.client.as_ref().is_some_and(|c| {
            c.send(Request {
                id: protocol::WAIT_CAPABILITY_SNAPSHOT_ID.into(),
                command: protocol::Command::Snapshot {},
            })
            .is_err()
        }) {
            // A startup probe can reject before the first request reaches
            // its worker. Read that fault before treating the closed queue
            // as an ordinary transport loss.
            let error = self
                .client
                .as_mut()
                .and_then(|client| client.poll().err())
                .unwrap_or(Error::Unavailable);
            self.runtime_failed(error);
        }
    }
    fn resume(&mut self) {
        let attempt = self
            .retry
            .as_mut()
            .and_then(|r| r.attempt(self.client.as_ref()));
        match attempt {
            Some(Ok(client)) => {
                #[cfg(all(test, target_os = "macos"))]
                if self.expected_build.is_none() {
                    self.expected_build = client.fixture_build().map(str::to_owned);
                }
                self.epoch = self
                    .epoch
                    .checked_add(1)
                    .expect("helper channel epoch exhausted");
                self.client = Some(client);
                self.dead = false;
                self.ready = false;
                self.waiting_previous = false;
                self.startup = Instant::now() + Duration::from_secs(5);
                self.begin();
            }
            Some(Err(error)) => self.runtime_failed(error),
            None => {}
        }
    }
    fn runtime_failed(&mut self, error: Error) {
        #[cfg(target_os = "macos")]
        if error == Error::EnrollmentRequired {
            self.component.probe_refused();
        }
        #[cfg(target_os = "macos")]
        self.component.runtime_failed();
        #[cfg(all(target_os = "macos", feature = "desktop"))]
        self.observe_arrival_failure(error);
        self.lost(error == Error::Incompatible);
    }
    fn lost(&mut self, outdated: bool) {
        if !self.dead
            && let Some(retry) = &mut self.retry
        {
            retry.defer();
        }
        // A quit previously had an active session, a pending teardown by the
        // quit predicate, a refusal whose cleanup was still to be named, or a
        // previous session the helper reported as finishing: remember it before
        // the states are erased below, so a new attempt is refused until a
        // complete, compatible, accepted initial snapshot is served again. Set
        // once; never cleared on loss or reconnect.
        let had_quit_proof = self.waiting_previous
            || self.cleanup_unanswered()
            || !self.pending_teardowns().is_empty()
            || self.connections.values().any(|c| c.view.state.active());
        if had_quit_proof {
            self.quit_needs_snapshot = true;
        }
        self.clear_signing();
        for notices in self.approval_notices.values_mut() {
            notices.clear();
        }
        self.dead = true;
        self.ready = false;
        self.sent_interval = None;
        self.cleanup_capable = false;
        self.cleanup_probe = None;
        self.cleanup_verify = None;
        self.failure_capable = false;
        self.test_capable = false;
        self.failure_probe = None;
        #[cfg(target_os = "linux")]
        self.lose_route_evidence();
        self.automatic.clear();
        #[cfg(target_os = "macos")]
        {
            self.diagnostics.pending = None;
            self.diagnostics.dirty = false;
        }
        self.helper = if outdated {
            "outdated"
        } else if self.waiting_previous {
            "previous_session_finishing"
        } else {
            "missing"
        };
        self.waiting_previous = false;
        if let Some(client) = &mut self.client {
            client.close();
        }
        for connection in self.connections.values_mut() {
            connection.pending = None;
            connection.token_module = None;
            set_state(connection, State::HelperMissing);
        }
        // The loss ends the waits after a drop. Follow it now: the next
        // initial snapshot replaces these connections.
        self.refresh_actions();
    }
    pub fn starting(&self) -> bool {
        !self.component.busy()
            && !self.dead
            && !self.ready
            && !self.waiting_previous
            && self.client.is_some()
    }
    pub fn poll(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(probe) = self.netd.as_mut() {
            probe.poll(Instant::now());
        }
        #[cfg(target_os = "macos")]
        self.diagnostics.tick();
        if (self.dead || self.client.is_none()) && !self.component.blocks_retry() {
            self.resume();
        }
        if self.dead {
            self.poll_admin();
            #[cfg(target_os = "macos")]
            self.poll_component();
            return;
        }
        self.reconcile_signing();
        let result = if self.signing.may_read() {
            self.client.as_mut().map(Client::poll)
        } else {
            None
        };
        match result {
            Some(Ok(messages)) => {
                for message in messages {
                    if self.receive(message).is_err() {
                        self.lost(false);
                        break;
                    }
                    if self.dead {
                        break;
                    }
                    self.reconcile_signing();
                }
            }
            Some(Err(error)) => {
                if !self.ready && error == Error::PreviousSessionFinishing {
                    self.waiting_previous = true;
                }
                self.runtime_failed(error);
            }
            None => {}
        }
        if !self.dead {
            self.poll_signing();
            if self.flush_signing().is_err() {
                self.lost(false);
            }
        }
        if !self.ready && self.client.is_some() && Instant::now() >= self.startup {
            self.lost(self.helper == "outdated");
        }
        self.poll_admin();
        #[cfg(target_os = "macos")]
        self.poll_component();
        self.reconcile_interval();
        #[cfg(target_os = "linux")]
        self.reconcile_route_evidence(Instant::now());
    }
    fn receive(&mut self, message: Message) -> Result<(), ()> {
        match message {
            Message::PreviousSessionFinishing {
                protocol_version,
                version,
            } => {
                if self.ready {
                    return Err(());
                }
                if protocol_version != protocol::VERSION {
                    // The channel carries an indication of a previous session
                    // finishing even when the protocol diverges: the quit
                    // proof stays missing. The incompatibility handling below
                    // is unchanged.
                    self.quit_needs_snapshot = true;
                    return Err(());
                }
                if version != crate::identifiers::COMPONENT_VERSION {
                    // Same evidence on an outdated helper: the quit proof stays
                    // missing, and the outdated-helper handling is unchanged.
                    self.quit_needs_snapshot = true;
                    self.lost(true);
                    return Ok(());
                }
                if !self.waiting_previous {
                    // Longer than the helper's bounded lock retry, including
                    // its bounded protocol write and scheduling margin.
                    self.startup = Instant::now() + Duration::from_secs(45);
                }
                self.waiting_previous = true;
                self.helper = "previous_session_finishing";
            }
            Message::Snapshot {
                id,
                version,
                build,
                profiles,
                connections,
                ..
            } => self.receive_snapshot(id, version, build, profiles, connections)?,
            Message::Changed {
                profile_id,
                generation,
                state,
                failures,
                cleaning,
                failure,
                test,
            } => {
                // A note is only valid after the helper acknowledged the probe.
                // A test result is only valid after the V4 ack.
                if !self.ready
                    || (failure.is_some() && !self.failure_capable)
                    || (test.is_some() && !self.test_capable)
                {
                    return Err(());
                }
                let test_now = self.now();
                let c = self.connections.get_mut(&profile_id).ok_or(())?;
                if generation < c.generation {
                    if !state.active() {
                        self.revoke_suspended_signing(&profile_id, generation);
                    }
                    return Ok(());
                }
                if generation != c.generation {
                    return Err(());
                }
                #[cfg(target_os = "macos")]
                let ended = diagnostics::ended(c.view.state, c.view.cleaning, state, cleaning);
                let failure = signer::apply_token_module_reason(
                    c.generation,
                    c.token_module,
                    state,
                    failure.map(FailureView::from),
                );
                transition(c, state, failure);
                c.failures = failures;
                c.view.cleaning = cleaning;
                if let Some(result) = test {
                    // A result only lives in the three testable states, and
                    // it is not a state change: the log entry goes after
                    // any state-change entry `transition` just wrote, and
                    // `transitions` does not move.
                    if matches!(
                        state,
                        State::Connected | State::Verifying | State::Unresponsive
                    ) {
                        let tunnel_test = match result {
                            crate::helper::protocol::TestResult::Passed => TunnelTest::Passed,
                            crate::helper::protocol::TestResult::NoResponse => {
                                TunnelTest::NoResponse
                            }
                        };
                        c.view.test = Some(tunnel_test);
                        c.test_since = Some(test_now);
                        c.view.log.push(LogEntry {
                            timestamp: SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs(),
                            state,
                            failure: None,
                            restored: false,
                            test: Some(tunnel_test),
                        });
                        let last = c.view.log.len() - 1;
                        if last >= 60 {
                            // Repeated tests push out each other, not the
                            // history of the connection.
                            let oldest = c.view.log[..last]
                                .iter()
                                .position(|entry| entry.test.is_some());
                            c.view.log.remove(oldest.unwrap_or(0));
                        }
                    }
                }
                self.refresh_actions();
                #[cfg(target_os = "macos")]
                if ended {
                    self.request_diagnostics();
                }
            }
            Message::Accepted { id } => {
                self.accept_signing_operation(&id);
                for (profile, c) in &mut self.connections {
                    if let Some(p) = &mut c.pending {
                        if p.id == id {
                            if let Some(command) = p.diagnostic_command {
                                let generation = c.generation;
                                self.diagnostic_output.record(format!(
                                    "vpnt: broker: command={command} event=accepted id={profile} generation={generation}"
                                ));
                            }
                            p.accepted = true;
                        } else if let Some(position) =
                            p.superseded.iter().position(|queued| queued.id == id)
                        {
                            // The service is in the state this request
                            // asked for: it leaves the queue and nothing
                            // else moves.
                            let queued = p.superseded.remove(position);
                            if let Some(command) = queued.diagnostic_command {
                                let generation = c.generation;
                                self.diagnostic_output.record(format!(
                                    "vpnt: broker: command={command} event=accepted id={profile} generation={generation}"
                                ));
                            }
                        }
                    }
                }
            }
            Message::Failed { id, error } => {
                if self.cleanup_probe.is_some()
                    && (id == protocol::CLEANUP_PROBE_SNAPSHOT_ID
                        || id == protocol::CLEANUP_ACK_SNAPSHOT_ID)
                {
                    self.cleanup_probe = None;
                    self.cleanup_capable = false;
                    return Ok(());
                }
                if self.failure_probe.is_some()
                    && (id == protocol::FAILURE_NOTE_PROBE_SNAPSHOT_ID
                        || id == protocol::FAILURE_NOTE_ACK_SNAPSHOT_ID
                        || id == protocol::FAILURE_NOTE_V2_PROBE_SNAPSHOT_ID
                        || id == protocol::FAILURE_NOTE_V2_ACK_SNAPSHOT_ID
                        || id == protocol::FAILURE_NOTE_V3_PROBE_SNAPSHOT_ID
                        || id == protocol::FAILURE_NOTE_V3_ACK_SNAPSHOT_ID
                        || id == protocol::FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID
                        || id == protocol::FAILURE_NOTE_V4_ACK_SNAPSHOT_ID)
                {
                    self.failure_probe = None;
                    self.failure_capable = false;
                    if id == protocol::FAILURE_NOTE_V4_PROBE_SNAPSHOT_ID
                        || id == protocol::FAILURE_NOTE_V4_ACK_SNAPSHOT_ID
                    {
                        self.test_capable = false;
                    }
                    return Ok(());
                }
                #[cfg(target_os = "linux")]
                if self.route_evidence_probe.is_some()
                    && (id == protocol::OVPN_ROUTE_EVIDENCE_PROBE_SNAPSHOT_ID
                        || id == protocol::OVPN_ROUTE_EVIDENCE_ACK_SNAPSHOT_ID)
                {
                    self.route_evidence_probe = None;
                    self.route_evidence_capable = false;
                    return Ok(());
                }
                #[cfg(target_os = "linux")]
                if self.fail_route_evidence(&id) {
                    return Ok(());
                }
                if self
                    .cleanup_verify
                    .as_ref()
                    .is_some_and(|pending| pending.request == id)
                {
                    self.cleanup_verify = None;
                    return Ok(());
                }
                #[cfg(target_os = "macos")]
                if self.diagnostics.pending.as_deref() == Some(id.as_str()) {
                    self.diagnostics.pending = None;
                    if std::mem::take(&mut self.diagnostics.dirty) {
                        self.request_diagnostics();
                    }
                    return Ok(());
                }
                if self.fail_admin_query(&id) {
                    return Ok(());
                }
                let mut rejected = false;
                let mut announcing = false;
                #[cfg(feature = "desktop")]
                let mut not_returned = None;
                let now = self.now();
                for (profile, c) in &mut self.connections {
                    if c.pending.as_ref().is_some_and(|p| p.id == id) {
                        let pending = c.pending.take().unwrap();
                        let generation = c.generation;
                        let mut restored = false;
                        let connect = pending.diagnostic_command == Some("connect");
                        // A probe moves neither the generation nor the state,
                        // so its refusal has nothing to put back: what the
                        // helper said meanwhile is the state.
                        let moved = pending.previous.0 != generation;
                        if !moved && c.view.test == Some(TunnelTest::Running) {
                            // A refused Probe ends its Running card, never
                            // the result of an earlier one.
                            c.view.test = None;
                            c.test_since = None;
                        }
                        if !pending.accepted && !moved {
                            rejected = true;
                        } else if !pending.accepted {
                            let (state, failure) = (pending.previous.1, pending.previous.2.clone());
                            // Connect advances the generation and sets Connecting or
                            // Reconnecting. Probe keeps the generation, Disconnect
                            // sets Disconnecting, and the helper accepts before changing state.
                            #[cfg(target_os = "macos")]
                            let (state, failure) = if error == protocol::ErrorCode::MissingProgram
                                && c.view.profile.kind == VpnKind::Ovpn
                                && matches!(c.view.state, State::Connecting | State::Reconnecting)
                                && pending.previous.0.checked_add(1) == Some(c.generation)
                            {
                                (State::MissingProgram, None)
                            } else {
                                (state, failure)
                            };
                            restored = (state, failure.clone())
                                == (pending.previous.1, pending.previous.2.clone());
                            c.generation = pending.previous.0;
                            // Keep a reason recorded for the restored
                            // generation itself; one from the rejected
                            // attempt's generation must not repeat there.
                            if c.token_module
                                .is_some_and(|(stored, _)| stored != c.generation)
                            {
                                c.token_module = None;
                            }
                            transition_with(c, state, failure, restored);
                            c.policy.redial.restored(
                                c.generation,
                                state,
                                connect.then_some(error),
                                now,
                            );
                            rejected = true;
                            #[cfg(feature = "desktop")]
                            if pending.is_return {
                                not_returned = Some(profile.clone());
                            }
                        } else if connect {
                            c.policy.redial.failed(generation, error);
                        }
                        announcing |= c.policy.redial.announcing();
                        if let Some(command) = pending.diagnostic_command {
                            self.diagnostic_output.record(format!(
                                "vpnt: broker: command={command} event=failed id={profile} generation={generation} error={error:?} restored={restored}"
                            ));
                        }
                    } else if let Some(p) = &mut c.pending
                        && let Some(position) =
                            p.superseded.iter().position(|queued| queued.id == id)
                    {
                        // A replaced request was refused before the current
                        // one was answered: the state on screen still
                        // belongs to the current request, so only the
                        // next request in the queue inherits what this
                        // one had to restore.
                        let failed = p.superseded.remove(position);
                        if !failed.accepted {
                            let next = if position < p.superseded.len() {
                                &mut p.superseded[position]
                            } else {
                                &mut *p
                            };
                            next.previous = failed.previous;
                            // The VPN is still owed its return after an
                            // update, unless the person turned it off.
                            #[cfg(feature = "desktop")]
                            if next.diagnostic_command != Some("disconnect") {
                                next.is_return |= failed.is_return;
                            }
                        }
                        if let Some(command) = failed.diagnostic_command {
                            let generation = c.generation;
                            self.diagnostic_output.record(format!(
                                "vpnt: broker: command={command} event=failed id={profile} generation={generation} error={error:?} restored=false"
                            ));
                        }
                    }
                }
                if announcing {
                    self.refresh_actions();
                }
                if rejected && error == protocol::ErrorCode::ProfileBusy && self.cleanup_capable {
                    self.request_cleanup_snapshot(true);
                }
                #[cfg(feature = "desktop")]
                if let Some(id) = not_returned {
                    let reason = (error, protocol::Step::Runtime);
                    self.did_not_return(&id, &format!("{error:?}"), Some(reason));
                }
            }
            #[cfg(unix)]
            Message::SignRequest {
                id,
                profile,
                generation,
                epoch,
                op,
            } => self.receive_sign_request(
                signer::Call {
                    id,
                    profile,
                    generation,
                    epoch,
                },
                op,
            ),
            #[cfg(target_os = "macos")]
            Message::Diagnostics { id, status, logs } => {
                if self.diagnostics.pending.as_deref() != Some(id.as_str()) {
                    return Err(());
                }
                self.diagnostics.pending = None;
                self.diagnostics.enqueue(diagnostics::render(status, &logs));
                if std::mem::take(&mut self.diagnostics.dirty) {
                    self.request_diagnostics();
                }
            }
            #[cfg(target_os = "linux")]
            Message::Diagnostics { .. } => return Err(()),
            Message::Fatal { .. } => {
                // The previous-session evidence must survive the terminal
                // transition: `lost` raises the quit-proof marker from
                // `waiting_previous` before erasing the transitory state, and
                // labels the helper `previous_session_finishing` for the same
                // reason. `lost` performs the clear at the end.
                self.runtime_failed(Error::Unavailable);
            }
            Message::AdminReady { .. } => return Err(()),
            #[cfg(target_os = "linux")]
            Message::OvpnRouteEvidence {
                id,
                profile,
                generation,
                destination,
                interface,
                coverage,
                configuration,
            } => self.receive_route_evidence(
                id,
                profile,
                generation,
                destination,
                (interface, coverage, configuration),
            ),
        }
        Ok(())
    }
    /// Fill `retry_at` for each waiting VPN, from the wall clock plus what
    /// is left of the wait. The wait clock stops during a suspension, so
    /// this is recomputed on every portrait; a value within one second of
    /// the last one sent is repeated, so the screen does not change for
    /// nothing. Absent when nothing is waiting, when the preference is off,
    /// or on an OpenVPN profile.
    fn refresh_retry_at(&mut self) {
        let now = self.now();
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        for connection in self.connections.values_mut() {
            let candidate =
                if !self.preferences.reconnect || connection.view.profile.kind == VpnKind::Ovpn {
                    None
                } else {
                    connection.policy.redial.due().map(|due| {
                        if due <= now {
                            // Already due (held while cleaning or editing):
                            // the attempt is due now.
                            wall
                        } else {
                            let remaining = due.saturating_duration_since(now);
                            wall.saturating_add(
                                remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0),
                            )
                        }
                    })
                };
            connection.view.retry_at = match (candidate, connection.view.retry_at) {
                (Some(next), Some(previous)) if next.abs_diff(previous) <= 1 => Some(previous),
                (candidate, _) => candidate,
            };
        }
    }

    pub fn snapshot(&mut self) -> Snapshot {
        self.poll();
        self.refresh_retry_at();
        // A Running test with no answer for 30 s, and a result older than
        // 10 s, go away in this portrait.
        let now = self.now();
        for c in self.connections.values_mut() {
            let expired = match c.view.test {
                Some(TunnelTest::Running) => c
                    .test_since
                    .is_some_and(|since| now >= since + TEST_RUNNING_TIMEOUT),
                Some(_) => c
                    .test_since
                    .is_some_and(|since| now >= since + TEST_RESULT_TTL),
                None => false,
            };
            if expired {
                c.view.test = None;
                c.test_since = None;
            }
        }
        let verifying = self
            .cleanup_verify
            .as_ref()
            .map(|pending| pending.profile.as_str());
        let (ovpn_route_diagnostics_available, ovpn_route_diagnostic) = self.route_diagnostics();
        Snapshot {
            version: env!("CARGO_PKG_VERSION"),
            component_version: crate::identifiers::COMPONENT_VERSION,
            demo: false,
            #[cfg(target_os = "macos")]
            helper: self.helper,
            #[cfg(target_os = "linux")]
            helper: self
                .netd
                .as_ref()
                .map_or(self.helper, linux::NetdProbe::status),
            component_operation: self.component.status(),
            #[cfg(target_os = "macos")]
            enrollment: self.component.enrollment(),
            #[cfg(target_os = "linux")]
            enrollment: None,
            preferences: self.preferences,
            vpns: self
                .connections
                .values()
                .map(|c| {
                    let mut view = c.view.clone();
                    view.attempt = c.generation;
                    view.cleanup_verifying = verifying == Some(view.profile.id.as_str());
                    view
                })
                .collect(),
            ovpn_route_diagnostics_available,
            ovpn_route_diagnostic,
            update: None,
        }
    }
}

/// No route diagnostics outside the Linux runtime: the bridge has no command
/// and the helper protocol has no observation for them.
#[cfg(not(target_os = "linux"))]
impl<S: SecretStore> Broker<S> {
    fn route_diagnostics(&self) -> (Option<bool>, Option<Box<crate::model::OvpnRouteDiagnostic>>) {
        (None, None)
    }
    fn take_route_probe(&mut self, _: &str) -> Option<BTreeMap<String, u64>> {
        None
    }
}

/// A state of the app's own (no helper note), which clears any note.
fn set_state(c: &mut Connection, state: State) {
    transition(c, state, None);
}

/// `failure` is the helper's note for `state`; it replaces the card's note and
/// goes into the log entry when the state changes.
fn transition(c: &mut Connection, state: State, failure: Option<FailureView>) {
    transition_with(c, state, failure, false);
}

/// As `transition`, marking the log entry it writes when one is written:
/// the entry a refusal leaves behind records the restoration, not a new
/// period of the restored state.
fn transition_with(c: &mut Connection, state: State, failure: Option<FailureView>, restored: bool) {
    // A connected tunnel no longer needs a module reason: a later drop
    // had another cause, and a reason keyed to an older generation can
    // never name this one again.
    if state == State::Connected {
        c.token_module = None;
    }
    // A test (running or a result) only lives in the three testable states;
    // leaving them clears it at once, before the same-state return below.
    if !matches!(
        state,
        State::Connected | State::Verifying | State::Unresponsive
    ) {
        c.view.test = None;
        c.test_since = None;
    }
    c.is_note_local = false;
    c.view.cleaning = false;
    c.view.failure = failure.clone();
    c.policy.state(c.generation, state);
    if state != State::Unresponsive {
        c.failures = 0;
    }
    if c.view.state == state {
        return;
    }
    c.view.state = state;
    c.transitions = c.transitions.saturating_add(1);
    c.view.log.push(LogEntry {
        timestamp: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        state,
        failure,
        restored,
        test: None,
    });
    if c.view.log.len() > 60 {
        c.view.log.remove(0);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_log_tests;
#[cfg(test)]
mod preferences_tests;
#[cfg(test)]
#[path = "tests/test_result.rs"]
mod test_result;
#[cfg(all(test, target_os = "macos"))]
mod tests;
// The arrival model on Linux, from the same file as the macOS suite: only
// the tests that do not depend on the component run here.
#[cfg(all(test, target_os = "linux", feature = "desktop"))]
#[path = "tests/arrival_model.rs"]
mod arrival_model;
// VPT-121: a propriedade do ciclo da operação pendente é neutra quanto à
// plataforma; como a suíte acima só compila no macOS, no Linux ela monta
// aqui, a partir do mesmo arquivo.
#[cfg(all(test, target_os = "linux"))]
#[path = "tests/pending_model.rs"]
mod pending_model;
// VPT-123: a propriedade da reconexão automática leva o mesmo cfg de
// `perform_automatic` (desktop ou teste no macOS); como a suíte acima só
// compila no macOS, no Linux ela monta aqui, a partir do mesmo arquivo.
#[cfg(all(
    test,
    target_os = "linux",
    any(feature = "desktop", target_os = "macos")
))]
#[path = "tests/reconnect_model.rs"]
mod reconnect_model;
// The rest of the broker suite builds only on macOS; the app signer also runs
// on Linux, so its tests run there with a minimal secret store.
#[cfg(all(test, target_os = "linux", feature = "desktop"))]
#[path = "tests/attempt_number.rs"]
mod attempt_number;
#[cfg(all(test, target_os = "linux"))]
#[path = "tests/linux_signer.rs"]
mod linux_signer_tests;

#[cfg(all(test, feature = "desktop", target_os = "macos"))]
impl<S: SecretStore> Broker<S> {
    /// Test-only composition seam with a real transport and injected secrets.
    pub(crate) fn transport_fixture(client: Client, secrets: S) -> Self {
        Self::new(Some(client), secrets)
    }
}

#[cfg(test)]
mod ovpn_credential_tests {
    #[test]
    fn ovpn_does_not_require_credentials_on_unix_desktops() {
        assert!(!super::needs_credentials(crate::model::VpnKind::Ovpn));
        assert!(super::needs_credentials(crate::model::VpnKind::Ssl));
    }
}
