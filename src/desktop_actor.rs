use crate::{
    app::{App, DemoPendingQuit, DemoQuitProgress},
    bridge::{Command, QuitResult, QuitTargetView, Reply, Request},
    broker::{Broker, PendingQuit, UpdateStop},
    localization::Locale,
    model::Snapshot,
    secrets::SecretStore,
    update::{InstallPhase, Updates, install_targets},
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, SyncSender},
    },
    time::{Duration, Instant},
};

type ResultSnapshot = Result<Snapshot, &'static str>;

/// Longest a listing may hold the single slot: a module stuck in a native call
/// must not keep every later listing out forever.
const LISTING_TIMEOUT: Duration = Duration::from_secs(30);

/// The external quit deadline: 25 s from receipt. The external entry
/// (the macOS `applicationShouldTerminate:` hook) must answer the
/// system's termination sequence inside the logout grace period, so it
/// gets a shorter budget than the menu path's 119 s interactive one.
const EXTERNAL_QUIT_TIMEOUT: Duration = Duration::from_secs(25);

/// How long an update waits for the proof that every VPN is off.
const UPDATE_PROOF_TIMEOUT: Duration = Duration::from_secs(25);

/// The answer that makes the app leave after an update. Nobody asked for it, so
/// no request has this identifier.
pub(crate) const UPDATE_EXIT: &str = "update-exit";

/// Refuses a listing request that needs no provider, before the caller takes
/// the single listing slot: a malformed module path is not a busy token.
fn listing_refusal(id: &str, module: &str) -> Option<Reply> {
    if crate::model::valid_module_path(module) {
        None
    } else {
        Some(Reply::error(id.to_owned(), "invalid_module"))
    }
}

/// One token certificate as the bridge view: the id in lowercase hex, and the
/// optional metadata exactly as the module reported it.
fn certificate_view(
    certificate: crate::connection::ovpn::pkcs11::CertificateInfo,
) -> crate::bridge::CertificateView {
    crate::bridge::CertificateView {
        id: certificate
            .id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
        subject: certificate.subject,
        issuer: certificate.issuer,
        not_before: certificate.not_before,
        not_after: certificate.not_after,
    }
}

fn list_certificates(id: String, module: String) -> Reply {
    list_certificates_with(
        id,
        module,
        crate::connection::ovpn::pkcs11::list_certificates,
    )
}

/// The production reply built from an injected provider, so a test can assert
/// the certificates this reply carries without a native PKCS#11 module.
fn list_certificates_with(
    id: String,
    module: String,
    provider: impl Fn(
        &std::path::Path,
    ) -> Result<
        Vec<crate::connection::ovpn::pkcs11::CertificateInfo>,
        crate::connection::ovpn::pkcs11::TokenError,
    >,
) -> Reply {
    if let Some(refusal) = listing_refusal(&id, &module) {
        return refusal;
    }
    match provider(std::path::Path::new(&module)) {
        Ok(certificates) => Reply {
            id,
            certificates: Some(certificates.into_iter().map(certificate_view).collect()),
            ..Reply::default()
        },
        Err(crate::connection::ovpn::pkcs11::TokenError::UntrustedModule) => {
            Reply::error(id, "untrusted_module")
        }
        Err(_) => Reply::error(id, "token_unavailable"),
    }
}

/// The opaque pending-quit handle the actor carries while the teardown is
/// in flight. The real broker owns the authoritative representation
/// (`PendingQuit`); the fixture carries a marker. The actor never inspects
/// the payload — only stores and passes it back.
#[derive(Debug)]
pub struct QuitHandle {
    kind: QuitHandleKind,
}

#[derive(Debug)]
pub enum QuitHandleKind {
    Broker(PendingQuit),
    /// Fixture marker: the fixture drives conclusion through its own state.
    #[cfg(test)]
    Fixture,
}

impl QuitHandle {
    /// A marker-only handle for the actor's fixture runtime.
    #[cfg(test)]
    pub(crate) fn fixture() -> Self {
        Self {
            kind: QuitHandleKind::Fixture,
        }
    }

    fn broker(&self) -> Option<&PendingQuit> {
        match &self.kind {
            QuitHandleKind::Broker(pending) => Some(pending),
            #[cfg(test)]
            QuitHandleKind::Fixture => None,
        }
    }
}

/// The result of a begin-quit: either it finalizes directly, asks for the
/// confirmation dialog, or awaits the teardown.
#[derive(Debug)]
pub enum QuitBeginOutcome {
    Ready,
    NeedsConfirmation(Vec<QuitTargetView>),
    Waiting(QuitHandle),
}

/// Maps the broker's external-quit progress to the actor outcome. The
/// external entry proceeds as if exactly confirmed and never asks for
/// confirmation; a confirmation outcome here would mean the entry
/// regressed to the typed path, so it is refused instead. A pure function
/// so the refusal is testable without a broker.
fn external_quit_outcome(
    progress: crate::broker::QuitProgress,
) -> Result<QuitBeginOutcome, &'static str> {
    match progress {
        crate::broker::QuitProgress::Ready => Ok(QuitBeginOutcome::Ready),
        crate::broker::QuitProgress::Waiting(pending) => {
            Ok(QuitBeginOutcome::Waiting(QuitHandle {
                kind: QuitHandleKind::Broker(pending),
            }))
        }
        crate::broker::QuitProgress::NeedsConfirmation(_) => Err("backend_unavailable"),
    }
}

/// The quit wait the actor keeps in a local while a request pends. The
/// broker path holds the broker's own pending quit; the demo path holds the
/// simulated teardown state — the actor never builds either outside the
/// runtime it holds.
#[derive(Debug)]
enum QuitWait {
    Broker {
        id: String,
        expires: Instant,
        pending: QuitHandle,
    },
    Demo {
        id: String,
        expires: Instant,
        pending: DemoPendingQuit,
    },
}

impl QuitWait {
    fn id(&self) -> &str {
        match self {
            QuitWait::Broker { id, .. } | QuitWait::Demo { id, .. } => id,
        }
    }

    fn expires(&self) -> Instant {
        match self {
            QuitWait::Broker { expires, .. } | QuitWait::Demo { expires, .. } => *expires,
        }
    }
}

/// What the pending quit check determined this iteration.
#[derive(Debug)]
enum QuitCheck {
    Exit(String, Box<Snapshot>),
    Error(String, &'static str),
}

/// A new request mutates the app and must wait for the pending quit to
/// finish. The unconfirmed selection query is never a mutation, and it is
/// still refused while a quit is pending: the app is finalizing. The set is
/// over change, not over intent: `SetPreferences` (either `reconnect` value),
/// `Probe` and `SetDemoState` all write state, so they are refused too. The
/// intent-bump set in `Actor::send` is intentionally unchanged.
fn is_mutable_request(command: &Command) -> bool {
    matches!(
        command,
        Command::Connect { .. }
            | Command::Disconnect { .. }
            | Command::Toggle { .. }
            | Command::Reconnect { .. }
            | Command::DisconnectAll {}
            | Command::Probe { .. }
            | Command::SaveProfile { .. }
            | Command::RemoveProfile { .. }
            | Command::SaveSecrets { .. }
            | Command::InstallHelper {}
            | Command::EnrollHelper {}
            | Command::RemoveHelper {}
            | Command::Quit {}
            | Command::RequestQuit { .. }
            | Command::SetPreferences { .. }
            | Command::SetDemoState { .. }
            | Command::SetUpdateMode { .. }
            | Command::SnoozeUpdate { .. }
            | Command::InstallUpdate { .. }
            | Command::ConfirmUpdate { .. }
            | Command::CancelUpdate {}
    )
}

/// Answers a command about updates before the broker sees it; `None` for every
/// other command.
fn dispatch_update(
    updates: &mut Option<Updates>,
    command: &Command,
) -> Option<Result<(), &'static str>> {
    match updates {
        Some(updates) => updates.dispatch(command),
        None => matches!(
            command,
            Command::CheckUpdate {}
                | Command::SnoozeUpdate { .. }
                | Command::SetUpdateMode { .. }
                | Command::OpenRelease {}
                | Command::InstallUpdate { .. }
                | Command::ConfirmUpdate { .. }
                | Command::CancelUpdate {}
        )
        .then_some(Err("unsupported")),
    }
}

/// Whether an update that turns VPNs off, or replaces the app, refuses
/// `command`. The commands of the installation answer by its phase.
fn is_refused_by_update(updates: &Option<Updates>, command: &Command) -> bool {
    updates.as_ref().is_some_and(Updates::is_busy)
        && is_mutable_request(command)
        && !matches!(
            command,
            Command::InstallUpdate { .. }
                | Command::ConfirmUpdate { .. }
                | Command::CancelUpdate {}
        )
}

/// The wait of an update for the proof that every VPN is off.
struct Proof {
    pending: Option<QuitHandle>,
    expires: Instant,
}

/// Who confirms an update: the person, by the dialog, or the app itself,
/// for a quiet installation it returned in the idle turn.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Confirmer {
    Person,
    App,
}

/// Turns the VPNs off for the update to `version`, when the person confirmed
/// exactly the present ones. The app confirms a quiet installation with an
/// empty list: no VPN is needed for it.
fn confirm_update<B: Runtime>(
    updates: &Updates,
    normal: &mut B,
    version: &str,
    confirmed: &[String],
    who: Confirmer,
) -> Result<Option<Proof>, &'static str> {
    match who {
        Confirmer::Person => updates.confirmable(version)?,
        Confirmer::App => updates.confirmable_by_app(version)?,
    }
    if normal.operation_in_progress() {
        return Err("admin_busy");
    }
    let expires = Instant::now() + UPDATE_PROOF_TIMEOUT;
    match normal.begin_update(confirmed, expires)? {
        UpdateStop::Changed => Err("update_changed"),
        UpdateStop::Waiting { again, pending } => {
            updates.disconnecting(again);
            Ok(Some(Proof { pending, expires }))
        }
        UpdateStop::Broken { again } => {
            updates.disconnecting(again);
            updates.proved(false);
            Ok(None)
        }
    }
}

pub(crate) trait Runtime {
    fn poll(&mut self);
    fn take_admin_result(&mut self) -> Option<(u64, ResultSnapshot)>;
    fn take_component_result(&mut self) -> Option<(u64, ResultSnapshot)>;
    fn observe_request(&mut self, request: &Request);
    fn starting(&self) -> bool;
    fn begin_change(
        &mut self,
        command: Command,
        locale: Locale,
        expires: Instant,
    ) -> Result<u64, &'static str>;
    fn dispatch(&mut self, command: Command, expires: Instant) -> ResultSnapshot;
    fn perform_automatic(&mut self, current: impl Fn() -> bool);
    fn snapshot(&mut self) -> Snapshot;
    fn admin_in_progress(&self) -> bool;
    fn begin_quit(
        &mut self,
        confirmed: Option<&[String]>,
        expires: Instant,
    ) -> Result<QuitBeginOutcome, &'static str>;
    /// The external quit entry: the live selection is taken as the
    /// confirmation. Implementations must never return
    /// `QuitBeginOutcome::NeedsConfirmation`.
    fn begin_external_quit(&mut self, expires: Instant) -> Result<QuitBeginOutcome, &'static str>;
    fn poll_quit(&mut self, pending: &QuitHandle, expires: Instant) -> Result<bool, &'static str>;
    fn finalize_quit(&mut self) -> Snapshot;
    /// Whether an operation of the administrator is running.
    fn operation_in_progress(&self) -> bool;
    /// Whether the automatic mode may act now: no VPN active, pending or
    /// unanswered, none that comes back by itself, no operation in
    /// progress. The actor calls it only in `auto` with something to
    /// decide, so idle turns in other modes never reach the broker.
    fn idle_for_update(&mut self, expires: Instant) -> bool;
    fn begin_update(
        &mut self,
        confirmed: &[String],
        expires: Instant,
    ) -> Result<UpdateStop<QuitHandle>, &'static str>;
    fn poll_update(
        &mut self,
        pending: Option<&QuitHandle>,
        expires: Instant,
    ) -> Result<bool, &'static str>;
    fn come_back(&mut self, ids: Vec<String>);
    fn connect_returning(&mut self);
    /// After an update: the component and the VPNs of the former app.
    fn continue_arrival(&mut self) {}
    /// The person asked to quit: nothing of the former app comes back.
    fn drop_arrival(&mut self) {}
}

pub(crate) struct Work {
    pub(crate) request: Request,
    pub(crate) expires: Instant,
    #[cfg(target_os = "linux")]
    received: Instant,
    /// Set only by [`Actor::send_external_quit`] for the host-only
    /// external quit entry (the macOS `applicationShouldTerminate:` hook);
    /// never by a bridge request. The actor answers the entry and routes
    /// it to the external quit before any bridge path reads `request`;
    /// the request it carries is a placeholder (the typed quit query that
    /// confirms nothing).
    pub(crate) external_quit: bool,
}

/// Whether the person is using the app, as the host reports it: the
/// window is visible, or a form is open. The host writes it with
/// `SeqCst` on the window thread, the actor reads it with `SeqCst` on
/// idle turns; a stale read costs one 20 ms turn, never a wrong
/// decision. `active` marks that a host drives it: without a host
/// (Linux, old tests, the demo) the automatic mode never acts.
pub(crate) struct Presence {
    pub active: std::sync::atomic::AtomicBool,
    pub window: std::sync::atomic::AtomicBool,
    pub draft: std::sync::atomic::AtomicBool,
}

impl Default for Presence {
    fn default() -> Self {
        Self {
            active: std::sync::atomic::AtomicBool::new(false),
            window: std::sync::atomic::AtomicBool::new(false),
            draft: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

pub(crate) struct Actor {
    pub(crate) input: SyncSender<Work>,
    pub(crate) intent: Arc<AtomicU64>,
    /// Only the macOS host drives it; elsewhere the actor keeps the default.
    #[cfg(any(target_os = "macos", test))]
    pub(crate) presence: Arc<Presence>,
    #[cfg(test)]
    pub(crate) idle_cycles: Arc<AtomicU64>,
}

impl<S: SecretStore> Runtime for Broker<S> {
    fn poll(&mut self) {
        Broker::poll(self);
    }

    fn take_admin_result(&mut self) -> Option<(u64, ResultSnapshot)> {
        Broker::take_admin_result(self)
    }

    fn take_component_result(&mut self) -> Option<(u64, ResultSnapshot)> {
        #[cfg(target_os = "macos")]
        {
            Broker::take_component_result(self)
        }
        #[cfg(target_os = "linux")]
        {
            None
        }
    }

    fn observe_request(&mut self, request: &Request) {
        self.begin_request();
        if !matches!(request.command, Command::RequestQuit { .. }) {
            self.interrupt_automatic(&request.command);
        }
        if let Some(locale) = request.locale {
            self.set_locale(locale);
        }
    }

    fn starting(&self) -> bool {
        Broker::starting(self)
    }

    fn begin_change(
        &mut self,
        command: Command,
        locale: Locale,
        expires: Instant,
    ) -> Result<u64, &'static str> {
        if matches!(
            &command,
            Command::InstallHelper {} | Command::EnrollHelper {} | Command::RemoveHelper {}
        ) {
            #[cfg(target_os = "macos")]
            return self.begin_component(command, locale, expires);
            #[cfg(target_os = "linux")]
            return Err("unsupported");
        }
        self.begin_admin(command, locale, expires)
    }

    fn dispatch(&mut self, command: Command, expires: Instant) -> ResultSnapshot {
        Broker::dispatch(self, command, expires)
    }

    fn perform_automatic(&mut self, current: impl Fn() -> bool) {
        Broker::perform_automatic(self, current);
    }

    fn snapshot(&mut self) -> Snapshot {
        Broker::snapshot(self)
    }

    fn admin_in_progress(&self) -> bool {
        Broker::admin_in_progress(self)
    }

    fn begin_quit(
        &mut self,
        confirmed: Option<&[String]>,
        expires: Instant,
    ) -> Result<QuitBeginOutcome, &'static str> {
        let outcome = Broker::begin_quit(self, confirmed, expires)?;
        Ok(match outcome {
            crate::broker::QuitProgress::Ready => QuitBeginOutcome::Ready,
            crate::broker::QuitProgress::NeedsConfirmation(targets) => {
                QuitBeginOutcome::NeedsConfirmation(
                    targets
                        .into_iter()
                        .map(|target| QuitTargetView {
                            id: target.id,
                            name: target.name,
                        })
                        .collect(),
                )
            }
            crate::broker::QuitProgress::Waiting(pending) => {
                QuitBeginOutcome::Waiting(QuitHandle {
                    kind: QuitHandleKind::Broker(pending),
                })
            }
        })
    }

    fn begin_external_quit(&mut self, expires: Instant) -> Result<QuitBeginOutcome, &'static str> {
        external_quit_outcome(Broker::begin_external_quit(self, expires)?)
    }

    fn poll_quit(&mut self, pending: &QuitHandle, expires: Instant) -> Result<bool, &'static str> {
        let Some(pending) = pending.broker() else {
            return Err("backend_unavailable");
        };
        Broker::poll_quit(self, pending, expires)
    }

    fn finalize_quit(&mut self) -> Snapshot {
        Broker::finalize_quit(self)
    }

    fn operation_in_progress(&self) -> bool {
        Broker::operation_in_progress(self)
    }

    fn idle_for_update(&mut self, expires: Instant) -> bool {
        Broker::idle_for_update(self, expires)
    }

    fn begin_update(
        &mut self,
        confirmed: &[String],
        expires: Instant,
    ) -> Result<UpdateStop<QuitHandle>, &'static str> {
        Ok(match Broker::begin_update(self, confirmed, expires)? {
            UpdateStop::Changed => UpdateStop::Changed,
            UpdateStop::Broken { again } => UpdateStop::Broken { again },
            UpdateStop::Waiting { again, pending } => UpdateStop::Waiting {
                again,
                pending: pending.map(|pending| QuitHandle {
                    kind: QuitHandleKind::Broker(pending),
                }),
            },
        })
    }

    fn poll_update(
        &mut self,
        pending: Option<&QuitHandle>,
        expires: Instant,
    ) -> Result<bool, &'static str> {
        Broker::poll_update(self, pending.and_then(QuitHandle::broker), expires)
    }

    fn come_back(&mut self, ids: Vec<String>) {
        Broker::come_back(self, ids);
    }

    fn connect_returning(&mut self) {
        Broker::connect_returning(self);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn continue_arrival(&mut self) {
        Broker::continue_arrival(self);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn drop_arrival(&mut self) {
        Broker::drop_arrival(self);
    }
}

/// Test-only seam: drives the production [`Runtime::observe_request`] —
/// the pre-dispatch call the actor makes on every request — against a
/// broker, so tests exercise the real order without an `Actor`. No logic
/// of its own: the actor's call sites use the same trait method.
#[cfg(test)]
pub(crate) fn observe_request_for_test<S: SecretStore>(broker: &mut Broker<S>, request: &Request) {
    Runtime::observe_request(broker, request)
}

impl Actor {
    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn spawn<S: SecretStore + 'static>(
        init: impl FnOnce() -> (Option<App>, Option<Broker<S>>) + Send + 'static,
        reply: impl Fn(Reply) + Send + 'static,
    ) -> std::io::Result<Self> {
        Self::spawn_with(init, reply)
    }

    /// The actor of the running app. `updates` runs on the actor's
    /// thread, and never when `init` returns the demo: the demo makes no
    /// request.
    pub(crate) fn spawn_with_updates<S: SecretStore + 'static>(
        init: impl FnOnce() -> (Option<App>, Option<Broker<S>>) + Send + 'static,
        updates: impl FnOnce() -> Option<Updates> + Send + 'static,
        reply: impl Fn(Reply) + Send + 'static,
    ) -> std::io::Result<Self> {
        Self::spawn_service(init, updates, reply, list_certificates, LISTING_TIMEOUT)
    }

    #[cfg(test)]
    fn spawn_with<B: Runtime + 'static>(
        init: impl FnOnce() -> (Option<App>, Option<B>) + Send + 'static,
        reply: impl Fn(Reply) + Send + 'static,
    ) -> std::io::Result<Self> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        return Self::spawn_with_listing(init, reply, list_certificates);
    }

    #[cfg(test)]
    fn spawn_with_listing<B: Runtime + 'static>(
        init: impl FnOnce() -> (Option<App>, Option<B>) + Send + 'static,
        reply: impl Fn(Reply) + Send + 'static,
        list: impl Fn(String, String) -> Reply + Send + Sync + 'static,
    ) -> std::io::Result<Self> {
        Self::spawn_with_listing_timeout(init, reply, list, LISTING_TIMEOUT)
    }

    /// `listing_timeout` is the production [`LISTING_TIMEOUT`]; a test names a
    /// short one so the deadline is observable.
    #[cfg(test)]
    fn spawn_with_listing_timeout<B: Runtime + 'static>(
        init: impl FnOnce() -> (Option<App>, Option<B>) + Send + 'static,
        reply: impl Fn(Reply) + Send + 'static,
        list: impl Fn(String, String) -> Reply + Send + Sync + 'static,
        listing_timeout: Duration,
    ) -> std::io::Result<Self> {
        Self::spawn_service(init, || None, reply, list, listing_timeout)
    }

    fn spawn_service<B: Runtime + 'static>(
        init: impl FnOnce() -> (Option<App>, Option<B>) + Send + 'static,
        updates: impl FnOnce() -> Option<Updates> + Send + 'static,
        reply: impl Fn(Reply) + Send + 'static,
        list: impl Fn(String, String) -> Reply + Send + Sync + 'static,
        listing_timeout: Duration,
    ) -> std::io::Result<Self> {
        let (input, requests) = mpsc::sync_channel::<Work>(32);
        let intent = Arc::new(AtomicU64::new(1));
        let actor_intent = intent.clone();
        let presence = Arc::new(Presence::default());
        let actor_presence = presence.clone();
        #[cfg(test)]
        let idle_cycles = Arc::new(AtomicU64::new(0));
        #[cfg(test)]
        let actor_idle_cycles = idle_cycles.clone();
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let list = Arc::new(list);
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = list;
        std::thread::Builder::new()
            .name("vpnt-application".into())
            .spawn(move || {
                let (mut demo, mut normal) = init();
                let mut updates = if demo.is_none() { updates() } else { None };
                let publisher = updates.as_ref().map(Updates::publisher);
                // Every snapshot leaves through here, for the window and for
                // the control socket alike.
                let reply = move |mut answer: Reply| {
                    if let (Some(publisher), Some(snapshot)) = (&publisher, &mut answer.snapshot) {
                        let mut update = publisher.view();
                        if let Some(install) = &mut update.install
                            && install.phase == InstallPhase::Ready
                        {
                            install.targets = install_targets(&snapshot.vpns);
                        }
                        snapshot.update = Some(update);
                    }
                    // The app leaves with this answer.
                    if let (Some(publisher), Some(QuitResult::Exit {})) = (&publisher, &answer.quit)
                    {
                        publisher.end();
                    }
                    reply(answer);
                };
                let mut administrative = std::collections::BTreeMap::new();
                let mut quit: Option<QuitWait> = None;
                let mut proof: Option<Proof> = None;
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                let mut listing: Option<(
                    String,
                    mpsc::Receiver<Reply>,
                    Instant,
                    bool,
                )> = None;
                loop {
                    // A token module may wait on a native call: the listing
                    // runs on its own thread so this loop keeps answering.
                    #[cfg(any(target_os = "linux", target_os = "macos"))]
                    if let Some((id, receiver, expires, reported)) = &mut listing {
                        match receiver.try_recv() {
                            Ok(value) => {
                                if !*reported {
                                    reply(value);
                                }
                                listing = None;
                            }
                            Err(mpsc::TryRecvError::Disconnected) => {
                                if !*reported {
                                    reply(Reply::error(id.clone(), "token_unavailable"));
                                }
                                listing = None;
                            }
                            Err(mpsc::TryRecvError::Empty)
                                if !*reported && Instant::now() >= *expires =>
                            {
                                reply(Reply::error(id.clone(), "token_unavailable"));
                                *reported = true;
                            }
                            Err(mpsc::TryRecvError::Empty) => {}
                        }
                    }
                    if let Some(normal) = &mut normal {
                        normal.poll();
                        if let Some((token, result)) = normal.take_admin_result()
                            && let Some(id) = administrative.remove(&token)
                        {
                            reply(response(id, result));
                        }
                        if let Some((token, result)) = normal.take_component_result()
                            && let Some(id) = administrative.remove(&token)
                        {
                            reply(response(id, result));
                        }
                    }
                    // A pending quit is checked at the top of every iteration,
                    // after the broker's poll and before any request is handled:
                    // a concluded teardown finalizes and replies, a failed or
                    // expired one drops the wait and replies with the error.
                    // The proof and the finalization are one block, so a new
                    // poll() never runs between them.
                    let mut concluded: Option<QuitCheck> = None;
                    if let Some(wait) = quit.as_ref() {
                        let id = wait.id().to_owned();
                        let expires = wait.expires();
                        match wait {
                            QuitWait::Broker { pending, .. } => {
                                let normal = normal.as_mut().unwrap();
                                match normal.poll_quit(pending, expires) {
                                    Ok(true) => {
                                        let snapshot = normal.finalize_quit();
                                        concluded = Some(QuitCheck::Exit(id, Box::new(snapshot)));
                                    }
                                    Ok(false) => {}
                                    Err(code) => concluded = Some(QuitCheck::Error(id, code)),
                                }
                            }
                            QuitWait::Demo { pending, .. } => {
                                let demo = demo.as_mut().unwrap();
                                match demo.poll_quit(pending, Instant::now(), expires) {
                                    Ok(true) => {
                                        let snapshot = demo.snapshot_at(Instant::now());
                                        concluded = Some(QuitCheck::Exit(id, Box::new(snapshot)));
                                    }
                                    Ok(false) => {}
                                    Err(code) => concluded = Some(QuitCheck::Error(id, code)),
                                }
                            }
                        }
                    }
                    match concluded {
                        Some(QuitCheck::Exit(id, snapshot)) => {
                            quit = None;
                            reply(Reply::exit_quit(id, *snapshot));
                        }
                        Some(QuitCheck::Error(id, code)) => {
                            quit = None;
                            reply(Reply::error(id, code));
                        }
                        None => {}
                    }
                    // The same for an update: the proof and the start of the
                    // swap are one block.
                    if let (Some(updates), Some(normal)) = (&updates, &mut normal) {
                        if let Some(Proof { pending, expires }) = &proof {
                            let expires = updates.proof_deadline(*expires);
                            match normal.poll_update(pending.as_ref(), expires) {
                                Ok(false) => {}
                                outcome => {
                                    proof = None;
                                    updates.proved(outcome.is_ok());
                                }
                            }
                        }
                        if updates.take_opened() {
                            let snapshot = normal.finalize_quit();
                            reply(Reply::exit_quit(UPDATE_EXIT.into(), snapshot));
                        }
                        normal.come_back(updates.take_returning());
                        if quit.is_none() && !updates.is_busy() {
                            normal.connect_returning();
                        }
                    }
                    if quit.is_none()
                        && !updates.as_ref().is_some_and(Updates::is_busy)
                        && let Some(normal) = &mut normal
                    {
                        normal.continue_arrival();
                    }
                    let observed_intent = actor_intent.load(Ordering::Acquire);
                    match requests.recv_timeout(Duration::from_millis(20)) {
                        Ok(work) => {
                            // A failure since the last look: the request may be
                            // about one of these VPNs.
                            if let (Some(updates), Some(normal)) = (&updates, &mut normal) {
                                normal.come_back(updates.take_returning());
                            }
                            // The host-only external quit entry: the live
                            // selection is the confirmation, under the
                            // external deadline. It is a mutation: like any
                            // new mutable request it is refused while a quit
                            // is pending, and it never asks for confirmation.
                            // It is answered and routed here, before any
                            // bridge path reads the placeholder request.
                            if work.external_quit {
                                let id = work.request.id.clone();
                                let expires = work.expires;
                                if let Some(normal) = &mut normal {
                                    normal.drop_arrival();
                                }
                                if quit.is_some() {
                                    reply(Reply::error(id, "unavailable"));
                                    continue;
                                }
                                if Instant::now() >= expires {
                                    reply(Reply::error(id, "backend_unavailable"));
                                    continue;
                                }
                                if normal.as_ref().is_some_and(|n| n.admin_in_progress()) {
                                    reply(Reply::error(id, "admin_busy"));
                                    continue;
                                }
                                // The disconnects of an update are the ones
                                // this quit waits for. During the swap they
                                // were already proved.
                                if let Some(updates) = &updates {
                                    proof = None;
                                    if updates.give_way()
                                        && let Some(normal) = &mut normal
                                    {
                                        let snapshot = normal.finalize_quit();
                                        reply(Reply::exit_quit(id, snapshot));
                                        continue;
                                    }
                                }
                                if let Some(demo) = &mut demo {
                                    #[cfg(target_os = "macos")]
                                    let now = Instant::now();
                                    #[cfg(target_os = "linux")]
                                    let now = work.received;
                                    match demo.begin_quit(None, now, expires) {
                                        Ok(DemoQuitProgress::Ready) => {
                                            let snapshot = demo.snapshot_at(now);
                                            reply(Reply::exit_quit(id, snapshot));
                                        }
                                        Ok(DemoQuitProgress::Waiting(pending)) => {
                                            quit = Some(QuitWait::Demo {
                                                id,
                                                expires,
                                                pending,
                                            });
                                        }
                                        Ok(DemoQuitProgress::NeedsConfirmation(targets)) => {
                                            // The external entry proceeds as
                                            // if exactly confirmed: the live
                                            // selection, recomputed by the
                                            // same runtime in the same
                                            // iteration, is the confirmation.
                                            let ids: Vec<String> = targets
                                                .iter()
                                                .map(|target| target.id.clone())
                                                .collect();
                                            match demo.begin_quit(Some(&ids), now, expires) {
                                                Ok(DemoQuitProgress::Ready) => {
                                                    let snapshot = demo.snapshot_at(now);
                                                    reply(Reply::exit_quit(id, snapshot));
                                                }
                                                Ok(DemoQuitProgress::Waiting(pending)) => {
                                                    quit = Some(QuitWait::Demo {
                                                        id,
                                                        expires,
                                                        pending,
                                                    });
                                                }
                                                Ok(DemoQuitProgress::NeedsConfirmation(_)) => {
                                                    // The selection cannot
                                                    // change between the two
                                                    // calls (same clock, same
                                                    // iteration); refuse
                                                    // instead of guessing.
                                                    reply(Reply::error(id, "backend_unavailable"));
                                                }
                                                Err(code) => {
                                                    reply(Reply::error(id, code));
                                                }
                                            }
                                        }
                                        Err(code) => {
                                            reply(Reply::error(id, code));
                                        }
                                    }
                                    continue;
                                }
                                let normal = normal.as_mut().unwrap();
                                match normal.begin_external_quit(expires) {
                                    Ok(QuitBeginOutcome::Ready) => {
                                        let snapshot = normal.finalize_quit();
                                        reply(Reply::exit_quit(id, snapshot));
                                    }
                                    Ok(QuitBeginOutcome::Waiting(pending)) => {
                                        quit = Some(QuitWait::Broker {
                                            id,
                                            expires,
                                            pending,
                                        });
                                    }
                                    // The external entry proceeds as if
                                    // exactly confirmed; a confirmation here
                                    // would mean the entry regressed to the
                                    // typed path.
                                    Ok(QuitBeginOutcome::NeedsConfirmation(_)) => {
                                        reply(Reply::error(id, "backend_unavailable"));
                                    }
                                    Err(code) => {
                                        reply(Reply::error(id, code));
                                    }
                                }
                                continue;
                            }
                            // A pending quit suspends background work and
                            // refuses new mutable requests with the same
                            // unavailability code the bridge uses.
                            if quit.is_some() && is_mutable_request(&work.request.command) {
                                reply(Reply::error(work.request.id.clone(), "unavailable"));
                                continue;
                            }
                            if is_refused_by_update(&updates, &work.request.command) {
                                reply(Reply::error(work.request.id.clone(), "unavailable"));
                                continue;
                            }
                            // The closed-dialog report is answered here, before
                            // the broker: ok with the current snapshot, no
                            // broker queue entry, no snapshot change. Hosts
                            // already intercept it for their own bookkeeping
                            // (the Linux menu unmark); this arm is the shared
                            // floor both hosts' replies rest on.
                            if matches!(work.request.command, Command::QuitDialogClosed {}) {
                                let id = work.request.id.clone();
                                if let Some(demo) = &mut demo {
                                    #[cfg(target_os = "macos")]
                                    let now = Instant::now();
                                    #[cfg(target_os = "linux")]
                                    let now = work.received;
                                    reply(Reply::from_result(id, Ok(demo.snapshot_at(now))));
                                } else if let Some(normal) = &mut normal {
                                    reply(Reply::from_result(id, Ok(normal.snapshot())));
                                }
                                continue;
                            }
                            // The window reports whether a form is open.
                            // It answers like `GetSnapshot`: the flag is
                            // set, and nothing else changes — no intent,
                            // no broker queue entry, and it is accepted
                            // while a swap runs.
                            if let Command::SetDraft { open } = work.request.command {
                                let id = work.request.id.clone();
                                actor_presence.draft.store(open, Ordering::SeqCst);
                                if let Some(demo) = &mut demo {
                                    #[cfg(target_os = "macos")]
                                    let now = Instant::now();
                                    #[cfg(target_os = "linux")]
                                    let now = work.received;
                                    reply(Reply::from_result(id, Ok(demo.snapshot_at(now))));
                                } else if let Some(normal) = &mut normal {
                                    reply(Reply::from_result(id, Ok(normal.snapshot())));
                                } else {
                                    reply(Reply::error(id, "backend_unavailable"));
                                }
                                continue;
                            }
                            if let Command::RequestQuit { confirmed_ids } = &work.request.command {
                                let id = work.request.id.clone();
                                // The locale is applied like for any request,
                                // but the automatic reconnect is never
                                // interrupted by a quit query.
                                if let Some(normal) = &mut normal {
                                    normal.observe_request(&work.request);
                                }
                                let refused = if Instant::now() >= work.expires {
                                    Some("backend_unavailable")
                                } else if normal.as_ref().is_some_and(|n| n.admin_in_progress()) {
                                    Some("admin_busy")
                                } else {
                                    None
                                };
                                if let Some(code) = refused {
                                    if let Some(normal) = &mut normal {
                                        normal.drop_arrival();
                                    }
                                    reply(Reply::error(id, code));
                                    continue;
                                }
                                if let Some(demo) = &mut demo {
                                    #[cfg(target_os = "macos")]
                                    let now = Instant::now();
                                    #[cfg(target_os = "linux")]
                                    let now = work.received;
                                    match demo.begin_quit(
                                        confirmed_ids.as_deref(),
                                        now,
                                        work.expires,
                                    ) {
                                        Ok(DemoQuitProgress::Ready) => {
                                            let snapshot = demo.snapshot_at(now);
                                            reply(Reply::exit_quit(id, snapshot));
                                        }
                                        Ok(DemoQuitProgress::NeedsConfirmation(targets)) => {
                                            let snapshot = demo.snapshot_at(now);
                                            reply(Reply::confirm_quit(id, snapshot, targets));
                                        }
                                        Ok(DemoQuitProgress::Waiting(pending)) => {
                                            quit = Some(QuitWait::Demo {
                                                id,
                                                expires: work.expires,
                                                pending,
                                            });
                                        }
                                        Err(code) => {
                                            reply(Reply::error(id, code));
                                        }
                                    }
                                    continue;
                                }
                                let normal = normal.as_mut().unwrap();
                                match normal.begin_quit(confirmed_ids.as_deref(), work.expires) {
                                    Ok(QuitBeginOutcome::Ready) => {
                                        let snapshot = normal.finalize_quit();
                                        reply(Reply::exit_quit(id, snapshot));
                                    }
                                    Ok(QuitBeginOutcome::NeedsConfirmation(targets)) => {
                                        let snapshot = normal.snapshot();
                                        reply(Reply::confirm_quit(id, snapshot, targets));
                                    }
                                    Ok(QuitBeginOutcome::Waiting(pending)) => {
                                        quit = Some(QuitWait::Broker {
                                            id,
                                            expires: work.expires,
                                            pending,
                                        });
                                    }
                                    Err(code) => {
                                        normal.drop_arrival();
                                        reply(Reply::error(id, code));
                                    }
                                }
                                continue;
                            }
                            #[cfg(any(target_os = "linux", target_os = "macos"))]
                            if let Command::ListCertificates { module } = &work.request.command {
                                let id = work.request.id.clone();
                                // Validation comes first, as the synchronous path
                                // does: a bad module is refused even while
                                // another listing holds the slot.
                                if let Some(refusal) = listing_refusal(&id, module) {
                                    reply(refusal);
                                    continue;
                                }
                                if listing.is_some() {
                                    reply(Reply::error(id, "token_unavailable"));
                                    continue;
                                }
                                let module = module.clone();
                                let list = list.clone();
                                let (send, recv) = mpsc::channel();
                                let worker_id = id.clone();
                                if std::thread::Builder::new()
                                    .name("vpnt-certificate-reply".into())
                                    .spawn(move || {
                                        let _ = send.send(list(worker_id, module));
                                    })
                                    .is_err()
                                {
                                    reply(Reply::error(id, "token_unavailable"));
                                } else {
                                    listing =
                                        Some((id, recv, Instant::now() + listing_timeout, false));
                                }
                                continue;
                            }
                            #[cfg(target_os = "linux")]
                            if let Some(metadata) =
                                crate::bridge::ovpn::reply(&work.request.id, &work.request.command)
                            {
                                reply(metadata);
                                continue;
                            }
                            if let Some(normal) = &mut normal {
                                normal.observe_request(&work.request);
                            }
                            if matches!(
                                work.request.command,
                                crate::bridge::Command::GetSnapshot {}
                            ) && let Some(normal) = &mut normal
                            {
                                while normal.starting() && Instant::now() < work.expires {
                                    normal.poll();
                                    std::thread::sleep(Duration::from_millis(5));
                                }
                            }
                            let result = if Instant::now() >= work.expires {
                                Err("backend_unavailable")
                            } else if let (
                                Command::ConfirmUpdate {
                                    version,
                                    confirmed_ids,
                                },
                                Some(updates),
                                Some(normal),
                            ) = (&work.request.command, &updates, &mut normal)
                            {
                                confirm_update(
                                    updates,
                                    normal,
                                    version,
                                    confirmed_ids,
                                    Confirmer::Person,
                                )
                                .map(|started| {
                                    proof = started;
                                    normal.snapshot()
                                })
                            } else if let Some(demo) = &mut demo {
                                #[cfg(target_os = "macos")]
                                let result = demo.dispatch(work.request.command);
                                #[cfg(target_os = "linux")]
                                let result = demo.dispatch_at(work.request.command, work.received);
                                result
                            } else if let Some(outcome) =
                                dispatch_update(&mut updates, &work.request.command)
                            {
                                outcome.map(|()| normal.as_mut().unwrap().snapshot())
                            } else {
                                if matches!(
                                    work.request.command,
                                    crate::bridge::Command::SaveProfile { .. }
                                        | crate::bridge::Command::RemoveProfile { .. }
                                        | crate::bridge::Command::InstallHelper {}
                                        | crate::bridge::Command::EnrollHelper {}
                                        | crate::bridge::Command::RemoveHelper {}
                                ) {
                                    let normal = normal.as_mut().unwrap();
                                    let locale = work.request.locale.unwrap_or_default();
                                    let started = normal.begin_change(
                                        work.request.command,
                                        locale,
                                        work.expires,
                                    );
                                    match started {
                                        Ok(token) => {
                                            administrative.insert(token, work.request.id);
                                        }
                                        Err(error) => reply(response(work.request.id, Err(error))),
                                    }
                                    continue;
                                }
                                normal
                                    .as_mut()
                                    .unwrap()
                                    .dispatch(work.request.command, work.expires)
                            };
                            reply(response(work.request.id, result));
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            if quit.is_none()
                                && !updates.as_ref().is_some_and(Updates::is_busy)
                                && let Some(normal) = &mut normal
                            {
                                normal.perform_automatic(|| {
                                    actor_intent.load(Ordering::Acquire) == observed_intent
                                });
                            }
                            // The automatic trigger: on an idle turn, with
                            // the person away, `automatic` decides and a
                            // version it returns is confirmed at once, by
                            // the app, with no VPN needed. Everything
                            // between the return and the start of the
                            // disconnects happens in this same turn; the
                            // broker is not polled beyond what
                            // `quit_gate` already does.
                            let listing_busy = {
                                #[cfg(any(target_os = "linux", target_os = "macos"))]
                                {
                                    listing.is_some()
                                }
                                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                                {
                                    false
                                }
                            };
                            if quit.is_none()
                                && proof.is_none()
                                && !listing_busy
                                && let (Some(updates), Some(normal)) = (&mut updates, &mut normal)
                                && !updates.is_busy()
                                && actor_intent.load(Ordering::Acquire) == observed_intent
                                && actor_presence.active.load(Ordering::SeqCst)
                                && !actor_presence.window.load(Ordering::SeqCst)
                                && !actor_presence.draft.load(Ordering::SeqCst)
                                && updates.has_something_to_decide()
                            {
                                let idle =
                                    normal.idle_for_update(Instant::now() + UPDATE_PROOF_TIMEOUT);
                                if let Some(version) = updates.automatic(idle)
                                    && let Ok(started) = confirm_update(
                                        updates,
                                        normal,
                                        &version,
                                        &[],
                                        Confirmer::App,
                                    )
                                {
                                    proof = started;
                                }
                            }
                            #[cfg(test)]
                            actor_idle_cycles.fetch_add(1, Ordering::Release);
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => return,
                    }
                }
            })?;
        Ok(Self {
            input,
            intent,
            #[cfg(any(target_os = "macos", test))]
            presence,
            #[cfg(test)]
            idle_cycles,
        })
    }
    /// The external quit entry the macOS host calls from its
    /// `applicationShouldTerminate:` hook: the actor proceeds as if the
    /// live selection were exactly confirmed, under
    /// `EXTERNAL_QUIT_TIMEOUT` from receipt. The exit or error reply
    /// carries `request_id` back through the host's reply handler; on
    /// error or expiry the app stays open.
    #[allow(dead_code)] // The macOS host wires the hook in the next slice.
    pub(crate) fn send_external_quit(
        &self,
        request_id: String,
        received: Instant,
    ) -> Result<(), ()> {
        // The external quit is a mutation: like every queued manual
        // action it interrupts background reconnect before it can
        // submit credentials.
        self.intent.fetch_add(1, Ordering::AcqRel);
        self.input
            .try_send(Work {
                request: Request {
                    id: request_id,
                    // Placeholder: the external arm answers the entry and
                    // routes it before any bridge path reads it. The typed
                    // quit query is the closest honest shape: a quit that
                    // confirms nothing.
                    command: Command::RequestQuit {
                        confirmed_ids: None,
                    },
                    locale: None,
                },
                expires: received + EXTERNAL_QUIT_TIMEOUT,
                #[cfg(target_os = "linux")]
                received,
                external_quit: true,
            })
            .map_err(|_| ())
    }
    pub(crate) fn send(&self, request: Request, received: Instant) -> Result<(), ()> {
        // A queued manual action interrupts background reconnect before it can
        // submit credentials after a blocking keychain read. The actor processes
        // that action before retrying any still-current background work.
        if matches!(
            &request.command,
            crate::bridge::Command::Connect { .. }
                | crate::bridge::Command::Disconnect { .. }
                | crate::bridge::Command::Toggle { .. }
                | crate::bridge::Command::Reconnect { .. }
                | crate::bridge::Command::DisconnectAll {}
                | crate::bridge::Command::SaveProfile { .. }
                | crate::bridge::Command::RemoveProfile { .. }
                | crate::bridge::Command::SaveSecrets { .. }
                | crate::bridge::Command::InstallHelper {}
                | crate::bridge::Command::EnrollHelper {}
                | crate::bridge::Command::RemoveHelper {}
                | crate::bridge::Command::Quit {}
                | crate::bridge::Command::ConfirmUpdate { .. }
        ) || matches!(&request.command, crate::bridge::Command::SetPreferences { preferences } if !preferences.reconnect)
        {
            self.intent.fetch_add(1, Ordering::AcqRel);
        }
        // RequestQuit joins the interactive category: it awaits the actor's
        // own reply for up to 119 seconds. The WebView gives the actor one
        // second to deliver its reply before the 120-second client timeout.
        let seconds = if matches!(
            request.command,
            crate::bridge::Command::InstallHelper {}
                | crate::bridge::Command::EnrollHelper {}
                | crate::bridge::Command::RemoveHelper {}
        ) {
            599
        } else if matches!(
            request.command,
            crate::bridge::Command::Connect { .. }
                | crate::bridge::Command::Disconnect { .. }
                | crate::bridge::Command::Toggle { .. }
                | crate::bridge::Command::Reconnect { .. }
                | crate::bridge::Command::SaveSecrets { .. }
                | crate::bridge::Command::SaveProfile { .. }
                | crate::bridge::Command::RemoveProfile { .. }
                | crate::bridge::Command::RequestQuit { .. }
        ) {
            119
        } else {
            9
        };
        self.input
            .try_send(Work {
                request,
                expires: received + Duration::from_secs(seconds),
                #[cfg(target_os = "linux")]
                received,
                external_quit: false,
            })
            .map_err(|_| ())
    }
}
fn response(id: String, result: Result<crate::model::Snapshot, &'static str>) -> Reply {
    Reply::from_result(id, result)
}

#[cfg(test)]
#[path = "desktop_actor_tests.rs"]
mod tests;
