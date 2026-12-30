use crate::{
    bridge::{Command, QuitTargetView},
    model::{LogEntry, Profile, Snapshot, TunnelTest, VpnKind, VpnView},
    secrets::Credentials,
    session::{Completion, ConnectionState, Session},
    update::{
        self, InstallFailure, InstallPhase, InstallTarget, InstallView, Record, State, UpdateView,
        Version,
    },
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct Connection {
    profile: Profile,
    session: Session,
    has_password: bool,
    has_psk: bool,
    log: Vec<LogEntry>,
    /// The demo's "Test now" result, shown for 10 seconds from `test_since`.
    /// Only a probe on a Connected demo VPN sets it, and it passes at once.
    test: Option<TunnelTest>,
    test_since: Option<Instant>,
}

struct Scheduled {
    id: String,
    generation: u64,
    at: Instant,
    completion: Completion,
}

/// The opaque pending quit the actor carries while the demo teardown runs:
/// the simulated disconnects it is waiting for, with the generation each was
/// expected to reach.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DemoPendingQuit {
    stops: Vec<(String, u64)>,
}

/// The progress of a demo quit attempt, mirroring the broker's contract over
/// the simulation state only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DemoQuitProgress {
    /// No active session or pending teardown: the consumer may finalize.
    Ready,
    /// The current selection must be confirmed before any change is requested.
    NeedsConfirmation(Vec<QuitTargetView>),
    /// Disconnects were sent (or teardown is already in progress); poll it.
    Waiting(DemoPendingQuit),
}

/// Normal operation has no sample profiles. Timed fixtures require explicit demo mode.
pub struct App {
    demo: bool,
    preferences: crate::preferences::Preferences,
    connections: Vec<Connection>,
    scheduled: Vec<Scheduled>,
    /// The demo's own update state. It has no service, so no request is made.
    update: Option<DemoUpdate>,
    /// The wall clock the quit deadlines are measured against. Production is
    /// `Instant::now`; the demo model tests (`app_model_tests.rs`) point it at
    /// a controlled clock so they can pass `expires` without real time. Only
    /// the three deadline checks read it — the demo schedule itself runs on
    /// the `now` each call is given.
    deadline_clock: fn() -> Instant,
}

impl Default for App {
    fn default() -> Self {
        Self {
            demo: false,
            preferences: crate::preferences::Preferences::default(),
            connections: Vec::new(),
            scheduled: Vec::new(),
            update: None,
            deadline_clock: Instant::now,
        }
    }
}

/// The invented package: 15 MB that arrive in three seconds.
const PACKAGE_BYTES: u64 = 15_000_000;
const DOWNLOAD: Duration = Duration::from_secs(3);
const CHECK: Duration = Duration::from_secs(1);
/// Longer than the simulated stop of a VPN.
const DISCONNECT: Duration = Duration::from_secs(1);
const REPLACE: Duration = Duration::from_millis(1500);

struct DemoInstall {
    version: Version,
    phase: InstallPhase,
    /// When `phase` began.
    since: Instant,
    reason: Option<InstallFailure>,
    /// The VPNs it turned off that come back by themselves.
    returning: Vec<String>,
}

/// The demo's updates: the real rules about what to announce, and an
/// installation that only the clock moves.
struct DemoUpdate {
    /// The version the demo says it is; a finished installation raises it.
    version: Version,
    label: &'static str,
    state: State,
    install: Option<DemoInstall>,
    /// The package that was already checked, so it does not arrive twice.
    package: Option<Version>,
}

impl DemoUpdate {
    /// An app that just learned it is up to date.
    fn new(version: Version, label: &'static str, mode: update::Mode, now: Instant) -> Self {
        let record = Record {
            mode,
            snoozed: None,
        };
        let mut state = State::new(version, record, now);
        state.finish(now, update::unix_seconds(), Ok(version));
        Self {
            version,
            label,
            state,
            install: None,
            package: None,
        }
    }

    fn enter(&mut self, phase: InstallPhase, at: Instant) {
        if let Some(install) = &mut self.install {
            install.phase = phase;
            install.since = at;
        }
    }

    fn view(&self, targets: Vec<InstallTarget>, now: Instant) -> UpdateView {
        let install = self.install.as_ref().map(|install| InstallView {
            version: install.version.to_string(),
            phase: install.phase,
            received: if install.phase == InstallPhase::Downloading {
                let elapsed = now.saturating_duration_since(install.since);
                PACKAGE_BYTES * elapsed.min(DOWNLOAD).as_millis() as u64
                    / DOWNLOAD.as_millis() as u64
            } else {
                PACKAGE_BYTES
            },
            size: PACKAGE_BYTES,
            component: false,
            password: false,
            targets: if install.phase == InstallPhase::Ready {
                targets
            } else {
                Vec::new()
            },
            reason: install.reason,
        });
        UpdateView {
            installable: true,
            install,
            ..self.state.view()
        }
    }
}

impl App {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn demo() -> Self {
        let mut app = Self {
            demo: true,
            update: Some(DemoUpdate::new(
                Version::current(),
                env!("CARGO_PKG_VERSION"),
                update::Mode::Notify,
                Instant::now(),
            )),
            ..Self::default()
        };
        for (id, name, kind) in [
            ("cluster", "Cluster", VpnKind::Ipsec),
            ("office", "Escritório", VpnKind::Ssl),
        ] {
            app.connections.push(Connection {
                profile: Profile {
                    ovpn: None,
                    dns_domains: Vec::new(),
                    id: id.into(),
                    name: name.into(),
                    kind,
                    gateway: "vpn.example.com".into(),
                    username: "user.name".into(),
                    networks: if kind == VpnKind::Ipsec {
                        vec!["10.20.0.0/24".into()]
                    } else {
                        vec![]
                    },
                    port: 443,
                    certificate: String::new(),
                    probe_host: "10.20.0.15".into(),
                    probe_port: 8443,
                    probe_method: "ping_tcp".into(),
                },
                session: Session::default(),
                has_password: true,
                has_psk: kind == VpnKind::Ipsec,
                log: vec![],
                test: None,
                test_since: None,
            });
        }
        app
    }

    pub fn snapshot(&mut self) -> Snapshot {
        self.snapshot_at(Instant::now())
    }

    pub fn snapshot_at(&mut self, now: Instant) -> Snapshot {
        self.tick(now);
        Snapshot {
            version: self
                .update
                .as_ref()
                .map_or(env!("CARGO_PKG_VERSION"), |update| update.label),
            component_version: crate::identifiers::COMPONENT_VERSION,
            demo: self.demo,
            helper: if self.demo { "installed" } else { "missing" },
            component_operation: None,
            enrollment: None,
            preferences: self.preferences,
            vpns: self
                .connections
                .iter()
                .map(|connection| VpnView {
                    cleaning: false,
                    cleanup_verifying: false,
                    profile: connection.profile.clone(),
                    attempt: connection.session.generation(),
                    state: connection.session.state(),
                    // The demo schedule simulates states; it carries no helper note.
                    failure: None,
                    notice_dismissed: false,
                    retry_at: None,
                    test: connection.test.filter(|_| {
                        connection.session.state() == ConnectionState::Connected
                            && connection
                                .test_since
                                .is_some_and(|since| now < since + Duration::from_secs(10))
                    }),
                    has_password: connection.has_password,
                    has_psk: connection.has_psk,
                    log: connection.log.clone(),
                })
                .collect(),
            ovpn_route_diagnostics_available: None,
            ovpn_route_diagnostic: None,
            update: self
                .update
                .as_ref()
                .map(|update| update.view(self.install_targets(), now)),
        }
    }

    pub fn dispatch(&mut self, command: Command) -> Result<Snapshot, &'static str> {
        self.dispatch_at(command, Instant::now())
    }

    pub fn dispatch_at(
        &mut self,
        command: Command,
        now: Instant,
    ) -> Result<Snapshot, &'static str> {
        self.tick(now);
        if matches!(
            command,
            Command::GetSnapshot {}
                | Command::Resize { .. }
                | Command::Dismiss { .. }
                | Command::Hide {}
                | Command::OpenProject {}
                | Command::Quit {}
                | Command::QuitDialogClosed {}
                | Command::SetDraft { .. }
        ) {
            return Ok(self.snapshot_at(now));
        }
        if let Command::SaveProfile {
            profile,
            ovpn_config,
        } = &command
        {
            if profile.kind != VpnKind::Ovpn && ovpn_config.is_some() {
                return Err("invalid_profile");
            }
            if profile.kind == VpnKind::Ovpn {
                if let Some(content) = ovpn_config {
                    crate::bridge::ovpn::validate_config(content)?;
                } else if !self.connections.iter().any(|connection| {
                    connection.profile.id == profile.id && connection.profile.kind == VpnKind::Ovpn
                }) {
                    return Err("invalid_profile");
                }
            }
        }
        if !self.demo {
            return Err("not_implemented");
        }
        match command {
            // The actor answers `SetDraft` before the demo sees it.
            Command::SetDraft { .. } => return Ok(self.snapshot_at(now)),
            Command::Connect { id } => {
                let state = self.connection(&id)?.session.state();
                if matches!(
                    state,
                    ConnectionState::Disconnecting
                        | ConnectionState::Offline
                        | ConnectionState::HelperMissing
                        | ConnectionState::MissingProgram
                ) {
                    return Err("unavailable");
                }
                if !state.active() {
                    self.start(&id, false, now)?;
                }
            }
            Command::Disconnect { id } => {
                self.stop(&id, now)?;
            }
            Command::Toggle { id } => {
                let connection = self.connection(&id)?;
                if matches!(
                    connection.session.state(),
                    ConnectionState::Offline
                        | ConnectionState::HelperMissing
                        | ConnectionState::MissingProgram
                ) {
                    return Err("unavailable");
                }
                if connection.session.state().active() {
                    self.stop(&id, now)?;
                } else {
                    self.start(&id, false, now)?;
                }
            }
            Command::Reconnect { id } => self.start(&id, true, now)?,
            Command::DisconnectAll {} => {
                let ids: Vec<_> = self
                    .connections
                    .iter()
                    .filter(|connection| connection.session.state().active())
                    .map(|connection| connection.profile.id.clone())
                    .collect();
                for id in ids {
                    self.stop(&id, now)?;
                }
            }
            Command::Probe { id } => {
                let connection = self.connection(&id)?;
                let before = connection.session.state();
                if connection
                    .session
                    .complete(connection.session.generation(), Completion::ProbePassed)
                    && connection.session.state() != before
                {
                    Self::log(connection);
                }
                if connection.session.state() == ConnectionState::Connected {
                    // "Test now" passes at once in the demo, with no Running:
                    // the result shows for 10 seconds and the Log gains one
                    // test line, as the real card does.
                    connection.test = Some(TunnelTest::Passed);
                    connection.test_since = Some(now);
                    connection.log.push(LogEntry {
                        timestamp: SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs(),
                        state: ConnectionState::Connected,
                        failure: None,
                        restored: false,
                        test: Some(TunnelTest::Passed),
                    });
                    if connection.log.len() > 60 {
                        connection.log.remove(0);
                    }
                }
            }
            Command::SaveProfile { profile, .. } => {
                profile.validate()?;
                if let Some(connection) = self
                    .connections
                    .iter_mut()
                    .find(|connection| connection.profile.id == profile.id)
                {
                    // Mirrors the broker's admin guard: an active or
                    // Disconnecting profile refuses the change with
                    // "profile_busy", which the UI maps to its own message.
                    let state = connection.session.state();
                    if state.active() || state == ConnectionState::Disconnecting {
                        return Err("profile_busy");
                    }
                    if profile.kind == VpnKind::Ovpn {
                        connection.has_password = false;
                        connection.has_psk = false;
                        if connection.session.state() == ConnectionState::MissingSecret {
                            connection.session = Session::default();
                        }
                    }
                    connection.profile = profile;
                } else {
                    if self.connections.len() >= 64 {
                        return Err("profile_limit");
                    }
                    let state = if profile.kind == VpnKind::Ovpn {
                        ConnectionState::Off
                    } else {
                        ConnectionState::MissingSecret
                    };
                    self.connections.push(Connection {
                        profile,
                        session: Session::with_state(state),
                        has_password: false,
                        has_psk: false,
                        log: vec![],
                        test: None,
                        test_since: None,
                    });
                }
            }
            Command::RemoveProfile { id } => {
                // The broker's admin path refuses removal of an active or
                // Disconnecting profile with "profile_busy" too (the guard in
                // begin_admin covers Save and Remove alike), so the demo
                // refuses it under the same condition.
                let state = self.connection(&id)?.session.state();
                if state.active() || state == ConnectionState::Disconnecting {
                    return Err("profile_busy");
                }
                self.connections
                    .retain(|connection| connection.profile.id != id);
                self.scheduled.retain(|scheduled| scheduled.id != id);
            }
            Command::SaveSecrets { id, password, psk } => {
                let connection = self.connection(&id)?;
                Credentials { password, psk }
                    .validate(connection.profile.kind)
                    .map_err(|_| "invalid_secret")?;
                connection.has_password = true;
                connection.has_psk = connection.profile.kind == VpnKind::Ipsec;
                if connection.session.state() == ConnectionState::MissingSecret {
                    connection.session = Session::default();
                }
            }
            Command::SetDemoState { id, state } => {
                let connection = self.connection(&id)?;
                connection.session = Session::with_state(state);
                connection.test = None;
                connection.test_since = None;
                self.scheduled.retain(|scheduled| scheduled.id != id);
            }
            Command::SetPreferences { preferences } => self.preferences = preferences,
            Command::CheckUpdate {} => {
                let update = self.update()?;
                let next = update.version.next_patch();
                update.state.finish(now, update::unix_seconds(), Ok(next));
            }
            Command::SnoozeUpdate { version } => self
                .update()?
                .state
                .snooze(&version)
                .map_err(|update::Failed| "unavailable")?,
            Command::SetUpdateMode { mode } => self.update()?.state.set_mode(mode, now),
            // Refused like in the app, but the demo opens nothing.
            Command::OpenRelease {} => {
                self.update()?.state.page().ok_or("unavailable")?;
            }
            Command::InstallUpdate { version } => self.install_update(&version, now)?,
            Command::ConfirmUpdate {
                version,
                confirmed_ids,
            } => self.confirm_update(&version, &confirmed_ids, now)?,
            Command::CancelUpdate {} => {
                let update = self.update()?;
                if update.install.as_ref().is_some_and(|install| {
                    matches!(
                        install.phase,
                        InstallPhase::Disconnecting | InstallPhase::Installing
                    )
                }) {
                    return Err("unavailable");
                }
                update.install = None;
            }
            Command::InstallHelper {} | Command::RemoveHelper {} | Command::EnrollHelper {} => {
                return Err("not_implemented");
            }
            Command::InspectOvpn { .. } | Command::ListCertificates { .. } => {
                return Err("unsupported");
            }
            // The route check reads a live Linux helper attempt; the demo has
            // no such observation, so it refuses the command without effects.
            #[cfg(target_os = "linux")]
            Command::InspectOvpnRoute { .. } => return Err("unsupported"),
            // The Linux host answers the internal show-panel request before
            // the actor; the demo never sees it.
            #[cfg(target_os = "linux")]
            Command::ShowPanel {} => return Err("unsupported"),
            // The actor intercepts the typed contract before dispatch; the
            // bridge must never route it here. The arm keeps the enum's
            // exhaustiveness honest.
            Command::RequestQuit { .. } => return Err("unsupported"),
            Command::GetSnapshot {}
            | Command::Quit {}
            | Command::QuitDialogClosed {}
            | Command::Hide {}
            | Command::OpenProject {}
            | Command::Resize { .. }
            | Command::Dismiss { .. } => {}
        }
        Ok(self.snapshot_at(now))
    }

    fn update(&mut self) -> Result<&mut DemoUpdate, &'static str> {
        self.update.as_mut().ok_or("unsupported")
    }

    /// The VPNs an installation would turn off now. Like in the app, OpenVPN
    /// asks for an approval on the phone and does not come back by itself.
    fn install_targets(&self) -> Vec<InstallTarget> {
        self.connections
            .iter()
            .filter(|connection| connection.session.state().active())
            .map(|connection| InstallTarget {
                id: connection.profile.id.clone(),
                name: connection.profile.name.clone(),
                returns: connection.profile.kind != VpnKind::Ovpn,
            })
            .collect()
    }

    fn install_update(&mut self, version: &str, now: Instant) -> Result<(), &'static str> {
        let update = self.update()?;
        let version = Version::parse(version)
            .filter(|version| update.state.view().latest == Some(version.to_string()))
            .ok_or("unavailable")?;
        if update.install.as_ref().is_some_and(|install| {
            install.version == version && install.phase != InstallPhase::Failed
        }) {
            return Ok(());
        }
        update.install = Some(DemoInstall {
            version,
            phase: if update.package == Some(version) {
                InstallPhase::Checking
            } else {
                InstallPhase::Downloading
            },
            since: now,
            reason: None,
            returning: Vec::new(),
        });
        Ok(())
    }

    fn confirm_update(
        &mut self,
        version: &str,
        confirmed: &[String],
        now: Instant,
    ) -> Result<(), &'static str> {
        let targets = self.install_targets();
        let ready = self.update()?.install.as_ref().is_some_and(|install| {
            install.phase == InstallPhase::Ready && install.version.to_string() == version
        });
        if !ready {
            return Err("unavailable");
        }
        if confirmed.len() != targets.len()
            || !targets.iter().all(|target| confirmed.contains(&target.id))
        {
            return Err("update_changed");
        }
        for target in &targets {
            self.stop(&target.id, now)?;
        }
        let update = self.update()?;
        update.enter(InstallPhase::Disconnecting, now);
        if let Some(install) = &mut update.install {
            install.returning = targets
                .into_iter()
                .filter(|target| target.returns)
                .map(|target| target.id)
                .collect();
        }
        Ok(())
    }

    /// Moves the installation to where the clock says it is.
    fn advance_install(&mut self, now: Instant) {
        // The same proof as the app: a VPN that is not off stops everything.
        // `set_demo_state` with `cleanup_unconfirmed` is the way to see it.
        let vpns_off = self.install_targets().is_empty() && self.quit_teardowns().is_empty();
        let Some(update) = &mut self.update else {
            return;
        };
        while let Some(install) = &update.install {
            let (version, since) = (install.version, install.since);
            let (pause, next) = match install.phase {
                InstallPhase::Downloading => (DOWNLOAD, InstallPhase::Checking),
                InstallPhase::Checking => (CHECK, InstallPhase::Ready),
                InstallPhase::Disconnecting if vpns_off => (DISCONNECT, InstallPhase::Installing),
                InstallPhase::Disconnecting => (DISCONNECT, InstallPhase::Failed),
                InstallPhase::Installing => (REPLACE, InstallPhase::Installing),
                InstallPhase::Ready | InstallPhase::Failed => return,
            };
            let at = since + pause;
            if now < at {
                return;
            }
            if install.phase == InstallPhase::Installing {
                // `Snapshot::version` is static: a few bytes for each
                // installation somebody confirms in the demo.
                let label = String::leak(version.to_string());
                let mode = update.state.record().mode;
                let returning = install.returning.clone();
                *update = DemoUpdate::new(version, label, mode, at);
                self.turn_on_again(&returning, at);
                return;
            }
            if next == InstallPhase::Ready {
                update.package = Some(version);
            }
            update.enter(next, at);
            if next == InstallPhase::Failed
                && let Some(install) = &mut update.install
            {
                install.reason = Some(InstallFailure::Vpn);
                let returning = std::mem::take(&mut install.returning);
                self.turn_on_again(&returning, at);
                return;
            }
        }
    }

    /// Only the ones still off: one that is not proved off stays as it is.
    fn turn_on_again(&mut self, ids: &[String], at: Instant) {
        for id in ids {
            if self
                .connection(id)
                .is_ok_and(|connection| connection.session.state() == ConnectionState::Off)
            {
                // `start` refuses only an unknown profile, checked above.
                let _ = self.start(id, false, at);
            }
        }
    }

    fn quit_selection(&self) -> Vec<QuitTargetView> {
        self.connections
            .iter()
            .filter(|connection| connection.session.state().active())
            .map(|connection| QuitTargetView {
                id: connection.profile.id.clone(),
                name: connection.profile.name.clone(),
            })
            .collect()
    }

    /// In-progress teardowns, without the active selection: these generations
    /// are awaited, never re-sent.
    fn quit_teardowns(&self) -> Vec<(String, u64)> {
        self.connections
            .iter()
            .filter(|connection| {
                matches!(
                    connection.session.state(),
                    ConnectionState::Disconnecting | ConnectionState::CleanupUnconfirmed
                )
            })
            .map(|connection| {
                (
                    connection.profile.id.clone(),
                    connection.session.generation(),
                )
            })
            .collect()
    }

    /// Begins a demo quit. The demo only uses the simulation state: the
    /// selection is recomputed from the same sessions the snapshot shows, and
    /// only an exact confirmation requests the simulated disconnects.
    pub fn begin_quit(
        &mut self,
        confirmed: Option<&[String]>,
        now: Instant,
        expires: Instant,
    ) -> Result<DemoQuitProgress, &'static str> {
        self.tick(now);
        if (self.deadline_clock)() >= expires {
            return Err("backend_unavailable");
        }
        let targets = self.quit_selection();
        let teardowns = self.quit_teardowns();
        if targets.is_empty() && teardowns.is_empty() {
            // The direct no-VPN path: valid deadline, no helper required.
            return Ok(DemoQuitProgress::Ready);
        }
        if targets.is_empty() {
            // A pending teardown is awaited without confirmation: an empty
            // selection with a teardown in flight never returns an empty
            // confirmation list.
            return Ok(DemoQuitProgress::Waiting(DemoPendingQuit {
                stops: teardowns,
            }));
        }
        let Some(ids) = confirmed else {
            return Ok(DemoQuitProgress::NeedsConfirmation(targets));
        };
        let exact = ids.len() == targets.len()
            && targets
                .iter()
                .all(|target| ids.iter().any(|id| id == &target.id));
        if !exact {
            return Ok(DemoQuitProgress::NeedsConfirmation(targets));
        }
        let mut stops: Vec<(String, u64)> = Vec::with_capacity(targets.len() + teardowns.len());
        for target in &targets {
            if (self.deadline_clock)() >= expires {
                return Err("backend_unavailable");
            }
            let generation = self.stop(&target.id, now)?;
            stops.push((target.id.clone(), generation));
        }
        for (id, generation) in teardowns {
            stops.push((id, generation));
        }
        Ok(DemoQuitProgress::Waiting(DemoPendingQuit { stops }))
    }

    /// Reports whether the demo's pending quit has concluded: every stop
    /// reaches Off at its recorded generation, nothing is active, and no
    /// teardown is pending.
    pub fn poll_quit(
        &mut self,
        pending: &DemoPendingQuit,
        now: Instant,
        expires: Instant,
    ) -> Result<bool, &'static str> {
        if (self.deadline_clock)() >= expires {
            return Err("backend_unavailable");
        }
        self.tick(now);
        for (id, generation) in &pending.stops {
            let Some(connection) = self.connections.iter().find(|c| c.profile.id == *id) else {
                return Ok(false);
            };
            if connection.session.generation() != *generation {
                return Ok(false);
            }
            if connection.session.state() != ConnectionState::Off {
                return Ok(false);
            }
        }
        if self.connections.iter().any(|c| c.session.state().active()) {
            return Ok(false);
        }
        if !self.quit_teardowns().is_empty() {
            return Ok(false);
        }
        Ok(true)
    }

    /// Preview-only advance of a pending demo quit: moves the simulation
    /// clock to the last pertinent simulated stop, then re-checks the quit
    /// proof with the same contract as the live path. The advance is
    /// synchronous and never waits or sleeps — the scheduled time and the
    /// generation of each pertinent stop are the only clock. `now` anchors
    /// the demo clock for the (never-expected) empty pending; `expires` is
    /// the same deadline the caller passed to `begin_quit` — neither is
    /// invented here.
    ///
    /// Returns `Ok(false)` when the simulation has advanced past every
    /// pertinent stop but the proof no longer concludes (a stop lost its
    /// generation, an unrelated session is active, a teardown remains).
    /// Returns `Err("backend_unavailable")` when a pending stop has no
    /// scheduled `Completion::Stopped` event — the simulation has no
    /// calendar capable of completing it, so the caller must keep the
    /// session and refuse exit.
    pub fn advance_preview_quit(
        &mut self,
        pending: &DemoPendingQuit,
        now: Instant,
        expires: Instant,
    ) -> Result<bool, &'static str> {
        if pending.stops.is_empty() {
            // Nothing awaited: the proof needs no calendar.
            return self.poll_quit(pending, now, expires);
        }
        let mut last_at: Option<Instant> = None;
        for (id, generation) in &pending.stops {
            let mut matched = false;
            for scheduled in &self.scheduled {
                if scheduled.id == *id
                    && scheduled.generation == *generation
                    && matches!(scheduled.completion, Completion::Stopped)
                {
                    matched = true;
                    last_at = Some(match last_at {
                        Some(at) => at.max(scheduled.at),
                        None => scheduled.at,
                    });
                }
            }
            if !matched {
                // No scheduled stop to advance to: the calendar cannot
                // complete the pending stops without inventing a wait.
                return Err("backend_unavailable");
            }
        }
        // A non-empty pending quit always advances to some scheduled stop.
        let at = last_at.expect("a non-empty pending quit always matches a scheduled stop");
        self.tick(at);
        self.poll_quit(pending, at, expires)
    }

    fn connection(&mut self, id: &str) -> Result<&mut Connection, &'static str> {
        self.connections
            .iter_mut()
            .find(|connection| connection.profile.id == id)
            .ok_or("not_found")
    }

    fn start(&mut self, id: &str, reconnect: bool, now: Instant) -> Result<(), &'static str> {
        let connection = self.connection(id)?;
        if !connection.has_password
            || (connection.profile.kind == VpnKind::Ipsec && !connection.has_psk)
        {
            connection.session = Session::with_state(ConnectionState::MissingSecret);
            return Ok(());
        }
        let generation = if reconnect {
            connection.session.reconnect()
        } else {
            connection.session.connect()
        };
        connection.test = None;
        connection.test_since = None;
        Self::log(connection);
        self.scheduled.push(Scheduled {
            id: id.into(),
            generation,
            at: now + Duration::from_millis(700),
            completion: Completion::TunnelReady,
        });
        self.scheduled.push(Scheduled {
            id: id.into(),
            generation,
            at: now + Duration::from_millis(1100),
            completion: Completion::ProbePassed,
        });
        Ok(())
    }

    fn stop(&mut self, id: &str, now: Instant) -> Result<u64, &'static str> {
        let connection = self.connection(id)?;
        let generation = connection.session.disconnect();
        connection.test = None;
        connection.test_since = None;
        Self::log(connection);
        self.scheduled.push(Scheduled {
            id: id.into(),
            generation,
            at: now + Duration::from_millis(200),
            completion: Completion::Stopped,
        });
        Ok(generation)
    }

    fn tick(&mut self, now: Instant) {
        self.complete_due(now);
        self.advance_install(now);
        // The installation may have turned VPNs on in the past.
        self.complete_due(now);
    }

    fn complete_due(&mut self, now: Instant) {
        let (mut due, future): (Vec<_>, Vec<_>) = self
            .scheduled
            .drain(..)
            .partition(|scheduled| scheduled.at <= now);
        self.scheduled = future;
        due.sort_by_key(|scheduled| scheduled.at);
        for scheduled in due {
            if let Ok(connection) = self.connection(&scheduled.id) {
                let before = connection.session.state();
                if connection
                    .session
                    .complete(scheduled.generation, scheduled.completion)
                    && connection.session.state() != before
                {
                    // State changes only: a scheduled ProbePassed landing on
                    // an already-Connected session appends nothing.
                    Self::log(connection);
                }
            }
        }
    }

    fn log(connection: &mut Connection) {
        connection.log.push(LogEntry {
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            state: connection.session.state(),
            failure: None,
            restored: false,
            test: None,
        });
        if connection.log.len() > 60 {
            connection.log.remove(0);
        }
    }
}

#[cfg(test)]
mod update_tests {
    use super::*;

    const CLUSTER: usize = 0;
    const OFFICE: usize = 1;

    struct Demo {
        app: App,
        start: Instant,
        next: String,
    }

    impl Demo {
        /// A demo that already found the next version.
        fn new() -> Self {
            let mut demo = Self {
                app: App::demo(),
                start: Instant::now(),
                next: String::new(),
            };
            demo.next = demo
                .send(0, Command::CheckUpdate {})
                .unwrap()
                .update
                .unwrap()
                .latest
                .unwrap();
            demo
        }

        fn send(&mut self, ms: u64, command: Command) -> Result<Snapshot, &'static str> {
            self.app
                .dispatch_at(command, self.start + Duration::from_millis(ms))
        }

        fn at(&mut self, ms: u64) -> Snapshot {
            self.app.snapshot_at(self.start + Duration::from_millis(ms))
        }

        fn install(&mut self, ms: u64) -> Option<InstallView> {
            self.at(ms).update.unwrap().install
        }

        fn phase(&mut self, ms: u64) -> Option<InstallPhase> {
            self.install(ms).map(|install| install.phase)
        }

        fn begin(&mut self, ms: u64) {
            let version = self.next.clone();
            self.send(ms, Command::InstallUpdate { version }).unwrap();
        }

        fn confirm(&mut self, ms: u64, ids: &[&str]) -> Result<Snapshot, &'static str> {
            let version = self.next.clone();
            let confirmed_ids = ids.iter().map(ToString::to_string).collect();
            self.send(
                ms,
                Command::ConfirmUpdate {
                    version,
                    confirmed_ids,
                },
            )
        }

        fn set(&mut self, ms: u64, state: ConnectionState) {
            let id = "cluster".into();
            self.send(ms, Command::SetDemoState { id, state }).unwrap();
        }
    }

    #[test]
    fn the_demo_walks_from_the_download_to_the_new_version() {
        let mut demo = Demo::new();
        demo.set(0, ConnectionState::Connected);
        assert!(demo.at(0).update.unwrap().installable);
        demo.begin(0);
        let first = demo.install(0).unwrap();
        assert_eq!(
            (first.phase, first.received, first.size),
            (InstallPhase::Downloading, 0, 15_000_000)
        );
        assert_eq!(demo.install(1_200).unwrap().received, 6_000_000);
        // Asked again, it does not begin again.
        demo.begin(1_200);
        assert_eq!(demo.install(2_400).unwrap().received, 12_000_000);
        assert_eq!(demo.phase(2_999), Some(InstallPhase::Downloading));
        assert_eq!(demo.phase(3_000), Some(InstallPhase::Checking));
        assert!(demo.install(3_999).unwrap().targets.is_empty());
        let ready = demo.install(4_000).unwrap();
        assert_eq!(ready.phase, InstallPhase::Ready);
        assert_eq!(
            ready.targets,
            [InstallTarget {
                id: "cluster".into(),
                name: "Cluster".into(),
                returns: true
            }]
        );
        // The VPN is up until the confirmation, however long it takes.
        assert_eq!(
            demo.at(60_000).vpns[CLUSTER].state,
            ConnectionState::Connected
        );

        demo.confirm(60_000, &["cluster"]).unwrap();
        assert_eq!(demo.phase(60_000), Some(InstallPhase::Disconnecting));
        assert_eq!(demo.phase(61_000), Some(InstallPhase::Installing));
        let done = demo.at(62_500);
        assert_eq!(done.version, demo.next);
        // The VPN that returns begins with the new version, and not before.
        assert_eq!(done.vpns[CLUSTER].state, ConnectionState::Connecting);
        let update = done.update.unwrap();
        assert_eq!(update.status, update::Status::Current);
        assert_eq!((update.latest, update.install), (None, None));
        assert!(!update.notice);

        assert_eq!(
            demo.at(63_600).vpns[CLUSTER].state,
            ConnectionState::Connected
        );
        assert_eq!(demo.at(63_600).vpns[OFFICE].state, ConnectionState::Off);

        // It can be seen again: the next check finds one version more.
        let found = demo.send(64_000, Command::CheckUpdate {}).unwrap();
        assert_ne!(found.update.unwrap().latest, Some(demo.next.clone()));
    }

    #[test]
    fn an_openvpn_target_does_not_return_by_itself() {
        let mut demo = Demo::new();
        let mut profile = demo.at(0).vpns[CLUSTER].profile.clone();
        profile.kind = VpnKind::Ovpn;
        demo.app.connection("cluster").unwrap().profile = profile;
        demo.set(0, ConnectionState::AwaitingApproval);
        demo.begin(0);
        let targets = demo.install(4_000).unwrap().targets;
        assert_eq!(targets.len(), 1);
        assert!(!targets[0].returns);

        demo.confirm(4_000, &["cluster"]).unwrap();
        let done = demo.at(60_000);
        assert_eq!(done.version, demo.next);
        assert_eq!(done.vpns[CLUSTER].state, ConnectionState::Off);
    }

    #[test]
    fn the_vpns_that_return_connect_again_after_the_failure() {
        let mut demo = Demo::new();
        demo.set(0, ConnectionState::Connected);
        let office = Command::SetDemoState {
            id: "office".into(),
            state: ConnectionState::CleanupUnconfirmed,
        };
        demo.send(0, office).unwrap();
        demo.begin(0);
        demo.confirm(4_000, &["cluster"]).unwrap();
        assert_eq!(demo.at(4_999).vpns[CLUSTER].state, ConnectionState::Off);

        // One late look is enough: the panel may be closed meanwhile.
        let failed = demo.at(60_000);
        assert_eq!(
            failed.update.unwrap().install.unwrap().reason,
            Some(InstallFailure::Vpn)
        );
        assert_eq!(failed.vpns[CLUSTER].state, ConnectionState::Connected);
        assert_eq!(
            failed.vpns[OFFICE].state,
            ConnectionState::CleanupUnconfirmed
        );
    }

    #[test]
    fn a_vpn_not_proved_off_is_not_turned_on_after_the_failure() {
        let mut demo = Demo::new();
        demo.set(0, ConnectionState::Connected);
        demo.begin(0);
        demo.confirm(4_000, &["cluster"]).unwrap();
        demo.set(4_500, ConnectionState::CleanupUnconfirmed);
        assert_eq!(demo.phase(60_000), Some(InstallPhase::Failed));
        assert_eq!(
            demo.at(60_000).vpns[CLUSTER].state,
            ConnectionState::CleanupUnconfirmed
        );
    }

    #[test]
    fn the_chosen_mode_stays_after_the_installation() {
        for mode in [update::Mode::Off, update::Mode::Notify] {
            let mut demo = Demo::new();
            demo.begin(0);
            demo.send(1_000, Command::SetUpdateMode { mode }).unwrap();
            demo.confirm(4_000, &[]).unwrap();
            let done = demo.at(6_500);
            assert_eq!(done.version, demo.next);
            assert_eq!(done.update.unwrap().mode, mode);
        }
    }

    #[test]
    fn a_confirmation_of_another_list_changes_nothing() {
        let mut demo = Demo::new();
        demo.set(0, ConnectionState::Connected);
        demo.begin(0);
        assert_eq!(demo.confirm(3_999, &["cluster"]).err(), Some("unavailable"));
        for ids in [&[][..], &["office"], &["cluster", "office"]] {
            assert_eq!(demo.confirm(4_000, ids).err(), Some("update_changed"));
        }
        assert_eq!(demo.phase(9_000), Some(InstallPhase::Ready));
        assert_eq!(
            demo.at(9_000).vpns[CLUSTER].state,
            ConnectionState::Connected
        );
        let other = Command::ConfirmUpdate {
            version: "999.0.0".into(),
            confirmed_ids: vec!["cluster".into()],
        };
        assert_eq!(demo.send(9_000, other).err(), Some("unavailable"));
        demo.confirm(9_000, &["cluster"]).unwrap();
    }

    #[test]
    fn cancel_goes_back_to_the_notice_and_keeps_the_checked_package() {
        let mut demo = Demo::new();
        for ms in [1_000, 3_500] {
            demo.begin(ms - 1_000);
            demo.send(ms, Command::CancelUpdate {}).unwrap();
            let update = demo.at(ms).update.unwrap();
            assert_eq!((update.install, update.notice), (None, true));
        }
        // Canceled before the end of the check: it arrives again.
        demo.begin(10_000);
        assert_eq!(demo.phase(10_000), Some(InstallPhase::Downloading));
        assert_eq!(demo.phase(14_000), Some(InstallPhase::Ready));
        demo.send(14_000, Command::CancelUpdate {}).unwrap();
        demo.begin(15_000);
        assert_eq!(demo.phase(15_000), Some(InstallPhase::Checking));
        assert_eq!(demo.phase(16_000), Some(InstallPhase::Ready));

        demo.confirm(16_000, &[]).unwrap();
        for ms in [16_500, 17_500] {
            assert_eq!(
                demo.send(ms, Command::CancelUpdate {}).err(),
                Some("unavailable")
            );
            assert!(demo.phase(ms).is_some());
        }
    }

    #[test]
    fn a_vpn_that_is_not_proved_off_fails_and_a_new_try_works() {
        let mut demo = Demo::new();
        demo.set(0, ConnectionState::CleanupUnconfirmed);
        demo.begin(0);
        assert_eq!(demo.install(4_000).unwrap().reason, None);
        demo.confirm(4_000, &[]).unwrap();
        let failed = demo.install(5_000).unwrap();
        assert_eq!(
            (failed.phase, failed.reason),
            (InstallPhase::Failed, Some(InstallFailure::Vpn))
        );
        assert_eq!(demo.at(9_000).version, env!("CARGO_PKG_VERSION"));

        demo.set(9_000, ConnectionState::Off);
        demo.begin(9_000);
        let again = demo.install(9_000).unwrap();
        assert_eq!((again.phase, again.reason), (InstallPhase::Checking, None));
        demo.confirm(10_000, &[]).unwrap();
        assert_eq!(demo.at(12_500).version, demo.next);
    }

    #[test]
    fn only_the_announced_version_can_be_installed() {
        let mut demo = Demo::new();
        for version in ["999.0.0", "", env!("CARGO_PKG_VERSION")] {
            let version = version.into();
            assert_eq!(
                demo.send(0, Command::InstallUpdate { version }).err(),
                Some("unavailable")
            );
        }
        assert_eq!(demo.phase(0), None);
        let mut plain = App::new();
        assert_eq!(
            plain.dispatch(Command::CancelUpdate {}).err(),
            Some("not_implemented")
        );
    }
}

#[cfg(test)]
mod explicit_intent_tests {
    use super::*;

    #[test]
    fn quit_dialog_closed_is_a_no_op_snapshot() {
        let mut app = App::demo();
        let now = Instant::now();
        app.dispatch_at(
            Command::Connect {
                id: "cluster".into(),
            },
            now,
        )
        .unwrap();
        let before = app.snapshot_at(now);
        // The closed-dialog report answers ok with the snapshot unchanged:
        // no disconnect, no state change, demo or not.
        let after = app.dispatch_at(Command::QuitDialogClosed {}, now).unwrap();
        assert_eq!(after.version, before.version);
        assert_eq!(after.vpns.len(), before.vpns.len());
        for (actual, expected) in after.vpns.iter().zip(&before.vpns) {
            assert_eq!(actual.profile.id, expected.profile.id);
            assert_eq!(actual.state, expected.state);
        }
        let mut plain = App::new();
        let snapshot = plain
            .dispatch_at(Command::QuitDialogClosed {}, now)
            .unwrap();
        assert!(snapshot.vpns.is_empty());
    }

    #[test]
    fn demo_connect_preserves_active_and_rejects_disconnecting() {
        let mut app = App::demo();
        let now = Instant::now();
        app.dispatch_at(
            Command::Connect {
                id: "cluster".into(),
            },
            now,
        )
        .unwrap();
        let generation = app.connection("cluster").unwrap().session.generation();
        app.dispatch_at(
            Command::Connect {
                id: "cluster".into(),
            },
            now,
        )
        .unwrap();
        assert_eq!(
            app.connection("cluster").unwrap().session.generation(),
            generation
        );
        let connected = app.snapshot_at(now + Duration::from_secs(2));
        assert_eq!(connected.vpns[0].state, ConnectionState::Connected);
        let result = app
            .dispatch_at(
                Command::Connect {
                    id: "cluster".into(),
                },
                now + Duration::from_secs(2),
            )
            .unwrap();
        assert_eq!(result.vpns[0].state, ConnectionState::Connected);
        assert_eq!(
            app.connection("cluster").unwrap().session.generation(),
            generation
        );
        app.dispatch_at(
            Command::Disconnect {
                id: "cluster".into(),
            },
            now + Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(
            app.dispatch_at(
                Command::Connect {
                    id: "cluster".into()
                },
                now + Duration::from_secs(2)
            )
            .err(),
            Some("unavailable")
        );
        assert_eq!(
            app.snapshot_at(now + Duration::from_secs(3)).vpns[0].state,
            ConnectionState::Off
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn demo_refuses_route_inspection_without_effects() {
        let mut app = App::demo();
        let now = Instant::now();
        let before = serde_json::to_value(app.snapshot_at(now)).unwrap();
        assert_eq!(
            app.dispatch_at(
                Command::InspectOvpnRoute {
                    id: "cluster".into(),
                    destination: "192.0.2.1".into(),
                },
                now,
            )
            .err(),
            Some("unsupported")
        );
        let after = serde_json::to_value(app.snapshot_at(now)).unwrap();
        assert_eq!(before, after);
        assert!(after.get("ovpnRouteDiagnosticsAvailable").is_none());
        assert!(after.get("ovpnRouteDiagnostic").is_none());
    }

    #[test]
    fn demo_disconnect_from_off_and_stale_active_view_never_starts() {
        let mut app = App::demo();
        let now = Instant::now();
        let off_stop = app
            .dispatch_at(
                Command::Disconnect {
                    id: "cluster".into(),
                },
                now,
            )
            .unwrap();
        assert_eq!(off_stop.vpns[0].state, ConnectionState::Disconnecting);
        assert_eq!(
            app.snapshot_at(now + Duration::from_secs(1)).vpns[0].state,
            ConnectionState::Off
        );
        app.dispatch_at(
            Command::Connect {
                id: "cluster".into(),
            },
            now + Duration::from_secs(1),
        )
        .unwrap();
        let caller = app.snapshot_at(now + Duration::from_secs(3));
        assert_eq!(caller.vpns[0].state, ConnectionState::Connected);
        app.dispatch_at(
            Command::Disconnect {
                id: "cluster".into(),
            },
            now + Duration::from_secs(3),
        )
        .unwrap();
        app.snapshot_at(now + Duration::from_secs(4));
        let late = app
            .dispatch_at(
                Command::Disconnect {
                    id: caller.vpns[0].profile.id.clone(),
                },
                now + Duration::from_secs(4),
            )
            .unwrap();
        assert_eq!(late.vpns[0].state, ConnectionState::Disconnecting);
        assert_eq!(
            app.snapshot_at(now + Duration::from_secs(6)).vpns[0].state,
            ConnectionState::Off
        );
        for command in [
            Command::Connect {
                id: "absent".into(),
            },
            Command::Disconnect {
                id: "absent".into(),
            },
        ] {
            assert_eq!(
                app.dispatch_at(command, now + Duration::from_secs(6)).err(),
                Some("not_found")
            );
        }
    }
}

#[cfg(test)]
mod quit_tests {
    use super::*;

    fn connected(app: &mut App, id: &str, now: Instant) {
        app.dispatch_at(Command::Connect { id: id.into() }, now)
            .unwrap();
        app.snapshot_at(now + Duration::from_millis(1200));
    }

    #[test]
    fn demo_quit_is_ready_when_nothing_is_active_or_tearing_down() {
        let mut app = App::demo();
        let now = Instant::now();
        let expires = now + Duration::from_secs(30);
        assert!(matches!(
            app.begin_quit(None, now, expires).unwrap(),
            DemoQuitProgress::Ready
        ));
        // An empty confirmation is a direct finalize — nothing was requested.
        assert!(matches!(
            app.begin_quit(Some(&[]), now, expires).unwrap(),
            DemoQuitProgress::Ready
        ));
    }

    #[test]
    fn demo_quit_asks_for_confirmation_and_waits_for_the_teardown() {
        let mut app = App::demo();
        let now = Instant::now();
        let expires = now + Duration::from_secs(30);
        connected(&mut app, "cluster", now);
        assert_eq!(
            app.snapshot_at(now + Duration::from_millis(1200)).vpns[0].state,
            ConnectionState::Connected
        );
        let progress = app
            .begin_quit(None, now + Duration::from_millis(1200), expires)
            .unwrap();
        let DemoQuitProgress::NeedsConfirmation(targets) = progress else {
            panic!("expected NeedsConfirmation, got {progress:?}");
        };
        assert_eq!(
            targets,
            vec![QuitTargetView {
                id: "cluster".into(),
                name: "Cluster".into()
            }]
        );
        // A confirmation that differs from the selection is a different
        // selection: nothing is sent, and the query re-asks.
        let progress = app
            .begin_quit(
                Some(&["absent".into()]),
                now + Duration::from_millis(1200),
                expires,
            )
            .unwrap();
        let DemoQuitProgress::NeedsConfirmation(targets) = progress else {
            panic!("expected NeedsConfirmation, got {progress:?}");
        };
        assert_eq!(
            targets,
            vec![QuitTargetView {
                id: "cluster".into(),
                name: "Cluster".into()
            }]
        );
        assert_eq!(
            app.snapshot_at(now + Duration::from_millis(1200)).vpns[0].state,
            ConnectionState::Connected
        );
        // The exact confirmation is the only path that disconnects.
        let progress = app
            .begin_quit(
                Some(&["cluster".into()]),
                now + Duration::from_millis(1200),
                expires,
            )
            .unwrap();
        assert!(matches!(progress, DemoQuitProgress::Waiting(_)));
        assert_eq!(
            app.snapshot_at(now + Duration::from_millis(1200)).vpns[0].state,
            ConnectionState::Disconnecting
        );
    }

    #[test]
    fn demo_quit_concludes_after_the_simulated_teardown() {
        let mut app = App::demo();
        let now = Instant::now();
        let expires = now + Duration::from_secs(30);
        connected(&mut app, "cluster", now);
        let t = now + Duration::from_millis(1200);
        let progress = app
            .begin_quit(Some(&["cluster".into()]), t, expires)
            .unwrap();
        let DemoQuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting, got {progress:?}");
        };
        // The simulated disconnect is in flight.
        assert_eq!(
            app.snapshot_at(t + Duration::from_millis(100)).vpns[0].state,
            ConnectionState::Disconnecting
        );
        // The stop is expected to reach Off at the generation recorded.
        assert!(
            !app.poll_quit(&pending, t + Duration::from_millis(100), expires)
                .unwrap()
        );
        assert!(
            app.poll_quit(&pending, t + Duration::from_millis(300), expires)
                .unwrap()
        );
        assert_eq!(
            app.snapshot_at(t + Duration::from_millis(300)).vpns[0].state,
            ConnectionState::Off
        );
    }

    #[test]
    fn demo_quit_awaits_a_pre_existing_teardown_without_resending() {
        let mut app = App::demo();
        let now = Instant::now();
        let expires = now + Duration::from_secs(30);
        app.dispatch_at(
            Command::Connect {
                id: "cluster".into(),
            },
            now,
        )
        .unwrap();
        app.dispatch_at(
            Command::Disconnect {
                id: "cluster".into(),
            },
            now + Duration::from_millis(100),
        )
        .unwrap();
        // "cluster" is already disconnecting at the quit request.
        let t = now + Duration::from_millis(150);
        let progress = app.begin_quit(None, t, expires).unwrap();
        let DemoQuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting for the pre-existing teardown, got {progress:?}");
        };
        // Teardown finishes at t + 150ms (scheduled +200ms from the disconnect).
        assert!(
            !app.poll_quit(&pending, t + Duration::from_millis(50), expires)
                .unwrap()
        );
        assert!(
            app.poll_quit(&pending, t + Duration::from_millis(150), expires)
                .unwrap()
        );
    }

    #[test]
    fn preview_advance_concludes_a_scheduled_stop() {
        let mut app = App::demo();
        let now = Instant::now();
        let expires = now + Duration::from_secs(30);
        connected(&mut app, "cluster", now);
        let t = now + Duration::from_millis(1200);
        let progress = app
            .begin_quit(Some(&["cluster".into()]), t, expires)
            .unwrap();
        let DemoQuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting, got {progress:?}");
        };
        // The simulation has not reached the stop yet.
        assert!(
            !app.poll_quit(&pending, t + Duration::from_millis(100), expires)
                .unwrap()
        );
        // The advance moves the clock to the calendar; the same proof
        // concludes and the exit carries a snapshot with the session Off.
        assert!(app.advance_preview_quit(&pending, t, expires).unwrap());
        assert_eq!(
            app.snapshot_at(t + Duration::from_millis(300)).vpns[0].state,
            ConnectionState::Off
        );
    }

    #[test]
    fn preview_advance_proves_a_pre_existing_teardown() {
        let mut app = App::demo();
        let now = Instant::now();
        let expires = now + Duration::from_secs(30);
        app.dispatch_at(
            Command::Connect {
                id: "cluster".into(),
            },
            now,
        )
        .unwrap();
        app.dispatch_at(
            Command::Disconnect {
                id: "cluster".into(),
            },
            now + Duration::from_millis(100),
        )
        .unwrap();
        // The teardown was scheduled before the quit was requested.
        let t = now + Duration::from_millis(150);
        let progress = app.begin_quit(None, t, expires).unwrap();
        let DemoQuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting, got {progress:?}");
        };
        assert!(app.advance_preview_quit(&pending, t, expires).unwrap());
        assert_eq!(
            app.snapshot_at(t + Duration::from_millis(200)).vpns[0].state,
            ConnectionState::Off
        );
    }

    #[test]
    fn preview_advance_rejects_a_pending_stop_without_a_calendar() {
        let mut app = App::demo();
        let now = Instant::now();
        let expires = now + Duration::from_secs(30);
        // A teardown with no scheduled event (set directly, the calendar
        // for it was dropped): the simulation has no calendar capable of
        // completing it, and the session must be kept.
        app.dispatch_at(
            Command::SetDemoState {
                id: "cluster".into(),
                state: ConnectionState::Disconnecting,
            },
            now,
        )
        .unwrap();
        let progress = app.begin_quit(None, now, expires).unwrap();
        let DemoQuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting, got {progress:?}");
        };
        assert_eq!(
            app.advance_preview_quit(&pending, now, expires)
                .unwrap_err(),
            "backend_unavailable"
        );
        // The session stayed as it was: the error must not silently finalize.
        assert_eq!(
            app.snapshot_at(now).vpns[0].state,
            ConnectionState::Disconnecting
        );
    }

    #[test]
    fn preview_advance_rejects_when_any_stop_has_no_calendar() {
        let mut app = App::demo();
        let now = Instant::now();
        let expires = now + Duration::from_secs(30);
        app.dispatch_at(
            Command::Connect {
                id: "cluster".into(),
            },
            now,
        )
        .unwrap();
        app.dispatch_at(
            Command::Connect {
                id: "office".into(),
            },
            now,
        )
        .unwrap();
        app.snapshot_at(now + Duration::from_millis(1200));
        // office loses its calendar: a teardown set directly has no scheduled
        // event. cluster's calendar survives via the direct quit path.
        app.dispatch_at(
            Command::SetDemoState {
                id: "office".into(),
                state: ConnectionState::Disconnecting,
            },
            now + Duration::from_millis(1200),
        )
        .unwrap();
        let t = now + Duration::from_millis(1250);
        let progress = app
            .begin_quit(Some(&["cluster".into()]), t, expires)
            .unwrap();
        let DemoQuitProgress::Waiting(pending) = progress else {
            panic!("expected Waiting, got {progress:?}");
        };
        assert!(matches!(
            app.advance_preview_quit(&pending, t, expires),
            Err("backend_unavailable")
        ));
    }

    #[test]
    fn demo_quit_errors_after_the_deadline() {
        let mut app = App::demo();
        let now = Instant::now();
        let expired = now - Duration::from_secs(1);
        assert_eq!(
            app.begin_quit(None, now, expired).unwrap_err(),
            "backend_unavailable"
        );
        // An expired deadline errors even on the no-VPN path.
        assert_eq!(
            app.poll_quit(&DemoPendingQuit { stops: vec![] }, now, expired)
                .unwrap_err(),
            "backend_unavailable"
        );
    }
}

#[cfg(test)]
mod demo_guard_tests {
    use super::*;

    /// A valid renamed copy of the demo "cluster" profile.
    fn renamed_cluster(app: &mut App, now: Instant) -> Profile {
        let mut profile = app.snapshot_at(now).vpns[0].profile.clone();
        assert_eq!(profile.id, "cluster");
        profile.name = "Cluster renomeado".into();
        profile
    }

    fn connected(app: &mut App, now: Instant) -> Instant {
        app.dispatch_at(
            Command::Connect {
                id: "cluster".into(),
            },
            now,
        )
        .unwrap();
        now + Duration::from_millis(1200)
    }

    #[test]
    fn save_profile_on_active_profile_is_profile_busy() {
        let mut app = App::demo();
        let now = connected(&mut app, Instant::now());
        assert_eq!(
            app.snapshot_at(now).vpns[0].state,
            ConnectionState::Connected
        );
        let profile = renamed_cluster(&mut app, now);
        assert_eq!(
            app.dispatch_at(
                Command::SaveProfile {
                    profile,
                    ovpn_config: None
                },
                now
            )
            .err(),
            Some("profile_busy")
        );
        // The refusal leaves the profile untouched.
        assert_eq!(app.snapshot_at(now).vpns[0].profile.name, "Cluster");
        // Control: the same save on a non-busy profile succeeds.
        let mut office = app.snapshot_at(now).vpns[1].profile.clone();
        office.name = "Escritório renomeado".into();
        app.dispatch_at(
            Command::SaveProfile {
                profile: office,
                ovpn_config: None,
            },
            now,
        )
        .unwrap();
        assert_eq!(
            app.snapshot_at(now).vpns[1].profile.name,
            "Escritório renomeado"
        );
    }

    #[test]
    fn save_profile_on_disconnecting_profile_is_profile_busy() {
        let mut app = App::demo();
        let now = Instant::now();
        app.dispatch_at(
            Command::SetDemoState {
                id: "cluster".into(),
                state: ConnectionState::Disconnecting,
            },
            now,
        )
        .unwrap();
        let profile = renamed_cluster(&mut app, now);
        assert_eq!(
            app.dispatch_at(
                Command::SaveProfile {
                    profile,
                    ovpn_config: None
                },
                now
            )
            .err(),
            Some("profile_busy")
        );
        assert_eq!(app.snapshot_at(now).vpns[0].profile.name, "Cluster");
    }

    #[test]
    fn remove_profile_on_busy_profile_is_profile_busy_and_keeps_it() {
        let mut app = App::demo();
        let now = connected(&mut app, Instant::now());
        assert_eq!(
            app.dispatch_at(
                Command::RemoveProfile {
                    id: "cluster".into()
                },
                now
            )
            .err(),
            Some("profile_busy")
        );
        assert_eq!(app.snapshot_at(now).vpns.len(), 2);
        // The broker's guard covers Disconnecting alike.
        let now = Instant::now();
        app.dispatch_at(
            Command::SetDemoState {
                id: "cluster".into(),
                state: ConnectionState::Disconnecting,
            },
            now,
        )
        .unwrap();
        assert_eq!(
            app.dispatch_at(
                Command::RemoveProfile {
                    id: "cluster".into()
                },
                now
            )
            .err(),
            Some("profile_busy")
        );
        // Control: a non-busy profile is removed.
        app.dispatch_at(
            Command::RemoveProfile {
                id: "office".into(),
            },
            now,
        )
        .unwrap();
        let ids: Vec<_> = app
            .snapshot_at(now)
            .vpns
            .iter()
            .map(|vpn| vpn.profile.id.clone())
            .collect();
        assert_eq!(ids, vec!["cluster".to_string()]);
    }

    #[test]
    fn probe_on_connected_profile_passes_at_once_and_logs_the_test() {
        let mut app = App::demo();
        let now = connected(&mut app, Instant::now());
        let before = app.snapshot_at(now);
        assert_eq!(before.vpns[0].state, ConnectionState::Connected);
        let length = before.vpns[0].log.len();
        assert!(length > 0, "the connect sequence must log");
        app.dispatch_at(
            Command::Probe {
                id: "cluster".into(),
            },
            now,
        )
        .unwrap();
        let after = app.snapshot_at(now);
        assert_eq!(after.vpns[0].state, ConnectionState::Connected);
        // No Running: the result is there at once, with one test line.
        assert_eq!(after.vpns[0].test, Some(TunnelTest::Passed));
        assert_eq!(after.vpns[0].log.len(), length + 1);
        assert_eq!(after.vpns[0].log[length].test, Some(TunnelTest::Passed));
        assert_eq!(after.vpns[0].log[length].state, ConnectionState::Connected);
        // It goes away ten seconds after the request, by the call's clock.
        assert_eq!(
            app.snapshot_at(now + Duration::from_secs(9)).vpns[0].test,
            Some(TunnelTest::Passed)
        );
        assert_eq!(
            app.snapshot_at(now + Duration::from_secs(10)).vpns[0].test,
            None
        );
    }

    #[test]
    fn scheduled_probe_passed_after_a_manual_probe_adds_no_duplicate() {
        let mut app = App::demo();
        let now = Instant::now();
        app.dispatch_at(
            Command::Connect {
                id: "cluster".into(),
            },
            now,
        )
        .unwrap();
        // TunnelReady lands at +700 ms: Verifying.
        let verifying = now + Duration::from_millis(700);
        assert_eq!(
            app.snapshot_at(verifying).vpns[0].state,
            ConnectionState::Verifying
        );
        // "Test now" while Verifying: Connected, one entry appended.
        app.dispatch_at(
            Command::Probe {
                id: "cluster".into(),
            },
            verifying,
        )
        .unwrap();
        let after_manual = app.snapshot_at(verifying);
        assert_eq!(after_manual.vpns[0].state, ConnectionState::Connected);
        let length = after_manual.vpns[0].log.len();
        // The scheduled ProbePassed at +1100 ms completes on the already
        // Connected session: the demo log records state changes only.
        let later = app.snapshot_at(now + Duration::from_millis(1100));
        assert_eq!(later.vpns[0].state, ConnectionState::Connected);
        assert_eq!(later.vpns[0].log.len(), length);
    }

    /// From the other two states the new state comes first, then the test.
    #[test]
    fn probe_that_connects_logs_the_state_and_then_the_test() {
        for state in [ConnectionState::Verifying, ConnectionState::Unresponsive] {
            let mut app = App::demo();
            let now = Instant::now();
            let id = "cluster".to_owned();
            app.dispatch_at(
                Command::SetDemoState {
                    id: id.clone(),
                    state,
                },
                now,
            )
            .unwrap();
            let length = app.snapshot_at(now).vpns[0].log.len();
            app.dispatch_at(Command::Probe { id }, now).unwrap();
            let vpn = app.snapshot_at(now).vpns.remove(0);
            assert_eq!(vpn.state, ConnectionState::Connected);
            assert_eq!(vpn.test, Some(TunnelTest::Passed));
            let added: Vec<_> = vpn.log[length..]
                .iter()
                .map(|entry| (entry.state, entry.test))
                .collect();
            assert_eq!(
                added,
                [
                    (ConnectionState::Connected, None),
                    (ConnectionState::Connected, Some(TunnelTest::Passed)),
                ],
                "{state:?}"
            );
        }
    }

    // Mutation captured: dropping the `Self::log` call in `tick` leaves the
    // scheduled Verifying and Connected transitions out of the log.
    #[test]
    fn each_scheduled_state_change_appends_one_entry() {
        let mut app = App::demo();
        let now = Instant::now();
        app.dispatch_at(
            Command::Connect {
                id: "cluster".into(),
            },
            now,
        )
        .unwrap();
        let connecting = app.snapshot_at(now);
        assert_eq!(connecting.vpns[0].state, ConnectionState::Connecting);
        let length = connecting.vpns[0].log.len();
        // TunnelReady at +700 ms and ProbePassed at +1100 ms, both scheduled.
        let verifying = app.snapshot_at(now + Duration::from_millis(700));
        assert_eq!(verifying.vpns[0].state, ConnectionState::Verifying);
        assert_eq!(verifying.vpns[0].log.len(), length + 1);
        assert_eq!(
            verifying.vpns[0].log[length].state,
            ConnectionState::Verifying
        );
        let connected = app.snapshot_at(now + Duration::from_millis(1100));
        assert_eq!(connected.vpns[0].state, ConnectionState::Connected);
        assert_eq!(connected.vpns[0].log.len(), length + 2);
        assert_eq!(
            connected.vpns[0].log[length + 1].state,
            ConnectionState::Connected
        );
    }
}

#[cfg(test)]
#[path = "app_model_tests.rs"]
mod app_model_tests;
