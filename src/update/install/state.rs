//! The one installation: its phase, who may change it and what it leaves for
//! the application to do. Nothing here waits, reads a clock or touches a file.
use super::super::{InstallFailure, InstallPhase, InstallView, Package, Version};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// Receives one line for each change of phase.
pub(in crate::update) type Log = Box<dyn FnMut(String) + Send>;

struct Current {
    ticket: u64,
    package: Package,
    phase: InstallPhase,
    received: u64,
    component: bool,
    password: bool,
    reason: Option<InstallFailure>,
    /// The VPNs to turn on again after this installation.
    again: Vec<String>,
    /// Asks the preparation to stop.
    stop: Arc<AtomicBool>,
    started: bool,
    /// Started by the automatic mode: hidden until it disconnects.
    quiet: bool,
}

/// What the thread has to prepare.
#[derive(Clone)]
pub(crate) struct Job {
    pub ticket: u64,
    pub package: Package,
    pub stop: Arc<AtomicBool>,
}

/// What the thread does with a checked copy.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Decision {
    Wait,
    /// Canceled or failed: the copy goes away.
    Discard,
    /// The VPNs were proved to be off.
    Swap {
        again: Vec<String>,
        component: bool,
    },
}

#[derive(Default)]
pub(crate) struct Installation {
    /// `None` in an app that cannot replace itself.
    log: Option<Log>,
    current: Option<Current>,
    tickets: u64,
    returning: Vec<String>,
    opened: bool,
    /// The thread holds a job or its copy.
    working: bool,
    /// An installer is present and it does not ask for a password.
    automatic: bool,
    /// A quiet installation failed before `Disconnecting`: its version,
    /// for the service to record as `tried` and drop silently.
    quiet_failed: Option<Version>,
}

impl Installation {
    pub fn enable(&mut self, log: Log, automatic: bool) {
        self.log = Some(log);
        self.automatic = automatic;
    }

    pub fn is_enabled(&self) -> bool {
        self.log.is_some()
    }

    pub fn is_automatic(&self) -> bool {
        self.automatic
    }

    fn phase(&self) -> Option<InstallPhase> {
        self.current.as_ref().map(|current| current.phase)
    }

    /// From the first disconnect to the end of the swap: nothing else may
    /// change and nothing may connect.
    pub fn is_busy(&self) -> bool {
        matches!(
            self.phase(),
            Some(InstallPhase::Disconnecting | InstallPhase::Installing)
        )
    }

    pub fn view(&self) -> Option<InstallView> {
        // A quiet installation is invisible until it disconnects, installs
        // or fails from there on.
        let current = self.current.as_ref().filter(|current| {
            !(current.quiet
                && matches!(
                    current.phase,
                    InstallPhase::Downloading | InstallPhase::Checking | InstallPhase::Ready
                ))
        })?;
        Some(InstallView {
            version: current.package.version().to_string(),
            phase: current.phase,
            received: current.received,
            size: current.package.size(),
            component: current.component,
            password: current.password,
            // The application adds them: they change with the VPNs.
            targets: Vec::new(),
            reason: current.reason,
        })
    }

    fn record(&mut self, version: Version, what: &str) {
        if let Some(log) = &mut self.log {
            log(format!("vpnt: update: version={version} {what}"));
        }
    }

    fn enter(&mut self, phase: InstallPhase) {
        let Some(current) = &mut self.current else {
            return;
        };
        if current.phase == phase {
            return;
        }
        current.phase = phase;
        let version = current.package.version();
        self.record(version, &format!("phase={}", phase.name()));
    }

    /// Starts the installation of `latest`, the package of the present latest
    /// version. The one under way does not change.
    pub fn install(&mut self, version: &str, latest: Option<&Package>) -> Result<(), &'static str> {
        self.start(version, latest, false)
    }

    /// Starts the installation the automatic mode started: hidden until it
    /// disconnects. Any installation already present — the person's, in
    /// any phase, including `Failed` — refuses it: the automatic mode
    /// never takes over or replaces one.
    pub fn install_quiet(
        &mut self,
        version: &str,
        latest: Option<&Package>,
    ) -> Result<(), &'static str> {
        if self.current.is_some() {
            return Err("unavailable");
        }
        self.start(version, latest, true)
    }

    /// Whether any installation is present, quiet or not.
    pub fn has_current(&self) -> bool {
        self.current.is_some()
    }

    fn start(
        &mut self,
        version: &str,
        latest: Option<&Package>,
        quiet: bool,
    ) -> Result<(), &'static str> {
        if !self.is_enabled() {
            return Err("unsupported");
        }
        let wanted = Version::parse(version).ok_or("unavailable")?;
        if let Some(current) = &self.current {
            if current.quiet && current.phase != InstallPhase::Failed && !self.is_busy() {
                // The person adopts the quiet installation of the same
                // version, or replaces it with another one.
                if current.package.version() == wanted {
                    if let Some(current) = &mut self.current {
                        current.quiet = false;
                    }
                    return Ok(());
                }
                self.discard();
            } else if current.phase != InstallPhase::Failed {
                return if current.package.version() == wanted {
                    Ok(())
                } else {
                    Err("unavailable")
                };
            }
        }
        let package = latest
            .filter(|package| package.version() == wanted)
            .ok_or("unavailable")?;
        self.tickets += 1;
        self.current = Some(Current {
            ticket: self.tickets,
            package: package.clone(),
            phase: InstallPhase::Downloading,
            received: 0,
            component: false,
            password: false,
            reason: None,
            again: Vec::new(),
            stop: Arc::default(),
            started: false,
            quiet,
        });
        self.record(wanted, "phase=downloading");
        Ok(())
    }

    /// The quiet installation under way, if any.
    pub fn quiet(&self) -> Option<(Version, InstallPhase)> {
        self.current
            .as_ref()
            .filter(|current| current.quiet)
            .map(|current| (current.package.version(), current.phase))
    }

    /// The quiet installation in `Ready`, with what it needs.
    pub fn quiet_ready(&self) -> Option<(Version, bool, bool)> {
        self.current
            .as_ref()
            .filter(|current| current.quiet && current.phase == InstallPhase::Ready)?;
        self.current.as_ref().map(|current| {
            (
                current.package.version(),
                current.component,
                current.password,
            )
        })
    }

    /// Takes the version of a quiet installation that failed before
    /// `Disconnecting`, once.
    pub fn take_quiet_failed(&mut self) -> Option<Version> {
        self.quiet_failed.take()
    }

    /// Whether `take_quiet_failed` has something to give.
    pub fn has_quiet_failed(&self) -> bool {
        self.quiet_failed.is_some()
    }

    /// Discards the quiet installation while it has disconnected nothing.
    /// A `Failed` installation from `Disconnecting` on stays visible.
    /// True when one was discarded.
    pub fn discard_quiet(&mut self) -> bool {
        let discard = self.current.as_ref().is_some_and(|current| {
            current.quiet
                && matches!(
                    current.phase,
                    InstallPhase::Downloading | InstallPhase::Checking | InstallPhase::Ready
                )
        });
        if discard {
            self.discard();
        }
        discard
    }

    /// Goes back to the notice, while nothing was turned off.
    pub fn cancel(&mut self) -> Result<(), &'static str> {
        if !self.is_enabled() {
            return Err("unsupported");
        }
        if self.is_busy() {
            return Err("unavailable");
        }
        // The person does not see a quiet installation, so cancelling it
        // does nothing: it goes on by itself.
        if self
            .current
            .as_ref()
            .is_some_and(|current| current.quiet && current.phase != InstallPhase::Failed)
        {
            return Ok(());
        }
        self.discard();
        Ok(())
    }

    fn discard(&mut self) {
        if let Some(current) = self.current.take() {
            current.stop.store(true, Ordering::Release);
            self.record(current.package.version(), "phase=none");
        }
    }

    /// The end of the app: whatever is under way stops, but a swap.
    pub fn end(&mut self) {
        if self.phase() != Some(InstallPhase::Installing) {
            self.discard();
        }
    }

    /// A quit of the system. It takes the place of an installation that is
    /// turning VPNs off. During the swap it answers true: every VPN is already
    /// off, and the app leaves without waiting for the step under way, because
    /// each of them leaves a whole app in its place.
    pub fn give_way(&mut self) -> bool {
        let phase = self.phase();
        if matches!(
            phase,
            Some(InstallPhase::Disconnecting | InstallPhase::Installing)
        ) {
            self.discard();
        }
        let swapping = phase == Some(InstallPhase::Installing);
        if swapping {
            // The exit does not wait for the thread.
            self.working = false;
        }
        swapping
    }

    /// Whether `version` waits for its confirmation, as asked by the
    /// person. A quiet installation is never confirmed by the person.
    pub fn confirmable(&self, version: &str) -> Result<(), &'static str> {
        if !self.is_enabled() {
            return Err("unsupported");
        }
        self.current
            .as_ref()
            .filter(|current| current.phase == InstallPhase::Ready && !current.quiet)
            .filter(|current| Version::parse(version) == Some(current.package.version()))
            .map(|_| ())
            .ok_or("unavailable")
    }

    /// Whether `version` waits for its confirmation, as called by the app
    /// itself. A quiet installation is confirmed only from here.
    pub fn confirmable_by_app(&self, version: &str) -> Result<(), &'static str> {
        if !self.is_enabled() {
            return Err("unsupported");
        }
        self.current
            .as_ref()
            .filter(|current| current.phase == InstallPhase::Ready)
            .filter(|current| Version::parse(version) == Some(current.package.version()))
            .map(|_| ())
            .ok_or("unavailable")
    }

    /// The confirmation was accepted. `again` are the VPNs to turn on later.
    pub fn disconnecting(&mut self, again: Vec<String>) {
        if let Some(current) = &mut self.current
            && current.phase == InstallPhase::Ready
        {
            current.again = again;
            self.enter(InstallPhase::Disconnecting);
        }
    }

    /// Every VPN was proved to be off, or that did not happen.
    pub fn proved(&mut self, off: bool) {
        if self.phase() != Some(InstallPhase::Disconnecting) {
            return;
        }
        if off {
            self.enter(InstallPhase::Installing);
        } else {
            self.fail(Some(InstallFailure::Vpn), "");
        }
    }

    /// The VPNs to turn on again after a failure, once.
    pub fn take_returning(&mut self) -> Vec<String> {
        std::mem::take(&mut self.returning)
    }

    /// Whether the new app is up and this one has to leave, once.
    pub fn take_opened(&mut self) -> bool {
        std::mem::take(&mut self.opened)
    }

    fn fail(&mut self, reason: Option<InstallFailure>, detail: &str) {
        let Some(current) = &mut self.current else {
            return;
        };
        self.returning = std::mem::take(&mut current.again);
        // Asked to stop: the notice is back, and it is not a failure.
        let Some(reason) = reason else {
            return self.discard();
        };
        let before_disconnecting = matches!(
            current.phase,
            InstallPhase::Downloading | InstallPhase::Checking | InstallPhase::Ready
        );
        current.phase = InstallPhase::Failed;
        current.reason = Some(reason);
        let version = current.package.version();
        let quiet = current.quiet;
        self.record(
            version,
            &format!("phase=failed reason={}{detail}", reason.name()),
        );
        // A quiet failure before anything was disconnected is dropped
        // silently, with the failure line above: the service records it
        // as `tried` when it next decides. From `Disconnecting` on, it
        // stays visible like a common failure.
        if before_disconnecting && quiet {
            self.quiet_failed = Some(version);
            let Some(current) = self.current.take() else {
                return;
            };
            current.stop.store(true, Ordering::Release);
        }
    }

    // From here on, the calls of the thread. A canceled job says nothing.

    pub fn is_working(&self) -> bool {
        self.working
    }

    pub(crate) fn begin(&mut self) -> Option<Job> {
        let current = self.current.as_mut().filter(|current| !current.started)?;
        current.started = true;
        self.working = true;
        Some(Job {
            ticket: current.ticket,
            package: current.package.clone(),
            stop: current.stop.clone(),
        })
    }

    pub(crate) fn rest(&mut self) {
        self.working = false;
    }

    fn of(&mut self, ticket: u64) -> Option<&mut Current> {
        self.current
            .as_mut()
            .filter(|current| current.ticket == ticket)
    }

    pub(crate) fn arrived(&mut self, ticket: u64, bytes: u64) {
        let Some(current) = self.of(ticket) else {
            return;
        };
        let size = current.package.size();
        current.received = current.received.max(bytes.min(size));
        if current.received == size && current.phase == InstallPhase::Downloading {
            self.enter(InstallPhase::Checking);
        }
    }

    pub(crate) fn prepared(&mut self, ticket: u64, component: bool, password: bool) {
        if let Some(current) = self.of(ticket) {
            current.received = current.package.size();
            current.component = component;
            current.password = password;
            self.enter(InstallPhase::Ready);
        }
    }

    pub(crate) fn decision(&mut self, ticket: u64) -> Decision {
        match self.of(ticket) {
            Some(current) => match current.phase {
                InstallPhase::Installing => Decision::Swap {
                    again: current.again.clone(),
                    component: current.component,
                },
                InstallPhase::Failed => Decision::Discard,
                _ => Decision::Wait,
            },
            None => Decision::Discard,
        }
    }

    pub(crate) fn failed(&mut self, ticket: u64, reason: Option<InstallFailure>, detail: &str) {
        if self.of(ticket).is_some() {
            self.fail(reason, detail);
        }
    }

    pub(crate) fn opened(&mut self, ticket: u64) {
        self.opened = self.of(ticket).is_some();
    }
}
