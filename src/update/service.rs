//! The state shared by the window and the control socket, and the threads that
//! make the requests and the installation. No lock is held while they work, so
//! a slow network delays neither a snapshot nor a command.
use super::{
    Failed, InstallPhase, Kit, Mode, Release, State, Store, UpdateView, Version,
    install::{self, Installation, Log},
    unix_seconds,
};
use crate::bridge::Command;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::{
    io,
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// How long the end of the app waits for the programs of an installation.
const END_LIMIT: Duration = Duration::from_secs(1);

/// Asks for the latest release. It gives up soon after `stop`
/// is set.
pub trait Fetch: Send {
    fn latest(&mut self, stop: &AtomicBool) -> Result<Release, Failed>;
}

pub(crate) struct Inner {
    pub check: State,
    pub install: Installation,
}

pub(super) struct Shared {
    inner: Mutex<Inner>,
    pub wake: Condvar,
    stop: AtomicBool,
}

impl Shared {
    pub fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn is_ending(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    fn run(&self, mut fetch: impl Fetch) {
        let mut inner = self.lock();
        while !self.is_ending() {
            let now = Instant::now();
            if inner.check.begin(now) {
                drop(inner);
                let outcome = fetch.latest(&self.stop);
                inner = self.lock();
                inner
                    .check
                    .answered(Instant::now(), unix_seconds(), outcome);
                continue;
            }
            inner = match inner.check.wake_at() {
                Some(at) => {
                    self.wake
                        .wait_timeout(inner, at.saturating_duration_since(now))
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
                None => self
                    .wake
                    .wait(inner)
                    .unwrap_or_else(PoisonError::into_inner),
            };
        }
    }
}

/// Reads the snapshot field without owning the service.
pub struct Publisher(Arc<Shared>);

impl Publisher {
    pub fn view(&self) -> UpdateView {
        let inner = self.0.lock();
        let automatic = inner.install.is_automatic();
        let mut view = inner.check.view();
        if view.mode == Mode::Auto && !automatic {
            // An `on: true` record without an installer that can go
            // quietly reads as `notify`; the record itself is untouched.
            view.mode = Mode::Notify;
        }
        UpdateView {
            installable: inner.install.is_enabled() && inner.check.package().is_some(),
            automatic,
            install: inner.install.view(),
            ..view
        }
    }

    /// The app is about to exit: the installation is dropped, and its programs
    /// end before this returns, unless they take too long.
    pub fn end(&self) {
        let mut inner = self.0.lock();
        inner.install.end();
        self.0.wake.notify_all();
        let _ = self.0.wake.wait_timeout_while(inner, END_LIMIT, |inner| {
            inner.install.is_working() && !inner.install.is_busy()
        });
    }
}

/// The update service. Dropping it asks its threads to stop and does not wait.
pub struct Updates {
    shared: Arc<Shared>,
    store: Box<dyn Store>,
    open: Box<dyn Fn(String)>,
    /// A `tried` write failed: this run of the app makes no more
    /// automatic attempts, so the same version is not retried.
    automatic_blocked: bool,
    /// Versions `automatic` already returned in this run. A quiet
    /// installation of one of them still in `Ready` was not confirmed.
    returned: std::collections::BTreeSet<Version>,
    /// How often `automatic` woke the threads. Tests only.
    #[cfg(test)]
    pub(super) wakes: Arc<AtomicUsize>,
    /// Tests end the wait for the proof without waiting.
    #[cfg(test)]
    pub(super) proof_expired: Arc<AtomicBool>,
}

impl Updates {
    /// The service of the running app, with the choices `store` kept.
    pub fn start(
        mut store: Box<dyn Store>,
        fetch: impl Fetch + 'static,
        open: impl Fn(String) + 'static,
    ) -> io::Result<Self> {
        let record = store.load().unwrap_or_default();
        let auto = store.load_auto();
        let state = State::new_with_auto(Version::current(), record, auto, Instant::now());
        Self::with_state(state, store, fetch, open)
    }

    pub(crate) fn with_state(
        state: State,
        store: Box<dyn Store>,
        fetch: impl Fetch + 'static,
        open: impl Fn(String) + 'static,
    ) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            inner: Mutex::new(Inner {
                check: state,
                install: Installation::default(),
            }),
            wake: Condvar::new(),
            stop: AtomicBool::new(false),
        });
        let worker = shared.clone();
        std::thread::Builder::new()
            .name("vpnt-update".into())
            .spawn(move || worker.run(fetch))?;
        Ok(Self {
            shared,
            store,
            open: Box::new(open),
            automatic_blocked: false,
            returned: Default::default(),
            #[cfg(test)]
            wakes: Arc::default(),
            #[cfg(test)]
            proof_expired: Arc::default(),
        })
    }

    /// Tests only: the same service with no thread. The test drives the
    /// installation steps itself, on this thread, through the production
    /// calls. The installer is enabled and quiet-capable.
    #[cfg(test)]
    pub(crate) fn with_state_no_threads(
        state: State,
        store: Box<dyn Store>,
        open: impl Fn(String) + 'static,
    ) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            inner: Mutex::new(Inner {
                check: state,
                install: Installation::default(),
            }),
            wake: Condvar::new(),
            stop: AtomicBool::new(false),
        });
        let updates = Self {
            shared,
            store,
            open: Box::new(open),
            automatic_blocked: false,
            returned: Default::default(),
            wakes: Arc::default(),
            proof_expired: Arc::default(),
        };
        updates.shared.lock().install.enable(Box::new(|_| {}), true);
        Ok(updates)
    }

    /// Tests only: the same, loading the records from `store`.
    #[cfg(test)]
    pub(crate) fn start_no_threads(
        mut store: Box<dyn Store>,
        open: impl Fn(String) + 'static,
    ) -> io::Result<Self> {
        let record = store.load().unwrap_or_default();
        let auto = store.load_auto();
        let state = State::new_with_auto(Version::current(), record, auto, Instant::now());
        Self::with_state_no_threads(state, store, open)
    }

    /// Tests only: the shared inner state, on this thread.
    #[cfg(test)]
    pub(crate) fn inner(&self) -> MutexGuard<'_, Inner> {
        self.shared.lock()
    }

    /// Lets this app install what the check finds. Without a thread for it, the
    /// app goes on without it.
    pub fn with_installer(self, kit: impl Kit) -> Self {
        use crate::diagnostic_sink::{BROKER, Sink};
        let log = |line| (&BROKER).record(line);
        let clean_at = Instant::now() + install::CLEAN_AFTER;
        self.with_kit(kit, Box::new(log), clean_at)
    }

    pub(super) fn with_kit(self, kit: impl Kit, log: Log, clean_at: Instant) -> Self {
        // The `auto` mode needs an installer that never asks for a
        // password; on Linux `asks_password` is always true.
        let automatic = !kit.asks_password();
        let shared = self.shared.clone();
        let thread = std::thread::Builder::new()
            .name("vpnt-install".into())
            .spawn(move || install::run(&shared, kit, clean_at));
        if thread.is_ok() {
            self.shared.lock().install.enable(log, automatic);
        }
        self
    }

    pub fn publisher(&self) -> Publisher {
        Publisher(self.shared.clone())
    }

    /// Answers a command about updates; `None` for every other command.
    pub fn dispatch(&mut self, command: &Command) -> Option<Result<(), &'static str>> {
        Some(match command {
            Command::CheckUpdate {} => {
                self.shared.lock().check.request_check();
                self.shared.wake.notify_all();
                Ok(())
            }
            Command::SetUpdateMode { mode } => self.change_mode(*mode),
            Command::SnoozeUpdate { version } => self.change(|state| state.snooze(version)),
            Command::OpenRelease {} => {
                let page = self.shared.lock().check.page();
                page.map(&self.open).ok_or("unavailable")
            }
            Command::InstallUpdate { version } => self.install(|check, install| {
                // Without a package, or a newer version, there is nothing to install.
                install.install(version, check.package())
            }),
            Command::CancelUpdate {} => self.install(|_, install| install.cancel()),
            // The application answers it, because it turns the VPNs off.
            Command::ConfirmUpdate { version, .. } => self.confirmable(version),
            _ => return None,
        })
    }

    fn install<T>(&self, change: impl FnOnce(&State, &mut Installation) -> T) -> T {
        let inner = &mut *self.shared.lock();
        let result = change(&inner.check, &mut inner.install);
        self.shared.wake.notify_all();
        result
    }

    /// Whether `version` waits for its confirmation, as asked by the
    /// person. A quiet installation never confirms this way.
    pub fn confirmable(&self, version: &str) -> Result<(), &'static str> {
        self.shared.lock().install.confirmable(version)
    }

    /// Whether `version` waits for its confirmation, as called by the app
    /// itself. Only the automatic mode confirms a quiet installation.
    pub fn confirmable_by_app(&self, version: &str) -> Result<(), &'static str> {
        self.shared.lock().install.confirmable_by_app(version)
    }

    /// Whether `automatic` has anything to decide about right now: a quiet
    /// run is there, or has just failed, in any mode, since leaving `auto`
    /// has to discard it; or the mode is `auto`, an installer can go
    /// quietly and a package waits that was neither snoozed nor tried. A
    /// quiet run that failed on the screen waits for the person instead. The
    /// actor asks the broker whether it is idle only when this is true, so
    /// the other idle turns cost no broker work.
    pub fn has_something_to_decide(&self) -> bool {
        let inner = self.shared.lock();
        if let Some((_, phase)) = inner.install.quiet() {
            return phase != InstallPhase::Failed;
        }
        if inner.install.has_quiet_failed() {
            return true;
        }
        if self.automatic_blocked
            || inner.check.effective_mode() != Mode::Auto
            || !inner.install.is_automatic()
        {
            return false;
        }
        let Some(package) = inner.check.package() else {
            return false;
        };
        let version = package.version();
        !inner
            .check
            .snoozed()
            .is_some_and(|snoozed| version <= snoozed)
            && !inner.check.tried().is_some_and(|tried| version <= tried)
    }

    /// The next step of the automatic mode, decided without a clock. The
    /// actor calls it on each idle turn. It returns the version to confirm
    /// now, with no VPN needed, only when the installation is quiet,
    /// ready and idle; it starts a quiet installation, discards a stale
    /// one and records `tried` before confirming.
    pub fn automatic(&mut self, idle: bool) -> Option<String> {
        let (result, changed) = self.automatic_decide(idle);
        // Only a started or discarded installation needs the thread.
        // A call that changes nothing neither wakes nor writes.
        if changed {
            #[cfg(test)]
            self.wakes.fetch_add(1, Ordering::SeqCst);
            self.shared.wake.notify_all();
        }
        result
    }

    /// The decision, and whether it started or discarded an installation.
    fn automatic_decide(&mut self, idle: bool) -> (Option<String>, bool) {
        let mut inner = self.shared.lock();
        // A quiet failure before `Disconnecting` is dropped silently by
        // the installation; record it here, once, whatever the mode.
        if let Some(version) = inner.install.take_quiet_failed() {
            if record_tried(self.store.as_mut(), &mut inner, version).is_err() {
                self.automatic_blocked = true;
            }
            return (None, false);
        }
        if self.automatic_blocked
            || inner.check.effective_mode() != Mode::Auto
            || !inner.install.is_automatic()
        {
            // A quiet installation that has disconnected nothing goes
            // away when the mode is no longer `auto`.
            let changed = inner.install.discard_quiet();
            return (None, changed);
        }
        // A version that reached "Depois" also drops its quiet run.
        if let Some((version, phase)) = inner.install.quiet()
            && !matches!(
                phase,
                InstallPhase::Disconnecting | InstallPhase::Installing
            )
            && inner
                .check
                .snoozed()
                .is_some_and(|snoozed| snoozed >= version)
        {
            let changed = inner.install.discard_quiet();
            return (None, changed);
        }
        // A non-quiet installation in course — the person's, in any
        // phase, including `Failed` on the screen — is a barrier:
        // nothing is started, written or woken while it is present.
        if inner.install.quiet().is_none() && inner.install.has_current() {
            return (None, false);
        }
        match inner.install.quiet() {
            Some((_, InstallPhase::Downloading | InstallPhase::Checking)) => {
                // An idle turn does not cancel a download.
                (None, false)
            }
            Some((version, InstallPhase::Ready)) => {
                if inner.check.latest().is_some_and(|latest| latest > version) {
                    // `latest` moved on: drop this one, the next call
                    // starts the new one.
                    let changed = inner.install.discard_quiet();
                    return (None, changed);
                }
                if self.returned.remove(&version) {
                    // Already returned and still in `Ready`: the
                    // confirmation was refused, so drop it.
                    let changed = inner.install.discard_quiet();
                    return (None, changed);
                }
                if inner.check.tried().is_some_and(|tried| version <= tried) {
                    // Already tried by another path: never return it twice.
                    return (None, false);
                }
                let (component, password) = inner
                    .install
                    .quiet_ready()
                    .map(|(_, component, password)| (component, password))
                    .unwrap_or((false, false));
                if component || password {
                    // It would ask for something; the notice stays.
                    let saved = record_tried(self.store.as_mut(), &mut inner, version);
                    let changed = inner.install.discard_quiet();
                    if saved.is_err() {
                        self.automatic_blocked = true;
                    }
                    return (None, changed);
                }
                if !idle {
                    return (None, false);
                }
                // `tried` is written before confirming, so a restart
                // never confirms this version again.
                match record_tried(self.store.as_mut(), &mut inner, version) {
                    Ok(()) => {
                        self.returned.insert(version);
                        (Some(version.to_string()), false)
                    }
                    Err(Failed) => {
                        self.automatic_blocked = true;
                        let changed = inner.install.discard_quiet();
                        (None, changed)
                    }
                }
            }
            Some(_) => (None, false),
            None => {
                if !idle {
                    return (None, false);
                }
                let Some(package) = inner.check.package().cloned() else {
                    return (None, false);
                };
                let version = package.version();
                if inner
                    .check
                    .snoozed()
                    .is_some_and(|snoozed| version <= snoozed)
                    || inner.check.tried().is_some_and(|tried| version <= tried)
                {
                    return (None, false);
                }
                let started = inner
                    .install
                    .install_quiet(&version.to_string(), Some(&package));
                (None, started.is_ok())
            }
        }
    }

    /// The VPNs are going down; `again` are the ones to turn on later.
    pub fn disconnecting(&self, again: Vec<String>) {
        self.install(|_, install| install.disconnecting(again));
    }

    /// Until when the proof that began with `expires` may still come.
    pub fn proof_deadline(&self, expires: Instant) -> Instant {
        #[cfg(test)]
        if self.proof_expired.load(Ordering::Acquire) {
            return Instant::now();
        }
        expires
    }

    /// Every VPN was proved to be off, or that did not happen in time.
    pub fn proved(&self, off: bool) {
        self.install(|_, install| install.proved(off));
    }

    /// Whether VPNs are going down or the app is being replaced: nothing may
    /// change or connect meanwhile.
    pub fn is_busy(&self) -> bool {
        self.shared.lock().install.is_busy()
    }

    /// A quit of the system takes the place of an installation. True during the
    /// swap: the VPNs were proved to be off, and the app leaves at once.
    pub fn give_way(&self) -> bool {
        self.install(|_, install| install.give_way())
    }

    /// The VPNs to turn on after a failure, once.
    pub fn take_returning(&self) -> Vec<String> {
        self.shared.lock().install.take_returning()
    }

    /// Whether the new app is up and this one has to leave, once.
    pub fn take_opened(&self) -> bool {
        self.shared.lock().install.take_opened()
    }

    /// Changes the mode, writing the two records in the order that never
    /// leaves `auto` on without its `notify` record: when `on` turns on
    /// the stored record goes first, when `on` turns off the auto record
    /// goes first. A failed second write leaves the in-memory state at
    /// what the disk says, never at what was asked.
    fn change_mode(&mut self, mode: Mode) -> Result<(), &'static str> {
        let mut inner = self.shared.lock();
        if mode == Mode::Auto && !inner.install.is_automatic() {
            return Err("unsupported");
        }
        let old = inner.check.clone();
        let mut changed = old.clone();
        let now = Instant::now();
        changed.set_mode(mode, now);
        let entering = changed.auto().on && !old.auto().on;
        let leaving = old.auto().on && !changed.auto().on;
        if entering {
            self.store
                .save(&changed.record())
                .map_err(|Failed| "preferences_unavailable")?;
            if self.store.save_auto(&changed.auto()).is_err() {
                // The disk now has the stored record and the old auto
                // record: that is what the next start would read.
                changed.restore_persisted(changed.record(), old.auto(), now);
                inner.check = changed;
                self.shared.wake.notify_all();
                return Err("preferences_unavailable");
            }
        } else if leaving {
            self.store
                .save_auto(&changed.auto())
                .map_err(|Failed| "preferences_unavailable")?;
            if self.store.save(&changed.record()).is_err() {
                // The disk now has the old stored record and the new
                // auto record: that is what the next start would read.
                changed.restore_persisted(old.record(), changed.auto(), now);
                inner.check = changed;
                self.shared.wake.notify_all();
                return Err("preferences_unavailable");
            }
        } else {
            self.store
                .save(&changed.record())
                .map_err(|Failed| "preferences_unavailable")?;
        }
        inner.check = changed;
        self.shared.wake.notify_all();
        Ok(())
    }

    /// Applies one change only after it was saved, so what the app shows is
    /// what the next start will read.
    fn change(
        &mut self,
        change: impl FnOnce(&mut State) -> Result<(), Failed>,
    ) -> Result<(), &'static str> {
        let mut inner = self.shared.lock();
        let mut changed = inner.check.clone();
        change(&mut changed).map_err(|Failed| "unavailable")?;
        self.store
            .save(&changed.record())
            .map_err(|Failed| "preferences_unavailable")?;
        inner.check = changed;
        self.shared.wake.notify_all();
        Ok(())
    }
}

/// Records `tried`, keeping the greatest version, and writes only the
/// auto record. The in-memory state changes only after the write. It
/// takes the store and the inner state apart so the lock on the shared
/// state can be held while the write happens.
fn record_tried(store: &mut dyn Store, inner: &mut Inner, version: Version) -> Result<(), Failed> {
    let mut changed = inner.check.clone();
    changed.record_tried(version);
    store.save_auto(&changed.auto())?;
    inner.check = changed;
    Ok(())
}

impl Drop for Updates {
    fn drop(&mut self) {
        // Set under the lock: each thread is either about to read it or already
        // waiting for the notification.
        let mut inner = self.shared.lock();
        self.shared.stop.store(true, Ordering::Release);
        inner.install.end();
        drop(inner);
        self.shared.wake.notify_all();
    }
}

/// Opens a page built by [`Version::page`] in the user's browser.
pub fn open_page(page: String) {
    const PROGRAM: &str = if cfg!(target_os = "macos") {
        "/usr/bin/open"
    } else {
        "/usr/bin/xdg-open"
    };
    std::thread::spawn(move || {
        let _ = std::process::Command::new(PROGRAM).arg(page).status();
    });
}
