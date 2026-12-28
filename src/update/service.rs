//! The state shared by the window and the control socket, and the threads that
//! make the requests and the installation. No lock is held while they work, so
//! a slow network delays neither a snapshot nor a command.
use super::{
    Failed, Kit, Release, State, Store, UpdateView, Version,
    install::{self, Installation, Log},
    unix_seconds,
};
use crate::bridge::Command;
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

pub(super) struct Inner {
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
        UpdateView {
            installable: inner.install.is_enabled() && inner.check.package().is_some(),
            install: inner.install.view(),
            ..inner.check.view()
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
        let state = State::new(Version::current(), record, Instant::now());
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
            #[cfg(test)]
            proof_expired: Arc::default(),
        })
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
        let shared = self.shared.clone();
        let thread = std::thread::Builder::new()
            .name("vpnt-install".into())
            .spawn(move || install::run(&shared, kit, clean_at));
        if thread.is_ok() {
            self.shared.lock().install.enable(log);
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
            Command::SetUpdateMode { mode } => self.change(|state| {
                state.set_mode(*mode, Instant::now());
                Ok(())
            }),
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

    /// Whether `version` waits for its confirmation.
    pub fn confirmable(&self, version: &str) -> Result<(), &'static str> {
        self.shared.lock().install.confirmable(version)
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
