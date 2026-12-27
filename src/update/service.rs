//! The state shared by the window and the control socket, and the thread that
//! makes the requests. No lock is held while a request runs, so a slow network
//! delays neither a snapshot nor a command.
use super::{Failed, State, Store, UpdateView, Version, unix_seconds};
use crate::bridge::Command;
use std::{
    io,
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

/// Asks for the version of the latest release. It gives up soon after `stop`
/// is set.
pub trait Fetch: Send {
    fn latest(&mut self, stop: &AtomicBool) -> Result<Version, Failed>;
}

struct Shared {
    state: Mutex<State>,
    wake: Condvar,
    stop: AtomicBool,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn run(&self, mut fetch: impl Fetch) {
        let mut state = self.state();
        while !self.stop.load(Ordering::Acquire) {
            let now = Instant::now();
            if state.begin(now) {
                drop(state);
                let outcome = fetch.latest(&self.stop);
                state = self.state();
                state.finish(Instant::now(), unix_seconds(), outcome);
                continue;
            }
            state = match state.wake_at() {
                Some(at) => {
                    self.wake
                        .wait_timeout(state, at.saturating_duration_since(now))
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
                None => self
                    .wake
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner),
            };
        }
    }
}

/// Reads the snapshot field without owning the service.
pub struct Publisher(Arc<Shared>);

impl Publisher {
    pub fn view(&self) -> UpdateView {
        self.0.state().view()
    }
}

/// The update service. Dropping it asks its thread to stop and does not wait.
pub struct Updates {
    shared: Arc<Shared>,
    store: Box<dyn Store>,
    open: Box<dyn Fn(String)>,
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
            state: Mutex::new(state),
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
        })
    }

    pub fn publisher(&self) -> Publisher {
        Publisher(self.shared.clone())
    }

    /// Answers a command about updates; `None` for every other command.
    pub fn dispatch(&mut self, command: &Command) -> Option<Result<(), &'static str>> {
        Some(match command {
            Command::CheckUpdate {} => {
                self.shared.state().request_check();
                self.shared.wake.notify_one();
                Ok(())
            }
            Command::SetUpdateMode { mode } => self.change(|state| {
                state.set_mode(*mode, Instant::now());
                Ok(())
            }),
            Command::SnoozeUpdate { version } => self.change(|state| state.snooze(version)),
            Command::OpenRelease {} => {
                let page = self.shared.state().page();
                page.map(&self.open).ok_or("unavailable")
            }
            Command::InstallUpdate { .. }
            | Command::ConfirmUpdate { .. }
            | Command::CancelUpdate {} => Err("unsupported"),
            _ => return None,
        })
    }

    /// Applies one change only after it was saved, so what the app shows is
    /// what the next start will read.
    fn change(
        &mut self,
        change: impl FnOnce(&mut State) -> Result<(), Failed>,
    ) -> Result<(), &'static str> {
        let mut state = self.shared.state();
        let mut changed = state.clone();
        change(&mut changed).map_err(|Failed| "unavailable")?;
        self.store
            .save(&changed.record())
            .map_err(|Failed| "preferences_unavailable")?;
        *state = changed;
        self.shared.wake.notify_one();
        Ok(())
    }
}

impl Drop for Updates {
    fn drop(&mut self) {
        // Set under the lock: the thread is either about to read it or already
        // waiting for the notification.
        let state = self.shared.state();
        self.shared.stop.store(true, Ordering::Release);
        drop(state);
        self.shared.wake.notify_one();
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
