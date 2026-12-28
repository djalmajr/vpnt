//! One component operation, admitted before an explicit controller handoff.
mod plan;
mod removal;
mod worker;
use crate::localization::Locale;
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Install,
    Remove,
    Enroll,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Receipt {
    Installed { helper_sha256: String },
    Removed { component_present: bool },
    Enrolled,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Untrusted,
    Unavailable,
    Incompatible,
    InvalidReply,
    Expired,
    Canceled,
    Rejected(super::Error),
}
struct State {
    prepared: AtomicBool,
    proceed: AtomicBool,
    stop: AtomicBool,
    finished: AtomicBool,
    published: AtomicBool,
    /// Decided before the thread starts and never changed.
    updating: bool,
    result: Mutex<Option<Result<Receipt, Error>>>,
}
pub struct Operation {
    state: Arc<State>,
}
impl Operation {
    pub fn start(kind: Kind, id: String, locale: Locale, expires: Instant) -> Result<Self, Error> {
        if unsafe { libc::getuid() == 0 || libc::getuid() != libc::geteuid() } {
            return Err(Error::Untrusted);
        }
        let updating = kind == Kind::Install && plan::password_eligible();
        Self::spawn(kind, id, locale, expires, updating, move || {
            plan::Plan::admit(kind, updating)
        })
    }
    fn spawn(
        kind: Kind,
        id: String,
        locale: Locale,
        expires: Instant,
        updating: bool,
        prepare: impl FnOnce() -> Result<plan::Plan, Error> + Send + 'static,
    ) -> Result<Self, Error> {
        if id.is_empty()
            || id.len() > 64
            || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(Error::InvalidReply);
        }
        let remaining = expires.saturating_duration_since(Instant::now());
        if remaining.is_zero() || remaining > Duration::from_secs(600) {
            return Err(Error::Expired);
        }
        let state = Arc::new(State {
            prepared: AtomicBool::new(false),
            proceed: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            finished: AtomicBool::new(false),
            published: AtomicBool::new(false),
            updating,
            result: Mutex::new(None),
        });
        let task = state.clone();
        std::thread::Builder::new()
            .name("vpnt-component".into())
            .spawn(move || worker::run(kind, id, locale, expires, prepare, task))
            .map_err(|_| Error::Unavailable)?;
        Ok(Self { state })
    }
    pub fn prepared(&self) -> bool {
        self.state.prepared.load(Ordering::Acquire)
    }
    /// The component is updated with its own password window, not the Installer.
    pub fn updating(&self) -> bool {
        self.state.updating
    }
    pub fn proceed(&self) {
        self.state.proceed.store(true, Ordering::Release);
    }
    pub fn poll(&mut self) -> Option<Result<Receipt, Error>> {
        self.state.result.lock().ok()?.take()
    }
    pub fn finished(&self) -> bool {
        self.state.finished.load(Ordering::Acquire)
    }
    pub fn close(&mut self) {
        self.state.stop.store(true, Ordering::Release);
    }
    #[cfg(test)]
    pub(crate) fn fixture(
        kind: Kind,
        command: std::process::Command,
        id: String,
        locale: Locale,
        expires: Instant,
    ) -> Result<Self, Error> {
        Self::spawn(kind, id, locale, expires, false, move || {
            Ok(plan::Plan::fixture(kind, command))
        })
    }
    #[cfg(test)]
    pub(crate) fn fixture_update(
        kind: Kind,
        command: std::process::Command,
        package: std::fs::File,
        id: String,
        locale: Locale,
        expires: Instant,
    ) -> Result<Self, Error> {
        Self::spawn(kind, id, locale, expires, true, move || {
            Ok(plan::Plan::fixture_update(kind, command, package))
        })
    }
}
impl Drop for Operation {
    fn drop(&mut self) {
        self.close();
    }
}
fn check(state: &State, expires: Instant) -> Result<(), Error> {
    if state.stop.load(Ordering::Acquire) {
        return Err(Error::Canceled);
    }
    if Instant::now() >= expires {
        return Err(Error::Expired);
    }
    Ok(())
}
fn publish(state: &State, result: Result<Receipt, Error>) {
    if !state.published.swap(true, Ordering::AcqRel)
        && let Ok(mut slot) = state.result.lock()
    {
        *slot = Some(result);
    }
}
#[cfg(test)]
pub(crate) mod tests;
