//! The installation of the new version inside the running app: one thread of
//! its own brings the package, waits for the confirmation and for the proof
//! that every VPN is off, and swaps the app. What it does to the system goes
//! through [`Kit`].
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod arrival;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod native;
mod record;
mod state;
#[cfg(test)]
mod tests;

#[cfg(target_os = "macos")]
pub use arrival::Former;
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub use arrival::take_swap;
#[cfg(target_os = "linux")]
pub use linux::Native;
#[cfg(all(test, target_os = "macos"))]
pub(super) use native::failure;
#[cfg(target_os = "macos")]
pub use native::{HandOver, Native};
pub(super) use state::{Installation, Log};

use super::{
    Failed, InstallFailure, InstallPhase, InstallTarget, Package, Version, service::Shared,
    unix_seconds,
};
use crate::model::{VpnKind, VpnView};
use serde::{Deserialize, Serialize};
pub(crate) use state::{Decision, Job};
use std::{
    sync::{PoisonError, atomic::AtomicBool},
    time::{Duration, Instant},
};

/// How long after the start the leftovers of former runs are removed.
pub(super) const CLEAN_AFTER: Duration = Duration::from_secs(30);

/// Written before the swap, for the app that starts next. It is a file of the
/// user, so whoever reads it must check it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Swap {
    pub from: Version,
    pub to: Version,
    /// The app that made the swap.
    pub process: u32,
    /// Unix seconds.
    pub at: u64,
    /// The identifiers of the VPNs to turn on again.
    pub again: Vec<String>,
    /// The new version brings another administrator component.
    pub component: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Opened {
    /// The new app is up; this one has to leave.
    Up,
    /// The new app did not open, and does not run any more.
    DidNotOpen,
}

/// What an installation does to the system. Every call may block, and all of
/// them come from the thread of the installation. `None` in the place of a
/// failure means that it was asked to stop.
pub trait Kit: Send + 'static {
    /// A checked copy of the new app. Dropping it removes it.
    type Prepared;
    /// The new app in place, with the former one kept beside it.
    type Installed;

    /// Removes what former runs left, but the package of `keep`.
    fn clean(&mut self, keep: Option<Version>);
    fn prepare(
        &mut self,
        package: &Package,
        progress: &mut dyn FnMut(u64),
        stop: &AtomicBool,
    ) -> Result<Self::Prepared, Option<InstallFailure>>;
    fn changes_component(&mut self, prepared: &Self::Prepared) -> bool;
    /// The system asks for the administrator password to install.
    fn asks_password(&self) -> bool;
    fn write_record(&mut self, swap: &Swap) -> Result<(), Failed>;
    fn remove_record(&mut self);
    fn install(
        &mut self,
        prepared: Self::Prepared,
    ) -> Result<Self::Installed, Option<InstallFailure>>;
    /// Hands over to the new app.
    fn open(&mut self, installed: &Self::Installed) -> Opened;
    fn undo(&mut self, installed: Self::Installed) -> Result<(), Failed>;
    fn finish(&mut self, installed: Self::Installed);
}

/// Whether the app can turn this VPN on by itself. One that asks for an
/// approval on the phone never.
pub fn returns(vpn: &VpnView) -> bool {
    match vpn.profile.kind {
        VpnKind::Ipsec => vpn.has_password && vpn.has_psk,
        VpnKind::Ssl => vpn.has_password,
        VpnKind::Ovpn => false,
    }
}

/// The VPNs that an installation turns off, the same ones as a quit.
pub fn install_targets(vpns: &[VpnView]) -> Vec<InstallTarget> {
    vpns.iter()
        .filter(|vpn| vpn.state.active())
        .map(|vpn| InstallTarget {
            id: vpn.profile.id.clone(),
            name: vpn.profile.name.clone(),
            returns: returns(vpn),
        })
        .collect()
}

impl InstallPhase {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Downloading => "downloading",
            Self::Checking => "checking",
            Self::Ready => "ready",
            Self::Disconnecting => "disconnecting",
            Self::Installing => "installing",
            Self::Failed => "failed",
        }
    }
}

impl InstallFailure {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Download => "download",
            Self::Damaged => "damaged",
            Self::Untrusted => "untrusted",
            Self::System => "system",
            Self::Location => "location",
            Self::Space => "space",
            Self::Install => "install",
            Self::Vpn => "vpn",
            Self::Restart => "restart",
            Self::Canceled => "canceled",
            Self::Denied => "denied",
            Self::Dependency => "dependency",
            Self::Busy => "busy",
        }
    }
}

/// The thread of the installation, until the service ends. `clean_at` is when
/// the leftovers go, unless a preparation comes first.
pub(super) fn run<K: Kit>(shared: &Shared, mut kit: K, clean_at: Instant) {
    let mut clean_at = Some(clean_at);
    let mut inner = shared.lock();
    while !shared.is_ending() {
        let job = inner.install.begin();
        let now = Instant::now();
        if clean_at.is_some_and(|at| job.is_some() || now >= at) {
            clean_at = None;
            let keep = inner.check.latest();
            drop(inner);
            kit.clean(keep);
            inner = shared.lock();
        }
        if let Some(job) = job {
            drop(inner);
            work(shared, &mut kit, job);
            inner = shared.lock();
            inner.install.rest();
            shared.wake.notify_all();
            continue;
        }
        let pause = clean_at.map(|at| at.saturating_duration_since(now));
        inner = match pause {
            Some(pause) => {
                let woken = shared.wake.wait_timeout(inner, pause);
                woken.unwrap_or_else(PoisonError::into_inner).0
            }
            None => shared
                .wake
                .wait(inner)
                .unwrap_or_else(PoisonError::into_inner),
        };
    }
}

/// One installation, from the download to the hand-over.
fn work<K: Kit>(shared: &Shared, kit: &mut K, job: Job) {
    let Job {
        ticket,
        package,
        stop,
    } = job;
    let fail = |reason, detail: &str| shared.lock().install.failed(ticket, reason, detail);
    let mut progress = |bytes| shared.lock().install.arrived(ticket, bytes);
    let prepared = match kit.prepare(&package, &mut progress, &stop) {
        Ok(prepared) => prepared,
        Err(reason) => return fail(reason, ""),
    };
    let component = kit.changes_component(&prepared);
    let password = kit.asks_password();
    let mut inner = shared.lock();
    inner.install.prepared(ticket, component, password);
    let (again, component) = loop {
        let decision = match shared.is_ending() {
            true => Decision::Discard,
            false => inner.install.decision(ticket),
        };
        match decision {
            Decision::Wait => {
                inner = shared
                    .wake
                    .wait(inner)
                    .unwrap_or_else(PoisonError::into_inner);
            }
            Decision::Discard => {
                // Removing the copy takes a while: not with the lock held.
                drop(inner);
                return drop(prepared);
            }
            Decision::Swap { again, component } => break (again, component),
        }
    };
    let from = inner.check.current();
    drop(inner);
    let swap = Swap {
        from,
        to: package.version(),
        process: std::process::id(),
        at: unix_seconds(),
        again,
        component,
    };
    if kit.write_record(&swap).is_err() {
        kit.remove_record();
        return fail(Some(InstallFailure::Install), "");
    }
    let installed = match kit.install(prepared) {
        Ok(installed) => installed,
        Err(reason) => {
            kit.remove_record();
            return fail(reason.or(Some(InstallFailure::Install)), "");
        }
    };
    match kit.open(&installed) {
        Opened::Up => {
            kit.finish(installed);
            shared.lock().install.opened(ticket);
        }
        Opened::DidNotOpen => {
            let undone = kit.undo(installed);
            kit.remove_record();
            let detail = if undone.is_ok() { "" } else { " undo=failed" };
            fail(Some(InstallFailure::Restart), detail);
        }
    }
}
