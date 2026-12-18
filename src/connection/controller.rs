//! Controller workers never run on the UI or the pipe-reader thread. The
//! root helper supplies its own profiles/UID; requests contain no executable,
//! interface, route or configuration paths. Shutdown retains pending cleanup.
mod engine;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod ovpn_route_evidence;
#[cfg(target_os = "linux")]
pub use linux::run_linux;
#[cfg(target_os = "linux")]
use ovpn_route_evidence::Observation;
#[cfg(target_os = "macos")]
mod native;
#[cfg(target_os = "macos")]
pub(crate) use native::ovpn_base::ensure_base as ensure_ovpn_base;
#[cfg(any(target_os = "macos", target_os = "linux", test))]
mod profiles;
mod worker;
use crate::{
    helper::protocol::{AddressConflict, ErrorCode, Step},
    helper::runtime::cleanup::Reason,
    model::{Profile, VpnKind},
    secrets::Credentials,
    session::ConnectionState,
};

#[allow(dead_code)] // The worker consumes this contract in the next slice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AbandonError {
    Unsupported,
    Persist,
    /// A lock taken with `try_lock` was held elsewhere; the same call can
    /// succeed later. Only the journal (i) retries on it.
    Busy,
}
#[cfg(target_os = "macos")]
pub use native::run_ssl;
use std::{
    sync::{Arc, Mutex, atomic::AtomicBool},
    time::{Duration, Instant},
};

/// `step` names where the failure was born; it never changes `state`/`error`.
/// `conflict` is the refused `{address, interface}` pair, and only the
/// address refusal carries it.
#[derive(Debug)]
struct Failure {
    state: ConnectionState,
    error: ErrorCode,
    step: Step,
    conflict: Option<AddressConflict>,
}
impl Failure {
    /// A local failure at `step`: the attempt drops with a backend failure.
    fn at(step: Step) -> Self {
        Self {
            state: ConnectionState::Dropped,
            error: ErrorCode::BackendFailure,
            step,
            conflict: None,
        }
    }
}

/// One privacy-safe line for a macOS `Step::Routes` failure: stable `op`,
/// error `kind` and raw `errno` only — never addresses, routes or secrets.
#[cfg(any(target_os = "macos", test))]
#[allow(dead_code)]
fn routes_failure(op: &str, error: &std::io::Error) -> String {
    let errno = error
        .raw_os_error()
        .map_or_else(|| "none".to_owned(), |errno| errno.to_string());
    format!(
        "vpnt: ovpn routes failed: op={op} kind={:?} errno={errno}",
        error.kind()
    )
}
#[cfg(any(target_os = "macos", test))]
#[allow(dead_code)]
fn routes_failure_kind(op: &str, kind: &str) -> String {
    format!("vpnt: ovpn routes failed: op={op} kind={kind} errno=none")
}
/// Where the macOS native controller's diagnostic lines go. Production
/// records through the engine's `ENGINE` sink — the same sink the engine
/// prepares for `STATE/logs/helper.log` on macOS, falling back to stderr
/// when the preparation fails — so the lines arrive in helper.log like the
/// engine's own lines. Tests inject a sink they prepared, because the
/// global is shared by parallel tests. This is the same seam the Linux
/// controller's `Diagnostics` uses; a later card may unify them.
#[cfg(any(target_os = "macos", test))]
#[allow(dead_code)] // The Linux-test build compiles it without a user.
enum Diagnostics {
    /// The engine's shared `ENGINE` sink.
    Engine,
    /// A prepared sink injected by a test.
    #[cfg(test)]
    Injected(Mutex<crate::diagnostic_sink::StderrSink>),
}

#[cfg(any(target_os = "macos", test))]
#[allow(dead_code)]
impl Diagnostics {
    /// Records one diagnostic line, byte-identical to what the controller's
    /// `eprintln!` used to write. Never blocks: the sink drops a line it
    /// cannot admit.
    fn record(&self, line: String) {
        match self {
            Self::Engine => {
                let mut sink = &crate::diagnostic_sink::ENGINE;
                crate::diagnostic_sink::Sink::record(&mut sink, line);
            }
            #[cfg(test)]
            Self::Injected(sink) => {
                let sink = sink.lock().unwrap_or_else(|error| error.into_inner());
                let mut reference: &crate::diagnostic_sink::StderrSink = &sink;
                crate::diagnostic_sink::Sink::record(&mut reference, line);
            }
        }
    }
}
#[cfg(any(target_os = "macos", test))]
#[allow(dead_code)]
fn log_routes_failure(diagnostics: &Diagnostics, op: &str, error: &std::io::Error) {
    diagnostics.record(routes_failure(op, error));
}
#[cfg(any(target_os = "macos", test))]
#[allow(dead_code)]
fn log_routes_failure_kind(diagnostics: &Diagnostics, op: &str, kind: &str) {
    diagnostics.record(routes_failure_kind(op, kind));
}
trait Attempt {
    fn start(&mut self, canceled: &AtomicBool, expires: Instant) -> Result<(), Failure>;
    /// true only after owned interface discovery and complete route leases.
    fn ready(&mut self) -> Result<bool, Failure>;
    fn phase(&self) -> Option<ConnectionState> {
        None
    }
    /// Changes when a transport restart begins, even if it completes before
    /// the next poll.
    fn restart_epoch(&self) -> u64 {
        0
    }
    fn healthy(&mut self) -> Result<(), Failure>;
    fn probe(&mut self, canceled: &AtomicBool, timeout: Duration) -> Result<bool, Failure>;
    /// Whether the last call to `probe` returned without starting a sample.
    #[cfg(target_os = "linux")]
    fn probe_busy(&self) -> bool {
        false
    }
    /// Stop only owned children; return true only after observed cleanup.
    /// Repeated calls must retain all uncertain resources.
    fn cleanup(&mut self) -> bool;
    /// The attempt's route-evidence observation, when it keeps one; the
    /// default attempt keeps none. The engine installs it into the worker's
    /// cell before the worker runs; prefixes never leave the attempt.
    #[cfg(target_os = "linux")]
    fn route_evidence(&self) -> Option<Arc<Mutex<Observation>>> {
        None
    }
    /// Without a durable inventory, retain the existing cleanup lock.
    #[allow(dead_code)] // The worker is intentionally unchanged in this slice.
    fn abandon(&mut self, _reason: Reason) -> Result<(), AbandonError> {
        Err(AbandonError::Unsupported)
    }
}
trait Factory: Sync {
    type Attempt: Attempt;
    fn profiles(&self) -> Result<Option<Vec<Profile>>, ErrorCode> {
        Ok(None)
    }
    /// Actual capability of this factory. The default is SSL-only; the native
    /// factory advertises IPsec only with its verified context and real ledger.
    fn supports(&self, kind: VpnKind) -> bool {
        kind == VpnKind::Ssl
    }
    /// A rejected or unverified durable fence denies admission before secrets.
    fn cleanup_blocked(&self, _profile: &Profile) -> bool {
        false
    }
    fn verify_cleanup(&self, _profile: &Profile) -> bool {
        false
    }
    fn create(
        &self,
        profile: Profile,
        uid: u32,
        generation: u64,
        credentials: Credentials,
        canceled: Arc<AtomicBool>,
    ) -> Self::Attempt;
    /// Includes failed admissions with no public lease/token.
    fn idle(&self) -> bool;
    /// Whether a live attempt has no journal on disk, for the exit watchdog's
    /// last diagnostic line. Never blocks.
    fn unjournaled(&self) -> bool {
        false
    }
}
#[derive(Clone, Copy)]
struct Timing {
    connect: Duration,
    probe: Duration,
    interval: Duration,
    health: Duration,
    poll: Duration,
}
const CONNECTED_HEALTH_INTERVAL: Duration = Duration::from_secs(1);
impl Default for Timing {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(60),
            probe: Duration::from_secs(5),
            interval: Duration::from_secs(10),
            health: CONNECTED_HEALTH_INTERVAL,
            poll: Duration::from_millis(50),
        }
    }
}

/// Probe cadence shared with one live worker. `SetProbeInterval` replaces the
/// value under the same lock the worker reads, so no new thread or timer is
/// created per update and the next due time is recomputed from the last probe.
#[derive(Clone)]
struct ProbeClock(Arc<Mutex<Duration>>);
impl ProbeClock {
    fn new(interval: Duration) -> Self {
        Self(Arc::new(Mutex::new(interval)))
    }
    fn get(&self) -> Duration {
        *self.0.lock().unwrap_or_else(|error| error.into_inner())
    }
    fn set(&self, interval: Duration) {
        *self.0.lock().unwrap_or_else(|error| error.into_inner()) = interval;
    }
}

#[cfg(test)]
mod routes_failure_tests {
    use super::*;
    use std::io;

    #[test]
    fn io_failure_names_op_kind_and_errno_without_a_message() {
        let error = io::Error::from_raw_os_error(13);
        assert_eq!(
            routes_failure("set_mtu", &error),
            "vpnt: ovpn routes failed: op=set_mtu kind=PermissionDenied errno=13"
        );
    }

    #[test]
    fn io_failure_without_os_error_reports_errno_none() {
        let error = io::Error::new(io::ErrorKind::InvalidData, "203.0.113.7/32");
        assert_eq!(
            routes_failure("journal", &error),
            "vpnt: ovpn routes failed: op=journal kind=InvalidData errno=none"
        );
    }

    #[test]
    fn kind_failure_reports_errno_none() {
        assert_eq!(
            routes_failure_kind("routes_lock", "poisoned"),
            "vpnt: ovpn routes failed: op=routes_lock kind=poisoned errno=none"
        );
    }
}
