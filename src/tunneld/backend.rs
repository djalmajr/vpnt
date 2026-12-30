//! Admission, authenticated instance control, and lease recovery.
#[cfg(test)]
use super::network::{admissible_fixture, fixture_network, refuted_fixture};
use super::{
    attest::SystemdAttestor,
    cleanup::{PublicationOutcome, Reservation, Store},
    fortinet_instance::{self, Event},
    fortinet_network::{self, FortinetNetwork, SharedVip, SiblingAuthority},
    handshake::{
        AuthenticatedChannel, Backend, CONTROL_SOCKET_NAME, RECORD_NAME, UnitAttestor,
        UnitIdentity, Writer,
    },
    instance_protocol::{Order, Reply, Start, encode_credentials},
    network::{
        InstallScope, Network, Receipt, SetupCancellation, SiblingLocal, parse_cidr, route_refusal,
        valid_generation, witness,
    },
    observer::{DrainLoss, DrainOutcome, Observer, ProofTracker, round_deadline},
    policy::{Entry, MAX_IPSEC_ROUTES},
    protocol::{
        self, CidrV4, Credentials, ErrorCode, FortinetRequest, Prepare, ProbeBinding, State,
    },
};
#[cfg(test)]
use crate::netlease::{self as netlease, LeaseScope, RouteRange};
use crate::{
    helper::local_socket::Budget,
    netd::iproute::{Backend as NetworkBackend, Existing},
    netlease::{LeaseClaim, LeaseKind, NetworkGuard, NetworkLock},
};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs::{self, DirBuilder, File},
    io,
    net::Ipv4Addr,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// Runtime directory shared with the network writers.
pub(super) const RUNTIME_DIRECTORY: &str = "/run/vpnt";
/// Per-generation private directories live in `<runtime>/tunneld/<generation>`.
/// The unit templates bind that directory read-only into the instance.
pub(super) const INSTANCE_DIRECTORY: &str = "tunneld";
/// The instance units run as root with group 0.
pub(super) const INSTANCE_GID: libc::gid_t = 0;

const SYSTEMCTL: &str = "/usr/bin/systemctl";
const LOCK_DEADLINE: Duration = Duration::from_secs(4);
const START_DEADLINE: Duration = Duration::from_secs(5);
const STOP_DEADLINE: Duration = Duration::from_secs(30);
const ESTABLISHED_TIMEOUT: Duration = Duration::from_secs(35);
// Allow for the instance's bounded VICI cleanup and child termination.
const STOPPED_TIMEOUT: Duration = Duration::from_secs(8);

/// Admit a session and return its running handle.
pub(super) trait Launch: Send + Sync {
    fn launch<'a>(
        &'a self,
        offer: &Prepare,
        grant: &Entry,
        credentials: Credentials,
        authorization: File,
        cancel: &Arc<SetupCancellation>,
    ) -> Result<Box<dyn Running + 'a>, ErrorCode>;

    fn launch_v2<'a>(
        &'a self,
        offer: &Prepare,
        grant: &Entry,
        credentials: Credentials,
        authorization: File,
        cancel: &Arc<SetupCancellation>,
        reservation: &mut Reservation<'_>,
    ) -> Result<Box<dyn Running + 'a>, ErrorCode> {
        let _ = (
            offer,
            grant,
            credentials,
            authorization,
            cancel,
            reservation,
        );
        Err(ErrorCode::Backend)
    }
}

/// One admitted session. Dropping it stops it.
pub(super) trait Running: Send {
    fn state(&self) -> State;
    fn probe_binding(&self, _: Instant) -> io::Result<ProbeBinding> {
        Err(io::Error::other("unconfirmed probe binding"))
    }
    fn peer(&self) -> Option<BorrowedFd<'_>> {
        None
    }
    fn channel_fd(&self) -> Option<BorrowedFd<'_>> {
        None
    }
    /// Stop and clean up. A `CleanupPending` result may be retried.
    fn stop(&mut self) -> State;
    /// Passive netlink observer descriptor, when the session carries one.
    fn watch_fd(&self) -> Option<BorrowedFd<'_>> {
        None
    }
    /// Test-only: the generation of the passive observer the session carries,
    /// when it carries one. Production never reads this; tests use it to check
    /// the transferred evidence against the receipt and lease generation.
    #[cfg(test)]
    fn observer_generation(&self) -> Option<&str> {
        None
    }
    #[cfg(test)]
    fn fortinet_proof_scope(&self) -> Option<&fortinet_network::ActiveScope> {
        None
    }
    /// Completion pipe read end, when a proof round is in flight.
    fn completion_fd(&self) -> Option<BorrowedFd<'_>> {
        None
    }
    /// Whether the idle window since the last valid proof is exhausted.
    fn proof_window_expired(&self, _now: Instant) -> bool {
        false
    }
    /// Whether a proof round is in flight.
    fn proof_pending(&self) -> bool {
        false
    }
    /// Launch a fresh proof round when none is in flight. Returns true when
    /// a round was launched. Returns `Ok(false)` when a launch is deferred
    /// by the minimum spacing: the session then reports
    /// `proof_restart_pending` so the dialogue retries on the short
    /// re-check instead of the quiet fallback cadence.
    fn launch_proof(&mut self, _now: Instant) -> io::Result<bool> {
        Ok(false)
    }
    /// Whether a fresh round is wanted without waiting for the quiet
    /// fallback cadence: the last round was stale, or a launch was
    /// deferred by the minimum spacing.
    fn proof_restart_pending(&self) -> bool {
        false
    }
    /// When the most recent proof round was launched, if any. A pending
    /// restart is due at the minimum interval after this instant.
    fn proof_last_launch(&self) -> Option<Instant> {
        None
    }
    /// Whether the negative-round cap has been reached.
    fn proof_cap_reached(&self) -> bool {
        false
    }
    /// (failed, stale, seconds since the last valid proof) for the session
    /// ended line.
    fn proof_counts(&self, _now: Instant) -> (u32, u32, u64) {
        (0, 0, 0)
    }
    /// Read the round's verdict and apply it. Returns true when the session
    /// must tear down (window or round cap elapsed).
    fn process_completion_wake(&mut self, _now: Instant) -> bool {
        false
    }
    /// Handle an observer wake: drain, count losses and reopen once per
    /// period. Returns true when the session must tear down.
    fn process_observer_wake(&mut self, _now: Instant, _bad_revents: bool) -> bool {
        false
    }
    /// Cancel and reap the in-flight proof worker and its subprocess.
    fn cancel_and_join_proof(&mut self) {}
}

pub(super) fn retry_cleanup(mut attempt: impl FnMut() -> bool) -> bool {
    const ATTEMPTS: usize = 3;
    for count in 0..ATTEMPTS {
        if count != 0 {
            thread::sleep(Duration::from_millis(100));
        }
        if attempt() {
            return true;
        }
    }
    false
}

fn lease_kind(backend: Backend) -> LeaseKind {
    match backend {
        Backend::Ipsec => LeaseKind::Ipsec,
        Backend::Fortinet => LeaseKind::Fortinet,
    }
}

/// Split READY claims into established siblings. Every OpenVPN claim names a
/// helper-owned TUN, so the same inventory read under the lock must show
/// exactly one link carrying its kernel index and exactly one owned TUN under
/// the claim's name with that index; a missing, ambiguous or replaced
/// identity is not an established tunnel and keeps the legacy Busy refusal.
/// An owned helper link that no claim establishes keeps the legacy Busy rule
/// unchanged: it is helper state this daemon cannot prove anything about.
fn corroborated_siblings<'a>(
    ready: &'a [LeaseClaim],
    inventory: &[Existing],
) -> Result<Vec<&'a LeaseClaim>, Failure> {
    let busy = || Failure::new(ErrorCode::Busy, "an OVPN tunnel is present");
    let mut siblings = Vec::with_capacity(ready.len());
    let mut corroborated: Vec<&str> = Vec::new();
    for claim in ready {
        if claim.kind == LeaseKind::Openvpn {
            let index = claim.scope.tun_ifindex.ok_or_else(busy)?;
            // Ambiguity is refusal: when more than one link carries the
            // index, no kernel identity can be trusted for the claim.
            let carriers = inventory
                .iter()
                .filter(|entry| entry.ifindex.get() == index)
                .count();
            let matched = inventory
                .iter()
                .filter(|entry| {
                    entry.owned
                        && entry.is_tun
                        && entry.ifindex.get() == index
                        && entry.name.as_str() == claim.name
                })
                .count();
            if carriers != 1 || matched != 1 {
                return Err(busy());
            }
            corroborated.push(claim.name.as_str());
        }
        siblings.push(claim);
    }
    if inventory
        .iter()
        .any(|entry| entry.owned && !corroborated.contains(&entry.name.as_str()))
    {
        return Err(busy());
    }
    Ok(siblings)
}

/// The destinations of the corroborated helper tunnels this candidate may nest
/// under. A sibling's published destination is authorized only when it is
/// strictly broader than every range of the candidate it overlaps — otherwise
/// the two routes would share a destination, or this session's own route would
/// capture the sibling's traffic — and only for an OpenVPN claim that names the
/// tun it owns. One overlap that is not strict nesting leaves no exception at
/// all: the exception is the kernel's longest-prefix rule and nothing wider.
/// Beside an established sibling the candidate this is compared against holds
/// the local range and the technical peer only — the effects this session is
/// certain to install — because the approved destinations are a ceiling the
/// install judges against the routes the gateway really delivered.
fn nested_helper_routes(
    scope: &crate::netlease::LeaseScope,
    siblings: &[&LeaseClaim],
) -> Vec<fortinet_network::NestedRoute> {
    use crate::netlease::RouteRange;
    use fortinet_network::NestedRoute;
    let mut nested = Vec::new();
    for sibling in siblings
        .iter()
        .copied()
        .filter(|claim| claim.kind == LeaseKind::Openvpn)
    {
        for published in &sibling.scope.routes {
            let overlapping: Vec<&RouteRange> = scope
                .routes
                .iter()
                .filter(|candidate| candidate.overlaps(published))
                .collect();
            if overlapping.is_empty() {
                continue;
            }
            if !overlapping
                .iter()
                .all(|candidate| NestedRoute::new(sibling, published, candidate).is_some())
            {
                return Vec::new();
            }
            // Every overlapping pair was strict nesting, so any of them yields
            // the same destination, owner and device.
            let route = NestedRoute::new(sibling, published, overlapping[0])
                .expect("every pair above was checked");
            if !nested.contains(&route) {
                nested.push(route);
            }
        }
    }
    nested
}

fn fortinet_scope_is_compatible(
    grant: &mut fortinet_network::Grant,
    scope: &crate::netlease::LeaseScope,
    siblings: &[&LeaseClaim],
) -> bool {
    grant.nest_helper_routes(nested_helper_routes(scope, siblings));
    siblings
        .iter()
        .all(|sibling| !grant.conflicts_with_sibling(scope, sibling))
}

#[derive(Clone, Copy)]
pub(super) struct Limits {
    pub lock: Duration,
    pub start: Duration,
    pub stop: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            lock: LOCK_DEADLINE,
            start: START_DEADLINE,
            stop: STOP_DEADLINE,
        }
    }
}

type AcquireLock = Box<dyn Fn(Instant) -> io::Result<NetworkGuard> + Send + Sync>;

pub(super) struct Launcher<N, A> {
    runtime: PathBuf,
    systemctl: PathBuf,
    network: N,
    attestor: A,
    xfrm: Network,
    fortinet: FortinetNetwork,
    lock: AcquireLock,
    pending_cleanup: Mutex<BTreeMap<String, PendingCleanup>>,
    cleanup: Option<Arc<Store>>,
    limits: Limits,
    /// Test-only one-shot fault planted between the build and the write of
    /// the retained evidence, so a refused publication keeps the validated
    /// evidence while the admission fails before the first network effect.
    #[cfg(test)]
    pub(super) witness_write_fault: AtomicBool,
}

/// One generation's unproven cleanup, kept in `Launcher::pending_cleanup`
/// under the generation it belongs to: the map key is the only generation
/// identity, so an entry can never disagree with the generation it proves.
struct PendingCleanup {
    allowed: bool,
    network_recovered: bool,
    /// Shared with the Attempt that registered this pending: set only by a
    /// retry that proved the same generation, never by the registration.
    confirmation: Arc<AtomicBool>,
    /// The v2 managed flag of the attempt that registered this pending: the
    /// retry must honor it, not the kind of the admission doing the retry.
    managed_cleanup: bool,
}

impl<N: NetworkBackend> Launcher<N, SystemdAttestor> {
    pub(super) fn system(network: N, cleanup: Arc<Store>) -> Self {
        Self {
            runtime: PathBuf::from(RUNTIME_DIRECTORY),
            systemctl: PathBuf::from(SYSTEMCTL),
            network,
            attestor: SystemdAttestor,
            xfrm: Network::default(),
            fortinet: FortinetNetwork::default(),
            lock: Box::new(NetworkLock::acquire),
            pending_cleanup: Mutex::default(),
            cleanup: Some(cleanup),
            limits: Limits::default(),
            #[cfg(test)]
            witness_write_fault: AtomicBool::new(false),
        }
    }
}

/// What this attempt has already done, so teardown reverses exactly that.
struct Attempt {
    backend: Backend,
    generation: String,
    unit: String,
    registered: bool,
    directory: bool,
    started: bool,
    /// Shared with the PendingCleanup this attempt registered: presence means
    /// cleanup deferred before start, the flag means a later admission proved
    /// it. Absent on every other path, so no allocation is paid there.
    confirmation: Option<Arc<AtomicBool>>,
    /// A runtime `IPAddressAllow` was requested for the unit: a failed call
    /// may still have written the drop-in, so teardown always reverts it.
    allowed: bool,
    credentials_sent: bool,
    managed_cleanup: bool,
    receipt: Option<Receipt>,
    fortinet: Option<fortinet_network::Receipt>,
    /// Reusable proof scope: the approved transport list kept in memory only.
    approved: Vec<Ipv4Addr>,
    /// Passive netlink observer transferred from setup to the dialogue.
    observer: Option<Observer>,
    /// The minimal in-memory ActiveScope derived from the proven session,
    /// transferred to the session for the Fortinet proof. Never read back
    /// from disk.
    active_scope: Option<fortinet_network::ActiveScope>,
    /// Validated evidence of the accepted selection, retained in memory by
    /// the owner for the cleanup path. Never promoted into the receipt.
    witness: Option<witness::Witness>,
}

impl Attempt {
    fn new(backend: Backend, generation: String) -> Self {
        let kind = match backend {
            Backend::Ipsec => "ipsec",
            Backend::Fortinet => "fortinet",
        };
        let unit = format!("vpnt-tunneld-{kind}@{generation}.service");
        Self {
            backend,
            generation,
            unit,
            registered: false,
            directory: false,
            started: false,
            confirmation: None,
            allowed: false,
            credentials_sent: false,
            managed_cleanup: false,
            receipt: None,
            fortinet: None,
            approved: Vec::new(),
            observer: None,
            active_scope: None,
            witness: None,
        }
    }
}

struct Failure {
    code: ErrorCode,
    cause: String,
}

impl Failure {
    fn new(code: ErrorCode, cause: impl std::fmt::Display) -> Self {
        Self {
            code,
            cause: cause.to_string(),
        }
    }

    fn io(step: &str, error: &io::Error) -> Self {
        let code = if error.kind() == io::ErrorKind::TimedOut {
            ErrorCode::Timeout
        } else {
            ErrorCode::Backend
        };
        Self::new(code, format_args!("{step}: {error}"))
    }
}

// Projection of the canonical policy entry. The offer only supplies a username.
#[derive(Deserialize)]
struct IpsecGrant {
    hostname: String,
    peer_identity: String,
    transport_ipv4: Vec<Ipv4Addr>,
    port: u16,
    route_cidrs: Vec<String>,
}

struct IpsecStart {
    order: Start,
    approved: Vec<Ipv4Addr>,
    credentials: zeroize::Zeroizing<Vec<u8>>,
}

/// Everything the writer needs to admit a Fortinet attempt, from the policy
/// entry and the user's password. The user's request supplied only the username.
struct FortinetStart {
    host: String,
    port: u16,
    username: String,
    certificate_sha256: String,
    remote: Ipv4Addr,
    grant: fortinet_network::Grant,
    credentials: zeroize::Zeroizing<Vec<u8>>,
}

enum Setup {
    Ipsec(IpsecStart),
    Fortinet(FortinetStart),
}

/// A Fortinet setup wait that ended. A timeout also says what had arrived, in
/// booleans only.
fn setup_wait_failure(error: &io::Error, delivered: &fortinet_network::Delivered) -> Failure {
    let mut failure = Failure::io("instance setup event", error);
    if error.kind() == io::ErrorKind::TimedOut {
        failure.cause = format!("{} {}", failure.cause, delivered.arrived());
    }
    failure
}

/// A typed network refusal becomes the fixed category; every other error
/// keeps the existing io projection (Timeout, otherwise Backend).
fn fortinet_failure(step: &str, error: &io::Error) -> Failure {
    if route_refusal(error).is_some() {
        return Failure::new(ErrorCode::FortinetRouteConflict, format!("{step}: {error}"));
    }
    Failure::io(step, error)
}

/// An admission that kept the whole approved range on top of the one proven
/// shared /32: the exact pin the behavior had before stays armed as the
/// protected fallback, together with the siblings the range was compared
/// against, so a planning that finds the range taken can recheck the pinned
/// scope under the same lock without a fresh inventory read.
struct SharedVipAdmission {
    shared: fortinet_network::SharedVip,
    siblings: Vec<LeaseClaim>,
}

/// What an attempt ended with, in the codes the writer's clients know.
fn fatal_code(fatal: &fortinet_network::Fatal) -> ErrorCode {
    use fortinet_instance::Failure as Reported;
    use fortinet_network::Fatal;
    match fatal {
        Fatal::Failure(Reported::CredentialsRejected) => ErrorCode::CredentialsRejected,
        Fatal::Failure(Reported::GatewayTimeout) => ErrorCode::Timeout,
        Fatal::Failure(Reported::LocalAddressDenied) => ErrorCode::FortinetLocalAddressDenied,
        Fatal::Failure(Reported::LoginInterrupted) => ErrorCode::FortinetLoginInterrupted,
        Fatal::InterfaceMismatch | Fatal::Exited { .. } | Fatal::Invalid => ErrorCode::Backend,
    }
}

struct CapturePeer<'a, A> {
    attestor: &'a A,
    cancel: &'a SetupCancellation,
    peer: std::cell::RefCell<Option<OwnedFd>>,
}

impl<A: UnitAttestor> UnitAttestor for CapturePeer<'_, A> {
    fn attest(&self, fd: BorrowedFd<'_>) -> io::Result<UnitIdentity> {
        self.attest_until(fd, Instant::now() + START_DEADLINE)
    }

    fn attest_until(&self, fd: BorrowedFd<'_>, deadline: Instant) -> io::Result<UnitIdentity> {
        self.cancel.check()?;
        let identity = self.attestor.attest_until(fd, deadline)?;
        self.cancel.check()?;
        self.peer.replace(Some(fd.try_clone_to_owned()?));
        Ok(identity)
    }
}

impl<N: NetworkBackend, A: UnitAttestor + Send + Sync> Launcher<N, A> {
    #[allow(
        clippy::too_many_arguments,
        reason = "admission threads attempt, setup, entry, authorization, channel, cancel and reservation through bring_up"
    )]
    fn bring_up(
        &self,
        attempt: &mut Attempt,
        mut setup: Option<Setup>,
        entry: Option<&Entry>,
        authorization: Option<File>,
        channel: &mut Option<AuthenticatedChannel>,
        cancel: &SetupCancellation,
        reservation: Option<&mut Reservation<'_>>,
    ) -> Result<OwnedFd, Failure> {
        cancel.check().map_err(|e| Failure::io("admission", &e))?;
        let guard = (self.lock)(Instant::now() + self.limits.lock).map_err(|error| {
            if error.kind() == io::ErrorKind::TimedOut {
                Failure::new(ErrorCode::Busy, "network write lock is contended")
            } else {
                Failure::io("network write lock", &error)
            }
        })?;
        // The helper inventory is read once under the lock, exactly as the
        // blanket check did. The blanket refusal is now scoped: an owned
        // helper link only keeps the legacy Busy rule when no corroborated
        // OpenVPN claim establishes it as a sibling.
        let inventory = self
            .network
            .existing()
            .map_err(|e| Failure::io("network inventory", &e))?;
        let mut state = guard
            .lease_state()
            .map_err(|e| Failure::io("lease registry", &e))?;
        let present = !state.ready.is_empty() || state.blocks_setup();
        let mut shared_admission = None;
        let recovered = self.retry_pending_generation(&guard).map_err(|error| {
            eprintln!("vpnt-tunneld: pending generation cleanup is unproven: {error}");
            Failure::new(ErrorCode::Busy, "pending generation cleanup is unproven")
        })?;
        if present {
            if recovered {
                // The cleanup pass may have retired entries: the claims are
                // refreshed under the same guard before anything is admitted.
                state = guard
                    .lease_state()
                    .map_err(|e| Failure::io("lease registry", &e))?;
            }
            if !recovered || state.blocks_setup() || !state.ready.is_empty() {
                if state.blocks_setup() {
                    // Pending, legacy and malformed entries never became a
                    // demonstrable claim: they keep failing closed.
                    return Err(Failure::new(
                        ErrorCode::TunnelLeasePresent,
                        "a tunnel lease is present",
                    ));
                }
                shared_admission =
                    self.admit_beside(&guard, attempt, setup.as_mut(), &state.ready, &inventory)?;
            }
        } else if inventory.iter().any(|entry| entry.owned) {
            return Err(Failure::new(ErrorCode::Busy, "an OVPN tunnel is present"));
        }
        cancel
            .check()
            .map_err(|e| Failure::io("generation setup", &e))?;
        // The same admission must not stall on best-effort pruning, and a
        // cancelled admission's scan must not write anything.
        self.prune_completed_receipts(&guard, self.cleanup.as_deref(), Some(cancel));
        let directory = self
            .create_directory(&attempt.generation)
            .map_err(|e| Failure::io("generation directory", &e))?;
        attempt.directory = true;
        match setup.as_mut() {
            Some(Setup::Ipsec(setup)) => {
                let receipt = self
                    .xfrm
                    .plan(
                        &guard,
                        &attempt.generation,
                        setup.order.remote_ipv4,
                        &setup.approved,
                        setup.order.remote_ts.clone(),
                    )
                    .map_err(|e| Failure::io("network admission", &e))?;
                cancel.check().map_err(|e| Failure::io("lease setup", &e))?;
                receipt
                    .save(&directory, &guard)
                    .map_err(|e| Failure::io("network receipt", &e))?;
                // Ensure the generation directory entry itself is durable before spawn.
                File::open(self.runtime.join(INSTANCE_DIRECTORY))
                    .and_then(|dir| dir.sync_all())
                    .map_err(|e| Failure::io("generation directory sync", &e))?;
                attempt.receipt = Some(receipt);
            }
            Some(Setup::Fortinet(setup)) => {
                let receipt = self.plan_fortinet(
                    &guard,
                    &attempt.generation,
                    setup,
                    shared_admission.take(),
                )?;
                cancel.check().map_err(|e| Failure::io("lease setup", &e))?;
                receipt
                    .save(&directory, &guard)
                    .map_err(|e| Failure::io("network receipt", &e))?;
                File::open(self.runtime.join(INSTANCE_DIRECTORY))
                    .and_then(|dir| dir.sync_all())
                    .map_err(|e| Failure::io("generation directory sync", &e))?;
                attempt.fortinet = Some(receipt);
            }
            None => {}
        }
        // A dead writer releases the flock. Only a durable, generation-scoped
        // network receipt and an armed cleanup record may precede a lease.
        if let Some(record) = reservation {
            record
                .arm()
                .map_err(|e| Failure::io("arm cleanup receipt", &e))?;
        }
        // A sync error after creation can still leave the marker.
        attempt.registered = true;
        guard
            .register(&attempt.generation)
            .map_err(|e| Failure::io("lease registration", &e))?;
        // The lease now excludes other network writers. Keep the policy
        // lock until the manager has accepted the unit start request.
        drop(guard);

        let writer = Writer::publish(
            &directory,
            OsStr::new(CONTROL_SOCKET_NAME),
            &attempt.generation,
            attempt.backend,
            INSTANCE_GID,
        )
        .map_err(|e| Failure::io("handshake publication", &e))?;
        // Writer creates the file exclusively in this private directory. Its
        // current API fixes the initial basename; the unit binds RECORD_NAME.
        fs::rename(
            directory.join(&attempt.generation),
            directory.join(RECORD_NAME),
        )
        .map_err(|e| Failure::io("handshake record basename", &e))?;

        // The units deny every address. Open only the frozen transport IPv4 of
        // this generation (the one the Start order carries), at runtime, and
        // before the unit exists as a process.
        if let Some(transport) = match setup.as_ref() {
            Some(Setup::Ipsec(setup)) => Some(setup.order.remote_ipv4),
            Some(Setup::Fortinet(setup)) => Some(setup.remote),
            None => None,
        } {
            let allow = format!("IPAddressAllow={transport}/32");
            let allow_deadline = Instant::now() + self.limits.start;
            let child = cancel
                .start(|| {
                    attempt.allowed = true; // A failed call may still have written the drop-in.
                    spawn_systemctl(
                        &self.systemctl,
                        &["set-property", "--runtime", &attempt.unit, &allow],
                    )
                })
                .map_err(|e| Failure::io("systemctl set-property", &e))?;
            wait_systemctl(child, allow_deadline)
                .map_err(|e| Failure::io("systemctl set-property", &e))?;
        }
        let start_deadline = Instant::now() + self.limits.start;
        let child = cancel
            .start(|| {
                attempt.started = true; // A failed call may still have queued the job.
                spawn_systemctl(
                    &self.systemctl,
                    &["start", "--no-block", "--", &attempt.unit],
                )
            })
            .map_err(|e| Failure::io("systemctl start", &e))?;
        wait_systemctl(child, start_deadline).map_err(|e| Failure::io("systemctl start", &e))?;
        drop(authorization);
        cancel
            .check()
            .map_err(|e| Failure::io("handshake setup", &e))?;
        let attestor = CapturePeer {
            attestor: &self.attestor,
            cancel,
            peer: Default::default(),
        };
        let authenticated = channel.insert(
            writer
                .authenticate(&attestor)
                .map_err(|e| Failure::io("instance authentication", &e))?,
        );
        match setup {
            Some(Setup::Ipsec(setup)) => {
                self.establish(attempt, setup, authenticated, &directory, cancel)?;
            }
            Some(Setup::Fortinet(setup)) => {
                let entry = entry.expect("a Fortinet setup comes with its policy entry");
                self.establish_fortinet(attempt, setup, entry, authenticated, &directory, cancel)?;
            }
            None => {}
        }
        cancel
            .check()
            .map_err(|e| Failure::io("session publication", &e))?;
        let peer = attestor
            .peer
            .into_inner()
            .ok_or_else(|| Failure::new(ErrorCode::Backend, "missing attested peer"))?;
        let mut pollfd = libc::pollfd {
            fd: peer.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll updates one initialized entry for a live descriptor.
        match unsafe { libc::poll(&mut pollfd, 1, 0) } {
            0 => Ok(peer),
            -1 => Err(Failure::io(
                "instance liveness check",
                &io::Error::last_os_error(),
            )),
            _ => Err(Failure::new(
                ErrorCode::Backend,
                "instance exited before publication",
            )),
        }
    }

    /// Durable write of the retained evidence. In test builds only, a
    /// one-shot fault replaces the write so the admission fails with the
    /// validated evidence already retained for the cleanup path after Stop;
    /// production code passes through this seam untouched.
    fn write_witness(
        &self,
        directory: &Path,
        witness: &witness::Witness,
        deadline: Instant,
        cancel: &SetupCancellation,
    ) -> io::Result<()> {
        #[cfg(test)]
        let fault = self.witness_write_fault.swap(false, Ordering::SeqCst);
        #[cfg(not(test))]
        let fault = false;
        if fault {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        witness::write(directory, witness, deadline, cancel)
    }

    /// A registry holding only READY claims is admitted beside them: an
    /// OpenVPN claim establishes a sibling only when the same inventory read
    /// under the lock corroborates its device, a same-kind claim keeps
    /// failing closed, a session without a proved production setup stays
    /// conservative next to any sibling, and a proved session is admitted
    /// only while its candidate scope and every sibling's scope stay
    /// disjoint — `LeaseScope::conflicts` compares reciprocally (route
    /// overlap both ways, gateway capture both ways, DNS collision) and the
    /// check runs before any effect of this admission. A Fortinet attempt beside
    /// an established sibling does not reserve its approved destinations at all,
    /// whatever kind of sibling it is: it compares the range it will hold, the
    /// technical peer, its transports and its DNS, and the destinations are
    /// judged as the routes the gateway really delivers — against the policy
    /// ceiling and against the refreshed claims, with the nesting exception
    /// granted only on the sibling row the install's own snapshot proves. A helper
    /// route that strictly contains the range this session will hold is admitted
    /// with that row recorded as a nesting the planning must prove in the kernel.
    /// A Fortinet attempt that
    /// conflicts only on one IPsec sibling's /32, whose shareability is proved
    /// from the sibling's receipt and kernel, is admitted over its whole
    /// approved range with that one /32 taken from the sibling's claim, and the
    /// exact pin stays armed as the fallback; on every other conflict the range
    /// itself narrows to the pin, as before. The armed fallback is returned for
    /// the planning under the same lock.
    fn admit_beside(
        &self,
        guard: &NetworkGuard,
        attempt: &Attempt,
        setup: Option<&mut Setup>,
        ready: &[LeaseClaim],
        inventory: &[Existing],
    ) -> Result<Option<SharedVipAdmission>, Failure> {
        let siblings = corroborated_siblings(ready, inventory)?;
        if ready
            .iter()
            .any(|claim| claim.kind == lease_kind(attempt.backend))
        {
            // Same-protocol coexistence is not proved production: distinct
            // kernel identifiers (reqid, PPP unit) are trusted across kinds,
            // never within one.
            return Err(Failure::new(
                ErrorCode::TunnelLeasePresent,
                "a tunnel lease is present",
            ));
        }
        // A session without a proved production setup cannot show disjoint
        // scopes: any established sibling keeps blocking it.
        let Some(setup) = setup else {
            return Err(Failure::new(
                ErrorCode::TunnelLeasePresent,
                "a tunnel lease is present",
            ));
        };
        let scope = match &*setup {
            Setup::Ipsec(start) => self
                .xfrm
                .admission_scope(
                    start.order.remote_ipv4,
                    &start.approved,
                    &start.order.remote_ts,
                )
                .map_err(|e| Failure::io("network admission", &e))?,
            // Beside an established sibling the approved destinations are a
            // ceiling, not an effect: nothing is written before the apply, and
            // the delivered selection is held to the policy ceiling and to the
            // refreshed claims there. The peer, the range this session will hold,
            // its transports and its fixed DNS keep the whole reservation, so a
            // sibling still cannot take what this client is about to install, and
            // a sibling of any kind gets the same rule: what the other tunnel
            // publishes is only an effect, and this session has not chosen its
            // routes yet.
            Setup::Fortinet(start) if !siblings.is_empty() => start
                .grant
                .admission_scope_without_destinations()
                .map_err(|e| Failure::io("network admission", &e))?,
            Setup::Fortinet(start) => start
                .grant
                .admission_scope()
                .map_err(|e| Failure::io("network admission", &e))?,
        };
        if !siblings
            .iter()
            .any(|sibling| scope.conflicts(&sibling.scope))
        {
            return Ok(None);
        }

        let conflict = || Failure::new(ErrorCode::TunnelLeasePresent, "a tunnel lease is present");
        // An IPsec attempt has no address to share yet: the negotiated IPv4
        // only arrives after the SA, and this phase cannot name one. What it
        // can still prove is the shape of an established helper route the new
        // tunnel would sit under, so only that overlap is excused here; a
        // sibling's local /32 is shared by no session until that session names
        // it, under the install's own proof.
        if let Setup::Ipsec(_) = &*setup {
            if self
                .xfrm
                .ipsec_beside_is_clear(&scope, &siblings, None, None, None)
                .map_err(|e| Failure::io("network admission", &e))?
            {
                return Ok(None);
            }
            return Err(conflict());
        }
        let Setup::Fortinet(start) = setup else {
            return Err(conflict());
        };
        // A helper tunnel route that strictly contains every range of this
        // candidate it overlaps stays underneath it by the kernel's
        // longest-prefix rule: the attempt keeps its whole approved scope and
        // the planning re-proves each authorized row, over the very device the
        // corroborated claim names, in the kernel snapshot it reads before the
        // first effect. Anything else the claims conflict on — a physical egress
        // captured either way, DNS, the range this session will hold — keeps the
        // refusal, and so does a helper route the kernel does not show in that
        // shape when the planning looks for it. The approved destinations are not
        // part of this comparison: see the note on the scope above.
        if fortinet_scope_is_compatible(&mut start.grant, &scope, &siblings) {
            return Ok(None);
        }
        let mut ipsec = siblings
            .iter()
            .filter(|claim| claim.kind == LeaseKind::Ipsec);
        let sibling = ipsec.next().ok_or_else(conflict)?;
        if ipsec.next().is_some() {
            return Err(conflict());
        }
        // The address is shareable only as this identity: the sibling's own
        // receipt declares it, its claim names it as a /32, and the kernel
        // binding is read now, under the same lock. A lease payload alone
        // proves nothing.
        let shared = self
            .established_ipsec_vip(guard, sibling)
            .map_err(|_| conflict())?;
        // The first authorization keeps the approved range: the whole
        // initial scope — approved destinations, the range, the peer, the
        // transports and the fixed DNS — passes the normal comparison, and
        // the only prefix taken from the sibling is its proven /32.
        start
            .grant
            .share_proven_vip(shared.clone())
            .map_err(|_| conflict())?;
        let scope = start
            .grant
            .admission_scope()
            .map_err(|e| Failure::io("network admission", &e))?;
        if fortinet_scope_is_compatible(&mut start.grant, &scope, &siblings) {
            return Ok(Some(SharedVipAdmission {
                shared,
                siblings: siblings.into_iter().cloned().collect(),
            }));
        }
        // The range overlaps beyond the proven /32: keep the behavior the
        // exact pin already had, and refuse when even that fails.
        start.grant.pin_shared_vip(shared).map_err(|_| conflict())?;
        let scope = start
            .grant
            .admission_scope()
            .map_err(|e| Failure::io("network admission", &e))?;
        if !fortinet_scope_is_compatible(&mut start.grant, &scope, &siblings) {
            return Err(conflict());
        }
        Ok(None)
    }

    /// The Fortinet planning under the admission's lock. A grant admitted
    /// over the whole approved range is planned over it; when the host
    /// inventory takes another part of the range, the exact pin the
    /// admission proved admissible takes over — the pinned scope is checked
    /// against the same siblings once more and the plan runs again, all of
    /// it before any receipt is saved, registered or launched. Any other
    /// refusal keeps its refusal.
    fn plan_fortinet(
        &self,
        guard: &NetworkGuard,
        generation: &str,
        setup: &mut FortinetStart,
        admission: Option<SharedVipAdmission>,
    ) -> Result<fortinet_network::Receipt, Failure> {
        let error = match self
            .fortinet
            .plan(guard, generation, setup.remote, &setup.grant)
        {
            Ok(receipt) => return Ok(receipt),
            Err(error) => error,
        };
        let Some(admission) = admission.filter(|_| fortinet_network::local_scope_overlap(&error))
        else {
            return Err(fortinet_failure("network admission", &error));
        };
        // The whole range is not clear on this host: narrow to the shared
        // /32 and re-run the admission's own check on the pinned scope
        // before the retry. The claims are the ones compared under this
        // same lock; the rerun keeps the ordering the rule demands.
        setup
            .grant
            .pin_shared_vip(admission.shared)
            .map_err(|e| Failure::io("network admission", &e))?;
        let scope = setup
            .grant
            .admission_scope()
            .map_err(|e| Failure::io("network admission", &e))?;
        if admission
            .siblings
            .iter()
            .any(|sibling| setup.grant.conflicts_with_sibling(&scope, sibling))
        {
            return Err(Failure::new(
                ErrorCode::TunnelLeasePresent,
                "a tunnel lease is present",
            ));
        }
        self.fortinet
            .plan(guard, generation, setup.remote, &setup.grant)
            .map_err(|e| fortinet_failure("network admission", &e))
    }

    fn established_ipsec_vip(
        &self,
        guard: &NetworkGuard,
        sibling: &LeaseClaim,
    ) -> io::Result<fortinet_network::SharedVip> {
        if !valid_generation(&sibling.name) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let directory = self.runtime.join(INSTANCE_DIRECTORY).join(&sibling.name);
        require_private(&directory)?;
        let receipt = Receipt::load(&directory, guard)?;
        let address = receipt
            .shareable_vip()
            .filter(|&vip| {
                sibling
                    .scope
                    .routes
                    .iter()
                    .any(|route| route.prefix() == 32 && route.network() == vip)
            })
            .ok_or(io::ErrorKind::InvalidData)?;
        let binding =
            self.xfrm
                .probe_binding(guard, &receipt, Instant::now() + self.limits.lock)?;
        Ok(fortinet_network::SharedVip {
            address,
            interface: receipt.name(),
            ifindex: binding.ifindex().get(),
            if_id: receipt.if_id(),
            generation: sibling.name.clone(),
        })
    }

    /// The one established Fortinet sibling whose proven local /32 this IPsec
    /// session may take: the claim that names the negotiated address is the
    /// trigger, and the sibling's own receipt of the ready generation is the
    /// source of the value. Two siblings naming one address prove nothing about
    /// ownership and refuse; a receipt without a proven address, an interface
    /// identity or a confirmation is not evidence of an established session.
    fn established_fortinet_vip(
        &self,
        guard: &NetworkGuard,
        sibling: &LeaseClaim,
    ) -> io::Result<SiblingLocal> {
        if !valid_generation(&sibling.name) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let directory = self.runtime.join(INSTANCE_DIRECTORY).join(&sibling.name);
        require_private(&directory)?;
        let receipt = fortinet_network::Receipt::load(&directory, guard)?;
        if receipt.generation() != sibling.name {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let (address, interface, ifindex) = receipt
            .proven_local_identity()
            .ok_or(io::ErrorKind::InvalidData)?;
        // The claim of the ready generation must name exactly that /32: a
        // receipt alone, or one whose claim names something else, keeps the
        // address unprotected.
        if !sibling
            .scope
            .routes
            .iter()
            .any(|route| route.prefix() == 32 && route.network() == address)
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(SiblingLocal {
            address,
            interface: interface.to_owned(),
            ifindex,
            generation: sibling.name.clone(),
        })
    }

    /// The sibling whose local host row the negotiated address names, once the
    /// kernel is read under the install's lock: the row and the live marked
    /// link must both be there, or the shared address is refused. Without such
    /// a sibling claim this is `None` and nothing is excused.
    fn shared_fortinet_sibling(
        &self,
        guard: &NetworkGuard,
        siblings: &[LeaseClaim],
        vip: Ipv4Addr,
    ) -> io::Result<Option<SiblingLocal>> {
        let named = siblings.iter().filter(|claim| {
            claim.kind == LeaseKind::Fortinet
                && claim
                    .scope
                    .routes
                    .iter()
                    .any(|route| route.prefix() == 32 && route.network() == vip)
        });
        let owners: Vec<&LeaseClaim> = named.collect();
        let [sibling] = owners.as_slice() else {
            // No claim names the address: there is nothing to share. More than
            // one: no owner is proven, and the address stays a conflict.
            return if owners.is_empty() {
                Ok(None)
            } else {
                Err(io::ErrorKind::InvalidData.into())
            };
        };
        let shared = self.established_fortinet_vip(guard, sibling)?;
        if shared.address != vip || !self.xfrm.sibling_local_is_proven(&shared, None, None)? {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Some(shared))
    }

    /// The second look, under the lock the install effects run under: claims
    /// published, demoted or replaced in the window between the admission
    /// checks and this acquisition must not be walked over. This attempt's
    /// own marker is never a sibling; an OpenVPN claim that lost its device
    /// in the window keeps failing closed.
    fn recheck_siblings(
        &self,
        guard: &NetworkGuard,
        generation: &str,
        backend: Backend,
    ) -> Result<Vec<LeaseClaim>, Failure> {
        let state = guard
            .lease_state()
            .map_err(|e| Failure::io("lease registry", &e))?;
        if !state.malformed.is_empty() {
            return Err(Failure::new(
                ErrorCode::TunnelLeasePresent,
                "a tunnel lease is present",
            ));
        }
        let foreign: Vec<LeaseClaim> = state
            .ready
            .into_iter()
            .filter(|claim| claim.name != generation)
            .collect();
        if foreign
            .iter()
            .any(|claim| claim.kind == lease_kind(backend))
        {
            return Err(Failure::new(
                ErrorCode::TunnelLeasePresent,
                "a tunnel lease is present",
            ));
        }
        let inventory = if foreign.iter().any(|claim| claim.kind == LeaseKind::Openvpn) {
            self.network
                .existing()
                .map_err(|e| Failure::io("network inventory", &e))?
        } else {
            Vec::new()
        };
        corroborated_siblings(&foreign, &inventory)
            .map(|siblings| siblings.into_iter().cloned().collect::<Vec<LeaseClaim>>())
    }

    /// Demote this generation's claim to the empty pending marker before its
    /// own teardown writes: while effects are being undone the scope is not
    /// established, so admissions must treat it as pending cleanup. The
    /// marker is never removed here; a missing one (never published) is an
    /// idempotent no-op and a malformed one stays the registry's fail-closed
    /// problem, refused by `suspend` and left to recovery.
    fn mark_pending(&self, guard: &NetworkGuard, generation: &str) {
        if let Err(error) = guard.suspend(generation)
            && error.kind() != io::ErrorKind::PermissionDenied
        {
            eprintln!("vpnt-tunneld: claim demotion is unproven: {error}");
        }
    }

    fn establish(
        &self,
        attempt: &mut Attempt,
        mut setup: IpsecStart,
        channel: &mut AuthenticatedChannel,
        directory: &Path,
        cancel: &SetupCancellation,
    ) -> Result<(), Failure> {
        let receipt = attempt
            .receipt
            .as_mut()
            .expect("IPsec receipt precedes start");
        setup.order.if_id = receipt.if_id;
        setup.order.reqid = receipt.reqid;
        let start = serde_json::to_vec(&Order::Start(setup.order))
            .map_err(|_| Failure::new(ErrorCode::Backend, "invalid Start order"))?;
        cancel
            .start(|| channel.send(&start))
            .map_err(|e| Failure::io("instance Start", &e))?;
        let sent = cancel.start(|| channel.send(&setup.credentials));
        zeroize::Zeroize::zeroize(&mut setup.credentials);
        sent.map_err(|e| Failure::io("instance credentials", &e))?;
        attempt.credentials_sent = true;
        // One absolute instant from the start of the wait, shared with the
        // confirmation reads and retries below. No new per-attempt deadline.
        let deadline = Instant::now() + ESTABLISHED_TIMEOUT;
        let reply = wait_setup_reply(channel, cancel, deadline)
            .map_err(|e| Failure::io("instance setup reply", &e))?;
        let vip = match reply {
            Reply::Established {
                if_id,
                reqid,
                virtual_ipv4,
                remote_ts,
            } if if_id == receipt.if_id && reqid == receipt.reqid => {
                receipt
                    .select_routes(remote_ts)
                    .map_err(|e| Failure::io("negotiated routes", &e))?;
                virtual_ipv4
            }
            Reply::Failed { code } => return Err(Failure::new(code, "instance failed setup")),
            _ => {
                return Err(Failure::new(
                    ErrorCode::Backend,
                    "unexpected instance setup reply",
                ));
            }
        };
        // The accepted selection is validated once and retained before any
        // network effect. No evidence is derived from an error, and nothing
        // is published before select_routes accepted. The validated proof is
        // conserved in the attempt before the write, so it survives a failed
        // publication and is reused by the cleanup path after Stop; a write
        // failure preserves the setup refusal and leaves the evidence alone.
        let witness_deadline = Instant::now() + self.limits.lock;
        let retained =
            witness::build(receipt, vip).map_err(|e| Failure::io("witness publication", &e))?;
        attempt.witness = Some(retained);
        let publication = self.write_witness(
            directory,
            attempt.witness.as_ref().expect("retained evidence"),
            witness_deadline,
            cancel,
        );
        publication.map_err(|e| Failure::io("witness publication", &e))?;
        let guard = (self.lock)(Instant::now() + self.limits.lock)
            .map_err(|e| Failure::io("network write lock", &e))?;
        // The window between the admission checks and this acquisition may
        // have established a sibling: compare the exact effect scope against
        // the refreshed claims reciprocally before the first install write.
        let siblings = self.recheck_siblings(&guard, &attempt.generation, attempt.backend)?;
        let scope = self
            .xfrm
            .effect_scope(receipt, vip, &setup.approved)
            .map_err(|e| Failure::io("lease scope", &e))?;
        // The effective selection and the current kernel identity, both read
        // under this lock before the first write: an established Fortinet that
        // holds this very address is shared only on the proof of its own
        // receipt, its claim and its live link, and every other comparison of
        // the delivered routes, DNS, transports, peer and egress stands.
        let shared = self
            .shared_fortinet_sibling(&guard, &siblings, vip)
            .map_err(|_| {
                Failure::new(ErrorCode::TunnelLeasePresent, "a tunnel lease is present")
            })?;
        if !self
            .xfrm
            .ipsec_beside_is_clear(
                &scope,
                &siblings.iter().collect::<Vec<_>>(),
                shared.as_ref(),
                Some(deadline),
                Some(cancel),
            )
            .map_err(|e| Failure::io("network admission", &e))?
        {
            return Err(Failure::new(
                ErrorCode::TunnelLeasePresent,
                "a tunnel lease is present",
            ));
        }
        let observer = self
            .xfrm
            .install_checked(
                &guard,
                directory,
                receipt,
                InstallScope {
                    vip,
                    approved: &setup.approved,
                    shared: shared.as_ref(),
                },
                cancel,
                Some(deadline),
            )
            .map_err(|e| Failure::io("configure XFRM network", &e))?;
        // The generation publishes exactly the scope it installed, under its
        // own key: later admissions compare against what it really holds.
        guard
            .publish(&attempt.generation, LeaseKind::Ipsec, &scope)
            .map_err(|e| Failure::io("lease publication", &e))?;
        attempt.approved = setup.approved.clone();
        attempt.observer = observer;
        Ok(())
    }

    /// Start the instance, wait until it observes the PPP link with the routes
    /// and DNS the gateway delivered, then apply what policy accepts.
    fn establish_fortinet(
        &self,
        attempt: &mut Attempt,
        mut setup: FortinetStart,
        entry: &Entry,
        channel: &mut AuthenticatedChannel,
        directory: &Path,
        cancel: &SetupCancellation,
    ) -> Result<(), Failure> {
        let receipt = attempt
            .fortinet
            .as_mut()
            .expect("Fortinet receipt precedes start");
        let (interface, index, gateway) = receipt.binding();
        let deadline = protocol::FortinetDeadline::new()
            .map_err(|e| Failure::io("instance establishment clock", &e))?;
        let start = fortinet_instance::Start {
            host: setup.host.clone(),
            port: setup.port,
            username: setup.username.clone(),
            certificate_sha256: setup.certificate_sha256.clone(),
            fortinet_local_cidr: setup.grant.fortinet_local_cidr,
            interface: interface.to_owned(),
            index,
            gateway,
            ppp_ifname: receipt.ifname.clone(),
            establishment_deadline_ms: deadline.monotonic_ms,
        };
        let start = serde_json::to_vec(&start)
            .map_err(|_| Failure::new(ErrorCode::Backend, "invalid Start order"))?;
        // Each send begins under the cancellation lock, like the IPsec ones.
        cancel
            .start(|| channel.send_until(&start, deadline.instant))
            .map_err(|e| Failure::io("instance Start", &e))?;
        let sent = cancel.start(|| {
            super::network::check_deadline(Some(deadline.instant))?;
            channel.send_until(&setup.credentials, deadline.instant)
        });
        zeroize::Zeroize::zeroize(&mut setup.credentials);
        sent.map_err(|e| Failure::io("instance credentials", &e))?;
        attempt.credentials_sent = true;

        let deadline = deadline.instant;
        let mut delivered = fortinet_network::Delivered::default();
        loop {
            let event = wait_event(channel, cancel, deadline)
                .map_err(|e| setup_wait_failure(&e, &delivered))?;
            delivered.absorb(event);
            if let Some(fatal) = delivered.fatal() {
                return Err(Failure::new(
                    fatal_code(&fatal),
                    format_args!("instance reported {fatal}"),
                ));
            }
            if delivered.ready() {
                break;
            }
        }
        // Whatever is already queued behind the last event counts too: a late
        // `interface_mismatch` must stop the attempt before anything is applied.
        while channel
            .wait_control(Duration::ZERO)
            .map_err(|e| Failure::io("instance setup event", &e))?
        {
            let event = wait_event(channel, cancel, deadline)
                .map_err(|e| Failure::io("instance setup event", &e))?;
            delivered.absorb(event);
        }
        if let Some(fatal) = delivered.fatal() {
            return Err(Failure::new(
                fatal_code(&fatal),
                format_args!("instance reported {fatal}"),
            ));
        }
        cancel
            .check()
            .map_err(|e| Failure::io("configure PPP network", &e))?;
        // Validate the receipt and the namespace before anything else: the
        // observer is armed for exactly this generation and namespace, before
        // the apply begins. The process PPP may have emitted events before
        // the arming; the proof reads what it finds.
        let namespace = fortinet_network::validate_receipt(receipt, directory)
            .map_err(|e| Failure::io("configure PPP network", &e))?;
        // Do not arm, apply, mark the alias or start a new proof with a
        // deadline that has already elapsed.
        super::network::check_deadline(Some(deadline))
            .map_err(|e| Failure::io("establish PPP network", &e))?;
        let mut observer = Observer::arm(namespace, receipt.generation())
            .map_err(|e| Failure::io("arm passive observer", &e))?;
        // The write lock respects the minimum between the local ceiling and
        // the one absolute establishment deadline: the proof may not wait
        // past it.
        super::network::check_deadline(Some(deadline))
            .map_err(|e| Failure::io("configure PPP network", &e))?;
        let lock_deadline = (Instant::now() + self.limits.lock).min(deadline);
        let guard =
            (self.lock)(lock_deadline).map_err(|e| Failure::io("network write lock", &e))?;
        super::network::check_deadline(Some(deadline))
            .map_err(|e| Failure::io("configure PPP network", &e))?;
        // The window between the admission checks and this acquisition may
        // have established a sibling: the claims are refreshed here and the
        // accepted scope is compared inside `apply`, before the first
        // protected write.
        let siblings = self.recheck_siblings(&guard, &attempt.generation, attempt.backend)?;
        let scope = fortinet_network::Scope {
            entry,
            grant: &setup.grant,
            siblings: &siblings,
        };
        self.fortinet
            .apply(&guard, directory, receipt, &delivered, &scope, cancel)
            .map_err(|e| {
                if e.kind() == io::ErrorKind::AlreadyExists {
                    Failure::new(ErrorCode::TunnelLeasePresent, "a tunnel lease is present")
                } else {
                    fortinet_failure("configure PPP network", &e)
                }
            })?;
        if attempt.managed_cleanup {
            super::network::check_deadline(Some(deadline))
                .map_err(|e| Failure::io("mark PPP probe link", &e))?;
            self.fortinet
                .mark_probe_link(&guard, directory, receipt, cancel)
                .map_err(|e| Failure::io("mark PPP probe link", &e))?;
        }
        // The initial confirmation, sharing the one establishment deadline and
        // the aggregate attempt limit. Only after a successful confirmation and
        // with the establishment deadline still valid: the session inherits the
        // observer descriptor, the generation identity, the in-memory receipt
        // and the minimal ActiveScope derived from the proven session.
        self.fortinet
            .confirm_setup(receipt, &setup.grant, &mut observer, cancel, Some(deadline))
            .map_err(|e| fortinet_failure("configure PPP network", &e))?;
        cancel
            .check()
            .and_then(|()| super::network::check_deadline(Some(deadline)))
            .map_err(|e| Failure::io("configure PPP network", &e))?;
        let active_scope = fortinet_network::ActiveScope::from_proven(receipt, &setup.grant)
            .map_err(|e| Failure::io("configure PPP network", &e))?;
        // The generation publishes exactly the scope it confirmed, under its
        // own key: the /32 the session proved, not the approved range that
        // authorized it. Later admissions compare against what it really
        // holds, never against what was attempted or refused.
        let published = receipt
            .published_scope(&setup.grant)
            .map_err(|e| Failure::io("lease publication", &e))?;
        guard
            .publish(&attempt.generation, LeaseKind::Fortinet, &published)
            .map_err(|e| Failure::io("lease publication", &e))?;
        attempt.observer = Some(observer);
        attempt.active_scope = Some(active_scope);
        let report = receipt.report();
        // Counts only: nothing the gateway printed is logged.
        eprintln!(
            "vpnt-tunneld: fortinet network ready: routes accepted {} refused {}, \
             DNS servers {} refused {}",
            report.accepted_routes, report.refused_routes, report.dns_servers, report.refused_dns
        );
        Ok(())
    }

    fn create_directory(&self, generation: &str) -> io::Result<PathBuf> {
        let parent = self.runtime.join(INSTANCE_DIRECTORY);
        match DirBuilder::new().mode(0o700).create(&parent) {
            Ok(()) => {
                fs::set_permissions(&parent, fs::Permissions::from_mode(0o700))?;
                File::open(&self.runtime)?.sync_all()?;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        require_private(&parent)?;
        let directory = parent.join(generation);
        // Exclusive: a generation is never reused.
        DirBuilder::new().mode(0o700).create(&directory)?;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
        require_private(&directory)?;
        Ok(directory)
    }

    #[cfg(test)]
    pub(super) fn recover(&self) -> io::Result<()> {
        self.recover_with(None)
    }

    fn recovery_lease_present(&self, guard: &NetworkGuard, generation: &str) -> io::Result<bool> {
        // Validate the registry under the writer lock before inspecting the
        // matching entry. A different writer's lease proves nothing here.
        if !guard.tunnels_present()? {
            return Ok(false);
        }
        match fs::symlink_metadata(self.runtime.join("tunnel-leases").join(generation)) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    #[cfg(test)]
    fn recover_with(&self, cleanup: Option<&Store>) -> io::Result<()> {
        let guard = (self.lock)(Instant::now() + self.limits.lock)?;
        self.recover_with_guard(&guard, cleanup)
    }

    /// The startup production path: the same recovery proof plus the prune.
    /// Existing proof fixtures keep `recover_with`, which never deletes a
    /// receipt they need to re-read.
    pub(super) fn recover_and_prune(&self, cleanup: Option<&Store>) -> io::Result<()> {
        let guard = (self.lock)(Instant::now() + self.limits.lock)?;
        self.recover_with_guard(&guard, cleanup)?;
        self.prune_completed_receipts(&guard, cleanup, None);
        Ok(())
    }

    /// The whole recovery proof, with the caller's guard held: a private
    /// recovery that never prunes (no destructive removal), for the
    /// startup production path and for fixtures that re-read the receipts.
    fn recover_with_guard(&self, guard: &NetworkGuard, cleanup: Option<&Store>) -> io::Result<()> {
        let parent = self.runtime.join(INSTANCE_DIRECTORY);
        let entries = match require_private(&parent) {
            Ok(()) => Some(fs::read_dir(parent)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        for entry in entries.into_iter().flatten() {
            let entry = entry?;
            let filename = entry.file_name();
            let Some(generation) = filename.to_str().filter(|name| valid_generation(name)) else {
                continue;
            };
            // Startup stays fail-closed: a deferred publication is not a
            // ready outcome, so the recovery is retried instead of
            // admitting the generation.
            if let Some(PublicationOutcome::Deferred) =
                self.recover_generation(guard, &entry.path(), generation, cleanup, None)?
            {
                return Err(io::Error::other("cleanup publication is deferred"));
            }
        }
        if let Some(cleanup) = cleanup {
            cleanup.finish_recovery(|id| self.recovery_lease_present(guard, id.as_str()))?;
        }
        Ok(())
    }

    /// Remove completed network receipts left behind by proven cleanups.
    ///
    /// Best-effort: every failure is diagnosed and never changes the cleanup
    /// result. A generation is eligible only with a valid name, a private
    /// directory, exactly one readable and complete network receipt, an
    /// absent lease of the same generation, no retry pending, and a store (when
    /// present) that is not preserving it. Only the known receipt file is
    /// removed; the directory goes away only when empty.
    fn prune_completed_receipts(
        &self,
        guard: &NetworkGuard,
        cleanup: Option<&Store>,
        cancel: Option<&SetupCancellation>,
    ) {
        // A batch scan must not write for an admission that was just cancelled.
        if cancel.is_some_and(|cancel| cancel.is_cancelled()) {
            return;
        }
        let parent = self.runtime.join(INSTANCE_DIRECTORY);
        let entries = match require_private(&parent) {
            Ok(()) => match fs::read_dir(&parent) {
                Ok(entries) => entries,
                Err(error) => {
                    eprintln!("vpnt-tunneld: pruning skipped: {error}");
                    return;
                }
            },
            // A missing parent (first startup) is a normal state, not an error.
            Err(error) if error.kind() == io::ErrorKind::NotFound => return,
            Err(error) => {
                eprintln!("vpnt-tunneld: pruning skipped: {error}");
                return;
            }
        };
        for entry in entries {
            if cancel.is_some_and(|cancel| cancel.is_cancelled()) {
                return;
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    eprintln!("vpnt-tunneld: pruning skipped: {error}");
                    continue;
                }
            };
            let filename = entry.file_name();
            let Some(generation) = filename.to_str().filter(|name| valid_generation(name)) else {
                continue;
            };
            self.prune_completed_generation(guard, cleanup, generation, &entry.path(), cancel);
        }
    }

    fn prune_completed_generation(
        &self,
        guard: &NetworkGuard,
        cleanup: Option<&Store>,
        generation: &str,
        directory: &Path,
        cancel: Option<&SetupCancellation>,
    ) {
        // Cooperate with the in-flight admission's cancellation.
        if cancel.is_some_and(|cancel| cancel.is_cancelled()) {
            return;
        }
        if self
            .pending_cleanup
            .lock()
            .expect("pending tunnel cleanup")
            .contains_key(generation)
        {
            // A generation the retry is still proving keeps its proof. A
            // sibling's presence in the map never exposes this receipt, and
            // this generation's presence never protects a sibling's.
            return;
        }
        if let Err(error) = require_private(directory) {
            eprintln!("vpnt-tunneld: pruning skipped for {generation}: {error}");
            return;
        }
        let ipsec = absent_receipt(Receipt::load(directory, guard));
        let fortinet = absent_receipt(fortinet_network::Receipt::load(directory, guard));
        let (ipsec, fortinet) = match (ipsec, fortinet) {
            (Ok(ipsec), Ok(fortinet)) => (ipsec, fortinet),
            (Err(error), _) | (_, Err(error)) => {
                eprintln!("vpnt-tunneld: pruning skipped for {generation}: {error}");
                return;
            }
        };
        let is_ipsec = ipsec.is_some();
        let (receipt_name, complete) = match (ipsec, fortinet) {
            (Some(receipt), None) => (crate::tunneld::network::RECEIPT, receipt.complete),
            (None, Some(receipt)) => (fortinet_network::RECEIPT, receipt.complete),
            (None, None) => {
                // A directory whose only content is helper files is a normal
                // state after a prune; nothing to remove.
                return;
            }
            _ => {
                eprintln!("vpnt-tunneld: pruning skipped for {generation}: incomplete receipt set");
                return;
            }
        };
        if !complete {
            eprintln!("vpnt-tunneld: pruning skipped for {generation}: receipt is not complete");
            return;
        }
        match self.recovery_lease_present(guard, generation) {
            Ok(false) => {}
            Ok(true) => {
                eprintln!("vpnt-tunneld: pruning skipped for {generation}: lease still present");
                return;
            }
            Err(error) => {
                eprintln!("vpnt-tunneld: pruning skipped for {generation}: {error}");
                return;
            }
        }
        if let Some(store) = cleanup {
            match store.pruning_eligible(generation) {
                Ok(true) => {}
                Ok(false) => {
                    eprintln!("vpnt-tunneld: pruning skipped for {generation}: store preserves it");
                    return;
                }
                Err(error) => {
                    eprintln!("vpnt-tunneld: pruning skipped for {generation}: {error}");
                    return;
                }
            }
        }
        // Known witness names go before the eligible receipt. Unknown names
        // are never touched; a failure preserves the receipt for the next
        // prune pass.
        if is_ipsec {
            for name in [witness::WITNESS, witness::WITNESS_TEMP] {
                if let Err(error) = fs::remove_file(directory.join(name))
                    && error.kind() != io::ErrorKind::NotFound
                {
                    eprintln!(
                        "vpnt-tunneld: could not prune witness {name} for {generation}: {error}"
                    );
                    return;
                }
            }
        }
        if let Err(error) = fs::remove_file(directory.join(receipt_name)) {
            eprintln!("vpnt-tunneld: could not prune {generation}: {error}");
            return;
        }
        match fs::read_dir(directory) {
            Ok(mut entries) => {
                if entries.next().is_none()
                    && let Err(error) = fs::remove_dir(directory)
                {
                    eprintln!("vpnt-tunneld: could not prune directory for {generation}: {error}");
                }
            }
            Err(error) => {
                eprintln!(
                    "vpnt-tunneld: could not inspect the pruned directory for {generation}: {error}"
                );
            }
        }
    }

    /// Load the durable witness bound to the durable plan. The recovery
    /// path has no in-memory evidence, so the guard is held and the stop is
    /// confirmed by the current path before this runs.
    fn load_witness(
        &self,
        directory: &Path,
        guard: &NetworkGuard,
        receipt: &Receipt,
    ) -> io::Result<Option<witness::Witness>> {
        let deadline = Instant::now() + self.limits.lock;
        witness::load(
            directory,
            guard,
            receipt,
            deadline,
            &SetupCancellation::default(),
        )
    }

    fn recover_generation(
        &self,
        guard: &NetworkGuard,
        directory: &Path,
        generation: &str,
        cleanup: Option<&Store>,
        mut pending: Option<&mut PendingCleanup>,
    ) -> io::Result<Option<PublicationOutcome>> {
        let confirmation = pending
            .as_deref()
            .map(|pending| pending.confirmation.clone());
        let expect_record = pending
            .as_deref()
            .is_some_and(|pending| pending.managed_cleanup);
        require_private(directory)?;
        // A generation under recovery never presents its scope as
        // established: its claim is demoted to the pending marker before any
        // cleanup effect, exactly as the live teardown does.
        self.mark_pending(guard, generation);
        let ipsec = absent_receipt(Receipt::load(directory, guard))?;
        let fortinet = absent_receipt(fortinet_network::Receipt::load(directory, guard))?;
        // An unreadable cleanup record cannot establish a staged plan.
        // Still clean a valid network receipt and surface the read error
        // when publishing the cleanup result.
        // The no-lease staged retirement is reserved to a receipt that is
        // provably the plan itself; a partial receipt with effect signals
        // follows the existing teardown and only gains `complete` after proof.
        let staged = (ipsec.is_some() || fortinet.is_some())
            && cleanup.is_some_and(|store| store.preparing_network(generation).unwrap_or(false))
            && !self.recovery_lease_present(guard, generation)?
            && pre_effect_receipt(&ipsec, &fortinet);
        match (ipsec, fortinet) {
            (Some(mut receipt), None) => {
                if !receipt.complete {
                    if !staged {
                        self.prepare_recovery(Backend::Ipsec, generation, pending.as_deref_mut())?;
                        // The producer stop is confirmed by the current path
                        // before the evidence is consulted, and only under
                        // the guard. The durable receipt is the authority:
                        // a receipt that has advanced past the publication
                        // moment (effect signals, link intent or a set VIP)
                        // is the later intact record and governs the cleanup
                        // alone. The witness is consulted only for a
                        // pre-effect receipt — the generation's publication
                        // record — so the cleanup can be restricted to the
                        // accepted publication-time selection. Absence keeps
                        // the compatible path; a broken read fails the proof
                        // instead of cleaning without evidence.
                        let evidence = if receipt.pre_effect_plan() {
                            self.load_witness(directory, guard, &receipt)?
                        } else {
                            None
                        };
                        self.xfrm
                            .clean(guard, directory, &receipt, evidence.as_ref())?;
                    }
                    receipt.complete = true;
                    receipt.save(directory, guard)?;
                }
            }
            (None, Some(mut receipt)) => {
                if !receipt.complete {
                    if !staged {
                        self.prepare_recovery(
                            Backend::Fortinet,
                            generation,
                            pending.as_deref_mut(),
                        )?;
                        self.fortinet.clean(guard, directory, &receipt)?;
                    }
                    receipt.complete = true;
                    receipt.save(directory, guard)?;
                }
            }
            (None, None) => return Ok(None),
            (Some(_), Some(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ambiguous network recovery receipt",
                ));
            }
        }
        if let Some(retry) = pending {
            retry.network_recovered = true;
        }
        guard.withdraw(generation)?;
        let outcome = if let Some(cleanup) = cleanup {
            Some(cleanup.recovered(generation, confirmation.as_ref(), expect_record)?)
        } else {
            None
        };
        Ok(outcome)
    }

    fn prepare_recovery(
        &self,
        backend: Backend,
        generation: &str,
        pending: Option<&mut PendingCleanup>,
    ) -> io::Result<()> {
        let mut attempt = Attempt::new(backend, generation.to_owned());
        // Startup has no live stop evidence. An in-process retry only exists
        // once the unit was stopped or the start was never requested.
        if pending.is_none() {
            self.stop_unit(&attempt)?;
        }
        attempt.allowed = pending.as_ref().is_none_or(|pending| pending.allowed);
        self.revert_unit(&mut attempt)?;
        if let Some(pending) = pending {
            pending.allowed = false;
        }
        Ok(())
    }

    /// Prove and publish every pending generation, each on its own entry.
    /// The publication is separated from the proof: a deferred final write
    /// leaves the retry registered in the Store with the observer attached,
    /// and the confirmation is marked only once Stopped is durable. v1
    /// attempts carry their own confirmation directly off the network proof.
    /// The pass is fail-closed: an entry whose proof fails stays registered
    /// and the error aborts the admission, exactly as the single pending did;
    /// entries already proved keep their release. The result reports whether
    /// any pending generation still held its lease at the retry, the value
    /// the single-pending pass returned.
    fn retry_pending_generation(&self, guard: &NetworkGuard) -> io::Result<bool> {
        let mut pending = self.pending_cleanup.lock().expect("pending tunnel cleanup");
        let mut present = false;
        for generation in pending.keys().cloned().collect::<Vec<_>>() {
            let Some(retry) = pending.get_mut(&generation) else {
                continue;
            };
            // The distinction is per attempt, not per retrying admission: only a
            // v2 pending consults the Store. A v1 pending confirms off the network
            // proof alone, with no record consulted.
            let cleanup = if retry.managed_cleanup {
                self.cleanup.as_deref()
            } else {
                None
            };
            let confirmation = retry.confirmation.clone();
            let lease_present = self.recovery_lease_present(guard, &generation)?;
            present |= lease_present;
            let outcome = if lease_present {
                let parent = self.runtime.join(INSTANCE_DIRECTORY);
                require_private(&parent)?;
                let outcome = self.recover_generation(
                    guard,
                    &parent.join(&generation),
                    &generation,
                    cleanup,
                    Some(retry),
                )?;
                if self.recovery_lease_present(guard, &generation)? {
                    return Err(io::Error::other(
                        "pending generation lacks a network receipt",
                    ));
                }
                outcome
            } else if retry.network_recovered {
                // Retry the lease directory sync and publication without touching
                // XFRM. The completed network receipt was saved before withdrawal.
                guard.withdraw(&generation)?;
                if let Some(cleanup) = cleanup {
                    Some(cleanup.recovered(&generation, Some(&confirmation), true)?)
                } else {
                    None
                }
            } else {
                // The lease is gone and no recovery was attempted: keep the
                // existing refusal-path behavior — never confirm anything.
                pending.remove(&generation);
                continue;
            };
            match outcome {
                Some(_) => {
                    // The Store holds the observer (or the write succeeded): the
                    // entry is released only once this proof closed.
                    pending.remove(&generation);
                }
                None => {
                    // No Store: the confirmation is derived from the network
                    // proof alone, as before.
                    confirmation.store(true, Ordering::Release);
                    pending.remove(&generation);
                }
            }
        }
        Ok(present)
    }

    fn with_cleanup_guard(
        &self,
        attempt: &mut Attempt,
        clean: impl FnOnce(&mut Attempt, &NetworkGuard) -> io::Result<()>,
    ) -> io::Result<()> {
        let guard = (self.lock)(Instant::now() + self.limits.lock)?;
        if let Some(confirmation) = &attempt.confirmation
            && !self.recovery_lease_present(&guard, &attempt.generation)?
        {
            // A new admission already retired this generation. Its old
            // dialogue must not touch the replacement's network objects.
            if confirmation.load(Ordering::Acquire) {
                // A proven retry confirms the cleanup: the old dialogue
                // closes on the in-memory confirmation without the receipt
                // file, never on anything else.
                return Ok(());
            }
            let directory = self
                .runtime
                .join(INSTANCE_DIRECTORY)
                .join(&attempt.generation);
            let complete = match attempt.backend {
                Backend::Ipsec => Receipt::load(&directory, &guard)?.complete,
                Backend::Fortinet => fortinet_network::Receipt::load(&directory, &guard)?.complete,
            };
            return if complete {
                Ok(())
            } else {
                Err(io::Error::other(
                    "deferred cleanup lacks a completed network receipt",
                ))
            };
        }
        let result = clean(attempt, &guard);
        let mut pending = self.pending_cleanup.lock().expect("pending tunnel cleanup");
        if result.is_err() && attempt.registered && !attempt.started {
            // Reuse the same confirmation when this attempt repeats the failure
            // and registers the same pending again: the one the attempt shares
            // with the pending stays the one the retry will mark. Keyed by
            // generation, so registering this attempt never overwrites a
            // sibling's pending proof.
            let confirmation = attempt
                .confirmation
                .get_or_insert_with(|| Arc::new(AtomicBool::new(false)))
                .clone();
            pending.insert(
                attempt.generation.clone(),
                PendingCleanup {
                    allowed: attempt.allowed,
                    network_recovered: false,
                    confirmation,
                    managed_cleanup: attempt.managed_cleanup,
                },
            );
        } else {
            // A proven cleanup releases only its own generation's entry; a
            // sibling's pending proof is never consumed here.
            pending.remove(&attempt.generation);
        }
        result
    }

    fn stop_unit(&self, attempt: &Attempt) -> io::Result<()> {
        run_systemctl(
            &self.systemctl,
            &["stop", "--", &attempt.unit],
            self.limits.stop,
        )
    }

    /// Remove the runtime drop-in that opened the transport address. Only after
    /// the unit is stopped; a failure leaves `allowed` set so a retry repeats it.
    fn revert_unit(&self, attempt: &mut Attempt) -> io::Result<()> {
        if attempt.allowed {
            run_systemctl(
                &self.systemctl,
                &["revert", "--", &attempt.unit],
                self.limits.stop,
            )?;
            attempt.allowed = false;
        }
        Ok(())
    }

    fn teardown(&self, attempt: &mut Attempt, channel: Option<AuthenticatedChannel>) -> bool {
        let result = if attempt.receipt.is_some() {
            self.teardown_ipsec(attempt, channel)
        } else if attempt.fortinet.is_some() {
            self.teardown_fortinet(attempt, channel)
        } else {
            drop(channel);
            self.teardown_before_ipsec(attempt)
        };
        if let Err(error) = result {
            eprintln!("vpnt-tunneld: cleanup is unproven: {error}");
            return false;
        }
        true
    }

    fn teardown_ipsec(
        &self,
        attempt: &mut Attempt,
        channel: Option<AuthenticatedChannel>,
    ) -> io::Result<()> {
        let directory = self
            .runtime
            .join(INSTANCE_DIRECTORY)
            .join(&attempt.generation);
        // The lease remains registered while the supervisor settles. Send
        // Stop before waiting for the network writer lock.
        let stopped = match channel.filter(|_| attempt.credentials_sent) {
            Some(mut channel) => {
                let stopped = stop_instance(&mut channel);
                if !matches!(stopped, Ok(Reply::Stopped {})) {
                    eprintln!("vpnt-tunneld: instance did not confirm Stop: {stopped:?}");
                }
                matches!(stopped, Ok(Reply::Stopped {}))
            }
            None => false,
        };
        self.with_cleanup_guard(attempt, |attempt, guard| {
            // The claim is demoted to the pending marker before the first
            // teardown effect: while the effects are being undone the scope
            // is not established, and a failed settlement must leave it
            // pending, never ready and never missing.
            self.mark_pending(guard, &attempt.generation);
            if attempt.started && !stopped {
                self.stop_unit(attempt)?;
                attempt.started = false;
            }
            let receipt = attempt
                .receipt
                .as_mut()
                .expect("IPsec cleanup has a receipt");
            let clean = if receipt.complete {
                Ok(())
            } else {
                self.xfrm.clean_interface(guard, &directory, receipt)
            };
            // Even when a network read or delete failed, stop the producer.
            if attempt.started {
                self.stop_unit(attempt)?;
                attempt.started = false;
            }
            let reverted = self.revert_unit(attempt);
            clean?;
            reverted?;
            let receipt = attempt
                .receipt
                .as_mut()
                .expect("IPsec cleanup has a receipt");
            if !receipt.complete {
                if attempt.credentials_sent {
                    // The owner retains the accepted evidence in memory: it
                    // narrows the XFRM cleanup keys to the same generation.
                    self.xfrm
                        .clean_stopped_xfrm(guard, receipt, attempt.witness.as_ref())?;
                } else {
                    self.xfrm.verify_xfrm_clear(receipt)?;
                }
                receipt.complete = true;
                if let Err(error) = receipt.save(&directory, guard) {
                    receipt.complete = false;
                    return Err(error);
                }
            }
            guard.withdraw(&attempt.generation)
        })
    }

    /// Stop the instance (it stops the client and reports `exited`), stop the
    /// unit whatever it answered, remove what the receipt says was attempted,
    /// prove it is gone, and only then withdraw the lease.
    fn teardown_fortinet(
        &self,
        attempt: &mut Attempt,
        channel: Option<AuthenticatedChannel>,
    ) -> io::Result<()> {
        let directory = self
            .runtime
            .join(INSTANCE_DIRECTORY)
            .join(&attempt.generation);
        // The lease remains registered while the instance settles. Send Stop
        // before waiting for the network writer lock, and only when the
        // credential was sent: before that the instance only waits for it.
        if let Some(mut channel) = channel.filter(|_| attempt.credentials_sent) {
            let stopped = channel
                .send(&[fortinet_instance::MESSAGE_STOP])
                .and_then(|()| wait_exited(&mut channel, Instant::now() + STOPPED_TIMEOUT));
            if let Err(error) = stopped {
                eprintln!("vpnt-tunneld: instance did not confirm Stop: {error}");
            }
        }
        self.with_cleanup_guard(attempt, |attempt, guard| {
            // The claim is demoted to the pending marker before the first
            // teardown effect, exactly as in the IPsec settlement.
            self.mark_pending(guard, &attempt.generation);
            // The unit is stopped even when the instance confirmed: that is what
            // proves no client or pppd outlives the attempt.
            if attempt.started {
                self.stop_unit(attempt)?;
                attempt.started = false;
            }
            let reverted = self.revert_unit(attempt);
            let receipt = attempt
                .fortinet
                .as_mut()
                .expect("Fortinet cleanup has a receipt");
            let clean = if receipt.complete {
                Ok(())
            } else {
                self.fortinet.clean(guard, &directory, receipt)
            };
            clean?;
            reverted?;
            let receipt = attempt
                .fortinet
                .as_mut()
                .expect("Fortinet cleanup has a receipt");
            if !receipt.complete {
                receipt.complete = true;
                if let Err(error) = receipt.save(&directory, guard) {
                    receipt.complete = false;
                    return Err(error);
                }
            }
            guard.withdraw(&attempt.generation)
        })
    }

    fn teardown_before_ipsec(&self, attempt: &mut Attempt) -> io::Result<()> {
        if attempt.started {
            self.stop_unit(attempt)?;
            attempt.started = false;
        }
        self.revert_unit(attempt)?;
        let removed = if attempt.directory {
            match fs::remove_dir_all(
                self.runtime
                    .join(INSTANCE_DIRECTORY)
                    .join(&attempt.generation),
            ) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                result => result,
            }
        } else {
            Ok(())
        };
        if attempt.registered {
            let guard = (self.lock)(Instant::now() + self.limits.lock)?;
            guard.withdraw(&attempt.generation)?;
        }
        removed
    }

    fn launch_backend<'a>(
        &'a self,
        backend: Backend,
        setup: Option<Setup>,
        entry: Option<&Entry>,
        authorization: Option<File>,
        cancel: &SetupCancellation,
        reservation: Option<&mut Reservation<'_>>,
    ) -> Result<Box<dyn Running + 'a>, ErrorCode> {
        let generation = match reservation.as_ref() {
            Some(record) => record.generation().as_str().to_owned(),
            None => generation().map_err(|error| {
                eprintln!("vpnt-tunneld: could not draw a generation: {error}");
                ErrorCode::Backend
            })?,
        };
        let managed_cleanup = reservation.is_some();
        let mut attempt = Attempt::new(backend, generation);
        attempt.managed_cleanup = managed_cleanup;
        let mut channel = None;
        let state = if setup.is_some() {
            State::NetworkReady
        } else {
            State::Starting
        };
        match self.bring_up(
            &mut attempt,
            setup,
            entry,
            authorization,
            &mut channel,
            cancel,
            reservation,
        ) {
            Ok(peer) => {
                let mut attempt = attempt;
                let observer = attempt.observer.take();
                let approved = attempt.approved.clone();
                let proof_tracker = observer
                    .as_ref()
                    .map(|_| ProofTracker::new(&attempt.generation, Instant::now()));
                Ok(Box::new(Session {
                    launcher: self,
                    attempt,
                    channel,
                    peer: Some(peer),
                    state,
                    approved,
                    observer,
                    proof_tracker,
                    current_proof: None,
                    test_runner: None,
                    #[cfg(test)]
                    proof_fixture: None,
                }))
            }
            Err(failure) => {
                eprintln!("vpnt-tunneld: admission ended: {}", failure.cause);
                if cancel.is_cancelled() {
                    let mut attempt = attempt;
                    let observer = attempt.observer.take();
                    let approved = attempt.approved.clone();
                    let proof_tracker = observer
                        .as_ref()
                        .map(|_| ProofTracker::new(&attempt.generation, Instant::now()));
                    let mut session = Session {
                        launcher: self,
                        attempt,
                        channel,
                        peer: None,
                        state,
                        approved,
                        observer,
                        proof_tracker,
                        current_proof: None,
                        test_runner: None,
                        #[cfg(test)]
                        proof_fixture: None,
                    };
                    if !managed_cleanup {
                        session.stop();
                    }
                    return Ok(Box::new(session));
                }
                let stopped = if managed_cleanup {
                    retry_cleanup(|| self.teardown(&mut attempt, channel.take()))
                } else {
                    self.teardown(&mut attempt, channel)
                };
                Err(if stopped {
                    failure.code
                } else {
                    ErrorCode::CleanupPending
                })
            }
        }
    }
}

/// A loaded receipt qualifies for the no-lease staged retirement only when
/// it is the plan that precedes the first effect, never a partial receipt
/// with effect signals.
fn pre_effect_receipt(
    ipsec: &Option<Receipt>,
    fortinet: &Option<fortinet_network::Receipt>,
) -> bool {
    match (ipsec, fortinet) {
        (Some(receipt), None) => receipt.pre_effect_plan(),
        (None, Some(receipt)) => receipt.pre_effect_plan(),
        _ => false,
    }
}

fn absent_receipt<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(receipt) => Ok(Some(receipt)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn receive_event(channel: &mut AuthenticatedChannel, deadline: Instant) -> io::Result<Event> {
    let bytes = channel.receive_until(deadline)?;
    if bytes.first() != Some(&b'{') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected instance event object",
        ));
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid instance event"))
}

/// Read events until the instance says it exited.
fn wait_exited(channel: &mut AuthenticatedChannel, deadline: Instant) -> io::Result<()> {
    loop {
        if matches!(receive_event(channel, deadline)?, Event::Exited { .. }) {
            return Ok(());
        }
    }
}

/// Wait for one event, polling so that a client cancellation is seen within a
/// poll interval, as `wait_setup_reply` does for the IPsec reply.
fn wait_event(
    channel: &mut AuthenticatedChannel,
    cancel: &SetupCancellation,
    deadline: Instant,
) -> io::Result<Event> {
    let budget = Budget::until(deadline, Some(cancel.flag()))?;
    loop {
        let wait = budget.poll_timeout()?;
        if channel.wait_control(Duration::from_millis(wait as u64))? {
            cancel.check()?;
            return receive_event(channel, deadline);
        }
    }
}

fn wait_setup_reply(
    channel: &mut AuthenticatedChannel,
    cancel: &SetupCancellation,
    deadline: Instant,
) -> io::Result<Reply> {
    let budget = Budget::until(deadline, Some(cancel.flag()))?;
    loop {
        let wait = budget.poll_timeout()?;
        if channel.wait_control(Duration::from_millis(wait as u64))? {
            cancel.check()?;
            return receive_reply(channel, deadline);
        }
    }
}

fn stop_instance(channel: &mut AuthenticatedChannel) -> io::Result<Reply> {
    channel.send(br#"{"op":"stop"}"#)?;
    let deadline = Instant::now() + STOPPED_TIMEOUT;
    match receive_reply(channel, deadline)? {
        // The supervisor can establish just as Stop overtakes it.
        Reply::Established { .. } => receive_reply(channel, deadline),
        reply => Ok(reply),
    }
}

fn receive_reply(channel: &mut AuthenticatedChannel, deadline: Instant) -> io::Result<Reply> {
    let bytes = channel.receive_until(deadline)?;
    if bytes.first() != Some(&b'{') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected instance reply object",
        ));
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid instance reply"))
}

impl<N: NetworkBackend, A: UnitAttestor + Send + Sync> Launch for Launcher<N, A> {
    fn launch<'a>(
        &'a self,
        offer: &Prepare,
        grant: &Entry,
        credentials: Credentials,
        authorization: File,
        cancel: &Arc<SetupCancellation>,
    ) -> Result<Box<dyn Running + 'a>, ErrorCode> {
        self.launch_for(offer, grant, credentials, authorization, cancel, None)
    }

    fn launch_v2<'a>(
        &'a self,
        offer: &Prepare,
        grant: &Entry,
        credentials: Credentials,
        authorization: File,
        cancel: &Arc<SetupCancellation>,
        reservation: &mut Reservation<'_>,
    ) -> Result<Box<dyn Running + 'a>, ErrorCode> {
        self.launch_for(
            offer,
            grant,
            credentials,
            authorization,
            cancel,
            Some(reservation),
        )
    }
}

impl<N: NetworkBackend, A: UnitAttestor + Send + Sync> Launcher<N, A> {
    fn launch_for<'a>(
        &'a self,
        offer: &Prepare,
        grant: &Entry,
        credentials: Credentials,
        authorization: File,
        cancel: &SetupCancellation,
        reservation: Option<&mut Reservation<'_>>,
    ) -> Result<Box<dyn Running + 'a>, ErrorCode> {
        let request = match offer {
            Prepare::Ipsec(request) => request,
            Prepare::Fortinet(request) => {
                return self.launch_fortinet(
                    request,
                    grant,
                    &credentials,
                    authorization,
                    cancel,
                    reservation,
                );
            }
        };
        let grant: IpsecGrant = serde_json::to_value(grant)
            .and_then(serde_json::from_value)
            .map_err(|_| ErrorCode::Backend)?;
        let remote_ts: Vec<CidrV4> = grant
            .route_cidrs
            .iter()
            .map(|r| parse_cidr(r))
            .collect::<io::Result<_>>()
            .map_err(|_| ErrorCode::PermissionDenied)?;
        if !(1..=MAX_IPSEC_ROUTES).contains(&remote_ts.len()) || grant.port != 500 {
            return Err(ErrorCode::PermissionDenied);
        }
        cancel.check().map_err(|_| ErrorCode::Backend)?;
        let remote_ipv4 = self
            .xfrm
            .resolve(&grant.hostname, &grant.transport_ipv4)
            .map_err(|error| {
                eprintln!("vpnt-tunneld: policy transport selection failed: {error}");
                ErrorCode::Backend
            })?;
        cancel.check().map_err(|_| ErrorCode::Backend)?;
        let frame = encode_credentials(&credentials)?;
        drop(credentials);
        let setup = IpsecStart {
            order: Start {
                remote_ipv4,
                port: grant.port,
                peer_identity: grant.peer_identity,
                username: request.username().into(),
                if_id: 0,
                reqid: 0,
                local_ts: vec!["dynamic".into()],
                remote_ts,
            },
            approved: grant.transport_ipv4,
            credentials: frame,
        };
        self.launch_backend(
            Backend::Ipsec,
            Some(Setup::Ipsec(setup)),
            None,
            Some(authorization),
            cancel,
            reservation,
        )
    }

    fn launch_fortinet<'a>(
        &'a self,
        request: &FortinetRequest,
        grant: &Entry,
        credentials: &Credentials,
        authorization: File,
        cancel: &SetupCancellation,
        reservation: Option<&mut Reservation<'_>>,
    ) -> Result<Box<dyn Running + 'a>, ErrorCode> {
        if credentials.backend() != protocol::Backend::Fortinet {
            return Err(ErrorCode::BadRequest);
        }
        if grant.fortinet_local_cidr().is_none() {
            return Err(ErrorCode::PolicyReapprovalRequired);
        }
        let projection =
            fortinet_network::Grant::from_entry(grant).map_err(|_| ErrorCode::Backend)?;
        // The pin and the endpoint come from the policy entry, which the offer
        // matched exactly; the offer supplies only the username.
        cancel.check().map_err(|_| ErrorCode::Backend)?;
        let remote = self
            .xfrm
            .resolve(&projection.hostname, &projection.transport_ipv4)
            .map_err(|error| {
                eprintln!("vpnt-tunneld: policy transport selection failed: {error}");
                ErrorCode::Backend
            })?;
        cancel.check().map_err(|_| ErrorCode::Backend)?;
        let credentials = fortinet_instance::credential_frame(credentials.password())
            .map_err(|_| ErrorCode::BadRequest)?;
        let setup = FortinetStart {
            host: projection.hostname.clone(),
            port: projection.port,
            username: request.username().into(),
            certificate_sha256: projection.certificate_sha256.clone(),
            remote,
            grant: projection,
            credentials,
        };
        self.launch_backend(
            Backend::Fortinet,
            Some(Setup::Fortinet(setup)),
            Some(grant),
            Some(authorization),
            cancel,
            reservation,
        )
    }
}

#[cfg(test)]
type ProofFixture = Arc<dyn Fn(&str, &[&str]) -> io::Result<Vec<u8>> + Send + Sync>;

/// The network the proof worker proves against in the fixture tests: this
/// instance's fixture, cloned before the spawn, or the real read-only
/// network when no fixture is installed. The field does not exist in the
/// production binary; the production path always falls back to the real
/// network.
#[cfg(test)]
fn proof_network(fixture: Option<ProofFixture>) -> Network {
    match fixture {
        Some(run) => Network::fake(move |program, args| run(program, args)),
        None => Network::default(),
    }
}

/// One proof round in flight: a read-only round, spawned when the observer
/// reports an invalidation or a fallback needs one.
struct CurrentProof {
    cancel: Arc<SetupCancellation>,
    /// Read end of the private completion pipe; the write end is carried by
    /// the worker thread and dropped when it returns.
    reader: OwnedFd,
    /// The worker's join handle. Reaped in `stop`, never by the dialogue.
    join: Option<thread::JoinHandle<()>>,
    /// Observer sequence recorded at launch; a verdict is accepted only while
    /// the sequence still matches (a second invalidation crossing the proof
    /// discards it).
    sequence_at_spawn: u64,
    /// The generation the round was launched for; a mismatch discards it.
    generation: String,
    /// The instant the worker completed the round, stamped into this slot
    /// before the verdict byte is written: the reader wakes on the byte and
    /// must see this round's own completion instant — the slot dies with the
    /// round, so a new round can never inherit the previous one's instant.
    completed_at: Arc<Mutex<Option<Instant>>>,
}

/// The runner of the in-flight proof worker, inert in tests. Production
/// leaves the session on `None`: the read-only production proof runs. The
/// inert runner is asked to discriminate the backend that selected it and to
/// return what the fixture scripts.
type TestRunner =
    Arc<dyn Fn(Backend, Option<Instant>, Arc<SetupCancellation>) -> io::Result<()> + Send + Sync>;

struct Session<'a, N: NetworkBackend, A: UnitAttestor + Send + Sync> {
    launcher: &'a Launcher<N, A>,
    attempt: Attempt,
    channel: Option<AuthenticatedChannel>,
    peer: Option<OwnedFd>,
    state: State,
    /// IPsec in-memory proof scope retained for the session lifetime: never
    /// read back from the receipt and never persisted. The Fortinet session
    /// keeps its minimal ActiveScope in the attempt instead.
    approved: Vec<Ipv4Addr>,
    /// The passive observer transferred from setup to the dialogue.
    observer: Option<Observer>,
    /// Pure proof state machine anchored at the last valid proof.
    proof_tracker: Option<ProofTracker>,
    /// The round currently in flight, if any.
    current_proof: Option<CurrentProof>,
    /// Inert worker runner for tests; `None` in production.
    test_runner: Option<TestRunner>,
    /// The read-only fixture for this session's proof worker, installed by a
    /// fixture test. The field does not exist in the production binary: the
    /// production fallback is always the real read-only network, and no other
    /// context can see this fixture.
    #[cfg(test)]
    proof_fixture: Option<ProofFixture>,
}

/// Write the one-byte verdict for one round: proven, cancelled or failed.
/// Never logs anything the proof produced. The completion instant is stamped
/// into the round's slot before the byte: the reader wakes on the byte, so
/// the instant of this round must already be published when it can be read.
fn write_round_verdict(
    mut write: File,
    outcome: io::Result<()>,
    completed_at: &Mutex<Option<Instant>>,
) {
    if let Ok(mut slot) = completed_at.lock() {
        *slot = Some(Instant::now());
    }
    let verdict = match outcome {
        Ok(_) => 1u8,
        Err(error) if error.kind() == io::ErrorKind::ConnectionAborted => 2u8,
        Err(_) => 0u8,
    };
    use std::io::Write as _;
    let _ = write.write_all(&[verdict]);
}

fn completion_pipe() -> io::Result<(OwnedFd, File)> {
    let mut fds = [-1; 2];
    // SAFETY: fds is an initialized pair of slots; pipe2 writes both or fails
    // with -1 and an errno set. No other reads happen on the success path.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both slots are valid file descriptors for this process; ownership
    // is passed to the read descriptor and the write file exactly once. `fds[0]` (read) is returned
    // first, `fds[1]` (write) second.
    Ok((unsafe { OwnedFd::from_raw_fd(fds[0]) }, unsafe {
        File::from_raw_fd(fds[1])
    }))
}

impl<N: NetworkBackend, A: UnitAttestor + Send + Sync> Session<'_, N, A> {
    /// Spawn the read-only proof worker for the generation this round serves.
    /// The thread receives only the proof input and the completion port: the
    /// in-memory receipt and the minimal in-memory scope (never the client
    /// socket, a secret, a PPP process, the write lock or a disk receipt).
    /// The backend selection is the outer match below: the same round cadence
    /// and deadline run for both.
    fn spawn_proof(
        &mut self,
        generation: String,
        sequence_at_spawn: u64,
        now: Instant,
    ) -> io::Result<bool> {
        if self.current_proof.is_some() {
            return Ok(false);
        }
        // The production preconditions run before the pipe is created,
        // exactly as they did before this was split.
        if self.test_runner.is_none() {
            match self.attempt.backend {
                Backend::Ipsec => {
                    let Some(receipt) = self.attempt.receipt.as_ref() else {
                        return Ok(false);
                    };
                    if receipt.vip().is_none() {
                        return Ok(false);
                    }
                }
                Backend::Fortinet => {
                    if self.attempt.fortinet.is_none() || self.attempt.active_scope.is_none() {
                        return Ok(false);
                    }
                }
            }
        }
        let (read, write) = completion_pipe()?;
        let cancel = Arc::new(SetupCancellation::default());
        // The completion slot of this round: the worker stamps it before its
        // verdict byte, the completion wake reads it when it applies the
        // verdict. A fresh slot per round: no instant crosses rounds.
        let completed_at = Arc::new(Mutex::new(None));
        let deadline = round_deadline(now);
        let cancel_for_worker = cancel.clone();
        // The backend selection is the outer match: the same cadence and
        // deadline run for both.
        let run: Box<dyn FnOnce() + Send + 'static> = match self.attempt.backend {
            Backend::Ipsec => {
                match &self.test_runner {
                    Some(runner) => {
                        let runner = runner.clone();
                        let completed_for_worker = Arc::clone(&completed_at);
                        // The inert runner records the backend the branch selected.
                        Box::new(move || {
                            let outcome =
                                runner(Backend::Ipsec, Some(deadline), cancel_for_worker.clone());
                            write_round_verdict(write, outcome, &completed_for_worker);
                        })
                    }
                    None => {
                        // Retained in memory only, never read back from the receipt.
                        let Some(receipt) = self.attempt.receipt.clone() else {
                            return Ok(false);
                        };
                        let Some(vip) = receipt.vip() else {
                            return Ok(false);
                        };
                        let approved = self.approved.clone();
                        // The fixture is cloned from this instance only,
                        // before the spawn, so the worker — the one context
                        // that captures it — proves against it. The
                        // production path carries no fixture at all.
                        #[cfg(test)]
                        let proof_fixture = self.proof_fixture.clone();
                        let completed_for_worker = Arc::clone(&completed_at);
                        Box::new(move || {
                            #[cfg(test)]
                            let network = proof_network(proof_fixture);
                            #[cfg(not(test))]
                            let network = Network::default();
                            let outcome = network.prove_active_scope(
                                &receipt,
                                vip,
                                &approved,
                                Some(deadline),
                                Some(cancel_for_worker.as_ref()),
                            );
                            write_round_verdict(write, outcome, &completed_for_worker);
                        })
                    }
                }
            }
            Backend::Fortinet => {
                match &self.test_runner {
                    Some(runner) => {
                        let runner = runner.clone();
                        let completed_for_worker = Arc::clone(&completed_at);
                        // The inert runner records the backend the branch selected.
                        Box::new(move || {
                            let outcome = runner(
                                Backend::Fortinet,
                                Some(deadline),
                                cancel_for_worker.clone(),
                            );
                            write_round_verdict(write, outcome, &completed_for_worker);
                        })
                    }
                    None => {
                        let Some(receipt) = self.attempt.fortinet.clone() else {
                            return Ok(false);
                        };
                        let Some(scope) = self.attempt.active_scope.clone() else {
                            return Ok(false);
                        };
                        // Reuse the network implementation that established this session.
                        let network = self.launcher.fortinet.clone();
                        let completed_for_worker = Arc::clone(&completed_at);
                        // The sibling's identity is not the one the admission
                        // saw: this round reads it from the claim and the
                        // receipt the sibling holds now, shared and
                        // non-blocking, before any kernel query.
                        let witness = SiblingWitness {
                            runtime: self.launcher.runtime.clone(),
                        };
                        Box::new(move || {
                            // The lookup is keyed on this session's own
                            // confirmed address, not on what the admission was
                            // told to share: a sibling that arrives later was no
                            // claim to share when this session was admitted.
                            let shared = match scope.proof_address() {
                                Some(address) => witness.read(address, deadline),
                                None => Ok(None),
                            };
                            let outcome = shared.and_then(|shared| {
                                network.prove_active_scope(
                                    &receipt,
                                    &scope,
                                    SiblingAuthority::Live(shared.as_ref()),
                                    Some(deadline),
                                    Some(cancel_for_worker.as_ref()),
                                )
                            });
                            write_round_verdict(write, outcome, &completed_for_worker);
                        })
                    }
                }
            }
        };
        let join = thread::Builder::new()
            .name("vpnt-tunneld-proof".into())
            .spawn(run)
            .map_err(|error| io::Error::other(format!("proof worker spawn: {error}")))?;
        self.current_proof = Some(CurrentProof {
            cancel,
            reader: read,
            join: Some(join),
            sequence_at_spawn,
            generation,
            completed_at,
        });
        Ok(true)
    }
}

impl<N: NetworkBackend, A: UnitAttestor + Send + Sync> Running for Session<'_, N, A> {
    fn state(&self) -> State {
        self.state
    }

    fn probe_binding(&self, deadline: Instant) -> io::Result<ProbeBinding> {
        if self.state != State::NetworkReady {
            return Err(io::Error::other("network is not ready for probing"));
        }
        super::network::check_deadline(Some(deadline))?;
        let guard = (self.launcher.lock)(deadline.min(Instant::now() + self.launcher.limits.lock))?;
        let binding = match (
            self.attempt.backend,
            &self.attempt.receipt,
            &self.attempt.fortinet,
        ) {
            (Backend::Ipsec, Some(receipt), None) => {
                self.launcher.xfrm.probe_binding(&guard, receipt, deadline)
            }
            (Backend::Fortinet, None, Some(receipt)) => {
                self.launcher
                    .fortinet
                    .probe_binding(&guard, receipt, Some(deadline))
            }
            _ => Err(io::Error::other("probe receipt is unproven")),
        }?;
        // Keep the network observation and final backend liveness check
        // under the same guard. Socket writes use their own frame budget.
        super::network::check_deadline(Some(deadline))?;
        if super::server::probe_session_ended(self, deadline)? {
            return Err(io::ErrorKind::NotConnected.into());
        }
        super::network::check_deadline(Some(deadline))?;
        Ok(binding)
    }

    fn peer(&self) -> Option<BorrowedFd<'_>> {
        self.peer.as_ref().map(AsFd::as_fd)
    }

    fn channel_fd(&self) -> Option<BorrowedFd<'_>> {
        self.channel
            .as_ref()
            .and_then(AuthenticatedChannel::poll_fd)
    }

    fn watch_fd(&self) -> Option<BorrowedFd<'_>> {
        self.observer.as_ref().map(|observer| observer.watch_fd())
    }

    #[cfg(test)]
    fn observer_generation(&self) -> Option<&str> {
        self.observer.as_ref().map(Observer::generation)
    }

    #[cfg(test)]
    fn fortinet_proof_scope(&self) -> Option<&fortinet_network::ActiveScope> {
        self.attempt.active_scope.as_ref()
    }

    fn completion_fd(&self) -> Option<BorrowedFd<'_>> {
        self.current_proof
            .as_ref()
            .map(|proof| proof.reader.as_fd())
    }

    fn proof_window_expired(&self, now: Instant) -> bool {
        self.proof_tracker
            .as_ref()
            .is_some_and(|tracker| tracker.window_expired(now))
    }

    fn proof_pending(&self) -> bool {
        self.current_proof.is_some()
    }

    fn proof_restart_pending(&self) -> bool {
        self.proof_tracker
            .as_ref()
            .is_some_and(ProofTracker::restart_pending)
    }

    fn proof_last_launch(&self) -> Option<Instant> {
        self.proof_tracker
            .as_ref()
            .and_then(ProofTracker::last_launch)
    }

    fn proof_cap_reached(&self) -> bool {
        self.proof_tracker
            .as_ref()
            .is_some_and(ProofTracker::cap_reached)
    }

    fn proof_counts(&self, now: Instant) -> (u32, u32, u64) {
        self.proof_tracker
            .as_ref()
            .map(|tracker| tracker.proof_counts(now))
            .unwrap_or((0, 0, 0))
    }

    fn launch_proof(&mut self, now: Instant) -> io::Result<bool> {
        let Some(observer) = self.observer.as_ref() else {
            return Ok(false);
        };
        // At most one launch per minimum interval, however triggered: a
        // burst of events defers instead of opening unbounded processes,
        // and the dialogue retries at the minimum interval.
        if self
            .proof_tracker
            .as_ref()
            .is_some_and(|tracker| tracker.launch_too_soon(now))
        {
            if let Some(tracker) = self.proof_tracker.as_mut() {
                tracker.mark_restart_pending();
            }
            return Ok(false);
        }
        let generation = observer.generation().to_owned();
        let sequence_at_spawn = observer.sequence();
        let launched = self.spawn_proof(generation, sequence_at_spawn, now)?;
        if launched && let Some(tracker) = self.proof_tracker.as_mut() {
            tracker.record_launch(now);
        }
        Ok(launched)
    }

    fn process_observer_wake(&mut self, now: Instant, bad_revents: bool) -> bool {
        let outcome = {
            let Some(observer) = self.observer.as_mut() else {
                return false;
            };
            observer.drain()
        };
        if outcome.capacity_loss()
            && let Some(tracker) = self.proof_tracker.as_mut()
        {
            tracker.note_loss(true);
        }
        // Bad descriptor or loss: reopen once per period, then the session
        // risks teardown. A bad descriptor (POLLNVAL/POLLERR/POLLHUP) or a
        // second capacity loss in the same no-proof period triggers the reopen.
        let fd_error = bad_revents || matches!(outcome.loss, Some(DrainLoss::Other));
        let second_capacity_loss = outcome.capacity_loss()
            && self
                .proof_tracker
                .as_ref()
                .is_some_and(|tracker| tracker.capacity_losses() >= 2);
        if fd_error || second_capacity_loss {
            let record_reopen = self
                .proof_tracker
                .as_ref()
                .is_some_and(|tracker| tracker.can_reopen(&outcome, fd_error));
            if record_reopen {
                // The reopen gap invalidates the in-flight proof.
                self.cancel_and_join_proof();
                if let Err(error) = self
                    .observer
                    .as_mut()
                    .expect("observer is present")
                    .reopen()
                {
                    eprintln!("vpnt-tunneld: observer reopen failed: {error}");
                    return true;
                }
                if let Some(tracker) = self.proof_tracker.as_mut() {
                    tracker.mark_reopened();
                }
                // The reopened observer launches the fresh round itself; a
                // failure is explicit: the scope cannot be proven.
                if self.launch_proof(now).is_err() {
                    return true;
                }
                return false;
            }
            return true;
        }
        // A fresh round is launched when anything invalidated the scope. A
        // spawn or pipe failure is explicit: the session cannot prove the
        // scope, so it tears down on the conservative no-authorization path.
        outcome.invalidated() && !self.proof_pending() && self.launch_proof(now).is_err()
    }

    fn process_completion_wake(&mut self, now: Instant) -> bool {
        use std::os::fd::AsRawFd;
        // The pipe is non-blocking: a wake can fire before the worker has
        // written its verdict. The round stays in flight, the tracker is not
        // advanced and the worker is neither reaped nor joined — the dialogue
        // keeps polling and the round completes on a later wake.
        let Some(proof) = self.current_proof.as_ref() else {
            return false;
        };
        let mut buffer = [0u8; 1];
        let read = unsafe {
            libc::read(
                proof.reader.as_raw_fd(),
                buffer.as_mut_ptr() as *mut libc::c_void,
                1,
            )
        };
        if read < 0 {
            match io::Error::last_os_error().raw_os_error() {
                // No byte yet or a transient interruption: the existing wait
                // semantics apply — keep polling with the round's deadline.
                Some(code)
                    if code == libc::EAGAIN || code == libc::EWOULDBLOCK || code == libc::EINTR =>
                {
                    return false;
                }
                _ => {}
            }
        }
        let Some(proof) = self.current_proof.take() else {
            return false;
        };
        let generation = proof.generation.clone();
        let sequence_at_spawn = proof.sequence_at_spawn;
        let tracker_generation = self
            .proof_tracker
            .as_ref()
            .map(|tracker| tracker.generation().to_owned());
        // EOF means the worker died silently and the round failed.
        // Reap the completed worker instead of dropping the join handle.
        if let Some(join) = proof.join {
            let _ = join.join();
        }
        // Drain before applying any result: only an exhausted queue with the
        // recorded generation and sequence qualifies as a fresh proof. An
        // event, loss or incomplete batch crossing the round discards the
        // verdict as stale: no negative-cap count, no window renewal.
        let drain = match self.observer.as_mut() {
            Some(observer) => observer.drain(),
            None => DrainOutcome {
                frames: 0,
                loss: None,
                capped: false,
                interrupted: false,
            },
        };
        let drained_sequence = self.observer.as_ref().map(|o| o.sequence()).unwrap_or(0);
        if drain.capacity_loss()
            && let Some(tracker) = self.proof_tracker.as_mut()
        {
            tracker.note_loss(true);
        }
        let exhausted = !drain.invalidated() && !drain.capped;
        let tracker_current = self
            .proof_tracker
            .as_ref()
            .is_some_and(|tracker| tracker.verdict_current(sequence_at_spawn, drained_sequence));
        let stale =
            generation != tracker_generation.unwrap_or_default() || !exhausted || !tracker_current;
        let verdict = if read >= 1 { buffer[0] } else { 0 };
        if stale {
            // Discard the stale verdict: it proves nothing about the scope,
            // so it never counts toward the negative cap and never resets
            // the window. It only asks for a fresh round.
            if let Some(tracker) = self.proof_tracker.as_mut() {
                return tracker.note_stale(now);
            }
            return false;
        }
        match verdict {
            1 => {
                // A positive verdict is judged by the instant the worker
                // completed the round — published into the round's slot
                // before its verdict byte — never by the post-command clock
                // the dialogue passes: a completion at or after the window
                // edge follows the stale-verdict path, and an accepted one
                // renews the window from the completion instant itself.
                let completed = proof.completed_at.lock().ok().and_then(|slot| *slot);
                let Some(tracker) = self.proof_tracker.as_mut() else {
                    return false;
                };
                match completed {
                    Some(completed) if !tracker.window_expired(completed) => {
                        tracker.mark_valid_proof(completed);
                        false
                    }
                    // Outside the window, or no completion instant published:
                    // a late positive verdict proves nothing, so it follows
                    // the stale path: no cap count, no window renewal.
                    _ => tracker.note_stale(now),
                }
            }
            2 => {
                // Cancelled: the stop path owns the verdict and the teardown.
                false
            }
            _ => {
                // Failed round, including a silently dead worker.
                if let Some(tracker) = self.proof_tracker.as_mut() {
                    return tracker.note_negative(now);
                }
                false
            }
        }
    }

    fn cancel_and_join_proof(&mut self) {
        let Some(proof) = self.current_proof.take() else {
            return;
        };
        proof.cancel.cancel();
        if let Some(join) = proof.join {
            let _ = join.join();
        }
    }

    fn stop(&mut self) -> State {
        if self.state == State::Stopped {
            return self.state;
        }
        self.state = State::Stopping;
        // Close the descriptors first, then reap the worker and its subprocess
        // before anything touches the network.
        self.observer.take();
        self.peer.take();
        self.cancel_and_join_proof();
        self.state = if self
            .launcher
            .teardown(&mut self.attempt, self.channel.take())
        {
            State::Stopped
        } else {
            State::CleanupPending
        };
        self.state
    }
}

impl<N: NetworkBackend, A: UnitAttestor + Send + Sync> Drop for Session<'_, N, A> {
    fn drop(&mut self) {
        if !self.attempt.managed_cleanup || self.state != State::CleanupPending {
            Running::stop(self);
        }
    }
}

fn require_private(path: &Path) -> io::Result<()> {
    let directory = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let metadata = File::metadata(&directory)?;
    // SAFETY: geteuid has no preconditions.
    let owner = unsafe { libc::geteuid() };
    if metadata.uid() != owner || metadata.mode() & 0o7777 != 0o700 {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    Ok(())
}

/// The sibling identity behind an address a Fortinet session shares, read once
/// per proof round from the state the sibling publishes for itself: its READY
/// claim in the registry and the receipt it saved under its own generation.
/// The read takes the writer's own validated lock shared and non-blocking, so
/// it never waits for a setup and never writes: the view it reads through names
/// no effect and cannot outlive the read. It exists for the one round that
/// asked, and the lock is released before any kernel query — the kernel
/// confirmation of the identity it returns happens in that round's own
/// snapshot of the links and rows.
struct SiblingWitness {
    runtime: PathBuf,
}

impl SiblingWitness {
    /// The identity that owns `address` this round, where `address` is the
    /// session's own confirmed local address: a sibling that arrived after this
    /// session was admitted alone is exactly the case this read answers.
    ///
    /// `Ok(None)` — no owner proved, so nothing is exempted — when a writer
    /// holds the lock at this instant, when no registry or lock exists, when the
    /// registry holds an entry this read could not judge, when no READY IPsec
    /// claim names the address, when more than one does, when the owner's
    /// directory is gone, and when its receipt is unconfirmed, inaccessible or
    /// for a different address or identity. `Err` reports a registry or
    /// instance directory that could not be read safely. That fails the round
    /// without granting an exception.
    fn read(&self, address: Ipv4Addr, deadline: Instant) -> io::Result<Option<SharedVip>> {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        NetworkLock::peek_with(&self.runtime, |view| {
            let state = view.lease_state()?;
            // Like the admission: an entry this read could not judge is not an
            // absent entry. It is exactly the entry that might name the address
            // in question, so the snapshot authorizes nothing this round.
            if !state.malformed.is_empty() {
                return Ok(None);
            }
            let owners: Vec<&LeaseClaim> = state
                .ready
                .iter()
                .filter(|claim| {
                    claim.kind == LeaseKind::Ipsec
                        && claim
                            .scope
                            .routes
                            .iter()
                            .any(|route| route.prefix() == 32 && route.network() == address)
                })
                .collect();
            let [sibling] = owners.as_slice() else {
                // No READY claim names the address, or two of them do: no owner
                // is provable, and the newest claim is not a reason to choose.
                return Ok(None);
            };
            if !valid_generation(&sibling.name) {
                return Ok(None);
            }
            view.read_record(INSTANCE_DIRECTORY, &sibling.name, |directory| {
                match require_private(directory) {
                    Ok(()) => {}
                    // The sibling's directory is gone: it withdrew and left,
                    // which is the absence of a sibling, not a fault of this
                    // read.
                    Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                    Err(error) => return Err(error),
                }
                // Loading also refuses a receipt whose own generation does not
                // name the directory it was read from, and one of another
                // namespace or boot. A receipt that is gone, unreadable,
                // unprotected or of another identity proves nothing: the row it
                // leaves behind stays a foreign row.
                let Ok(receipt) = Receipt::read_under(directory, view) else {
                    return Ok(None);
                };
                // An unconfirmed receipt, one whose cleanup completed, or one
                // whose address is not exclusively local proves no owner.
                let Some(owner) = receipt.proven_local_identity() else {
                    return Ok(None);
                };
                // The claim of the ready generation must name the very address
                // this session holds; an address recreated under another
                // identity carries no proof of this session's sibling.
                if owner.address != address || owner.interface != receipt.name() {
                    return Ok(None);
                }
                Ok(Some(SharedVip {
                    address,
                    interface: owner.interface,
                    ifindex: owner.ifindex,
                    if_id: owner.if_id,
                    generation: sibling.name.clone(),
                }))
            })
        })
        // No lock to read is the absence of evidence, which is the same answer
        // as a registry with no owner for the address.
        .map(Option::flatten)
    }
}

/// 32 lowercase hex characters from the kernel, new for every session.
pub(super) fn generation() -> io::Result<String> {
    use std::fmt::Write as _;

    let mut bytes = [0_u8; 16];
    let mut filled = 0;
    while filled < bytes.len() {
        // SAFETY: the remaining slice is writable for the supplied length.
        let count = unsafe {
            libc::getrandom(bytes[filled..].as_mut_ptr().cast(), bytes.len() - filled, 0)
        };
        match usize::try_from(count) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(count) => filled += count,
            Err(_) => {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }
    let mut generation = String::with_capacity(32);
    for byte in bytes {
        write!(generation, "{byte:02x}").expect("writing to a String");
    }
    Ok(generation)
}

struct Reaper(Child);

impl Drop for Reaper {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

/// Run the fixed systemctl with a clean environment and an absolute deadline.
fn run_systemctl(path: &Path, args: &[&str], timeout: Duration) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    wait_systemctl(spawn_systemctl(path, args)?, deadline)
}

fn spawn_systemctl(path: &Path, args: &[&str]) -> io::Result<Reaper> {
    Command::new(path)
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(Reaper)
}

fn wait_systemctl(mut child: Reaper, deadline: Instant) -> io::Result<()> {
    loop {
        if let Some(status) = child.0.try_wait()? {
            return if status.success() {
                Ok(())
            } else {
                Err(io::Error::other(format!("systemctl exited with {status}")))
            };
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(test)]
impl<N: NetworkBackend, A: UnitAttestor + Send + Sync> Launcher<N, A> {
    fn launch(&self, backend: Backend) -> Result<Box<dyn Running + '_>, ErrorCode> {
        self.launch_backend(
            backend,
            None,
            None,
            None,
            &SetupCancellation::default(),
            None,
        )
    }

    fn with_fortinet(mut self, network: FortinetNetwork, xfrm: Network) -> Self {
        self.fortinet = network;
        self.xfrm = xfrm;
        self
    }

    fn for_test(
        runtime: PathBuf,
        systemctl: PathBuf,
        network: N,
        attestor: A,
        lock: AcquireLock,
        limits: Limits,
    ) -> Self {
        Self {
            runtime,
            systemctl,
            network,
            attestor,
            xfrm: Network::default(),
            fortinet: FortinetNetwork::default(),
            lock,
            pending_cleanup: Mutex::default(),
            cleanup: None,
            limits,
            witness_write_fault: AtomicBool::new(false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        netd::{
            iproute::Existing,
            protocol::{Config, TunName},
        },
        tunneld::handshake::connect_instance,
    };
    use std::{
        process::Command,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        thread::JoinHandle,
    };

    const NAMESPACE: &str = "VPNT_ADMISSION_NAMESPACE";
    const INVOCATION: &str = "fedcba9876543210fedcba9876543210";

    /// The handshake accepts only a root peer and a root-owned directory, so
    /// each case re-runs itself as root of a private user and mount namespace.
    /// Returns true inside that namespace, where the case body must run.
    fn namespaced(name: &str) -> bool {
        namespaced_in(name, "tests")
    }

    fn namespaced_in(name: &str, module: &str) -> bool {
        if std::env::var_os(NAMESPACE).is_some() {
            return true;
        }
        let unshare = || {
            let mut command = Command::new("/usr/bin/unshare");
            command.args(["--user", "--map-root-user", "--mount", "--"]);
            command
        };
        let probe = unshare()
            .arg("/bin/true")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if !probe.as_ref().is_ok_and(|status| status.success()) {
            // CI sets VPNT_REQUIRE_USERNS=1 where the namespaces are enabled.
            assert!(
                std::env::var_os("VPNT_REQUIRE_USERNS").is_none(),
                "unprivileged user and mount namespaces are required here: {probe:?}"
            );
            eprintln!("skipped: unprivileged user namespaces are unavailable here: {probe:?}");
            return false;
        }
        let output = unshare()
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", &format!("tunneld::backend::{module}::{name}")])
            .arg("--nocapture")
            .env_clear()
            .env(NAMESPACE, "1")
            .env("TMPDIR", std::env::temp_dir())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "{name} failed:\n{stdout}\n{stderr}"
        );
        assert!(stdout.contains("1 passed"), "{name} did not run:\n{stdout}");
        false
    }

    type FixtureLink = (String, u32, bool);

    #[derive(Default)]
    struct FakeNetwork {
        ovpn: Arc<AtomicBool>,
        inventories: Arc<AtomicUsize>,
        /// Replaces the whole helper inventory when set (name, ifindex,
        /// is_tun); the sibling-claim fixtures pair a published claim with
        /// the device it names.
        inventory: Arc<Mutex<Option<Vec<FixtureLink>>>>,
    }

    impl NetworkBackend for FakeNetwork {
        fn create_tun(&self, _: &TunName, _: u32) -> io::Result<()> {
            Err(io::Error::other("inventory fixture"))
        }
        fn configure(&self, _: &Config) -> io::Result<()> {
            Err(io::Error::other("inventory fixture"))
        }
        fn delete_tun(&self, _: &TunName) -> io::Result<()> {
            Err(io::Error::other("inventory fixture"))
        }
        fn existing(&self) -> io::Result<Vec<Existing>> {
            self.inventories.fetch_add(1, Ordering::SeqCst);
            if let Some(entries) = &*self.inventory.lock().unwrap() {
                return Ok(entries
                    .iter()
                    .map(|(name, ifindex, is_tun)| Existing {
                        name: TunName::parse(name).unwrap(),
                        owned: true,
                        ifindex: std::num::NonZeroU32::new(*ifindex).unwrap(),
                        is_tun: *is_tun,
                    })
                    .collect());
            }
            Ok(if self.ovpn.load(Ordering::SeqCst) {
                vec![Existing {
                    name: TunName::parse("vpnt0").unwrap(),
                    owned: true,
                    ifindex: std::num::NonZeroU32::new(7).unwrap(),
                    is_tun: true,
                }]
            } else {
                Vec::new()
            })
        }
    }

    /// Publishes a typed claim exactly as a daemon publishes it under the
    /// lock: an empty marker registered first, then the payload.
    fn publish_claim(runtime: &Path, name: &str, kind: LeaseKind, scope: &LeaseScope) {
        let guard =
            NetworkLock::acquire_test(runtime, Instant::now() + Duration::from_secs(2)).unwrap();
        guard.register(name).unwrap();
        guard.publish(name, kind, scope).unwrap();
    }

    /// The registry's classified state, read under a fresh lock acquisition.
    fn lease_records(runtime: &Path) -> netlease::LeaseState {
        NetworkLock::acquire_test(runtime, Instant::now() + Duration::from_secs(2))
            .unwrap()
            .lease_state()
            .unwrap()
    }

    fn range(text: &str) -> RouteRange {
        let (network, prefix) = text.split_once('/').unwrap();
        RouteRange::new(network.parse().unwrap(), prefix.parse().unwrap()).unwrap()
    }

    fn claim_scope(
        routes: &[&str],
        gateways: &[&str],
        domains: &[&str],
        tun_ifindex: Option<u32>,
    ) -> LeaseScope {
        LeaseScope {
            routes: routes.iter().map(|route| range(route)).collect(),
            gateways: gateways
                .iter()
                .map(|gateway| gateway.parse().unwrap())
                .collect(),
            dns_domains: domains.iter().map(|domain| (*domain).to_owned()).collect(),
            default_dns: false,
            tun_ifindex,
        }
    }

    /// The sibling OpenVPN claim every coexistence fixture pairs with the
    /// `vpnt0` device: disjoint routes, its own physical gateway, its own DNS
    /// suffix and the kernel index of the helper-owned TUN it names.
    fn disjoint_openvpn_claim() -> LeaseScope {
        claim_scope(
            &["10.98.0.0/16"],
            &["192.168.9.1"],
            &["sibling.example"],
            Some(7),
        )
    }

    /// The helper-owned TUNs the fixture's next inventory read reports.
    fn set_inventory(network: &FakeNetwork, entries: &[(&str, u32)]) {
        *network.inventory.lock().unwrap() = Some(
            entries
                .iter()
                .map(|(name, ifindex)| ((*name).to_owned(), *ifindex, true))
                .collect(),
        );
    }

    /// Attests the unit that the fake systemctl was asked to start.
    struct FakeAttestor {
        log: PathBuf,
        fail: bool,
    }

    impl UnitAttestor for FakeAttestor {
        fn attest(&self, fd: BorrowedFd<'_>) -> io::Result<UnitIdentity> {
            if self.fail {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            Ok(UnitIdentity {
                name: started_unit(&self.log).ok_or(io::ErrorKind::NotFound)?,
                invocation: INVOCATION.to_owned(),
                main_pid: fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))?
                    .lines()
                    .find_map(|line| line.strip_prefix("Pid:")?.trim().parse().ok())
                    .ok_or(io::ErrorKind::InvalidData)?,
            })
        }
    }

    fn started_unit(log: &Path) -> Option<String> {
        fs::read_to_string(log)
            .ok()?
            .lines()
            .filter_map(|line| line.strip_prefix("start --no-block -- "))
            .next_back()
            .map(str::to_owned)
    }

    fn generation_of(unit: &str) -> String {
        let (_, rest) = unit.split_once('@').unwrap();
        rest.strip_suffix(".service").unwrap().to_owned()
    }

    struct Harness {
        root: PathBuf,
        runtime: PathBuf,
        log: PathBuf,
        stop: Arc<AtomicBool>,
        instance: Option<JoinHandle<Option<AuthenticatedChannel>>>,
    }

    impl Harness {
        fn new() -> Self {
            // Unix socket paths are short: keep the fixture root brief.
            let root = std::env::temp_dir().join(format!("va-{}", &generation().unwrap()[..8]));
            DirBuilder::new().mode(0o700).create(&root).unwrap();
            let runtime = root.join("run");
            DirBuilder::new().mode(0o700).create(&runtime).unwrap();
            let log = root.join("systemctl.log");
            let script = format!(
                "#!/bin/sh\necho \"$*\" >> '{log}'\n\
                 [ \"$1\" = start ] && [ -e '{root}/fail-start' ] && exit 1\n\
                 [ \"$1\" = stop ] && [ -e '{root}/fail-stop' ] && exit 1\n\
                 [ \"$1\" = set-property ] && [ -e '{root}/fail-set-property' ] && exit 1\n\
                 if [ \"$1\" = revert ] && [ -e '{root}/slow-revert-once' ]; then
                     : > '{root}/revert-entered'
                     /usr/bin/sleep 1.4
                     /usr/bin/rm -- '{root}/slow-revert-once'
                     exit 1
                 fi
                 [ \"$1\" = revert ] && [ -e '{root}/fail-revert' ] && exit 1\n\
                 exit 0\n",
                log = log.display(),
                root = root.display(),
            );
            let systemctl = root.join("systemctl");
            fs::write(&systemctl, script).unwrap();
            fs::set_permissions(&systemctl, fs::Permissions::from_mode(0o700)).unwrap();
            Self {
                root,
                runtime,
                log,
                stop: Arc::default(),
                instance: None,
            }
        }

        fn flag(&self, name: &str, on: bool) {
            let path = self.root.join(name);
            if on {
                fs::write(path, b"").unwrap();
            } else {
                fs::remove_file(path).unwrap();
            }
        }

        fn lock(&self) -> AcquireLock {
            let runtime = self.runtime.clone();
            Box::new(move |deadline| NetworkLock::acquire_test(&runtime, deadline))
        }

        fn launcher(&self, fail_attest: bool) -> Launcher<FakeNetwork, FakeAttestor> {
            self.launcher_with(
                FakeNetwork::default(),
                fail_attest,
                self.lock(),
                Limits::default(),
            )
        }

        fn launcher_with(
            &self,
            network: FakeNetwork,
            fail: bool,
            lock: AcquireLock,
            limits: Limits,
        ) -> Launcher<FakeNetwork, FakeAttestor> {
            Launcher::for_test(
                self.runtime.clone(),
                self.root.join("systemctl"),
                network,
                FakeAttestor {
                    log: self.log.clone(),
                    fail,
                },
                lock,
                limits,
            )
        }

        /// A fake instance that runs the real handshake once its unit is started.
        fn instance(&mut self, backend: Backend) {
            let (log, runtime, stop) = (self.log.clone(), self.runtime.clone(), self.stop.clone());
            self.instance = Some(thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(20);
                let unit = loop {
                    if stop.load(Ordering::SeqCst) || Instant::now() > deadline {
                        return None;
                    }
                    if let Some(unit) = started_unit(&log) {
                        break unit;
                    }
                    thread::sleep(Duration::from_millis(5));
                };
                let generation = generation_of(&unit);
                let directory = runtime.join(INSTANCE_DIRECTORY).join(&generation);
                connect_instance(
                    &directory.join(CONTROL_SOCKET_NAME),
                    &directory.join(RECORD_NAME),
                    &generation,
                    backend,
                    INVOCATION,
                    INSTANCE_GID,
                )
                .ok()
            }));
        }

        fn log(&self) -> Vec<String> {
            fs::read_to_string(&self.log)
                .map(|log| log.lines().map(str::to_owned).collect())
                .unwrap_or_default()
        }

        fn leases(&self) -> Vec<String> {
            let mut leases: Vec<String> = fs::read_dir(self.runtime.join("tunnel-leases"))
                .map(|entries| {
                    entries
                        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                        .collect()
                })
                .unwrap_or_default();
            leases.sort();
            leases
        }

        fn directory(&self, generation: &str) -> PathBuf {
            self.runtime.join(INSTANCE_DIRECTORY).join(generation)
        }

        /// Nothing was started, created or registered.
        fn assert_no_effect(&self, leases: &[&str]) {
            assert!(self.log().is_empty(), "systemctl ran: {:?}", self.log());
            assert!(!self.runtime.join(INSTANCE_DIRECTORY).exists());
            assert_eq!(self.leases(), leases);
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            drop(self.instance.take().map(|instance| instance.join()));
            let removed = fs::remove_dir_all(&self.root);
            if !thread::panicking() {
                removed.expect("remove only this test's fixture");
            }
        }
    }

    fn admitted<'a>(result: Result<Box<dyn Running + 'a>, ErrorCode>) -> Box<dyn Running + 'a> {
        match result {
            Ok(session) => session,
            Err(code) => panic!("admission refused: {code:?}"),
        }
    }

    fn refused(result: Result<Box<dyn Running + '_>, ErrorCode>) -> ErrorCode {
        match result {
            Err(code) => code,
            Ok(session) => panic!("admitted in state {:?}", session.state()),
        }
    }

    fn admit_and_stop(name: &str, backend: Backend, kind: &str) {
        if !namespaced(name) {
            return;
        }
        let mut harness = Harness::new();
        harness.instance(backend);
        let launcher = harness.launcher(false);
        let mut running = admitted(launcher.launch(backend));
        assert_eq!(running.state(), State::Starting);

        let unit = started_unit(&harness.log).unwrap();
        let generation = generation_of(&unit);
        assert_eq!(unit, format!("vpnt-tunneld-{kind}@{generation}.service"));
        assert_eq!(generation.len(), 32);
        assert_eq!(harness.log(), [format!("start --no-block -- {unit}")]);
        assert_eq!(harness.leases(), [generation.as_str()]);
        let directory = harness.directory(&generation);
        assert!(
            directory
                .join(super::super::handshake::RECORD_NAME)
                .is_file(),
            "fixed handshake record"
        );
        assert!(
            !directory.join(CONTROL_SOCKET_NAME).exists(),
            "listener consumed"
        );

        assert_eq!(running.stop(), State::Stopped);
        assert_eq!(running.state(), State::Stopped);
        assert_eq!(
            harness.log(),
            [
                format!("start --no-block -- {unit}"),
                format!("stop -- {unit}")
            ]
        );
        assert!(!directory.exists());
        assert!(harness.leases().is_empty());
        // A repeated stop does not repeat the mutation.
        assert_eq!(running.stop(), State::Stopped);
        assert_eq!(harness.log().len(), 2);
    }

    #[test]
    fn admits_an_ipsec_instance_and_stops_it() {
        admit_and_stop(
            "admits_an_ipsec_instance_and_stops_it",
            Backend::Ipsec,
            "ipsec",
        );
    }

    #[test]
    fn only_a_fortinet_setup_timeout_says_what_arrived() {
        let mut delivered = fortinet_network::Delivered::default();
        delivered.absorb(fortinet_instance::Event::SplitRoutes { count: 0 });
        delivered.absorb(fortinet_instance::Event::DnsCount {
            servers: 0,
            domains: 0,
        });
        // The error `wait_event` returns once the establishment deadline passed.
        let late = setup_wait_failure(&io::Error::from(io::ErrorKind::TimedOut), &delivered);
        assert_eq!(late.code, ErrorCode::Timeout);
        assert_eq!(
            late.cause,
            "instance setup event: timed out (interface=false routes=true dns=true)"
        );
        // Any other end of the wait keeps its message.
        let closed = setup_wait_failure(
            &io::Error::new(io::ErrorKind::UnexpectedEof, "channel closed"),
            &delivered,
        );
        assert_eq!(closed.code, ErrorCode::Backend);
        assert_eq!(closed.cause, "instance setup event: channel closed");
    }

    #[test]
    fn admits_a_fortinet_instance_under_its_own_unit() {
        admit_and_stop(
            "admits_a_fortinet_instance_under_its_own_unit",
            Backend::Fortinet,
            "fortinet",
        );
    }

    #[test]
    fn dropping_a_running_session_stops_it() {
        if !namespaced("dropping_a_running_session_stops_it") {
            return;
        }
        let mut harness = Harness::new();
        harness.instance(Backend::Ipsec);
        let launcher = harness.launcher(false);
        let running = admitted(launcher.launch(Backend::Ipsec));
        let unit = started_unit(&harness.log).unwrap();
        drop(running);
        assert_eq!(harness.log().last().unwrap(), &format!("stop -- {unit}"));
        assert!(harness.leases().is_empty());
        assert!(!harness.directory(&generation_of(&unit)).exists());
    }

    #[test]
    fn ovpn_present_refuses_without_effect() {
        if !namespaced("ovpn_present_refuses_without_effect") {
            return;
        }
        let harness = Harness::new();
        let network = FakeNetwork::default();
        network.ovpn.store(true, Ordering::SeqCst);
        let inventories = network.inventories.clone();
        let launcher = harness.launcher_with(network, false, harness.lock(), Limits::default());
        assert_eq!(refused(launcher.launch(Backend::Ipsec)), ErrorCode::Busy);
        assert_eq!(inventories.load(Ordering::SeqCst), 1);
        harness.assert_no_effect(&[]);
    }

    #[test]
    fn a_present_lease_refuses_without_effect() {
        if !namespaced("a_present_lease_refuses_without_effect") {
            return;
        }
        let harness = Harness::new();
        NetworkLock::acquire_test(&harness.runtime, Instant::now() + Duration::from_secs(2))
            .unwrap()
            .register("other-tunnel")
            .unwrap();
        let launcher = harness.launcher(false);
        assert_eq!(
            refused(launcher.launch(Backend::Ipsec)),
            ErrorCode::TunnelLeasePresent
        );
        harness.assert_no_effect(&["other-tunnel"]);
    }

    #[test]
    fn a_contended_lock_refuses_without_effect() {
        if !namespaced("a_contended_lock_refuses_without_effect") {
            return;
        }
        let harness = Harness::new();
        let held =
            NetworkLock::acquire_test(&harness.runtime, Instant::now() + Duration::from_secs(2))
                .unwrap();
        let limits = Limits {
            lock: Duration::from_millis(100),
            ..Limits::default()
        };
        let network = FakeNetwork::default();
        let inventories = network.inventories.clone();
        let launcher = harness.launcher_with(network, false, harness.lock(), limits);
        assert_eq!(refused(launcher.launch(Backend::Ipsec)), ErrorCode::Busy);
        // The inventory is read only under the lock.
        assert_eq!(inventories.load(Ordering::SeqCst), 0);
        harness.assert_no_effect(&[]);
        drop(held);
    }

    #[test]
    fn a_bare_session_stays_conservative_next_to_a_ready_claim() {
        if !namespaced("a_bare_session_stays_conservative_next_to_a_ready_claim") {
            return;
        }
        let harness = Harness::new();
        publish_claim(
            &harness.runtime,
            "vpnt0",
            LeaseKind::Openvpn,
            &disjoint_openvpn_claim(),
        );
        let network = FakeNetwork::default();
        set_inventory(&network, &[("vpnt0", 7)]);
        let launcher = harness.launcher_with(network, false, harness.lock(), Limits::default());
        // A session without a proved production setup cannot show disjoint
        // scopes: any established sibling keeps blocking it.
        assert_eq!(
            refused(launcher.launch(Backend::Ipsec)),
            ErrorCode::TunnelLeasePresent
        );
        harness.assert_no_effect(&["vpnt0"]);
    }

    #[test]
    fn a_malformed_registry_entry_stays_blocking() {
        if !namespaced("a_malformed_registry_entry_stays_blocking") {
            return;
        }
        let harness = Harness::new();
        let registry = harness.runtime.join("tunnel-leases");
        fs::create_dir_all(&registry).unwrap();
        fs::set_permissions(&registry, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(
            registry.join("bad-payload"),
            b"not a vpnt-lease/1 payload\n",
        )
        .unwrap();
        fs::set_permissions(
            registry.join("bad-payload"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let launcher = harness.launcher(false);
        assert_eq!(
            refused(launcher.launch(Backend::Ipsec)),
            ErrorCode::TunnelLeasePresent
        );
        harness.assert_no_effect(&["bad-payload"]);
    }

    #[test]
    fn a_same_kind_ready_claim_stays_blocking() {
        if !namespaced("a_same_kind_ready_claim_stays_blocking") {
            return;
        }
        let harness = Harness::new();
        // Disjoint in scope, yet the same protocol kind: distinct-kernel-id
        // reuse is not proven production, so it keeps failing closed.
        publish_claim(
            &harness.runtime,
            "other-generation",
            LeaseKind::Ipsec,
            &claim_scope(&["10.98.0.0/16"], &["192.168.9.1"], &[], None),
        );
        let launcher = harness.launcher(false);
        assert_eq!(
            refused(launcher.launch(Backend::Ipsec)),
            ErrorCode::TunnelLeasePresent
        );
        harness.assert_no_effect(&["other-generation"]);
    }

    #[test]
    fn an_openvpn_claim_without_its_device_stays_blocking() {
        exercise_unmatched_openvpn_identity(
            "an_openvpn_claim_without_its_device_stays_blocking",
            &[],
        );
    }

    #[test]
    fn an_openvpn_claim_with_a_replaced_device_stays_blocking() {
        exercise_unmatched_openvpn_identity(
            "an_openvpn_claim_with_a_replaced_device_stays_blocking",
            &[("vpnt0", 8)],
        );
    }

    #[test]
    fn an_openvpn_claim_behind_an_ambiguous_device_stays_blocking() {
        exercise_unmatched_openvpn_identity(
            "an_openvpn_claim_behind_an_ambiguous_device_stays_blocking",
            &[("vpnt0", 7), ("vpnt1", 7)],
        );
    }

    /// A ready OpenVPN claim is only established when the same inventory
    /// shows exactly one helper-owned TUN under its name and kernel index.
    fn exercise_unmatched_openvpn_identity(name: &str, inventory: &[(&str, u32)]) {
        if !namespaced(name) {
            return;
        }
        let harness = Harness::new();
        publish_claim(
            &harness.runtime,
            "vpnt0",
            LeaseKind::Openvpn,
            &disjoint_openvpn_claim(),
        );
        let network = FakeNetwork::default();
        set_inventory(&network, inventory);
        let launcher = harness.launcher_with(network, false, harness.lock(), Limits::default());
        assert_eq!(refused(launcher.launch(Backend::Ipsec)), ErrorCode::Busy);
        harness.assert_no_effect(&["vpnt0"]);
    }

    #[test]
    fn checks_and_registration_share_one_lock_acquisition() {
        if !namespaced("checks_and_registration_share_one_lock_acquisition") {
            return;
        }
        let mut harness = Harness::new();
        harness.instance(Backend::Ipsec);
        let acquisitions = Arc::new(AtomicUsize::new(0));
        let armed = Arc::new(AtomicBool::new(true));
        let lock: AcquireLock = {
            let (runtime, acquisitions, armed) =
                (harness.runtime.clone(), acquisitions.clone(), armed.clone());
            Box::new(move |deadline| {
                // A second acquisition by the same admission opens a window
                // between its checks and its registration: a competing
                // admission fits in it, passes its own checks and registers.
                if acquisitions.fetch_add(1, Ordering::SeqCst) >= 1 && armed.load(Ordering::SeqCst)
                {
                    let guard = NetworkLock::acquire_test(&runtime, deadline)?;
                    if !guard.tunnels_present()? {
                        guard.register("competitor")?;
                    }
                }
                NetworkLock::acquire_test(&runtime, deadline)
            })
        };
        let launcher =
            harness.launcher_with(FakeNetwork::default(), false, lock, Limits::default());
        let mut running = admitted(launcher.launch(Backend::Ipsec));
        let generation = generation_of(&started_unit(&harness.log).unwrap());
        assert_eq!(acquisitions.load(Ordering::SeqCst), 1);
        assert_eq!(harness.leases(), [generation.as_str()]);
        armed.store(false, Ordering::SeqCst);
        assert_eq!(running.stop(), State::Stopped);
    }

    #[test]
    fn systemctl_start_failure_cleans_up() {
        if !namespaced("systemctl_start_failure_cleans_up") {
            return;
        }
        let mut harness = Harness::new();
        harness.flag("fail-start", true);
        harness.instance(Backend::Ipsec);
        let launcher = harness.launcher(false);
        assert_eq!(refused(launcher.launch(Backend::Ipsec)), ErrorCode::Backend);
        let unit = started_unit(&harness.log).unwrap();
        assert_eq!(
            harness.log(),
            [
                format!("start --no-block -- {unit}"),
                format!("stop -- {unit}")
            ]
        );
        assert!(!harness.directory(&generation_of(&unit)).exists());
        assert!(harness.leases().is_empty());
    }

    #[test]
    fn attestation_failure_cleans_up() {
        if !namespaced("attestation_failure_cleans_up") {
            return;
        }
        let mut harness = Harness::new();
        harness.instance(Backend::Ipsec);
        let launcher = harness.launcher(true);
        assert_eq!(refused(launcher.launch(Backend::Ipsec)), ErrorCode::Backend);
        let unit = started_unit(&harness.log).unwrap();
        assert_eq!(harness.log().last().unwrap(), &format!("stop -- {unit}"));
        assert!(!harness.directory(&generation_of(&unit)).exists());
        assert!(harness.leases().is_empty());
    }

    #[test]
    fn unproven_unit_stop_keeps_the_lease_and_a_retry_converges() {
        if !namespaced("unproven_unit_stop_keeps_the_lease_and_a_retry_converges") {
            return;
        }
        let mut harness = Harness::new();
        harness.instance(Backend::Ipsec);
        let launcher = harness.launcher(false);
        let mut running = admitted(launcher.launch(Backend::Ipsec));
        let unit = started_unit(&harness.log).unwrap();
        let generation = generation_of(&unit);

        harness.flag("fail-stop", true);
        assert_eq!(running.stop(), State::CleanupPending);
        // The instance may still run, so its directory and lease stay.
        assert!(harness.directory(&generation).exists());
        assert_eq!(harness.leases(), [generation.as_str()]);
        assert_eq!(running.state(), State::CleanupPending);

        harness.flag("fail-stop", false);
        assert_eq!(running.stop(), State::Stopped);
        assert!(!harness.directory(&generation).exists());
        assert!(harness.leases().is_empty());
    }

    #[test]
    fn failed_admission_with_unproven_stop_reports_cleanup_pending_and_blocks_the_next() {
        if !namespaced(
            "failed_admission_with_unproven_stop_reports_cleanup_pending_and_blocks_the_next",
        ) {
            return;
        }
        let harness = Harness::new();
        harness.flag("fail-start", true);
        harness.flag("fail-stop", true);
        let launcher = harness.launcher(false);
        assert_eq!(
            refused(launcher.launch(Backend::Ipsec)),
            ErrorCode::CleanupPending
        );
        let generation = generation_of(&started_unit(&harness.log).unwrap());
        assert_eq!(harness.leases(), [generation.as_str()]);
        assert_eq!(
            refused(launcher.launch(Backend::Ipsec)),
            ErrorCode::TunnelLeasePresent
        );
    }

    #[test]
    fn failed_directory_removal_reports_cleanup_pending_and_a_retry_converges() {
        if !namespaced("failed_directory_removal_reports_cleanup_pending_and_a_retry_converges") {
            return;
        }
        let mut harness = Harness::new();
        harness.instance(Backend::Ipsec);
        let launcher = harness.launcher(false);
        let mut running = admitted(launcher.launch(Backend::Ipsec));
        let generation = generation_of(&started_unit(&harness.log).unwrap());
        let directory = harness.directory(&generation);

        // A mount point cannot be removed (EBUSY): a real removal failure.
        let (source, target) = (harness.root.join("pin-source"), directory.join("pin"));
        fs::create_dir(&source).unwrap();
        fs::create_dir(&target).unwrap();
        let cpath = |path: &Path| std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        use std::os::unix::ffi::OsStrExt;
        // SAFETY: both paths are NUL-terminated and the other arguments are null.
        let mounted = unsafe {
            libc::mount(
                cpath(&source).as_ptr(),
                cpath(&target).as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        };
        if mounted != 0 {
            let error = io::Error::last_os_error();
            assert!(
                std::env::var_os("VPNT_REQUIRE_USERNS").is_none(),
                "bind mounts are required here: {error}"
            );
            eprintln!("skipped: bind mounts are unavailable here: {error}");
            assert_eq!(running.stop(), State::Stopped);
            return;
        }

        assert_eq!(running.stop(), State::CleanupPending);
        assert!(directory.exists());
        // The unit stop was proven, so the network reservation is released.
        assert!(harness.leases().is_empty());

        // SAFETY: target is a NUL-terminated mount point created above.
        assert_eq!(unsafe { libc::umount2(cpath(&target).as_ptr(), 0) }, 0);
        assert_eq!(running.stop(), State::Stopped);
        assert!(!directory.exists());
    }

    #[test]
    fn generations_are_32_lowercase_hex_and_new_each_time() {
        let first = generation().unwrap();
        let second = generation().unwrap();
        assert_eq!(first.len(), 32);
        assert!(
            first
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        );
        assert_ne!(first, second);
    }

    #[test]
    fn systemctl_runs_with_a_clean_environment_and_a_deadline() {
        struct Root(PathBuf);
        impl Drop for Root {
            fn drop(&mut self) {
                let removed = fs::remove_dir_all(&self.0);
                if !thread::panicking() {
                    removed.expect("remove only this test's fixture");
                }
            }
        }
        let root = std::env::temp_dir().join(format!("vs-{}", &generation().unwrap()[..8]));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let root = Root(root);
        let script = |name: &str, body: &str| {
            let path = root.0.join(name);
            fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            path
        };
        let env = script("env", "[ -z \"$HOME$USER$LANG$TMPDIR\" ]");
        let slow = script("slow", "exec /bin/sleep 5");
        let failing = script("fail", "exit 3");
        // A fork in a sibling test can hold a script's write descriptor for an
        // instant, which makes its exec fail with ETXTBSY. Only the fixture retries.
        let run = |path: &Path, timeout: Duration| loop {
            match run_systemctl(path, &[], timeout) {
                Err(error) if error.kind() == io::ErrorKind::ExecutableFileBusy => {
                    thread::sleep(Duration::from_millis(10));
                }
                result => break result,
            }
        };
        run(&env, Duration::from_secs(5)).unwrap();
        // Control: the script does detect an inherited environment.
        if std::env::var_os("HOME").is_some() {
            let inherited = loop {
                match Command::new(&env).status() {
                    Err(error) if error.kind() == io::ErrorKind::ExecutableFileBusy => {}
                    status => break status.unwrap(),
                }
            };
            assert!(!inherited.success());
        }
        assert!(run(&failing, Duration::from_secs(5)).is_err());
        let started = Instant::now();
        let error = run(&slow, Duration::from_millis(100)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    mod fortinet_tests {
        use super::*;
        use crate::tunneld::{
            fortinet_instance::Failure as Reported,
            fortinet_network::fixture::{self, Kernel},
            protocol::{Endpoint, FortinetRequest},
        };
        use std::sync::Mutex;

        const PIN: [u8; 32] = [0xab; 32];
        const PASSWORD: &str = "fixture-password";

        /// What the fake openfortivpn does once it has the order and password.
        #[derive(Clone)]
        enum Script {
            /// The link comes up with these events, then it waits for Stop.
            Ready(Vec<Event>),
            /// Same, but the link outlives the instance after Stop.
            ReadyAndLeaveTheLink(Vec<Event>),
            Report(Vec<Event>),
        }

        #[derive(Default)]
        struct Seen {
            start: Option<fortinet_instance::Start>,
            password: Option<String>,
            stop_frames: usize,
        }

        fn event_bytes(event: &Event) -> Vec<u8> {
            serde_json::to_vec(event).unwrap()
        }

        fn standard_events() -> Vec<Event> {
            vec![
                Event::Started,
                Event::Interface {
                    name: "vpntp1".into(),
                },
                Event::SplitRoute {
                    network: Ipv4Addr::new(10, 20, 0, 0),
                    prefix: 16,
                },
                Event::SplitRoute {
                    network: Ipv4Addr::new(172, 16, 0, 0),
                    prefix: 12,
                },
                Event::SplitRoutes { count: 2 },
                Event::DnsServer {
                    address: Ipv4Addr::new(10, 20, 1, 53),
                },
                Event::DnsServer {
                    address: Ipv4Addr::new(8, 8, 8, 8),
                },
                Event::DnsCount {
                    servers: 2,
                    domains: 0,
                },
            ]
        }

        struct Rig {
            harness: Harness,
            kernel: Arc<Mutex<Kernel>>,
            seen: Arc<Mutex<Seen>>,
            instance: Mutex<Option<JoinHandle<()>>>,
        }

        impl Rig {
            fn new() -> Self {
                Self {
                    harness: Harness::new(),
                    kernel: Arc::default(),
                    seen: Arc::default(),
                    instance: Mutex::new(None),
                }
            }

            fn launcher(&self, ovpn: bool) -> Launcher<FakeNetwork, FakeAttestor> {
                let network = FakeNetwork::default();
                network.ovpn.store(ovpn, Ordering::SeqCst);
                self.harness
                    .launcher_with(network, false, self.harness.lock(), Limits::default())
                    .with_fortinet(
                        fixture::network(self.kernel.clone(), Some(self.harness.runtime.clone())),
                        self.cluster_xfrm(),
                    )
            }

            /// The IPsec side of the same host: the busctl identity lookup, and
            /// the two reads a sibling's confirmed receipt answers for — its
            /// marked link inventory and the address that link holds. An
            /// admission that takes the sibling's identity reads exactly these.
            fn cluster_xfrm(&self) -> Network {
                let kernel = self.kernel.clone();
                Network::fake(move |program, args| {
                    if program == "/usr/bin/busctl" {
                        assert!(args.contains(&"vpn.example"));
                        return Ok(br#"{"type":"a(iiay)st","data":[[[2,2,[192,0,2,20]]],"vpn.example",1]}"#.to_vec());
                    }
                    assert_eq!(program, "/usr/bin/ip");
                    let k = kernel.lock().unwrap();
                    let say = |rows: Vec<serde_json::Value>| Ok(serde_json::to_vec(&rows).unwrap());
                    match args {
                        ["-j", "-d", "link", "show"] => say(k.links.clone()),
                        ["-j", "-4", "addr", "show", "dev", dev]
                        | ["-j", "addr", "show", "dev", dev] => {
                            let row = k
                                .host_addresses
                                .iter()
                                .find(|row| {
                                    k.links.iter().any(|link| {
                                        link["ifname"] == serde_json::json!(*dev)
                                            && link["ifindex"] == row["ifindex"]
                                    })
                                })
                                .unwrap_or_else(|| panic!("no address inventory for {dev}"));
                            say(vec![row.clone()])
                        }
                        _ => panic!("unexpected cluster fixture operation: {args:?}"),
                    }
                })
            }

            /// The fake instance runs the real handshake once its unit is started.
            fn instance(&self, script: Script) {
                let (log, runtime, stop) = (
                    self.harness.log.clone(),
                    self.harness.runtime.clone(),
                    self.harness.stop.clone(),
                );
                let (kernel, seen) = (self.kernel.clone(), self.seen.clone());
                *self.instance.lock().unwrap() = Some(thread::spawn(move || {
                    let deadline = Instant::now() + Duration::from_secs(20);
                    let unit = loop {
                        if stop.load(Ordering::SeqCst) || Instant::now() > deadline {
                            return;
                        }
                        if let Some(unit) = started_unit(&log) {
                            break unit;
                        }
                        thread::sleep(Duration::from_millis(5));
                    };
                    let generation = generation_of(&unit);
                    let directory = runtime.join(INSTANCE_DIRECTORY).join(&generation);
                    let Ok(mut channel) = connect_instance(
                        &directory.join(CONTROL_SOCKET_NAME),
                        &directory.join(RECORD_NAME),
                        &generation,
                        Backend::Fortinet,
                        INVOCATION,
                        INSTANCE_GID,
                    ) else {
                        return;
                    };
                    let start: fortinet_instance::Start =
                        serde_json::from_slice(&channel.receive().unwrap()).unwrap();
                    let frame = channel.receive().unwrap();
                    let length = usize::from(u16::from_be_bytes([frame[1], frame[2]]));
                    assert_eq!((frame[0], frame.len()), (1, 3 + length));
                    {
                        let mut seen = seen.lock().unwrap();
                        seen.password = Some(String::from_utf8(frame[3..].to_vec()).unwrap());
                        seen.start = Some(start);
                    }
                    let (events, leave_link) = match script {
                        Script::Ready(events) | Script::Report(events) => (events, false),
                        Script::ReadyAndLeaveTheLink(events) => (events, true),
                    };
                    // Events that report the link up make pppd's interface appear.
                    if events
                        .iter()
                        .any(|event| matches!(event, Event::Interface { .. }))
                    {
                        kernel.lock().unwrap().ppp = true;
                    }
                    for event in &events {
                        channel.send(&event_bytes(event)).unwrap();
                    }
                    loop {
                        if stop.load(Ordering::SeqCst) {
                            return;
                        }
                        match channel.wait_control(Duration::from_millis(50)) {
                            Ok(false) => continue,
                            Ok(true) => {}
                            Err(_) => return,
                        }
                        let frame = channel.receive().unwrap();
                        if *frame == [fortinet_instance::MESSAGE_STOP] {
                            seen.lock().unwrap().stop_frames += 1;
                            if !leave_link {
                                // pppd removes its link, and the kernel and the
                                // resolver forget what hung on it.
                                let mut k = kernel.lock().unwrap();
                                k.ppp = false;
                                k.ifalias = None;
                                k.routes.clear();
                                k.dns.clear();
                                k.domains.clear();
                            }
                            let _ = channel.send(&event_bytes(&Event::Exited {
                                code: None,
                                signal: Some(15),
                            }));
                            return;
                        }
                    }
                }));
            }

            fn launch<'a>(
                &self,
                launcher: &'a Launcher<FakeNetwork, FakeAttestor>,
                entry: &Entry,
            ) -> Result<Box<dyn Running + 'a>, ErrorCode> {
                self.launch_with(launcher, entry, &Arc::default())
            }

            fn launch_with<'a>(
                &self,
                launcher: &'a Launcher<FakeNetwork, FakeAttestor>,
                entry: &Entry,
                cancel: &Arc<SetupCancellation>,
            ) -> Result<Box<dyn Running + 'a>, ErrorCode> {
                let offer = Prepare::Fortinet(
                    FortinetRequest::new(
                        Endpoint::new("vpn.example".into(), 443).unwrap(),
                        "alice".into(),
                        PIN,
                    )
                    .unwrap(),
                );
                Launch::launch(
                    launcher,
                    &offer,
                    entry,
                    Credentials::fortinet(PASSWORD).unwrap(),
                    File::open("/dev/null").unwrap(),
                    cancel,
                )
            }

            fn routes(&self) -> Vec<String> {
                self.kernel.lock().unwrap().routes.clone()
            }

            fn dns(&self) -> Vec<String> {
                self.kernel.lock().unwrap().dns.clone()
            }

            fn receipt(&self, generation: &str) -> serde_json::Value {
                serde_json::from_slice(
                    &fs::read(
                        self.harness
                            .directory(generation)
                            .join(fortinet_network::RECEIPT),
                    )
                    .unwrap(),
                )
                .unwrap()
            }
        }

        impl Drop for Rig {
            fn drop(&mut self) {
                self.harness.stop.store(true, Ordering::SeqCst);
                drop(self.instance.lock().unwrap().take().map(JoinHandle::join));
            }
        }

        /// Everything that stopped the unit also reverted its runtime drop-in
        /// right after, and nothing came after that.
        fn assert_reverted_after_stop(rig: &Rig, unit: &str) {
            let log = rig.harness.log();
            let stop = log
                .iter()
                .position(|l| *l == format!("stop -- {unit}"))
                .unwrap();
            let revert = log
                .iter()
                .position(|l| *l == format!("revert -- {unit}"))
                .unwrap();
            assert!(stop < revert, "{log:?}");
            assert_eq!(log.last(), Some(&format!("revert -- {unit}")), "{log:?}");
        }

        fn policy(dns_servers: &[&str]) -> Entry {
            fixture::entry(&["10.20.0.0/15"], dns_servers, &["corp.example"])
        }

        #[test]
        fn v2_fortinet_uses_the_prepared_generation_through_cleanup() {
            use crate::tunneld::{
                admin::PolicyFixture, client::Client, policy::canonical_snapshot,
                protocol::CleanupState, server::serve_cleanup_fixture,
            };
            use std::os::unix::net::UnixListener;
            if !namespaced_in(
                "v2_fortinet_uses_the_prepared_generation_through_cleanup",
                "tests::fortinet_tests",
            ) {
                return;
            }
            let rig = Rig::new();
            let launcher = rig.launcher(false);
            let policy_file = PolicyFixture::new();
            policy_file.install();
            let snapshot = serde_json::json!({"version": 1, "entries": [policy(&[])]});
            fs::write(
                policy_file.path(),
                canonical_snapshot(snapshot.to_string().as_bytes()).unwrap(),
            )
            .unwrap();
            rig.instance(Script::Ready(standard_events()));
            let cleanup = Store::open(&rig.harness.runtime).unwrap();
            let path = rig.harness.root.join("client.sock");
            let listener = UnixListener::bind(&path).unwrap();
            thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    let (stream, _) = listener.accept().unwrap();
                    serve_cleanup_fixture(stream, 1000, &policy_file.store, &launcher, &cleanup)
                });
                let deadline = || Instant::now() + Duration::from_secs(1);
                let mut client = Client::connect_v2(&path, deadline()).unwrap();
                let offer = Prepare::Fortinet(
                    FortinetRequest::new(
                        Endpoint::new("vpn.example".into(), 443).unwrap(),
                        "alice".into(),
                        PIN,
                    )
                    .unwrap(),
                );
                let id = client.prepare(offer, deadline()).unwrap().unwrap();
                assert!(rig.harness.log().is_empty());
                client
                    .send_credentials(Credentials::fortinet(PASSWORD).unwrap(), deadline())
                    .unwrap();
                let ready_by = Instant::now() + Duration::from_secs(8);
                loop {
                    match client.status_with_binding(deadline()).unwrap() {
                        (State::NetworkReady, Some(binding)) => {
                            assert_eq!(binding.generation(), &id);
                            assert_eq!(binding.ifindex().get(), 9);
                            assert!(binding.allows("10.20.0.5".parse().unwrap()));
                            assert!(!binding.allows("172.16.0.5".parse().unwrap()));
                            break;
                        }
                        (State::Starting, None) if Instant::now() < ready_by => {
                            thread::sleep(Duration::from_millis(10))
                        }
                        state => panic!("unexpected v2 status: {state:?}"),
                    }
                }
                assert_eq!(rig.routes(), ["10.20.0.0/16"]);
                assert_eq!(rig.dns(), ["10.20.1.53"]);
                let unit = started_unit(&rig.harness.log).unwrap();
                assert_eq!(generation_of(&unit), id.as_str());
                assert_eq!(client.stop(deadline()).unwrap(), State::Stopping);
                worker.join().unwrap().unwrap();
                let observer = scope.spawn(|| {
                    let (stream, _) = listener.accept().unwrap();
                    serve_cleanup_fixture(stream, 1000, &policy_file.store, &launcher, &cleanup)
                });
                let observer_client = Client::connect_v2(&path, deadline()).unwrap();
                assert_eq!(
                    observer_client.cleanup_status(&id, deadline()).unwrap(),
                    CleanupState::Stopped
                );
                observer.join().unwrap().unwrap();
                assert!(
                    rig.routes().is_empty()
                        && rig.dns().is_empty()
                        && rig.harness.leases().is_empty()
                );
                assert_reverted_after_stop(&rig, &unit);
            });
        }

        #[test]
        fn a_fortinet_attempt_reaches_network_ready_with_the_accepted_network_and_stops_clean() {
            if !namespaced_in(
                "a_fortinet_attempt_reaches_network_ready_with_the_accepted_network_and_stops_clean",
                "tests::fortinet_tests",
            ) {
                return;
            }
            let rig = Rig::new();
            rig.instance(Script::Ready(standard_events()));
            let launcher = rig.launcher(false);
            let mut running = rig.launch(&launcher, &policy(&[])).unwrap();
            assert_eq!(running.state(), State::NetworkReady);

            // The order carries the policy's endpoint and pin and the planned
            // egress; the password arrived on the instance channel only.
            let seen = rig.seen.lock().unwrap();
            let start = seen.start.as_ref().unwrap();
            assert_eq!(
                (
                    start.host.as_str(),
                    start.port,
                    start.username.as_str(),
                    start.certificate_sha256.as_str(),
                    start.interface.as_str(),
                    start.index,
                    start.gateway,
                    start.ppp_ifname.as_str()
                ),
                (
                    "vpn.example",
                    443,
                    "alice",
                    "ab".repeat(32).as_str(),
                    "eth-fixture",
                    2,
                    Ipv4Addr::new(192, 0, 2, 20),
                    "vpntp1"
                )
            );
            assert_eq!(seen.password.as_deref(), Some(PASSWORD));
            drop(seen);
            assert!(
                !serde_json::to_string(&start_json(&rig))
                    .unwrap()
                    .contains(PASSWORD)
            );

            // Inside the ceiling only; the rest refused and counted.
            assert_eq!(rig.routes(), ["10.20.0.0/16"]);
            assert_eq!(rig.dns(), ["10.20.1.53"]);
            let unit = started_unit(&rig.harness.log).unwrap();
            let generation = generation_of(&unit);
            let receipt = rig.receipt(&generation);
            assert_eq!(receipt["refused_routes"], 1);
            assert_eq!(receipt["refused_dns"], 1);
            assert_eq!(receipt["confirmed"], true);
            assert_eq!(rig.harness.leases(), [generation.as_str()]);
            assert!(
                running.watch_fd().is_some(),
                "the NetworkReady session must carry the transferred observer descriptor"
            );
            assert_eq!(
                running.observer_generation(),
                Some(generation.as_str()),
                "the transferred observer must belong to the generation that acquired the receipt and the lease"
            );
            // The frozen transport address, and only it, is opened before the start.
            let allow = format!("set-property --runtime {unit} IPAddressAllow=192.0.2.20/32");
            assert_eq!(
                rig.harness.log(),
                [allow.clone(), format!("start --no-block -- {unit}")]
            );

            assert_eq!(running.stop(), State::Stopped);
            assert_eq!(rig.seen.lock().unwrap().stop_frames, 1);
            assert_eq!(
                rig.harness.log(),
                [
                    allow,
                    format!("start --no-block -- {unit}"),
                    format!("stop -- {unit}"),
                    format!("revert -- {unit}")
                ]
            );
            assert!(rig.routes().is_empty() && rig.dns().is_empty());
            assert!(rig.harness.leases().is_empty());
            assert_eq!(rig.receipt(&generation)["complete"], true);
            // A repeated stop does not repeat any mutation.
            let ops = rig.kernel.lock().unwrap().ops.len();
            assert_eq!(running.stop(), State::Stopped);
            assert_eq!(rig.harness.log().len(), 4);
            assert_eq!(rig.kernel.lock().unwrap().ops.len(), ops);
        }

        #[test]
        fn a_fortinet_proof_worker_uses_the_session_receipt_and_scope() {
            use std::os::fd::AsRawFd;

            if !namespaced_in(
                "a_fortinet_proof_worker_uses_the_session_receipt_and_scope",
                "tests::fortinet_tests",
            ) {
                return;
            }
            let rig = Rig::new();
            rig.instance(Script::Ready(standard_events()));
            let launcher = rig.launcher(false);
            let entry = policy(&[]);
            let grant = fortinet_network::Grant::from_entry(&entry).unwrap();
            let mut running = rig.launch(&launcher, &entry).unwrap();
            assert_eq!(running.state(), State::NetworkReady);
            let generation = generation_of(&started_unit(&rig.harness.log).unwrap());
            let guard = NetworkLock::acquire_test(
                &rig.harness.runtime,
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
            // The worker's scope is the projection of the proven session: the
            // receipt's address as a /32, not the approved range behind it.
            let loaded =
                fortinet_network::Receipt::load(&rig.harness.directory(&generation), &guard)
                    .unwrap();
            assert_eq!(
                running.fortinet_proof_scope(),
                Some(&fortinet_network::ActiveScope::from_proven(&loaded, &grant).unwrap()),
                "the worker's session must hold the proven /32 and the route ceilings"
            );
            let ops_before = rig.kernel.lock().unwrap().ops.len();
            let now = Instant::now();
            assert!(
                running.launch_proof(now).unwrap(),
                "the session with the transferred observer must launch the production proof round"
            );
            assert!(
                running.proof_pending(),
                "the launched round must be in flight"
            );
            let mut completion = libc::pollfd {
                fd: running.completion_fd().unwrap().as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: completion describes one pollfd and the session owns its pipe.
            assert_eq!(unsafe { libc::poll(&mut completion, 1, 3_000) }, 1);
            assert_ne!(completion.revents & libc::POLLIN, 0);

            let initial_expiry = now + crate::tunneld::observer::WINDOW;
            assert!(running.proof_window_expired(initial_expiry));
            let completed_at = now + Duration::from_secs(1);
            assert!(
                !running.process_completion_wake(completed_at),
                "a proven round must keep the session, never stop it"
            );
            assert!(
                !running.proof_pending(),
                "the completed round must be retired and reaped"
            );
            assert!(
                !running.proof_window_expired(initial_expiry),
                "only a proven round may renew the session past the setup proof's window"
            );
            let reads: Vec<String> = rig.kernel.lock().unwrap().ops[ops_before..].to_vec();
            assert!(
                !reads.is_empty(),
                "the worker must have issued the proof reads"
            );
            assert!(
                reads.iter().any(|op| op.contains("link show")),
                "the proof must re-read the link: {reads:?}"
            );
            assert!(
                reads.iter().any(|op| op.contains("route get 10.20.0.0")),
                "the proof must probe the receipt's own tunnel route: {reads:?}"
            );
            assert!(
                reads.iter().any(|op| op.contains("/usr/bin/resolvectl")),
                "the proof must re-read the authorized DNS: {reads:?}"
            );
            assert!(
                !reads.iter().any(|op| op.contains("route add")
                    || op.contains("route del")
                    || op.contains("link set")),
                "the proof must be read-only: {reads:?}"
            );
            drop(guard);
            assert_eq!(running.stop(), State::Stopped);
            assert!(rig.harness.leases().is_empty());
            assert_eq!(
                rig.receipt(&generation)["complete"],
                true,
                "the completed session must leave a completed receipt"
            );
        }

        /// The Cluster's claim: its virtual address as a /32, one tunnel route
        /// of its own, its physical next hop, and no DNS of its own.
        fn cluster_claim(address: &str) -> LeaseScope {
            claim_scope(
                &["10.50.0.0/16", &format!("{address}/32")],
                &["192.168.9.1"],
                &[],
                None,
            )
        }

        /// The receipt an established Cluster leaves under its own generation:
        /// the virtual address it holds, the XFRM interface it proved and that
        /// link's kernel index. An unconfirmed or completed receipt is what a
        /// sibling that never finished, or already left, leaves behind.
        fn cluster_receipt(
            runtime: &Path,
            generation: &str,
            reqid: u16,
            ifindex: u32,
            vip: &str,
            confirmed: bool,
            complete: bool,
        ) {
            let directory = runtime.join(INSTANCE_DIRECTORY).join(generation);
            DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(&directory)
                .unwrap();
            let netns = fs::File::open("/proc/self/ns/net").unwrap();
            let netns = netns.metadata().unwrap();
            let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
            let receipt: crate::tunneld::network::Receipt =
                serde_json::from_value(serde_json::json!({
                    "generation": generation,
                    "boot": boot.trim(),
                    "netns": [netns.dev(), netns.ino()],
                    "reqid": reqid,
                    "if_id": reqid,
                    "remote": "192.0.2.99",
                    "egress": {
                        "dev": "eth-fixture",
                        "prefsrc": "192.0.2.2",
                        "gateway": "192.0.2.1",
                        "ifindex": 2
                    },
                    "routes": [{ "network": "10.50.0.0", "prefix": 16 }],
                    "vip": vip,
                    "creating": false,
                    "ifindex": ifindex,
                    "routes_intended": 1,
                    "address_intended": true,
                    "confirmed": confirmed,
                    "complete": complete
                }))
                .unwrap();
            let guard = NetworkLock::acquire_test(runtime, Instant::now() + Duration::from_secs(2))
                .unwrap();
            receipt.save(&directory, &guard).unwrap();
        }

        /// The host state an established Cluster leaves for one interface: the
        /// host row of the shared address on it, the marked XFRM link, and the
        /// address row of the host inventory.
        fn establish_cluster(
            kernel: &mut Kernel,
            interface: &str,
            ifindex: u32,
            reqid: u16,
            alias: &str,
        ) {
            kernel.foreign.push(serde_json::json!({
                "dst": fixture::LOCAL,
                "dev": interface,
                "table": "local",
                "type": "local",
                "protocol": "kernel",
                "scope": "host",
                "prefsrc": fixture::LOCAL,
                "flags": []
            }));
            kernel.links.push(serde_json::json!({
                "ifname": interface,
                "ifindex": ifindex,
                "link_type": "xfrm",
                "ifalias": alias,
                "flags": ["UP"],
                "link": "eth-fixture",
                "linkinfo": { "info_kind": "xfrm", "info_data": { "if_id": format!("0x{reqid:x}") } }
            }));
            kernel.host_addresses.push(serde_json::json!({
                "ifindex": ifindex,
                "addr_info": [{ "family": "inet", "local": fixture::LOCAL, "prefixlen": 32 }]
            }));
        }

        /// The host state with that Cluster gone: every row and link it left is
        /// taken back, as a teardown of its own leaves the host.
        fn take_cluster(kernel: &mut Kernel, interface: &str, ifindex: u32) {
            let Kernel {
                foreign,
                links,
                host_addresses,
                ..
            } = kernel;
            foreign.retain(|row| row["dev"] != serde_json::json!(interface));
            links.retain(|link| link["ifindex"] != serde_json::json!(ifindex));
            host_addresses.retain(|row| row["ifindex"] != serde_json::json!(ifindex));
        }

        /// One round of the production worker, from the launched spawn to the
        /// completion the session reads.
        fn await_round(running: &mut dyn Running) {
            use std::os::fd::AsRawFd;
            let mut completion = libc::pollfd {
                fd: running.completion_fd().unwrap().as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: completion describes one pollfd and the session owns the pipe.
            assert_eq!(
                unsafe { libc::poll(&mut completion, 1, 5_000) },
                1,
                "the proof round never reported"
            );
            assert_ne!(completion.revents & libc::POLLIN, 0);
        }

        #[test]
        fn the_fortinet_round_follows_the_cluster_to_the_identity_it_returns_with() {
            if !namespaced_in(
                "the_fortinet_round_follows_the_cluster_to_the_identity_it_returns_with",
                "tests::fortinet_tests",
            ) {
                return;
            }
            const CLUSTER_FIRST: &str = "0123456789abcdef0123456789abcdef";
            const CLUSTER_SECOND: &str = "fedcba9876543210fedcba9876543210";
            let rig = Rig::new();
            let runtime = rig.harness.runtime.clone();
            rig.instance(Script::Ready(standard_events()));
            let launcher = rig.launcher(false);
            let entry = policy(&[]);
            // The Cluster is established first, and the Appliance is admitted
            // beside its virtual address.
            publish_claim(
                &runtime,
                CLUSTER_FIRST,
                LeaseKind::Ipsec,
                &cluster_claim(fixture::LOCAL),
            );
            cluster_receipt(&runtime, CLUSTER_FIRST, 1, 8, fixture::LOCAL, true, false);
            establish_cluster(
                &mut rig.kernel.lock().unwrap(),
                "vpnti1",
                8,
                1,
                &format!("vpnt:{CLUSTER_FIRST}"),
            );
            let mut running = rig.launch(&launcher, &entry).unwrap();
            assert_eq!(running.state(), State::NetworkReady);
            assert_eq!(
                running
                    .fortinet_proof_scope()
                    .expect("an active session with a transferred observer")
                    .shared_address(),
                Some(fixture::LOCAL.parse().unwrap()),
                "the session must hold the address it was admitted to share"
            );
            let unit = started_unit(&rig.harness.log).unwrap();
            let generation = generation_of(&unit);
            // The round that proves the session with the Cluster as it stands.
            // Each round runs inside a reader's view of the registry: that is
            // the state of the host a background proof round sees, with no
            // writer in place and the sibling's rows present.
            let proven = NetworkLock::peek_with(&runtime, |_view| {
                let round = Instant::now();
                let horizon = round + crate::tunneld::observer::WINDOW;
                assert!(
                    running.launch_proof(round).unwrap(),
                    "the session must launch its round"
                );
                await_round(running.as_mut());
                assert!(
                    !running.process_completion_wake(Instant::now()),
                    "a round beside the established Cluster must not stop the session"
                );
                assert!(
                    !running.proof_window_expired(horizon),
                    "the round of the sibling the session holds must renew the window"
                );
                Ok(())
            })
            .unwrap();
            assert!(proven.is_some(), "the runtime holds a lock file to read");
            // The very same state, read while a writer holds the lock: the
            // shared read gives up, so the round holds no registry evidence and
            // the sibling's row names no owner. That is one round that did not
            // converge, never a teardown of this session.
            let busy = NetworkLock::peek_with(&runtime, |_view| Ok(()))
                .unwrap()
                .is_some();
            assert!(busy, "the registry is readable between the rounds");
            {
                let writer =
                    NetworkLock::acquire_test(&runtime, Instant::now() + Duration::from_secs(2))
                        .unwrap();
                // Past the minimum spacing since the previous round.
                thread::sleep(crate::tunneld::observer::PROOF_MIN_INTERVAL);
                let round = Instant::now();
                let horizon = round + crate::tunneld::observer::WINDOW;
                assert!(running.launch_proof(round).unwrap());
                await_round(running.as_mut());
                assert!(
                    !running.process_completion_wake(Instant::now()),
                    "a writer in place must not stop the session"
                );
                assert!(
                    running.proof_window_expired(horizon),
                    "a round with no registry evidence proves nothing"
                );
                drop(writer);
            }

            let ops = rig.kernel.lock().unwrap().ops.len();
            // The Cluster disconnects and reconnects: the same virtual address,
            // another interface, another kernel index, another generation. While
            // its claim is only pending, the round cannot name the new identity,
            // so it does not converge — and one such round keeps the session.
            {
                let guard =
                    NetworkLock::acquire_test(&runtime, Instant::now() + Duration::from_secs(2))
                        .unwrap();
                guard.withdraw(CLUSTER_FIRST).unwrap();
                guard.register(CLUSTER_SECOND).unwrap();
            }
            take_cluster(&mut rig.kernel.lock().unwrap(), "vpnti1", 8);
            establish_cluster(
                &mut rig.kernel.lock().unwrap(),
                "vpnti2",
                11,
                2,
                &format!("vpnt:{CLUSTER_SECOND}"),
            );
            let pending = NetworkLock::peek_with(&runtime, |_view| {
                // Past the minimum spacing since the previous round.
                thread::sleep(crate::tunneld::observer::PROOF_MIN_INTERVAL);
                let round = Instant::now();
                let horizon = round + crate::tunneld::observer::WINDOW;
                assert!(running.launch_proof(round).unwrap());
                await_round(running.as_mut());
                assert!(
                    !running.process_completion_wake(Instant::now()),
                    "a Cluster that is reconnecting must not stop the session"
                );
                assert!(
                    running.proof_window_expired(horizon),
                    "a round that could not name the new identity proves nothing"
                );
                Ok(())
            })
            .unwrap();
            assert!(pending.is_some());
            // The new Cluster publishes its claim. The address is the one this
            // session was authorized to share, and the round must follow the
            // identity it comes back with: the same proof, not a refusal.
            {
                let guard =
                    NetworkLock::acquire_test(&runtime, Instant::now() + Duration::from_secs(2))
                        .unwrap();
                guard
                    .publish(
                        CLUSTER_SECOND,
                        LeaseKind::Ipsec,
                        &cluster_claim(fixture::LOCAL),
                    )
                    .unwrap();
            }
            cluster_receipt(&runtime, CLUSTER_SECOND, 2, 11, fixture::LOCAL, true, false);
            let returned = NetworkLock::peek_with(&runtime, |_view| {
                // Past the minimum spacing since the previous round.
                thread::sleep(crate::tunneld::observer::PROOF_MIN_INTERVAL);
                let round = Instant::now();
                let horizon = round + crate::tunneld::observer::WINDOW;
                assert!(running.launch_proof(round).unwrap());
                await_round(running.as_mut());
                assert!(
                    !running.process_completion_wake(Instant::now() + Duration::from_secs(1)),
                    "the returning Cluster is the session's own proof, not a foreign row"
                );
                assert!(
                    !running.proof_window_expired(horizon),
                    "the round of the returned identity must renew the session's window"
                );
                Ok(())
            })
            .unwrap();
            assert!(returned.is_some());
            let ops = rig.kernel.lock().unwrap().ops[ops..].to_vec();
            assert!(
                !ops.iter().any(|op| op.contains("route add")
                    || op.contains("route del")
                    || op.contains("link set")),
                "the proof must never write beside the returning Cluster: {ops:?}"
            );
            assert_eq!(running.stop(), State::Stopped);
            assert_eq!(
                rig.harness.leases(),
                vec![CLUSTER_SECOND.to_string()],
                "the proof may withdraw its own claim, never the Cluster's"
            );
            assert_eq!(rig.receipt(&generation)["complete"], true);
        }

        /// The same host with the order the field also produces: the Appliance
        /// connects alone, and the Cluster arrives, leaves and returns while the
        /// session is up. The admission saw no sibling, so the session holds no
        /// standing authorization to share anything, and every round from here
        /// rests on the identity the registry and the kernel show now.
        #[test]
        fn the_fortinet_round_follows_a_cluster_that_arrives_after_the_appliance() {
            if !namespaced_in(
                "the_fortinet_round_follows_a_cluster_that_arrives_after_the_appliance",
                "tests::fortinet_tests",
            ) {
                return;
            }
            const CLUSTER_FIRST: &str = "11111111111111111111111111111111";
            const CLUSTER_SECOND: &str = "22222222222222222222222222222222";
            let rig = Rig::new();
            let runtime = rig.harness.runtime.clone();
            rig.instance(Script::Ready(standard_events()));
            let launcher = rig.launcher(false);
            let mut running = rig.launch(&launcher, &policy(&[])).unwrap();
            assert_eq!(running.state(), State::NetworkReady);
            assert_eq!(
                running
                    .fortinet_proof_scope()
                    .expect("an active session with a transferred observer")
                    .shared_address(),
                None,
                "the Appliance was admitted with no sibling to share with"
            );
            let unit = started_unit(&rig.harness.log).unwrap();
            let generation = generation_of(&unit);
            // Alone, the round proves the session with no exception at all.
            prove_round(&runtime, running.as_mut(), "the session alone");
            // The Cluster arrives on the address this session holds: its claim,
            // its receipt and the rows it installed. The row of that address on
            // another link is the sibling's own, and the round must read it as
            // the sibling's, not as a foreign row in the session's local scope.
            publish_claim(
                &runtime,
                CLUSTER_FIRST,
                LeaseKind::Ipsec,
                &cluster_claim(fixture::LOCAL),
            );
            cluster_receipt(&runtime, CLUSTER_FIRST, 1, 8, fixture::LOCAL, true, false);
            establish_cluster(
                &mut rig.kernel.lock().unwrap(),
                "vpnti1",
                8,
                1,
                &format!("vpnt:{CLUSTER_FIRST}"),
            );
            prove_round(&runtime, running.as_mut(), "the Cluster that arrived");
            // The Cluster leaves: claim withdrawn, rows gone. The session's own
            // proof never depended on the sibling being there.
            {
                let guard =
                    NetworkLock::acquire_test(&runtime, Instant::now() + Duration::from_secs(2))
                        .unwrap();
                guard.withdraw(CLUSTER_FIRST).unwrap();
            }
            take_cluster(&mut rig.kernel.lock().unwrap(), "vpnti1", 8);
            prove_round(&runtime, running.as_mut(), "the Cluster gone");
            // The Cluster returns under another generation, name and index, and
            // the round follows it: the same proof, not a refusal.
            publish_claim(
                &runtime,
                CLUSTER_SECOND,
                LeaseKind::Ipsec,
                &cluster_claim(fixture::LOCAL),
            );
            cluster_receipt(&runtime, CLUSTER_SECOND, 2, 11, fixture::LOCAL, true, false);
            establish_cluster(
                &mut rig.kernel.lock().unwrap(),
                "vpnti2",
                11,
                2,
                &format!("vpnt:{CLUSTER_SECOND}"),
            );
            let ops = rig.kernel.lock().unwrap().ops.len();
            prove_round(&runtime, running.as_mut(), "the Cluster that returned");
            let writes = rig.kernel.lock().unwrap().ops[ops..]
                .iter()
                .filter(|op| {
                    op.contains("route add") || op.contains("route del") || op.contains("link set")
                })
                .cloned()
                .collect::<Vec<_>>();
            assert!(
                writes.is_empty(),
                "the proof must never write beside the returning Cluster: {writes:?}"
            );
            assert_eq!(running.stop(), State::Stopped);
            assert_eq!(
                rig.harness.leases(),
                vec![CLUSTER_SECOND.to_string()],
                "the proof may withdraw its own claim, never the Cluster's"
            );
            assert_eq!(rig.receipt(&generation)["complete"], true);
        }

        /// Reads the witness until it finds the sibling, for the cases whose
        /// state is complete. The read gives up (`Ok(None)`) while a writer
        /// holds the lock, and a fork of this test process can inherit the
        /// writer's lock descriptor for an instant after it is dropped —
        /// `O_CLOEXEC` closes it only at exec — so a single read right after
        /// the drop can still see the lock held. The retry ends at the first
        /// `Ok(Some(..))`, at an `Err(..)`, or when the short deadline
        /// passes. The cases that must read nothing keep a single read:
        /// repeating there would hide what they prove.
        fn read_sibling_witness(
            runtime: &Path,
            address: std::net::Ipv4Addr,
            message: &str,
        ) -> SharedVip {
            let witness = SiblingWitness {
                runtime: runtime.to_path_buf(),
            };
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match witness.read(address, deadline) {
                    Ok(Some(seen)) => return seen,
                    // No evidence at this instant: the round would hold
                    // nothing, so read again after a short pause. The helper
                    // keeps its own deadline: the read's own TimedOut cannot
                    // be the only exit.
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            panic!("{message}: the sibling never read within 5s");
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("{message}: the witness read failed: {error}"),
                }
            }
        }

        /// What the witness of a proof round may, and may not, take as the
        /// sibling's identity. The registry and the receipt are the only
        /// evidence: every case that leaves one of them short authorizes nothing,
        /// exactly as the admission refuses on the same state.
        #[test]
        fn the_sibling_witness_trusts_only_a_ready_claim_with_its_confirmed_receipt() {
            const SIBLING: &str = "33333333333333333333333333333333";
            const ANOTHER: &str = "44444444444444444444444444444444";
            let shared: std::net::Ipv4Addr = fixture::LOCAL.parse().unwrap();
            let deadline = || Instant::now() + Duration::from_secs(30);
            let reads_nothing = |runtime: &Path, message: &str| {
                let seen = SiblingWitness {
                    runtime: runtime.to_path_buf(),
                }
                .read(shared, deadline());
                assert!(matches!(seen, Ok(None)), "{message}: {seen:?}");
            };
            let owner = |runtime: &Path, generation: &str| {
                publish_claim(
                    runtime,
                    generation,
                    LeaseKind::Ipsec,
                    &cluster_claim(fixture::LOCAL),
                );
                cluster_receipt(runtime, generation, 1, 8, fixture::LOCAL, true, false);
            };

            // No writer ever ran here: no lock file, no registry, no evidence —
            // and a reader never creates the lock it reads.
            let bare = Harness::new();
            reads_nothing(&bare.runtime, "no writer ever ran here");
            assert_eq!(fs::read_dir(&bare.runtime).unwrap().count(), 0);

            // The claim published and its own confirmed record: the identity the
            // round must look for in the kernel.
            let ready = Harness::new();
            owner(&ready.runtime, SIBLING);
            let seen = read_sibling_witness(
                &ready.runtime,
                shared,
                "a READY claim and its confirmed receipt name the sibling",
            );
            assert_eq!(
                seen,
                SharedVip {
                    address: shared,
                    interface: "vpnti1".into(),
                    ifindex: 8,
                    if_id: 1,
                    generation: SIBLING.to_owned(),
                },
                "a READY claim and its confirmed receipt name the sibling"
            );
            // A round that arrives after its own deadline reports the failure
            // rather than a proof.
            let witness = SiblingWitness {
                runtime: ready.runtime.clone(),
            };
            assert_eq!(
                witness
                    .read(shared, Instant::now() - Duration::from_secs(1))
                    .err()
                    .map(|error| error.kind()),
                Some(io::ErrorKind::TimedOut)
            );

            // A writer at this instant: the shared, non-blocking read gives up
            // and the round holds no evidence.
            let busy = Harness::new();
            owner(&busy.runtime, SIBLING);
            let writer = NetworkLock::acquire_test(&busy.runtime, deadline()).unwrap();
            reads_nothing(&busy.runtime, "a writer holds the lock at this instant");
            drop(writer);
            assert_eq!(
                read_sibling_witness(
                    &busy.runtime,
                    shared,
                    "the same state reads once the writer is gone"
                )
                .generation,
                SIBLING.to_owned(),
                "the same state reads once the writer is gone"
            );

            // An empty marker: the sibling is installing, and a row it may have
            // written is not yet its claim.
            let pending = Harness::new();
            {
                let guard = NetworkLock::acquire_test(&pending.runtime, deadline()).unwrap();
                guard.register(SIBLING).unwrap();
            }
            cluster_receipt(&pending.runtime, SIBLING, 1, 8, fixture::LOCAL, true, false);
            reads_nothing(
                &pending.runtime,
                "a pending marker is never an authorized link",
            );

            // Each of these is the published claim with its record short of an
            // established session, or a registry the reader cannot judge.
            for (state, setup) in [
                (
                    "a receipt still unconfirmed",
                    Box::new(|runtime: &Path, generation: &str| {
                        publish_claim(
                            runtime,
                            generation,
                            LeaseKind::Ipsec,
                            &cluster_claim(fixture::LOCAL),
                        );
                        cluster_receipt(runtime, generation, 1, 8, fixture::LOCAL, false, false);
                    }) as Box<dyn Fn(&Path, &str)>,
                ),
                (
                    "a receipt of a sibling already cleaned up",
                    Box::new(|runtime: &Path, generation: &str| {
                        publish_claim(
                            runtime,
                            generation,
                            LeaseKind::Ipsec,
                            &cluster_claim(fixture::LOCAL),
                        );
                        cluster_receipt(runtime, generation, 1, 8, fixture::LOCAL, true, true);
                    }) as Box<dyn Fn(&Path, &str)>,
                ),
                (
                    "a receipt whose address is not this one",
                    Box::new(|runtime: &Path, generation: &str| {
                        publish_claim(
                            runtime,
                            generation,
                            LeaseKind::Ipsec,
                            &cluster_claim(fixture::LOCAL),
                        );
                        cluster_receipt(runtime, generation, 1, 8, "10.99.0.3", true, false);
                    }) as Box<dyn Fn(&Path, &str)>,
                ),
                (
                    "a claim of another address",
                    Box::new(|runtime: &Path, generation: &str| {
                        publish_claim(
                            runtime,
                            generation,
                            LeaseKind::Ipsec,
                            &claim_scope(
                                &["10.50.0.0/16", "10.99.0.3/32"],
                                &["192.168.9.1"],
                                &[],
                                None,
                            ),
                        );
                        cluster_receipt(runtime, generation, 1, 8, "10.99.0.3", true, false);
                    }) as Box<dyn Fn(&Path, &str)>,
                ),
            ] {
                let case = Harness::new();
                setup(&case.runtime, SIBLING);
                reads_nothing(&case.runtime, state);
            }

            // Two siblings naming one address prove nothing about ownership.
            let both = Harness::new();
            owner(&both.runtime, SIBLING);
            owner(&both.runtime, ANOTHER);
            reads_nothing(&both.runtime, "two READY claims name no owner");

            // An entry the reader cannot judge is not an absent entry: it is
            // exactly the entry that might name this address.
            let malformed = Harness::new();
            owner(&malformed.runtime, SIBLING);
            let registry = malformed.runtime.join("tunnel-leases");
            fs::write(
                registry.join("legacy-helper"),
                b"not a vpnt-lease/1 payload\n",
            )
            .unwrap();
            fs::set_permissions(
                registry.join("legacy-helper"),
                fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            reads_nothing(
                &malformed.runtime,
                "a malformed entry blocks the exception, as it blocks admission",
            );

            // The claim is READY and the directory is gone: the sibling withdrew
            // and left, which is the absence of a sibling.
            let gone = Harness::new();
            owner(&gone.runtime, SIBLING);
            fs::remove_dir_all(gone.runtime.join(INSTANCE_DIRECTORY).join(SIBLING)).unwrap();
            reads_nothing(&gone.runtime, "the sibling withdrew and left");
        }

        /// One production round, read as the field reads it: no writer in place,
        /// the registry read shared and non-blocking. A round that proves keeps
        /// the session and renews its window.
        fn prove_round(runtime: &Path, running: &mut dyn Running, state: &str) {
            // Successive rounds in one test would otherwise launch inside
            // the minimum spacing between proof launches.
            thread::sleep(crate::tunneld::observer::PROOF_MIN_INTERVAL);
            let proven = NetworkLock::peek_with(runtime, |_view| {
                let round = Instant::now();
                let horizon = round + crate::tunneld::observer::WINDOW;
                assert!(
                    running.launch_proof(round).unwrap(),
                    "{state}: the session must launch its round"
                );
                await_round(running);
                assert!(
                    !running.process_completion_wake(Instant::now()),
                    "{state}: a round of the session's own must not stop it"
                );
                assert!(
                    !running.proof_window_expired(horizon),
                    "{state}: the round must renew the session's window"
                );
                Ok(())
            })
            .unwrap();
            assert!(
                proven.is_some(),
                "{state}: the runtime holds a lock file to read"
            );
        }

        fn start_json(rig: &Rig) -> serde_json::Value {
            serde_json::to_value(rig.seen.lock().unwrap().start.as_ref().unwrap()).unwrap()
        }

        #[test]
        fn a_policy_that_fixes_the_dns_servers_prevails_over_the_gateway() {
            if !namespaced_in(
                "a_policy_that_fixes_the_dns_servers_prevails_over_the_gateway",
                "tests::fortinet_tests",
            ) {
                return;
            }
            let rig = Rig::new();
            rig.instance(Script::Ready(standard_events()));
            let launcher = rig.launcher(false);
            let mut running = rig.launch(&launcher, &policy(&["10.20.9.9"])).unwrap();
            assert_eq!(running.state(), State::NetworkReady);
            assert_eq!(rig.dns(), ["10.20.9.9"]);
            assert_eq!(running.stop(), State::Stopped);
        }

        #[test]
        fn fortinet_without_reachable_policy_dns_never_reaches_network_ready() {
            if !namespaced_in(
                "fortinet_without_reachable_policy_dns_never_reaches_network_ready",
                "tests::fortinet_tests",
            ) {
                return;
            }
            for fixed in [false, true] {
                let rig = Rig::new();
                let mut events = standard_events();
                let servers: &[&str] = if fixed {
                    // Offers from the standard fixture include a reachable server.
                    &["10.21.0.53"]
                } else {
                    events.retain(|event| {
                        !matches!(event, Event::DnsServer { .. } | Event::DnsCount { .. })
                    });
                    events.push(Event::DnsCount {
                        servers: 0,
                        domains: 0,
                    });
                    &[]
                };
                rig.instance(Script::Ready(events));
                let launcher = rig.launcher(false);
                assert_eq!(
                    rig.launch(&launcher, &policy(servers)).err(),
                    Some(ErrorCode::Backend)
                );

                let unit = started_unit(&rig.harness.log).unwrap();
                let saved = rig.receipt(&generation_of(&unit));
                assert_eq!(saved["routes_intended"], 0);
                assert_eq!(saved["dns_intended"], false);
                assert_eq!(saved["confirmed"], false);
                assert_eq!(saved["complete"], true);
                assert_reverted_after_stop(&rig, &unit);
                assert!(rig.harness.leases().is_empty());
                let kernel = rig.kernel.lock().unwrap();
                assert_eq!(kernel.adds, 0);
                assert!(!kernel.ppp);
                assert!(
                    kernel.routes.is_empty() && kernel.dns.is_empty() && kernel.domains.is_empty()
                );
                assert!(
                    !kernel
                        .ops
                        .iter()
                        .any(|op| op.starts_with("/usr/bin/resolvectl "))
                );
            }
        }

        #[test]
        fn an_interface_mismatch_is_fatal_and_leaves_nothing_behind() {
            if !namespaced_in(
                "an_interface_mismatch_is_fatal_and_leaves_nothing_behind",
                "tests::fortinet_tests",
            ) {
                return;
            }
            let rig = Rig::new();
            let mut events = standard_events();
            events.push(Event::InterfaceMismatch);
            rig.instance(Script::ReadyAndLeaveTheLink(events));
            let launcher = rig.launcher(false);
            assert_eq!(
                rig.launch(&launcher, &policy(&[])).err(),
                Some(ErrorCode::Backend)
            );
            // Nothing was applied, the unit was stopped, the lease is gone.
            assert!(rig.routes().is_empty() && rig.dns().is_empty());
            let unit = started_unit(&rig.harness.log).unwrap();
            assert!(rig.harness.log().contains(&format!("stop -- {unit}")));
            assert_reverted_after_stop(&rig, &unit);
            assert!(rig.harness.leases().is_empty());
            assert_eq!(rig.receipt(&generation_of(&unit))["complete"], true);
        }

        #[test]
        fn a_reported_fortinet_failure_ends_the_attempt_with_its_code() {
            if !namespaced_in(
                "a_reported_fortinet_failure_ends_the_attempt_with_its_code",
                "tests::fortinet_tests",
            ) {
                return;
            }
            for (kind, code) in [
                (
                    Reported::CredentialsRejected,
                    ErrorCode::CredentialsRejected,
                ),
                (Reported::GatewayTimeout, ErrorCode::Timeout),
                (
                    Reported::LocalAddressDenied,
                    ErrorCode::FortinetLocalAddressDenied,
                ),
                (
                    Reported::LoginInterrupted,
                    ErrorCode::FortinetLoginInterrupted,
                ),
            ] {
                let rig = Rig::new();
                rig.instance(Script::Report(vec![
                    Event::Started,
                    Event::Failure { kind },
                ]));
                let launcher = rig.launcher(false);
                assert_eq!(rig.launch(&launcher, &policy(&[])).err(), Some(code));
                assert!(rig.harness.leases().is_empty());
                assert!(rig.routes().is_empty());
                let unit = started_unit(&rig.harness.log).unwrap();
                assert!(rig.harness.log().contains(&format!("stop -- {unit}")));
                assert_reverted_after_stop(&rig, &unit);
            }
        }

        #[test]
        fn legacy_fortinet_grant_requires_reapproval_before_launch() {
            let rig = Rig::new();
            let launcher = rig.launcher(false);
            let mut value = serde_json::to_value(policy(&[])).unwrap();
            value.as_object_mut().unwrap().remove("fortinet_local_cidr");
            let entry = serde_json::from_value(value).unwrap();
            assert_eq!(
                rig.launch(&launcher, &entry).err(),
                Some(ErrorCode::PolicyReapprovalRequired)
            );
            assert!(rig.harness.log().is_empty());
            assert!(rig.kernel.lock().unwrap().ops.is_empty());
        }

        #[test]
        fn a_typed_refusal_is_the_fixed_category_and_a_generic_error_stays_generic() {
            use crate::tunneld::network::collision;
            // Same text, one typed and one not: only the typed cause is classifiable.
            let typed = collision(16, Some("wlan-fixture"));
            let generic = io::Error::new(io::ErrorKind::InvalidData, typed.to_string());
            assert_eq!(
                fortinet_failure("network admission", &typed).code,
                ErrorCode::FortinetRouteConflict
            );
            assert_eq!(
                fortinet_failure("network admission", &generic).code,
                ErrorCode::Backend
            );
            // A timeout outside the typed family keeps the timeout code.
            let timeout = io::Error::new(io::ErrorKind::TimedOut, "egress changed");
            assert_eq!(
                fortinet_failure("configure PPP network", &timeout).code,
                ErrorCode::Timeout
            );
            // The typed cause carries the effect-side message unchanged.
            assert_eq!(
                fortinet_failure("network admission", &typed).cause,
                format!("network admission: {typed}")
            );
        }

        #[test]
        fn a_route_refusal_reaches_the_client_as_the_fixed_category() {
            if !namespaced_in(
                "a_route_refusal_reaches_the_client_as_the_fixed_category",
                "tests::fortinet_tests",
            ) {
                return;
            }
            let rig = Rig::new();
            // A non-connected main-table route overlaps the accepted route.
            rig.kernel.lock().unwrap().foreign.push(serde_json::json!({
                "dst": "10.20.1.0/24", "dev": "wlan-fixture", "type": "unicast",
                "table": "main", "protocol": "dhcp", "scope": "global",
                "gateway": "192.0.2.1"
            }));
            rig.instance(Script::Ready(standard_events()));
            let launcher = rig.launcher(false);
            assert_eq!(
                rig.launch(&launcher, &policy(&[])).err(),
                Some(ErrorCode::FortinetRouteConflict)
            );
            assert!(rig.harness.leases().is_empty());
            assert!(rig.routes().is_empty());
            let unit = started_unit(&rig.harness.log).unwrap();
            assert!(rig.harness.log().contains(&format!("stop -- {unit}")));
            assert_reverted_after_stop(&rig, &unit);
        }

        #[test]
        fn the_death_of_the_instance_is_cleaned_by_the_receipt() {
            if !namespaced_in(
                "the_death_of_the_instance_is_cleaned_by_the_receipt",
                "tests::fortinet_tests",
            ) {
                return;
            }
            let rig = Rig::new();
            // Ready, then the instance vanishes without cleaning: the link, the
            // routes and the DNS it left are the writer's to remove.
            let mut events = standard_events();
            events.push(Event::Started);
            rig.instance(Script::ReadyAndLeaveTheLink(events));
            let launcher = rig.launcher(false);
            let mut running = rig.launch(&launcher, &policy(&[])).unwrap();
            assert_eq!(rig.routes(), ["10.20.0.0/16"]);
            assert_eq!(rig.dns(), ["10.20.1.53"]);
            // The instance process exits; the server's reaction is a stop.
            rig.harness.stop.store(true, Ordering::SeqCst);
            drop(rig.instance.lock().unwrap().take().map(JoinHandle::join));
            assert_eq!(running.stop(), State::Stopped);
            assert!(rig.routes().is_empty() && rig.dns().is_empty());
            let unit = started_unit(&rig.harness.log).unwrap();
            assert!(rig.harness.log().contains(&format!("stop -- {unit}")));
            assert_reverted_after_stop(&rig, &unit);
            assert!(rig.harness.leases().is_empty());
            assert_eq!(rig.receipt(&generation_of(&unit))["complete"], true);
        }

        #[test]
        fn a_stop_that_cannot_be_proven_keeps_the_lease_and_a_retry_converges() {
            if !namespaced_in(
                "a_stop_that_cannot_be_proven_keeps_the_lease_and_a_retry_converges",
                "tests::fortinet_tests",
            ) {
                return;
            }
            let rig = Rig::new();
            rig.instance(Script::ReadyAndLeaveTheLink(standard_events()));
            let launcher = rig.launcher(false);
            let mut running = rig.launch(&launcher, &policy(&[])).unwrap();
            let unit = started_unit(&rig.harness.log).unwrap();
            let generation = generation_of(&unit);
            rig.kernel.lock().unwrap().refuse_delete = true;
            assert_eq!(running.stop(), State::CleanupPending);
            assert_eq!(rig.harness.leases(), [generation.as_str()]);
            assert_eq!(rig.receipt(&generation)["complete"], false);
            // The network cleanup failed, but the unit was stopped and its
            // drop-in reverted all the same.
            assert_reverted_after_stop(&rig, &unit);
            rig.kernel.lock().unwrap().refuse_delete = false;
            assert_eq!(running.stop(), State::Stopped);
            assert!(rig.routes().is_empty() && rig.dns().is_empty());
            assert!(rig.harness.leases().is_empty());
            assert_eq!(rig.receipt(&generation)["complete"], true);
        }

        #[test]
        fn exclusion_v1_refuses_a_fortinet_attempt_while_an_ovpn_tunnel_is_present() {
            if !namespaced_in(
                "exclusion_v1_refuses_a_fortinet_attempt_while_an_ovpn_tunnel_is_present",
                "tests::fortinet_tests",
            ) {
                return;
            }
            let rig = Rig::new();
            let launcher = rig.launcher(true);
            assert_eq!(
                rig.launch(&launcher, &policy(&[])).err(),
                Some(ErrorCode::Busy)
            );
            rig.harness.assert_no_effect(&[]);
            assert!(rig.kernel.lock().unwrap().ops.is_empty());
        }

        #[test]
        fn a_present_lease_blocks_a_fortinet_attempt_before_any_effect() {
            if !namespaced_in(
                "a_present_lease_blocks_a_fortinet_attempt_before_any_effect",
                "tests::fortinet_tests",
            ) {
                return;
            }
            let rig = Rig::new();
            NetworkLock::acquire_test(
                &rig.harness.runtime,
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap()
            .register("0123456789abcdef0123456789abcdef")
            .unwrap();
            let launcher = rig.launcher(false);
            assert_eq!(
                rig.launch(&launcher, &policy(&[])).err(),
                Some(ErrorCode::TunnelLeasePresent)
            );
            assert!(rig.harness.log().is_empty());
            assert_eq!(rig.harness.leases(), ["0123456789abcdef0123456789abcdef"]);
            assert!(rig.kernel.lock().unwrap().ops.is_empty());
        }

        #[test]
        fn a_failed_property_call_aborts_without_start_and_reverts() {
            if !namespaced_in(
                "a_failed_property_call_aborts_without_start_and_reverts",
                "tests::fortinet_tests",
            ) {
                return;
            }
            let rig = Rig::new();
            rig.harness.flag("fail-set-property", true);
            let launcher = rig.launcher(false);
            assert_eq!(
                rig.launch(&launcher, &policy(&[])).err(),
                Some(ErrorCode::Backend)
            );
            let log = rig.harness.log();
            let unit = log[0].rsplit(' ').nth(1).unwrap().to_owned();
            assert_eq!(
                log,
                [
                    format!("set-property --runtime {unit} IPAddressAllow=192.0.2.20/32"),
                    format!("revert -- {unit}")
                ],
                "no start, and the possibly written drop-in is reverted"
            );
            assert!(rig.harness.leases().is_empty());
            assert!(rig.seen.lock().unwrap().start.is_none(), "no instance ran");
            // Nothing was written to the network: only the planning reads ran.
            assert!(
                rig.kernel
                    .lock()
                    .unwrap()
                    .ops
                    .iter()
                    .all(|op| !op.contains(" add ") && !op.contains(RESOLVECTL_PREFIX))
            );
            assert_eq!(rig.receipt(&generation_of(&unit))["complete"], true);
        }

        const RESOLVECTL_PREFIX: &str = "resolvectl";

        #[test]
        fn a_failed_revert_is_cleanup_pending_and_a_retry_converges() {
            if !namespaced_in(
                "a_failed_revert_is_cleanup_pending_and_a_retry_converges",
                "tests::fortinet_tests",
            ) {
                return;
            }
            let rig = Rig::new();
            rig.instance(Script::Ready(standard_events()));
            let launcher = rig.launcher(false);
            let mut running = rig.launch(&launcher, &policy(&[])).unwrap();
            let unit = started_unit(&rig.harness.log).unwrap();
            let generation = generation_of(&unit);
            rig.harness.flag("fail-revert", true);
            assert_eq!(running.stop(), State::CleanupPending);
            // The lease stays: the drop-in that opened the address may remain.
            assert_eq!(rig.harness.leases(), [generation.as_str()]);
            assert_eq!(rig.receipt(&generation)["complete"], false);
            rig.harness.flag("fail-revert", false);
            assert_eq!(running.stop(), State::Stopped);
            let log = rig.harness.log();
            let count = |line: String| log.iter().filter(|l| **l == line).count();
            assert_eq!(count(format!("stop -- {unit}")), 1, "{log:?}");
            assert_eq!(count(format!("revert -- {unit}")), 2, "{log:?}");
            assert!(rig.harness.leases().is_empty());
            assert_eq!(rig.receipt(&generation)["complete"], true);
        }

        #[test]
        fn a_cancelled_attempt_is_stopped_and_its_drop_in_reverted() {
            if !namespaced_in(
                "a_cancelled_attempt_is_stopped_and_its_drop_in_reverted",
                "tests::fortinet_tests",
            ) {
                return;
            }
            // The instance takes the order and the password and then reports
            // nothing: the attempt waits for the link until the client cancels.
            let rig = Rig::new();
            rig.instance(Script::Report(vec![Event::Started]));
            let launcher = rig.launcher(false);
            let cancel = Arc::new(SetupCancellation::default());
            thread::scope(|scope| {
                let attempt = scope.spawn(|| rig.launch_with(&launcher, &policy(&[]), &cancel));
                let deadline = Instant::now() + Duration::from_secs(10);
                while rig.seen.lock().unwrap().password.is_none() {
                    assert!(Instant::now() < deadline, "the password never arrived");
                    thread::sleep(Duration::from_millis(5));
                }
                cancel.cancel();
                let mut session = attempt
                    .join()
                    .unwrap()
                    .expect("a cancelled setup is stopped");
                assert_eq!(session.state(), State::Stopped);
                assert_eq!(session.stop(), State::Stopped);
            });
            let unit = started_unit(&rig.harness.log).unwrap();
            assert_reverted_after_stop(&rig, &unit);
            assert!(rig.routes().is_empty() && rig.dns().is_empty());
            assert!(rig.harness.leases().is_empty());
            assert_eq!(rig.receipt(&generation_of(&unit))["complete"], true);
        }

        #[test]
        fn recovery_cleans_a_fortinet_generation_left_by_a_dead_writer() {
            if !namespaced_in(
                "recovery_cleans_a_fortinet_generation_left_by_a_dead_writer",
                "tests::fortinet_tests",
            ) {
                return;
            }
            let rig = Rig::new();
            rig.instance(Script::ReadyAndLeaveTheLink(standard_events()));
            let launcher = rig.launcher(false);
            let running = rig.launch(&launcher, &policy(&[])).unwrap();
            let unit = started_unit(&rig.harness.log).unwrap();
            let generation = generation_of(&unit);
            assert_eq!(rig.routes(), ["10.20.0.0/16"]);
            // The writer dies: nothing of the session's teardown runs.
            std::mem::forget(running);
            launcher.recover().unwrap();
            assert!(rig.harness.log().contains(&format!("stop -- {unit}")));
            assert_reverted_after_stop(&rig, &unit);
            assert!(rig.routes().is_empty() && rig.dns().is_empty());
            assert!(rig.harness.leases().is_empty());
            assert_eq!(rig.receipt(&generation)["complete"], true);
            // A second recovery finds a complete receipt and does nothing.
            let ops = rig.kernel.lock().unwrap().ops.len();
            let log = rig.harness.log().len();
            launcher.recover().unwrap();
            assert_eq!(rig.kernel.lock().unwrap().ops.len(), ops);
            assert_eq!(rig.harness.log().len(), log);
        }
    }

    mod xfrm_tests {
        use super::*;
        use crate::tunneld::{
            admin::PolicyFixture,
            protocol::{Generation, Response, decode_response, read_control, timed},
            server::serve_fixture,
        };
        use std::{
            io::Write,
            os::unix::net::UnixStream,
            sync::{Mutex, mpsc},
        };

        const CHILD: &str = "VPNT_XFRM_FIXTURE_CHILD";
        const PREVIOUS_UNIT: &str = "VPNT_XFRM_PREVIOUS_UNIT";

        const OWNED_STATES: [(&str, &[u8]); 3] = [
            ("0x126", b"src 192.0.2.20 dst 192.0.2.2\n\tproto esp spi 0x126 reqid 1 mode tunnel\n\tif_id 0x1\n"),
            ("0x127", b"src 192.0.2.2 dst 192.0.2.20\n\tproto esp spi 0x127 reqid 1 mode tunnel\n\tif_id 0x1\n"),
            ("0x128", b"src 192.0.2.20 dst 192.0.2.2\n\tproto esp spi 0x128 reqid 1 mode tunnel\n\tif_id 0x1\n"),
        ];

        #[derive(Default)]
        struct Kernel {
            ops: Vec<String>,
            link: bool,
            alias: Option<String>,
            address: bool,
            up: bool,
            routes: Vec<String>,
            ignore_delete: bool,
            refuse_delete: bool,
            leftover_policy: bool,
            disappearing_policy: bool,
            leftover_state: bool,
            orphan_states: [bool; 3],
            conflicting_state_ids: bool,
            foreign_state: bool,
            replace_state_after_dumps: Option<usize>,
            marked_state: bool,
            foreign_policy: Option<&'static str>,
            inbound_policy: bool,
            /// Foreign FIB rows the dump answers beside the fixture's own: a
            /// sibling's host row, an established helper route.
            foreign: Vec<serde_json::Value>,
            /// Foreign link rows the inventory answers beside the fixture's
            /// own: a sibling's marked PPP link, the helper's TUN.
            links: Vec<serde_json::Value>,
            before_install: Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>,
        }

        fn fake_network(runtime: PathBuf, kernel: Arc<Mutex<Kernel>>) -> Network {
            Network::fake(move |program, args| {
                if program == "/usr/bin/busctl" {
                    assert!(args.contains(&"vpn.example"));
                    return Ok(br#"{"type":"a(iiay)st","data":[[[2,2,[192,0,2,99]],[2,2,[192,0,2,20]]],"vpn.example",1]}"#.to_vec());
                }
                assert_eq!(program, "/usr/bin/ip");
                assert_eq!(
                    NetworkLock::acquire_test(&runtime, Instant::now() + Duration::from_millis(12))
                        .err()
                        .unwrap()
                        .kind(),
                    io::ErrorKind::TimedOut,
                    "network operation outside the writer lock: {args:?}",
                );
                let mut k = kernel.lock().unwrap();
                k.ops.push(args.join(" "));
                let json = match args {
                ["-4", "-j", "rule", "show"] => serde_json::json!([
                    {"priority": 0, "src":"all","table":"local"},
                    {"priority":32766,"src":"all","table":"main"},
                    {"priority":32767,"src":"all","table":"default"}
                ]),
                ["-4", "-j", "route", "get", "192.0.2.20"] => serde_json::json!([
                    {"dev":"eth-fixture","prefsrc":"192.0.2.2","gateway":"192.0.2.1"}
                ]),
                ["-4", "-j", "route", "get", dst] if dst.parse::<Ipv4Addr>().is_ok_and(|address| {
                    k.routes.iter().any(|route| parse_cidr(route).unwrap().network() == address)
                }) => serde_json::json!([{"dev":"vpnti1"}]),
                ["-j", "-d", "link", "show"] => {
                    // Plan and install each read egress and then inventory.
                    let link_reads = k.ops.iter().filter(|op| op.as_str() == "-j -d link show").count();
                    if link_reads == 4 && let Some((entered, resume)) = k.before_install.take() {
                        entered.send(()).unwrap();
                        resume.recv_timeout(Duration::from_secs(4)).unwrap();
                    }
                    let mut links = vec![serde_json::json!({"ifname":"eth-fixture","ifindex":2,"flags":["UP"]})];
                    links.extend(k.links.iter().cloned());
                    if k.link {
                        links.push(serde_json::json!({
                            "ifname":"vpnti1","ifindex":7,"flags":if k.up { vec!["UP"] } else { vec![] },
                            "link":"eth-fixture","ifalias":k.alias,
                            "linkinfo":{"info_kind":"xfrm","info_data":{"if_id":"0x1"}}
                        }));
                    }
                    serde_json::json!(links)
                }
                ["-4", "-j", "-d", "route", "show", "table", "all"] => serde_json::json!(
                    k.routes.iter().map(|dst| serde_json::json!({
                        "dst":dst,"dev":"vpnti1","type":"unicast","table":"main","protocol":"boot","scope":"link"
                    })).chain(k.foreign.iter().cloned()).collect::<Vec<_>>()
                ),
                ["-6", "-j", "-d", "route", "show", "table", "all"] => serde_json::json!([]),
                ["-j", "addr", "show", "dev", "vpnti1"] => serde_json::json!([{
                    "ifindex":7,"addr_info":if k.address {
                        vec![serde_json::json!({"family":"inet","local":"10.99.0.2","prefixlen":32})]
                    } else { vec![] }
                }]),
                ["xfrm", "state", "list", "nokeys"] => {
                    if k.replace_state_after_dumps == Some(0) {
                        k.replace_state_after_dumps = None;
                        k.orphan_states[0] = false;
                        k.foreign_state = true;
                    } else if let Some(remaining) = &mut k.replace_state_after_dumps {
                        *remaining -= 1;
                    }
                    let mut states = b"src 192.0.2.20 dst 192.0.2.2\n\tproto esp spi 0x124 reqid 2 mode tunnel\n\tif_id 0x2\nsrc 192.0.2.20 dst 192.0.2.2\n\tproto esp spi 0x125 reqid 3 mode tunnel\n".to_vec();
                    if k.leftover_state {
                        states.extend(b"src 192.0.2.20 dst 192.0.2.2\n\tproto esp spi 0x123 reqid 1 mode tunnel\n\tif_id 0x1\n");
                    }
                    for (present, (_, state)) in k.orphan_states.into_iter().zip(OWNED_STATES) {
                        if present {
                            states.extend_from_slice(state);
                        }
                    }
                    if k.conflicting_state_ids {
                        states.extend(b"src 192.0.2.20 dst 192.0.2.2\n\tproto esp spi 0x129 reqid 1 mode tunnel\n\tif_id 0x2\nsrc 192.0.2.20 dst 192.0.2.2\n\tproto esp spi 0x12a reqid 4 mode tunnel\n\tif_id 0x1\nsrc 192.0.2.20 dst 192.0.2.2\n\tproto esp spi 0x12b reqid 1 mode tunnel\n");
                    }
                    if k.marked_state {
                        states.extend(b"src 192.0.2.2 dst 192.0.2.20\n\tproto esp spi 0x12c reqid 1 mode tunnel\n\tmark 0x10/0xff\n\tif_id 0x1\n");
                    }
                    if k.foreign_state {
                        states.extend(b"src 192.0.2.77 dst 192.0.2.2\n\tproto esp spi 0x126 reqid 1 mode tunnel\n\tif_id 0x1\n");
                    }
                    return Ok(states);
                }
                ["xfrm", "state", "delete", "src", "192.0.2.20", "dst", "192.0.2.2", "proto", "esp", "spi", spi @ ("0x126" | "0x128")]
                | ["xfrm", "state", "delete", "src", "192.0.2.2", "dst", "192.0.2.20", "proto", "esp", "spi", spi @ "0x127"] => {
                    assert!(fs::read_to_string(runtime.parent().unwrap().join("systemctl.log"))
                        .unwrap().lines().any(|line| line.starts_with("stop -- ")));
                    let index = OWNED_STATES.iter().position(|(id, _)| id == spi).unwrap();
                    assert!(std::mem::take(&mut k.orphan_states[index]));
                    if *spi == "0x128" {
                        return Err(io::Error::from_raw_os_error(libc::ESRCH));
                    }
                    return Ok(vec![]);
                }
                ["xfrm", "state", "delete", "src", _, "dst", _, "proto", "esp", "spi", "0x12c", ..] => {
                    assert!(std::mem::take(&mut k.marked_state));
                    return Ok(vec![]);
                }
                ["xfrm", "state", "delete", "src", "192.0.2.77", "dst", _, "proto", "esp", "spi", "0x126", ..] => {
                    assert!(std::mem::take(&mut k.foreign_state));
                    return Ok(vec![]);
                }
                ["xfrm", "state", "delete", "src", _, "dst", _, "proto", "esp", "spi", "0x123"] => {
                    return Err(io::Error::from(io::ErrorKind::PermissionDenied));
                }
                ["xfrm", "state", "delete", "src", _, "dst", _, "proto", "esp", "spi", spi, ..] => {
                    return Err(io::Error::other(format!("fixture refused deletion of foreign ESP SPI {spi}")));
                }
                ["xfrm", "policy", "list"] | ["-s", "xfrm", "policy", "list", "nosock"] => {
                    let mut policies = Vec::new();
                    if k.leftover_policy {
                        policies.extend(b"src 10.99.0.2/32 dst 10.20.0.0/16\n\tdir out priority 1 index 17\n\ttmpl src 192.0.2.2 dst 192.0.2.20\n\t\tproto esp reqid 1 mode tunnel\n\tif_id 0x1\n");
                    }
                    if k.inbound_policy {
                        policies.extend(b"src 10.20.0.0/16 dst 10.99.0.2/32\n\tdir in priority 1 index 24\n\ttmpl src 192.0.2.20 dst 192.0.2.2\n\t\tproto esp reqid 1 mode tunnel\n\tif_id 0x1\n");
                    }
                    if k.disappearing_policy {
                        policies.extend(b"src 10.20.0.0/16 dst 10.99.0.2/32\n\tdir fwd priority 1 index 26\n\ttmpl src 192.0.2.20 dst 192.0.2.2\n\t\tproto esp reqid 1 mode tunnel\n\tif_id 0x1\n");
                    }
                    if let Some(policy) = k.foreign_policy {
                        policies.extend_from_slice(policy.as_bytes());
                    }
                    policies.extend(b"src 10.99.0.2/32 dst 10.20.0.0/16\n\tdir out index 33 priority 1\n\tif_id 0x2\nsrc 10.99.0.2/32 dst 10.20.0.0/16\n\tdir out index 49 priority 1\n");
                    return Ok(policies);
                }
                ["xfrm", "policy", "delete", "index", "24", "dir", "in", "if_id", "1"] => {
                    assert!(std::mem::take(&mut k.inbound_policy));
                    return Ok(vec![]);
                }
                ["xfrm", "policy", "delete", "index", "57", "dir", "out", "if_id", "1", ..] => {
                    assert!(k.foreign_policy.take().is_some());
                    return Ok(vec![]);
                }
                ["xfrm", "policy", "delete", "index", "17", "dir", "out", "if_id", "1"] => {
                    assert!(
                        fs::read_to_string(runtime.parent().unwrap().join("systemctl.log"))
                            .unwrap()
                            .lines()
                            .any(|line| line.starts_with("stop -- ")),
                        "policy deletion before unit stop",
                    );
                    if k.refuse_delete {
                        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
                    }
                    assert!(std::mem::take(&mut k.leftover_policy));
                    return Ok(vec![]);
                }
                ["xfrm", "policy", "delete", "index", "26", "dir", "fwd", "if_id", "1"] => {
                    assert!(std::mem::take(&mut k.disappearing_policy));
                    return Err(io::Error::from_raw_os_error(libc::ENOENT));
                }
                ["xfrm", "policy", "delete", "index", "33", "dir", "out", "if_id", "2"] => {
                    return Err(io::Error::other("fixture refused deletion of foreign if_id 2"));
                }
                ["link", "add", "name", "vpnti1", "type", "xfrm", "dev", "eth-fixture", "if_id", "1"] => {
                    let parent = runtime.join(INSTANCE_DIRECTORY);
                    let directory = match started_unit(&runtime.parent().unwrap().join("systemctl.log")) {
                        Some(unit) => parent.join(generation_of(&unit)),
                        None => {
                            let mut entries = fs::read_dir(&parent).unwrap();
                            let directory = entries.next().unwrap().unwrap().path();
                            assert!(entries.next().is_none(), "ambiguous fixture receipt");
                            directory
                        }
                    };
                    let receipt = directory.join(crate::tunneld::network::RECEIPT);
                    let bytes = fs::read(receipt).unwrap();
                    let intent: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    assert_eq!(intent["creating"], true);
                    assert_eq!(intent["vip"], "10.99.0.2");
                    if runtime.join("../negotiated-route").is_file() {
                        let routes: Vec<CidrV4> = serde_json::from_value(intent["routes"].clone()).unwrap();
                        assert_eq!(routes, [parse_cidr("10.20.0.0/16").unwrap()]);
                    }
                    // The durable evidence exists before the first effect.
                    assert!(
                        directory.join(witness::WITNESS).is_file(),
                        "witness is not published before the first network effect"
                    );
                    k.link = true;
                    return Ok(vec![]);
                }
                ["link", "set", "dev", "vpnti1", "alias", alias] => { k.alias = Some((*alias).into()); return Ok(vec![]); }
                ["link", "set", "dev", "vpnti1", "addrgenmode", "none"] => return Ok(vec![]),
                ["link", "set", "dev", "vpnti1", "up"] => { k.up = true; return Ok(vec![]); }
                ["-4", "addr", "add", "10.99.0.2/32", "dev", "vpnti1", "noprefixroute"] => { k.address = true; return Ok(vec![]); }
                ["-4", "route", "add", dst, "dev", "vpnti1", "table", "main", "proto", "boot", "scope", "link"] => {
                    assert!(["10.20.0.0/15", "10.20.0.0/16", "172.16.0.0/12"].contains(dst), "unapproved network command: {args:?}");
                    k.routes.push((*dst).into());
                        return Ok(vec![]);
                }
                ["-4", "route", "del", dst, "dev", "vpnti1", "table", "main", "proto", "boot", "scope", "link"] => {
                    if k.refuse_delete {
                        return Err(io::Error::other("fixture refused delete"));
                    }
                    assert_eq!(k.routes.pop().as_deref(), Some(*dst));
                        return Ok(vec![]);
                }
                ["-4", "addr", "del", "10.99.0.2/32", "dev", "vpnti1"] => {
                        k.address = false;
                        return Ok(vec![]);
                    }
                ["link", "del", "dev", "vpnti1"] => {
                    assert!(k.routes.is_empty() && !k.address, "delete order");
                    if !k.ignore_delete {
                        k.link = false;
                        k.alias = None;
                        k.up = false;
                    }
                    return Ok(vec![]);
                }
                _ => panic!("unexpected network operation: {args:?}"),
            };
                Ok(serde_json::to_vec(&json).unwrap())
            })
        }

        #[test]
        fn fixture_supervisor() {
            let Some(root) = std::env::var_os(CHILD).map(PathBuf::from) else {
                return;
            };
            let deadline = Instant::now() + Duration::from_secs(10);
            let unit = loop {
                if let Some(unit) = started_unit(&root.join("systemctl.log"))
                    && std::env::var(PREVIOUS_UNIT).as_deref() != Ok(unit.as_str())
                {
                    break unit;
                }
                assert!(Instant::now() < deadline, "instance unit never queued");
                thread::sleep(Duration::from_millis(5));
            };
            let generation = generation_of(&unit);
            let directory = root.join("run").join(INSTANCE_DIRECTORY).join(&generation);
            let mut channel = connect_instance(
                &directory.join(CONTROL_SOCKET_NAME),
                &directory.join(RECORD_NAME),
                &generation,
                Backend::Ipsec,
                INVOCATION,
                INSTANCE_GID,
            )
            .unwrap();
            let Order::Start(start) = serde_json::from_slice(&channel.receive().unwrap()).unwrap()
            else {
                panic!("expected Start");
            };
            assert_eq!(start.local_ts, ["dynamic"]);
            assert_eq!(start.port, 500);
            assert_eq!(start.peer_identity, "fqdn:vpn.example");
            assert_eq!(start.username, "fixture");
            assert_eq!(start.remote_ipv4, Ipv4Addr::new(192, 0, 2, 20));
            assert_eq!(
                start
                    .remote_ts
                    .iter()
                    .map(crate::tunneld::network::cidr_text)
                    .collect::<Vec<_>>(),
                ["10.20.0.0/15", "172.16.0.0/12"]
            );
            let mut frame = channel.receive().unwrap();
            let credentials =
                crate::tunneld::instance_protocol::decode_credentials(&mut frame).unwrap();
            assert!(credentials.password.expose() == "fixture-password");
            assert!(credentials.psk.expose() == "fixture-psk");
            drop(credentials);
            if root.join("pause-before-established").is_file() {
                fs::write(root.join("received-start"), b"").unwrap();
                wait_for_file(&root.join("allow-established"));
            }
            if root.join("cancel-negotiation").is_file() {
                fs::write(root.join("negotiation-started"), b"").unwrap();
                let bytes = channel
                    .receive_until(Instant::now() + Duration::from_secs(3))
                    .unwrap();
                assert!(matches!(
                    serde_json::from_slice::<Order>(&bytes).unwrap(),
                    Order::Stop {}
                ));
                fs::write(root.join("instance-stopped"), b"").unwrap();
                channel.send(br#"{"op":"stopped"}"#).unwrap();
                return;
            }
            let delay = fs::read_to_string(root.join("setup-delay"))
                .ok()
                .map(|text| text.parse::<u64>().unwrap());
            if let Some(seconds) = delay {
                thread::sleep(Duration::from_secs(seconds));
            }
            let established = channel.send(
                &serde_json::to_vec(&Reply::Established {
                    if_id: start.if_id,
                    reqid: start.reqid,
                    virtual_ipv4: Ipv4Addr::new(10, 99, 0, 2),
                    remote_ts: vec![
                        parse_cidr(if root.join("outside-selector").is_file() {
                            "10.22.0.0/16"
                        } else {
                            "10.20.0.0/16"
                        })
                        .unwrap(),
                    ],
                })
                .unwrap(),
            );
            if root.join("expect-setup-timeout").is_file() && established.is_err() {
                return;
            }
            established.unwrap();
            if root.join("close-channel-after-setup").is_file() {
                wait_for_file_until(&root.join("close-now"), Duration::from_secs(12));
                drop(channel);
                fs::write(root.join("channel-closed"), b"").unwrap();
                wait_for_file_until(&root.join("exit-now"), Duration::from_secs(15));
                return;
            }
            if root.join("exit-after-setup").exists() {
                while !root.join("exit-now").exists() {
                    assert!(
                        Instant::now() < deadline,
                        "fixture never allowed supervisor exit"
                    );
                    thread::sleep(Duration::from_millis(5));
                }
                return;
            }
            assert!(matches!(
                serde_json::from_slice::<Order>(&channel.receive().unwrap()).unwrap(),
                Order::Stop {}
            ));
            fs::write(root.join("instance-stopped"), b"").unwrap();
            channel.send(br#"{"op":"stopped"}"#).unwrap();
        }

        fn response(socket: &UnixStream) -> Response {
            response_with_timeout(socket, Duration::from_secs(8))
        }

        fn response_with_timeout(socket: &UnixStream, timeout: Duration) -> Response {
            let mut socket = timed(socket, Instant::now() + timeout).unwrap();
            read_control(&mut socket, decode_response).unwrap()
        }

        fn client_prepare(client: &mut UnixStream) {
            client
                .write_all(b"{\"op\":\"hello\",\"version\":1}\n")
                .unwrap();
            assert!(matches!(response(client), Response::Version { .. }));
            client.write_all(b"{\"op\":\"prepare_ipsec\",\"endpoint\":{\"host\":\"vpn.example\",\"port\":500},\"username\":\"fixture\",\"networks\":[{\"network\":\"10.20.1.0\",\"prefix\":24}]}\n").unwrap();
            assert!(matches!(
                response(client),
                Response::Prepared { generation: None }
            ));
        }

        fn v2_prepare(client: &mut UnixStream) -> Generation {
            v2_hello(client);
            client.write_all(b"{\"op\":\"prepare_ipsec\",\"endpoint\":{\"host\":\"vpn.example\",\"port\":500},\"username\":\"fixture\",\"networks\":[{\"network\":\"10.20.1.0\",\"prefix\":24}]}\n").unwrap();
            match response(client) {
                Response::Prepared {
                    generation: Some(generation),
                } => generation,
                reply => panic!("expected v2 preparation, got {reply:?}"),
            }
        }

        fn v2_hello(client: &mut UnixStream) {
            client
                .write_all(b"{\"op\":\"hello\",\"version\":2}\n")
                .unwrap();
            assert!(matches!(response(client), Response::Version { version: 2 }));
        }

        fn v2_query(
            uid: u32,
            policy: &PolicyFixture,
            launcher: &dyn Launch,
            cleanup: &Store,
            generation: &Generation,
        ) -> protocol::CleanupState {
            let (mut client, stream) = UnixStream::pair().unwrap();
            thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    super::super::super::server::serve_cleanup_fixture(
                        stream,
                        uid,
                        &policy.store,
                        launcher,
                        cleanup,
                    )
                });
                v2_hello(&mut client);
                protocol::write_control(
                    &mut client,
                    &protocol::Request::CleanupStatus {
                        generation: generation.clone(),
                    },
                )
                .unwrap();
                let Response::CleanupStatus { state } =
                    response_with_timeout(&client, Duration::from_secs(1))
                else {
                    panic!("expected cleanup receipt status");
                };
                worker.join().unwrap().unwrap();
                state
            })
        }

        fn v2_ready(client: &mut UnixStream) {
            let deadline = Instant::now() + Duration::from_secs(8);
            loop {
                client.write_all(b"{\"op\":\"status\"}\n").unwrap();
                match response_with_timeout(client, Duration::from_secs(1)) {
                    Response::NetworkReady { .. } => return,
                    Response::Status {
                        state: State::Starting,
                    } if Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    reply => panic!("unexpected v2 status: {reply:?}"),
                }
            }
        }

        #[test]
        fn v2_stop_and_eof_converge_after_slow_transient_revert() {
            use crate::tunneld::{
                client::{Client, Confirmation},
                protocol::CleanupState,
                server::serve_cleanup_fixture,
            };
            use std::os::unix::net::UnixListener;
            if !namespaced_in(
                "v2_stop_and_eof_converge_after_slow_transient_revert",
                "tests::xfrm_tests",
            ) {
                return;
            }
            for explicit in [true, false] {
                let harness = Harness::new();
                let policy = PolicyFixture::new();
                policy.install();
                harness.flag("negotiated-route", true);
                harness.flag("slow-revert-once", true);
                let mut process = supervisor(&harness);
                let kernel = Arc::new(Mutex::new(Kernel::default()));
                let mut launcher = harness.launcher(false);
                launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
                let cleanup = Store::open(&harness.runtime).unwrap();
                let path = harness.root.join("client.sock");
                let listener = UnixListener::bind(&path).unwrap();
                thread::scope(|scope| {
                    let worker = scope.spawn(|| {
                        let (stream, _) = listener.accept().unwrap();
                        serve_cleanup_fixture(stream, 1000, &policy.store, &launcher, &cleanup)
                    });
                    let deadline = || Instant::now() + Duration::from_secs(1);
                    let mut client = Client::connect_v2(&path, deadline()).unwrap();
                    let offer = Prepare::Ipsec(
                        protocol::IpsecRequest::new(
                            protocol::Endpoint::new("vpn.example".into(), 500).unwrap(),
                            "fixture".into(),
                            vec![parse_cidr("10.20.1.0/24").unwrap()],
                        )
                        .unwrap(),
                    );
                    let id = client.prepare(offer, deadline()).unwrap().unwrap();
                    assert!(harness.log().is_empty() && harness.leases().is_empty());
                    client
                        .send_credentials(
                            Credentials::ipsec("fixture-password", "fixture-psk").unwrap(),
                            deadline(),
                        )
                        .unwrap();
                    let ready_by = Instant::now() + Duration::from_secs(8);
                    let original_binding = loop {
                        match client.status_with_binding(deadline()).unwrap() {
                            (State::NetworkReady, Some(binding)) => {
                                assert_eq!(binding.generation(), &id);
                                assert_eq!(binding.ifindex().get(), 7);
                                assert!(binding.allows("10.20.0.5".parse().unwrap()));
                                assert!(!binding.allows("10.21.0.5".parse().unwrap()));
                                break binding;
                            }
                            (State::Starting, None) if Instant::now() < ready_by => {
                                thread::sleep(Duration::from_millis(10))
                            }
                            state => panic!("unexpected v2 status: {state:?}"),
                        }
                    };
                    assert_eq!(
                        generation_of(&started_unit(&harness.log).unwrap()),
                        id.as_str()
                    );
                    assert_eq!(kernel.lock().unwrap().routes, ["10.20.0.0/16"]);
                    if explicit {
                        let guard =
                            NetworkLock::acquire_test(&harness.runtime, deadline()).unwrap();
                        let started = Instant::now();
                        assert!(matches!(
                            client.confirm(started + Duration::from_millis(80)).unwrap(),
                            Confirmation::Unavailable
                        ));
                        assert!(started.elapsed() < Duration::from_millis(400));
                        if client.confirmation_pending() {
                            assert!(matches!(
                                client.confirm(deadline()).unwrap(),
                                Confirmation::Late(None)
                            ));
                        }
                        assert!(!client.confirmation_pending());
                        drop(guard);
                        assert!(matches!(
                            client.confirm(deadline()).unwrap(),
                            Confirmation::Fresh(binding) if binding == original_binding
                        ));
                        assert_eq!(client.stop(deadline()).unwrap(), State::Stopping);
                    }
                    drop(client);
                    wait_for_file(&harness.root.join("revert-entered"));
                    assert_eq!(harness.leases(), [id.as_str()]);
                    assert_eq!(
                        v2_query(1000, &policy, &launcher, &cleanup, &id),
                        CleanupState::Pending
                    );
                    assert_eq!(
                        v2_query(1001, &policy, &launcher, &cleanup, &id),
                        CleanupState::Unknown
                    );
                    let result = worker.join().unwrap();
                    if explicit {
                        result.unwrap();
                    }
                    assert_eq!(
                        v2_query(1000, &policy, &launcher, &cleanup, &id),
                        CleanupState::Stopped
                    );
                    assert!(harness.leases().is_empty());
                    assert_eq!(
                        harness
                            .log()
                            .iter()
                            .filter(|line| line.starts_with("revert --"))
                            .count(),
                        2
                    );
                    let kernel = kernel.lock().unwrap();
                    assert!(kernel.routes.is_empty() && !kernel.link && !kernel.address);
                });
                assert!(process.0.wait().unwrap().success());
            }
        }

        #[test]
        fn v2_persistent_cleanup_stays_pending_until_recovery_proves_removal() {
            exercise_v2_persistent_cleanup(
                "v2_persistent_cleanup_stays_pending_until_recovery_proves_removal",
                false,
            );
        }

        #[test]
        fn v2_pending_cleanup_is_published_by_the_next_admission() {
            exercise_v2_persistent_cleanup(
                "v2_pending_cleanup_is_published_by_the_next_admission",
                true,
            );
        }

        fn exercise_v2_persistent_cleanup(name: &str, admission: bool) {
            use crate::tunneld::{protocol::CleanupState, server::serve_cleanup_fixture};
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            harness.flag("negotiated-route", true);
            harness.flag("fail-revert", true);
            let mut process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let cleanup = Arc::new(Store::open(&harness.runtime).unwrap());
            if admission {
                launcher.cleanup = Some(cleanup.clone());
            }
            let (mut client, stream) = UnixStream::pair().unwrap();
            let generation = thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    serve_cleanup_fixture(stream, 1000, &policy.store, &launcher, &cleanup)
                });
                let id = v2_prepare(&mut client);
                client_credentials(&mut client);
                v2_ready(&mut client);
                command(&mut client, b"{\"op\":\"stop\"}\n", State::Stopping);
                drop(client);
                worker.join().unwrap().unwrap();
                id
            });
            assert_eq!(harness.leases(), [generation.as_str()]);
            assert_eq!(
                harness
                    .log()
                    .iter()
                    .filter(|line| line.starts_with("revert --"))
                    .count(),
                3
            );
            assert_eq!(
                v2_query(1000, &policy, &launcher, &cleanup, &generation),
                CleanupState::Pending
            );
            assert!(process.0.wait().unwrap().success());
            harness.flag("fail-revert", false);
            if admission {
                let mut replacement = supervisor(&harness);
                let (mut client, stream) = UnixStream::pair().unwrap();
                thread::scope(|scope| {
                    let worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                    client_prepare(&mut client);
                    client_credentials(&mut client);
                    command(&mut client, b"{\"op\":\"status\"}\n", State::NetworkReady);
                    let status = v2_query(1000, &policy, &launcher, &cleanup, &generation);
                    command(&mut client, b"{\"op\":\"stop\"}\n", State::Stopped);
                    drop(client);
                    let result = worker.join().unwrap();
                    assert!(
                        result.is_ok()
                            || matches!(
                                result,
                                Err(protocol::FrameError::Io(io::ErrorKind::UnexpectedEof))
                            ),
                        "{result:?}"
                    );
                    assert_eq!(status, CleanupState::Stopped);
                });
                assert!(replacement.0.wait().unwrap().success());
            } else {
                drop(cleanup);
                let reopened = Store::open(&harness.runtime).unwrap();
                launcher.recover_with(Some(&reopened)).unwrap();
                assert_eq!(
                    v2_query(1000, &policy, &launcher, &reopened, &generation),
                    CleanupState::Stopped
                );
            }
            assert!(harness.leases().is_empty());
            let kernel = kernel.lock().unwrap();
            assert!(kernel.routes.is_empty() && !kernel.link && !kernel.address);
        }

        struct LaunchSnapshot {
            policy: PolicyFixture,
            id: Generation,
            phase: Vec<u8>,
            plan: Option<Vec<u8>>,
        }

        fn network_receipt_name(backend: Backend) -> &'static str {
            match backend {
                Backend::Ipsec => super::super::super::network::RECEIPT,
                Backend::Fortinet => fortinet_network::RECEIPT,
            }
        }

        fn snapshot_launch(backend: Backend, before_lock: bool) -> LaunchSnapshot {
            use crate::tunneld::{
                fortinet_network::fixture, policy::Policy, server::serve_cleanup_fixture,
            };
            use serde_json::{Value, json};

            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            let bytes = fs::read(policy.path()).unwrap();
            let mut grants = Policy::from_disk(&bytes).unwrap();
            let mut other: Value = serde_json::from_slice(&bytes).unwrap();
            other["entries"][0]["uid"] = json!(1001);
            grants
                .apply(Policy::snapshot(other.to_string().as_bytes()).unwrap())
                .unwrap();
            grants
                .apply(fixture::entry(&["10.20.0.0/15"], &[], &[]))
                .unwrap();
            fs::write(policy.path(), grants.bytes().unwrap()).unwrap();

            let captured = Arc::new(Mutex::new(None));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), Arc::default());
            launcher.fortinet = fixture::network(Arc::default(), Some(harness.runtime.clone()));
            harness.flag("fail-set-property", true);
            let runtime = harness.runtime.clone();
            let captured_by_launcher = captured.clone();
            launcher.lock = Box::new(move |deadline| {
                let snapshot_phase = || {
                    let receipts = runtime.join("tunneld-cleanup");
                    let entry = fs::read_dir(receipts).unwrap().next().unwrap().unwrap();
                    (entry.file_name(), fs::read(entry.path()).unwrap())
                };
                if before_lock {
                    let (_, phase) = snapshot_phase();
                    *captured_by_launcher.lock().unwrap() = Some((phase, None));
                    return Err(io::ErrorKind::TimedOut.into());
                }
                let guard = NetworkLock::acquire_test(&runtime, deadline)?;
                if guard.tunnels_present()? {
                    // At the first cleanup lock, the lease and its plan must
                    // already exist even when unit setup could not begin.
                    let (name, phase) = snapshot_phase();
                    let plan = fs::read(
                        runtime
                            .join(INSTANCE_DIRECTORY)
                            .join(&name)
                            .join(network_receipt_name(backend)),
                    )
                    .unwrap();
                    assert!(runtime.join("tunnel-leases").join(name).is_file());
                    *captured_by_launcher.lock().unwrap() = Some((phase, Some(plan)));
                }
                Ok(guard)
            });
            let cleanup = Store::open(&harness.runtime).unwrap();
            let (mut client, stream) = UnixStream::pair().unwrap();
            let id = thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    serve_cleanup_fixture(stream, 1000, &policy.store, &launcher, &cleanup)
                });
                let id = match backend {
                    Backend::Ipsec => {
                        let id = v2_prepare(&mut client);
                        client_credentials(&mut client);
                        id
                    }
                    Backend::Fortinet => {
                        v2_hello(&mut client);
                        let offer = Prepare::Fortinet(
                            protocol::FortinetRequest::new(
                                protocol::Endpoint::new("vpn.example".into(), 443).unwrap(),
                                "alice".into(),
                                [0xab; 32],
                            )
                            .unwrap(),
                        );
                        protocol::write_control(&mut client, &protocol::Request::from(offer))
                            .unwrap();
                        let Response::Prepared {
                            generation: Some(id),
                        } = response(&client)
                        else {
                            panic!("Fortinet preparation failed");
                        };
                        Credentials::fortinet("fixture-password")
                            .unwrap()
                            .write(&mut client)
                            .unwrap();
                        id
                    }
                };
                let expected = if before_lock {
                    ErrorCode::Busy
                } else {
                    ErrorCode::Backend
                };
                let reply = response(&client);
                assert!(
                    matches!(reply, Response::Error { code } if code == expected),
                    "{reply:?}"
                );
                worker.join().unwrap().unwrap();
                id
            });
            assert!(harness.leases().is_empty());
            if before_lock {
                assert!(harness.log().is_empty());
            }
            let (phase, plan) = captured.lock().unwrap().take().unwrap();
            LaunchSnapshot {
                policy,
                id,
                phase,
                plan,
            }
        }

        fn restore_receipt(path: &Path, bytes: &[u8]) {
            fs::write(path, bytes).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        #[test]
        fn v2_launch_persists_recovery_phase_before_taking_the_network_lock() {
            use crate::tunneld::{protocol::CleanupState, server::serve_recovery_fixture};

            for backend in [Backend::Ipsec, Backend::Fortinet] {
                let LaunchSnapshot {
                    policy,
                    id,
                    phase: bytes,
                    ..
                } = snapshot_launch(backend, true);
                let receipt: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(receipt["phase"], "preparing_network", "{backend:?}");

                // Restore the snapshot without the original writer's teardown.
                let restarted = Harness::new();
                let reopened = Store::open(&restarted.runtime).unwrap();
                restore_receipt(
                    &restarted.runtime.join("tunneld-cleanup").join(id.as_str()),
                    &bytes,
                );
                let launcher = restarted.launcher(false);
                for version in [1, 2] {
                    let (mut client, stream) = UnixStream::pair().unwrap();
                    thread::scope(|scope| {
                        let worker = scope.spawn(|| {
                            serve_recovery_fixture(
                                stream,
                                1001,
                                &policy.store,
                                &launcher,
                                &reopened,
                            )
                        });
                        if version == 1 {
                            client_prepare(&mut client);
                        } else {
                            v2_prepare(&mut client);
                        }
                        drop(client);
                        assert!(worker.join().unwrap().is_err());
                    });
                }
                assert_eq!(reopened.status(1000, &id), CleanupState::Stopped);
                assert_eq!(reopened.status(1001, &id), CleanupState::Unknown);
                assert!(restarted.log().is_empty() && restarted.leases().is_empty());
            }
        }

        #[test]
        fn v2_recovery_requires_proof_after_publishing_the_network_lease() {
            use crate::tunneld::{fortinet_network::fixture, protocol::CleanupState};

            for backend in [Backend::Ipsec, Backend::Fortinet] {
                let LaunchSnapshot {
                    id,
                    phase: bytes,
                    plan,
                    ..
                } = snapshot_launch(backend, false);
                let receipt: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(receipt["phase"], "pending", "{backend:?}");
                let restarted = Harness::new();
                let reopened = Store::open(&restarted.runtime).unwrap();
                restore_receipt(
                    &restarted.runtime.join("tunneld-cleanup").join(id.as_str()),
                    &bytes,
                );
                let mut launcher = restarted.launcher(false);
                launcher.xfrm = fake_network(restarted.runtime.clone(), Arc::default());
                launcher.fortinet =
                    fixture::network(Arc::default(), Some(restarted.runtime.clone()));
                let guard = (launcher.lock)(Instant::now() + Duration::from_secs(1)).unwrap();
                guard.register(id.as_str()).unwrap();
                drop(guard);

                let error = launcher.recover_with(Some(&reopened)).unwrap_err();
                assert_eq!(error.to_string(), "cleanup lacks proof for a generation");
                assert_eq!(reopened.status(1000, &id), CleanupState::Pending);
                assert_eq!(restarted.leases(), [id.as_str()]);
                assert!(restarted.log().is_empty());

                let directory = launcher.create_directory(id.as_str()).unwrap();
                let receipt_name = network_receipt_name(backend);
                restore_receipt(&directory.join(receipt_name), &plan.unwrap());
                launcher.recover_with(Some(&reopened)).unwrap();
                assert_eq!(reopened.status(1000, &id), CleanupState::Stopped);
                assert!(restarted.leases().is_empty());
                assert!(
                    restarted
                        .log()
                        .iter()
                        .any(|line| line.starts_with("stop -- "))
                );
            }
        }

        #[test]
        fn v2_recovery_can_retire_a_staged_plan_without_network_cleanup() {
            use crate::tunneld::{fortinet_network::fixture, protocol::CleanupState};

            for backend in [Backend::Ipsec, Backend::Fortinet] {
                let LaunchSnapshot {
                    id,
                    phase: bytes,
                    plan,
                    ..
                } = snapshot_launch(backend, false);
                let mut receipt: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                receipt["phase"] = serde_json::json!("preparing_network");
                let restarted = Harness::new();
                let reopened = Store::open(&restarted.runtime).unwrap();
                let mut launcher = restarted.launcher(false);
                launcher.xfrm = fake_network(restarted.runtime.clone(), Arc::default());
                launcher.fortinet =
                    fixture::network(Arc::default(), Some(restarted.runtime.clone()));
                restore_receipt(
                    &restarted.runtime.join("tunneld-cleanup").join(id.as_str()),
                    &serde_json::to_vec(&receipt).unwrap(),
                );
                let directory = launcher.create_directory(id.as_str()).unwrap();
                let receipt_name = network_receipt_name(backend);
                restore_receipt(&directory.join(receipt_name), &plan.unwrap());
                let guard = (launcher.lock)(Instant::now() + Duration::from_secs(1)).unwrap();
                guard.register("unrelated").unwrap();
                drop(guard);

                launcher.recover_with(Some(&reopened)).unwrap();
                assert_eq!(reopened.status(1000, &id), CleanupState::Stopped);
                assert!(restarted.log().is_empty());
                assert_eq!(restarted.leases(), ["unrelated"]);
                let bytes = fs::read(directory.join(receipt_name)).unwrap();
                let plan: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(plan["complete"], true);
            }
        }

        #[test]
        fn v2_recovery_tears_down_a_receipt_that_carries_an_effect_signal() {
            use crate::tunneld::{fortinet_network::fixture, protocol::CleanupState};
            use serde_json::{Value, json};

            // One persisted effect signal with everything else plan-shaped.
            // Less-obvious markers exercise the predicate too, always on valid
            // receipts.
            type Marker = (&'static str, fn(&mut Value));
            let markers = |backend: Backend| -> Vec<Marker> {
                match backend {
                    Backend::Ipsec => vec![
                        ("vip", |plan| {
                            plan["vip"] = json!("10.20.0.2");
                        }),
                        ("creating", |plan| {
                            plan["creating"] = json!(true);
                        }),
                        ("ifindex", |plan| {
                            plan["ifindex"] = json!(7);
                        }),
                        ("routes_intended", |plan| {
                            let routes = plan["routes"].as_array().map(|routes| routes.len());
                            assert!(
                                routes.is_some_and(|len| len >= 1),
                                "fixture plan must carry a route"
                            );
                            plan["routes_intended"] = json!(1);
                        }),
                        ("address_intended", |plan| {
                            // Validation requires a vip with address intent.
                            plan["vip"] = json!("10.20.0.2");
                            plan["address_intended"] = json!(true);
                        }),
                        ("confirmed", |plan| {
                            plan["confirmed"] = json!(true);
                        }),
                    ],
                    Backend::Fortinet => vec![
                        ("ifindex", |plan| {
                            plan["ifindex"] = json!(9);
                        }),
                        ("local", |plan| {
                            plan["local"] = json!("10.99.0.2");
                        }),
                        ("peer", |plan| {
                            plan["peer"] = json!("169.254.2.1");
                        }),
                        ("routes", |plan| {
                            plan["routes"] = json!([{"network": "10.99.1.0", "prefix": 24}]);
                        }),
                        ("dns", |plan| {
                            plan["dns"] = json!({
                                "servers": ["10.99.1.1"],
                                "domains": ["example.test"],
                            });
                        }),
                        ("refused_routes", |plan| {
                            plan["refused_routes"] = json!(1);
                        }),
                        ("refused_dns", |plan| {
                            plan["refused_dns"] = json!(1);
                        }),
                        ("confirmed", |plan| {
                            plan["confirmed"] = json!(true);
                        }),
                        ("probe_marked", |plan| {
                            // Validation requires confirmation and identity too.
                            plan["ifindex"] = json!(9);
                            plan["confirmed"] = json!(true);
                            plan["probe_marked"] = json!(true);
                        }),
                    ],
                }
            };

            for backend in [Backend::Ipsec, Backend::Fortinet] {
                let LaunchSnapshot {
                    id,
                    phase: bytes,
                    plan,
                    ..
                } = snapshot_launch(backend, false);
                let mut cleanup: Value = serde_json::from_slice(&bytes).unwrap();
                cleanup["phase"] = json!("preparing_network");
                let plan_bytes = plan.expect("captured plan");
                let receipt_name = network_receipt_name(backend);

                for (name, marker) in markers(backend) {
                    let mut plan: Value = serde_json::from_slice(&plan_bytes).unwrap();
                    marker(&mut plan);
                    let restarted = Harness::new();
                    let reopened = Store::open(&restarted.runtime).unwrap();
                    let mut launcher = restarted.launcher(false);
                    launcher.xfrm = fake_network(restarted.runtime.clone(), Arc::default());
                    launcher.fortinet =
                        fixture::network(Arc::default(), Some(restarted.runtime.clone()));
                    restore_receipt(
                        &restarted.runtime.join("tunneld-cleanup").join(id.as_str()),
                        &serde_json::to_vec(&cleanup).unwrap(),
                    );
                    let directory = launcher.create_directory(id.as_str()).unwrap();
                    restore_receipt(
                        &directory.join(receipt_name),
                        &serde_json::to_vec(&plan).unwrap(),
                    );

                    // The teardown cannot prove cleanup: the provider's stop
                    // fails and the unconfirmed receipt must not be promoted.
                    restarted.flag("fail-stop", true);
                    let error = launcher.recover_with(Some(&reopened)).unwrap_err();
                    assert!(!error.to_string().is_empty(), "{name}: {backend:?}");
                    assert!(
                        restarted
                            .log()
                            .iter()
                            .any(|line| line.starts_with("stop -- ")),
                        "{name}: teardown was never attempted: {:?}",
                        restarted.log(),
                    );
                    let receipt: Value =
                        serde_json::from_slice(&fs::read(directory.join(receipt_name)).unwrap())
                            .unwrap();
                    assert_eq!(
                        receipt["complete"], false,
                        "{name}: receipt completed despite the failed stop",
                    );
                    assert_eq!(
                        reopened.status(1000, &id),
                        CleanupState::Pending,
                        "{name}: phase moved despite the failed stop",
                    );
                    assert!(restarted.leases().is_empty());

                    // The proof becomes available: the same recovery completes,
                    // and a third pass is a no-op.
                    restarted.flag("fail-stop", false);
                    launcher.recover_with(Some(&reopened)).unwrap();
                    let receipt: Value =
                        serde_json::from_slice(&fs::read(directory.join(receipt_name)).unwrap())
                            .unwrap();
                    assert_eq!(
                        receipt["complete"], true,
                        "{name}: teardown did not complete",
                    );
                    assert_eq!(reopened.status(1000, &id), CleanupState::Stopped);
                    assert!(restarted.leases().is_empty());
                    let log_lines = restarted.log().len();
                    assert!(
                        log_lines >= 2,
                        "{name}: expected a stop and a revert: {:?}",
                        restarted.log(),
                    );
                    launcher.recover_with(Some(&reopened)).unwrap();
                    assert_eq!(restarted.log().len(), log_lines, "{name}");
                    assert_eq!(reopened.status(1000, &id), CleanupState::Stopped);
                }
            }
        }

        #[test]
        fn recovery_only_confirms_an_empty_preparation_not_an_orphaned_pending() {
            use crate::tunneld::protocol::CleanupState;
            let harness = Harness::new();
            let launcher = harness.launcher(false);
            let store = Store::open(&harness.runtime).unwrap();
            let fresh = store.reserve(1000).unwrap();
            let mut started = store.reserve(1000).unwrap();
            started.begin_network().unwrap();
            started.arm().unwrap();
            let started_id = started.generation().clone();
            drop(started);
            assert!(launcher.recover_with(Some(&store)).is_err());
            assert_eq!(
                store.status(1000, fresh.generation()),
                CleanupState::Stopped
            );
            assert_eq!(store.status(1000, &started_id), CleanupState::Pending);
            assert!(harness.log().is_empty());
            assert!(harness.leases().is_empty());
        }

        #[test]
        fn malformed_network_receipts_never_confirm_their_generations() {
            use crate::tunneld::protocol::CleanupState;
            for receipt_name in [
                super::super::super::network::RECEIPT,
                fortinet_network::RECEIPT,
            ] {
                let harness = Harness::new();
                let launcher = harness.launcher(false);
                let store = Store::open(&harness.runtime).unwrap();
                let mut record = store.reserve(1000).unwrap();
                record.begin_network().unwrap();
                record.arm().unwrap();
                let generation = record.generation().as_str();
                let directory = launcher.create_directory(generation).unwrap();
                let path = directory.join(receipt_name);
                fs::write(&path, b"{").unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
                assert!(launcher.recover_with(Some(&store)).is_err());
                assert_eq!(
                    store.status(1000, record.generation()),
                    CleanupState::Pending
                );
                assert!(harness.log().is_empty());
                assert!(harness.leases().is_empty());
            }
        }

        #[test]
        fn v2_precredential_eof_and_failed_property_rollback_produce_read_only_proof() {
            use crate::tunneld::{protocol::CleanupState, server::serve_cleanup_fixture};
            if !namespaced_in(
                "v2_precredential_eof_and_failed_property_rollback_produce_read_only_proof",
                "tests::xfrm_tests",
            ) {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(
                harness.runtime.clone(),
                Arc::new(Mutex::new(Kernel::default())),
            );
            let cleanup = Store::open(&harness.runtime).unwrap();
            for send in [false, true] {
                if send {
                    harness.flag("fail-set-property", true);
                }
                let (mut client, stream) = UnixStream::pair().unwrap();
                thread::scope(|scope| {
                    let worker = scope.spawn(|| {
                        serve_cleanup_fixture(stream, 1000, &policy.store, &launcher, &cleanup)
                    });
                    let id = v2_prepare(&mut client);
                    assert_eq!(
                        v2_query(1000, &policy, &launcher, &cleanup, &id),
                        CleanupState::Pending
                    );
                    assert_eq!(
                        v2_query(1001, &policy, &launcher, &cleanup, &id),
                        CleanupState::Unknown
                    );
                    if send {
                        client_credentials(&mut client);
                        assert!(matches!(
                            response(&client),
                            Response::Error {
                                code: ErrorCode::Backend
                            }
                        ));
                    }
                    drop(client);
                    let result = worker.join().unwrap();
                    if send {
                        result.unwrap();
                    }
                    let log = harness.log();
                    assert_eq!(
                        v2_query(1000, &policy, &launcher, &cleanup, &id),
                        CleanupState::Stopped
                    );
                    assert_eq!(harness.log(), log, "query has no backend effects");
                    assert!(harness.leases().is_empty());
                    if send {
                        assert_eq!(log.len(), 2);
                        assert!(log[0].starts_with("set-property --runtime "));
                        assert_eq!(
                            log[1],
                            format!("revert -- vpnt-tunneld-ipsec@{}.service", id.as_str())
                        );
                    } else {
                        assert!(log.is_empty());
                    }
                });
            }
        }

        fn client_credentials(client: &mut UnixStream) {
            Credentials::ipsec("fixture-password", "fixture-psk")
                .unwrap()
                .write(client)
                .unwrap();
        }

        fn command(client: &mut UnixStream, command: &[u8], expected: State) {
            client.write_all(command).unwrap();
            let reply = response(client);
            assert!(
                matches!(reply, Response::Status { state } if state == expected),
                "{reply:?}"
            );
        }

        fn supervisor(harness: &Harness) -> Reaper {
            let previous = started_unit(&harness.log).unwrap_or_default();
            Reaper(
                Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "tunneld::backend::tests::xfrm_tests::fixture_supervisor",
                        "--nocapture",
                    ])
                    .env_clear()
                    .env(CHILD, &harness.root)
                    .env(PREVIOUS_UNIT, previous)
                    .spawn()
                    .unwrap(),
            )
        }

        fn wait_for_file(path: &Path) {
            wait_for_file_until(path, Duration::from_secs(4));
        }

        fn wait_for_file_until(path: &Path, timeout: Duration) {
            let deadline = Instant::now() + timeout;
            while !path.is_file() {
                assert!(
                    Instant::now() < deadline,
                    "fixture barrier not reached: {path:?}"
                );
                thread::sleep(Duration::from_millis(5));
            }
        }

        fn exercise(name: &str, exit: bool, unproven: bool) {
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            harness.flag("negotiated-route", true);
            if exit {
                fs::write(harness.root.join("exit-after-setup"), b"").unwrap();
            }
            let mut process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            thread::scope(|scope| {
                let (mut client, stream) = UnixStream::pair().unwrap();
                let worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut client);
                client_credentials(&mut client);
                command(&mut client, b"{\"op\":\"status\"}\n", State::NetworkReady);
                {
                    let k = kernel.lock().unwrap();
                    assert_eq!(k.routes, ["10.20.0.0/16"]);
                    assert!(k.link && k.up && k.address);
                }
                if exit && unproven {
                    kernel.lock().unwrap().refuse_delete = true;
                    fs::write(harness.root.join("exit-now"), b"").unwrap();
                    assert!(process.0.wait().unwrap().success());
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while !harness
                        .log()
                        .iter()
                        .any(|line| line.starts_with("stop -- "))
                    {
                        assert!(
                            Instant::now() < deadline,
                            "idle client did not trigger unit stop"
                        );
                        thread::sleep(Duration::from_millis(10));
                    }
                    command(&mut client, b"{\"op\":\"status\"}\n", State::CleanupPending);
                    assert_eq!(harness.leases().len(), 1);
                    {
                        let mut k = kernel.lock().unwrap();
                        k.refuse_delete = false;
                        k.leftover_state = true;
                    }
                    command(&mut client, b"{\"op\":\"stop\"}\n", State::CleanupPending);
                    assert_eq!(harness.leases().len(), 1);
                    {
                        let mut k = kernel.lock().unwrap();
                        k.leftover_state = false;
                        k.marked_state = true;
                    }
                    command(&mut client, b"{\"op\":\"stop\"}\n", State::CleanupPending);
                    assert_eq!(harness.leases().len(), 1);
                    {
                        let mut k = kernel.lock().unwrap();
                        assert!(k.marked_state, "marked ESP state was deleted");
                        k.marked_state = false;
                        k.conflicting_state_ids = true;
                    }
                    command(&mut client, b"{\"op\":\"stop\"}\n", State::CleanupPending);
                    assert_eq!(harness.leases().len(), 1);
                    {
                        let mut k = kernel.lock().unwrap();
                        assert!(k.conflicting_state_ids);
                        assert_eq!(
                            k.ops
                                .iter()
                                .filter(|op| op.starts_with("xfrm state delete "))
                                .map(String::as_str)
                                .collect::<Vec<_>>(),
                            ["xfrm state delete src 192.0.2.20 dst 192.0.2.2 proto esp spi 0x123",]
                        );
                        k.conflicting_state_ids = false;
                    }
                    command(&mut client, b"{\"op\":\"stop\"}\n", State::Stopped);
                } else if exit {
                    {
                        let mut k = kernel.lock().unwrap();
                        k.leftover_policy = true;
                        k.inbound_policy = true;
                        k.disappearing_policy = true;
                        k.orphan_states = [true; 3];
                    }
                    use std::os::unix::process::ExitStatusExt;
                    process.0.kill().unwrap();
                    assert_eq!(process.0.wait().unwrap().signal(), Some(libc::SIGKILL));
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while !harness.leases().is_empty() {
                        assert!(
                            Instant::now() < deadline,
                            "idle client retained lease after instance death"
                        );
                        thread::sleep(Duration::from_millis(10));
                    }
                    command(&mut client, b"{\"op\":\"status\"}\n", State::Stopped);
                } else if unproven {
                    kernel.lock().unwrap().refuse_delete = true;
                    command(&mut client, b"{\"op\":\"stop\"}\n", State::CleanupPending);
                    assert_eq!(harness.leases().len(), 1);
                    // The network cleanup failed, but the unit was stopped and its
                    // drop-in reverted all the same, in that order.
                    let log = harness.log();
                    let stop = log.iter().position(|l| l.starts_with("stop -- ")).unwrap();
                    let revert = log
                        .iter()
                        .position(|l| l.starts_with("revert -- "))
                        .unwrap();
                    assert!(stop < revert, "{log:?}");
                    {
                        let mut k = kernel.lock().unwrap();
                        k.refuse_delete = false;
                        k.ignore_delete = true;
                    }
                    command(&mut client, b"{\"op\":\"stop\"}\n", State::CleanupPending);
                    assert_eq!(harness.leases().len(), 1);
                    {
                        let mut k = kernel.lock().unwrap();
                        k.ignore_delete = false;
                        k.leftover_policy = true;
                        k.refuse_delete = true;
                    }
                    command(&mut client, b"{\"op\":\"stop\"}\n", State::CleanupPending);
                    assert_eq!(harness.leases().len(), 1);
                    kernel.lock().unwrap().refuse_delete = false;
                    command(&mut client, b"{\"op\":\"stop\"}\n", State::Stopped);
                } else {
                    command(&mut client, b"{\"op\":\"stop\"}\n", State::Stopped);
                    assert!(harness.root.join("instance-stopped").is_file());
                }
                drop(client);
                assert!(worker.join().is_ok());
            });
            let status = process.0.wait().unwrap();
            if !exit || unproven {
                assert!(status.success());
            }
            let k = kernel.lock().unwrap();
            assert!(!k.link && !k.address && k.routes.is_empty());
            assert!(!k.leftover_policy && !k.disappearing_policy);
            if exit && !unproven {
                assert_eq!(k.orphan_states, [false; 3]);
                assert_eq!(
                    k.ops
                        .iter()
                        .filter(|op| op.starts_with("xfrm state delete ")
                            || op.starts_with("xfrm policy delete "))
                        .map(String::as_str)
                        .collect::<Vec<_>>(),
                    [
                        "xfrm state delete src 192.0.2.20 dst 192.0.2.2 proto esp spi 0x126",
                        "xfrm state delete src 192.0.2.2 dst 192.0.2.20 proto esp spi 0x127",
                        "xfrm state delete src 192.0.2.20 dst 192.0.2.2 proto esp spi 0x128",
                        "xfrm policy delete index 17 dir out if_id 1",
                        "xfrm policy delete index 24 dir in if_id 1",
                        "xfrm policy delete index 26 dir fwd if_id 1",
                    ]
                );
            }
            assert!(harness.leases().is_empty());
            assert_systemctl_order(&harness);
        }

        /// The transport address is opened once, before the start, and the
        /// runtime drop-in is reverted last, after the unit was stopped.
        fn assert_systemctl_order(harness: &Harness) {
            let log = harness.log();
            let unit = started_unit(&harness.log).unwrap();
            let position = |line: String| {
                log.iter()
                    .position(|entry| *entry == line)
                    .unwrap_or_else(|| panic!("{line} is not in {log:?}"))
            };
            let allow = position(format!(
                "set-property --runtime {unit} IPAddressAllow=192.0.2.20/32"
            ));
            let start = position(format!("start --no-block -- {unit}"));
            let stop = position(format!("stop -- {unit}"));
            let revert = position(format!("revert -- {unit}"));
            assert!(allow < start && start < stop && stop < revert, "{log:?}");
            assert_eq!(
                log.iter()
                    .filter(|entry| entry.starts_with("set-property "))
                    .count(),
                1
            );
            assert_eq!(log.last(), Some(&format!("revert -- {unit}")), "{log:?}");
        }

        #[test]
        fn an_ipsec_property_failure_aborts_before_start_and_reverts() {
            let name = "an_ipsec_property_failure_aborts_before_start_and_reverts";
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            let harness = Harness::new();
            harness.flag("fail-set-property", true);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let remote = Ipv4Addr::new(192, 0, 2, 20);
            let setup = IpsecStart {
                order: Start {
                    remote_ipv4: remote,
                    port: 500,
                    peer_identity: "fqdn:vpn.example".into(),
                    username: "fixture".into(),
                    if_id: 0,
                    reqid: 0,
                    local_ts: vec!["dynamic".into()],
                    remote_ts: vec![parse_cidr("10.20.0.0/15").unwrap()],
                },
                approved: vec![remote],
                credentials: zeroize::Zeroizing::new(Vec::new()),
            };
            let result = launcher.launch_backend(
                Backend::Ipsec,
                Some(Setup::Ipsec(setup)),
                None,
                None,
                &SetupCancellation::default(),
                None,
            );
            assert_eq!(result.err(), Some(ErrorCode::Backend));
            let log = harness.log();
            let unit = log[0].rsplit(' ').nth(1).unwrap().to_owned();
            assert_eq!(
                log,
                [
                    format!("set-property --runtime {unit} IPAddressAllow=192.0.2.20/32"),
                    format!("revert -- {unit}")
                ],
                "no start, and the possibly written drop-in is reverted"
            );
            assert!(harness.leases().is_empty());
            assert!(!kernel.lock().unwrap().link);
        }

        fn exercise_cancel_negotiation(name: &str, eof: bool) {
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            harness.flag("cancel-negotiation", true);
            let mut process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let (mut client, stream) = UnixStream::pair().unwrap();
            thread::scope(|scope| {
                let worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut client);
                client_credentials(&mut client);
                wait_for_file(&harness.root.join("negotiation-started"));
                if !eof {
                    command(&mut client, b"{\"op\":\"stop\"}\n", State::Stopped);
                }
                drop(client);
                worker.join().unwrap().ok();
            });
            assert!(process.0.wait().unwrap().success());
            assert!(harness.root.join("instance-stopped").is_file());
            assert!(harness.leases().is_empty());
            assert_no_install(&kernel.lock().unwrap());
        }

        struct ObservedLaunch<'a> {
            launcher: &'a dyn Launch,
            cancel: mpsc::Sender<Arc<SetupCancellation>>,
        }

        impl Launch for ObservedLaunch<'_> {
            fn launch<'a>(
                &'a self,
                offer: &Prepare,
                grant: &Entry,
                credentials: Credentials,
                authorization: File,
                cancel: &Arc<SetupCancellation>,
            ) -> Result<Box<dyn Running + 'a>, ErrorCode> {
                self.cancel.send(Arc::clone(cancel)).unwrap();
                self.launcher
                    .launch(offer, grant, credentials, authorization, cancel)
            }
        }

        fn exercise_cancel_before_install(name: &str, eof: bool) {
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            let mut process = supervisor(&harness);
            let (entered, at_install) = mpsc::channel();
            let (resume, release) = mpsc::channel();
            let kernel = Arc::new(Mutex::new(Kernel {
                before_install: Some((entered, release)),
                ..Kernel::default()
            }));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let (observer, token) = mpsc::channel();
            let launch = ObservedLaunch {
                launcher: &launcher,
                cancel: observer,
            };
            let (mut client, stream) = UnixStream::pair().unwrap();
            thread::scope(|scope| {
                let worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launch));
                client_prepare(&mut client);
                client_credentials(&mut client);
                let cancel = token.recv_timeout(Duration::from_secs(3)).unwrap();
                at_install.recv_timeout(Duration::from_secs(3)).unwrap();
                if eof {
                    client.shutdown(std::net::Shutdown::Both).unwrap();
                } else {
                    client.write_all(b"{\"op\":\"stop\"}\n").unwrap();
                }
                let deadline = Instant::now() + Duration::from_secs(3);
                while !cancel.is_cancelled() {
                    assert!(
                        Instant::now() < deadline,
                        "public cancel was not observed during the install preflight"
                    );
                    thread::sleep(Duration::from_millis(5));
                }
                resume.send(()).unwrap();
                if !eof {
                    assert!(matches!(
                        response(&client),
                        Response::Status {
                            state: State::Stopped
                        }
                    ));
                }
                drop(client);
                worker.join().unwrap().ok();
            });
            assert!(process.0.wait().unwrap().success());
            assert!(harness.root.join("instance-stopped").is_file());
            assert!(harness.leases().is_empty());
            assert_no_install(&kernel.lock().unwrap());
        }

        #[test]
        fn public_stop_after_established_prevents_network_install() {
            exercise_cancel_before_install(
                "public_stop_after_established_prevents_network_install",
                false,
            );
        }

        #[test]
        fn public_eof_after_established_prevents_network_install() {
            exercise_cancel_before_install(
                "public_eof_after_established_prevents_network_install",
                true,
            );
        }

        fn assert_no_install(kernel: &Kernel) {
            assert!(!kernel.link && !kernel.address && kernel.routes.is_empty());
            assert!(
                !kernel
                    .ops
                    .iter()
                    .any(|operation| operation.starts_with("link add ")),
                "{:?}",
                kernel.ops
            );
        }

        #[test]
        fn public_stop_cancels_negotiation() {
            exercise_cancel_negotiation("public_stop_cancels_negotiation", false);
        }

        #[test]
        fn public_eof_cancels_negotiation() {
            exercise_cancel_negotiation("public_eof_cancels_negotiation", true);
        }

        #[test]
        fn negotiated_selector_outside_policy_is_rejected_and_cleaned() {
            let name = "negotiated_selector_outside_policy_is_rejected_and_cleaned";
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            harness.flag("outside-selector", true);
            let mut process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let (mut client, stream) = UnixStream::pair().unwrap();
            thread::scope(|scope| {
                let worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut client);
                client_credentials(&mut client);
                assert!(matches!(
                    response(&client),
                    Response::Error {
                        code: ErrorCode::Backend
                    }
                ));
                worker.join().unwrap().unwrap();
            });
            assert!(process.0.wait().unwrap().success());
            assert!(harness.root.join("instance-stopped").is_file());
            assert!(harness.leases().is_empty());
            assert_no_install(&kernel.lock().unwrap());
        }

        #[test]
        fn a_disjoint_openvpn_claim_admits_a_sibling_and_survives_its_stop() {
            use crate::tunneld::server::serve_cleanup_fixture;
            let name = "a_disjoint_openvpn_claim_admits_a_sibling_and_survives_its_stop";
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            harness.flag("negotiated-route", true);
            let mut process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            publish_claim(
                &harness.runtime,
                "vpnt0",
                LeaseKind::Openvpn,
                &disjoint_openvpn_claim(),
            );
            let sibling = harness.runtime.join("tunnel-leases").join("vpnt0");
            let sibling_before = fs::read(&sibling).unwrap();
            let network = FakeNetwork::default();
            set_inventory(&network, &[("vpnt0", 7)]);
            let mut launcher =
                harness.launcher_with(network, false, harness.lock(), Limits::default());
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let cleanup = Store::open(&harness.runtime).unwrap();
            let (mut client, stream) = UnixStream::pair().unwrap();
            thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    serve_cleanup_fixture(stream, 1000, &policy.store, &launcher, &cleanup)
                });
                let id = v2_prepare(&mut client);
                client_credentials(&mut client);
                v2_ready(&mut client);
                // The session was admitted beside the established sibling and
                // published its own exact effect scope.
                let records = lease_records(&harness.runtime);
                assert!(
                    records.pending.is_empty() && records.malformed.is_empty(),
                    "{records:?}"
                );
                let names: Vec<&str> = records
                    .ready
                    .iter()
                    .map(|claim| claim.name.as_str())
                    .collect();
                assert_eq!(names, [id.as_str(), "vpnt0"]);
                let own = records
                    .ready
                    .iter()
                    .find(|claim| claim.kind == LeaseKind::Ipsec)
                    .expect("the session publishes its own claim");
                assert!(
                    own.scope.routes.contains(&range("10.20.0.0/16")),
                    "{:?}",
                    own.scope.routes
                );
                assert!(
                    own.scope.routes.contains(&range("10.99.0.2/32")),
                    "{:?}",
                    own.scope.routes
                );
                assert_eq!(own.scope.tun_ifindex, None);
                assert!(!own.scope.default_dns && own.scope.dns_domains.is_empty());
                for gateway in ["192.0.2.20", "192.0.2.2", "192.0.2.1"] {
                    assert!(
                        own.scope.gateways.contains(&gateway.parse().unwrap()),
                        "{:?}",
                        own.scope.gateways
                    );
                }
                assert_eq!(kernel.lock().unwrap().routes, ["10.20.0.0/16"]);
                command(&mut client, b"{\"op\":\"stop\"}\n", State::Stopping);
                drop(client);
                worker.join().unwrap().unwrap();
            });
            assert!(process.0.wait().unwrap().success());
            assert!(harness.root.join("instance-stopped").is_file());
            // Stopping the generation released only its own claim; the
            // sibling's established scope is byte-identical.
            let records = lease_records(&harness.runtime);
            assert_eq!(
                records
                    .ready
                    .iter()
                    .map(|claim| claim.name.as_str())
                    .collect::<Vec<_>>(),
                ["vpnt0"]
            );
            assert_eq!(
                fs::read(&sibling).unwrap(),
                sibling_before,
                "tearing one generation down must not unprotect a sibling"
            );
            let kernel = kernel.lock().unwrap();
            assert!(kernel.routes.is_empty() && !kernel.link && !kernel.address);
            assert_eq!(harness.leases(), ["vpnt0"]);
        }

        /// A generation identity for the established Fortinet sibling.
        const FORTINET: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
        /// A second ready generation that can name the same address.
        const OTHER_FORTINET: &str = "1f2e3d4c5b6a798897a6b5c4d3e2f10b";
        /// The kernel index of the sibling's PPP link, and of the helper TUN.
        const PPP_INDEX: u32 = 9;
        const TUN_INDEX: u32 = 11;

        /// The sibling's PPP link as `ip -d link show` lists it once the
        /// session is established and the writer marked it with its generation.
        fn ppp_link(ifindex: u32, alias: &str, up: bool) -> serde_json::Value {
            serde_json::json!({
                "ifname": "vpntp1", "ifindex": ifindex, "link_type": "ppp",
                "flags": if up { vec!["UP"] } else { vec![] }, "ifalias": alias
            })
        }

        /// The kernel host row of an address installed on a sibling's link.
        fn sibling_local_route(address: &str, dev: &str, table: &str) -> serde_json::Value {
            serde_json::json!({
                "dst": address, "dev": dev, "type": "local", "table": table,
                "protocol": "kernel", "scope": "host", "prefsrc": address, "flags": []
            })
        }

        /// The helper-owned TUN an OpenVPN claim names.
        fn helper_tun(ifindex: u32) -> serde_json::Value {
            serde_json::json!({
                "ifname": "vpnt0", "ifindex": ifindex, "flags": ["UP"],
                "ifalias": "vpnt-helper", "linkinfo": {"info_kind": "tun"}
            })
        }

        /// A route of the helper over its TUN. `ip route add <prefix> dev
        /// vpnt<n>` leaves the boot protocol and no source; the connected range
        /// of the same link carries the kernel protocol and a preferred source.
        fn helper_route(dst: &str, connected: bool) -> serde_json::Value {
            if connected {
                serde_json::json!({
                    "dst": dst, "dev": "vpnt0", "type": "unicast", "table": "main",
                    "protocol": "kernel", "scope": "link", "prefsrc": "10.88.0.2", "flags": []
                })
            } else {
                serde_json::json!({
                    "dst": dst, "dev": "vpnt0", "type": "unicast", "table": "main",
                    "protocol": "boot", "scope": "link", "flags": []
                })
            }
        }

        /// The receipt an established Fortinet sibling left under its own
        /// generation, with the local address and link identity it proved.
        fn sibling_fortinet_receipt(
            runtime: &Path,
            generation: &str,
            local: &str,
            ifindex: u32,
            confirmed: bool,
        ) {
            let directory = runtime.join(INSTANCE_DIRECTORY).join(generation);
            DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(&directory)
                .unwrap();
            let netns = fs::File::open("/proc/self/ns/net").unwrap();
            let netns = netns.metadata().unwrap();
            let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
            let receipt: fortinet_network::Receipt = serde_json::from_value(serde_json::json!({
                "generation": generation,
                "boot": boot.trim(),
                "netns": [netns.dev(), netns.ino()],
                "ifname": "vpntp1",
                "remote": "192.0.2.20",
                "egress": {"dev": "eth-fixture", "prefsrc": "192.0.2.2",
                           "gateway": "192.0.2.1", "ifindex": 2},
                "approved": ["192.0.2.20"],
                "ifindex": ifindex,
                "local": local,
                "peer": "169.254.2.1",
                "routes": [],
                "routes_intended": 0,
                "dns": null,
                "dns_intended": false,
                "refused_routes": 0,
                "refused_dns": 0,
                "confirmed": confirmed,
                "complete": false
            }))
            .unwrap();
            let guard = NetworkLock::acquire_test(runtime, Instant::now() + Duration::from_secs(2))
                .unwrap();
            receipt.save(&directory, &guard).unwrap();
        }

        /// The claim of the established Fortinet sibling: the routes its gateway
        /// delivered, the local /32 it proved, the fixed PPP peer and its own
        /// physical next hop.
        fn fortinet_claim(address: &str) -> LeaseScope {
            claim_scope(
                &["10.30.0.0/16", address, "169.254.2.1/32"],
                &["192.168.9.1"],
                &[],
                None,
            )
        }

        /// The kernel state an established Fortinet leaves: its marked link and
        /// the host row of the address this session is about to negotiate.
        fn establish_fortinet_in(kernel: &mut Kernel, address: &str) {
            kernel
                .foreign
                .push(sibling_local_route(address, "vpntp1", "local"));
            kernel
                .links
                .push(ppp_link(PPP_INDEX, &format!("vpnt:{FORTINET}"), true));
        }

        /// What one IPsec attempt answered, with the kernel state as it stood
        /// while the session was ready — before the stop reverted it.
        struct RunState {
            outcome: Result<(), ErrorCode>,
            ops: Vec<String>,
            link: bool,
            address: bool,
            up: bool,
            routes: Vec<String>,
            /// The registry as the session left it while ready: what this run
            /// and its siblings published, read before the stop withdrew it.
            published: Option<netlease::LeaseState>,
            /// The kernel once this session stopped, when it ever got ready.
            left: Option<Leftover>,
        }

        /// Revert operations and effects still on the session's own link after
        /// the worker finished. The mock rejects writes to a sibling's link.
        #[derive(Debug)]
        struct Leftover {
            revert: Vec<String>,
            address: bool,
            link: bool,
            routes: Vec<String>,
        }

        impl RunState {
            fn assert_cleaned_only_its_own_link(&self) {
                let left = self.left.as_ref().expect("a ready session stopped");
                for op in &left.revert {
                    assert!(
                        !op.contains("vpntp1") && !op.contains("vpnt0"),
                        "the revert named a sibling's interface: {op}"
                    );
                }
                assert!(
                    !left.address && !left.link && left.routes.is_empty(),
                    "the session left an effect of its own: {left:?}"
                );
            }

            /// No effect of this session at all: no link, no address, no route.
            fn assert_no_effect(&self) {
                assert!(!self.link && !self.address && self.routes.is_empty());
                assert!(
                    !self
                        .ops
                        .iter()
                        .any(|operation| operation.starts_with("link add ")),
                    "{:?}",
                    self.ops
                );
            }
        }

        /// Brings one IPsec session up beside the fixture's siblings, stops it
        /// when it was admitted, and reports the outcome with that snapshot.
        /// `producer` says whether the refusal can come after the unit started:
        /// a refusal at admission means no producer was ever queued.
        fn admit_ipsec_beside(
            harness: &Harness,
            launcher: &Launcher<FakeNetwork, FakeAttestor>,
            kernel: &Mutex<Kernel>,
            producer: bool,
        ) -> RunState {
            use crate::tunneld::server::serve_cleanup_fixture;
            let policy = PolicyFixture::new();
            policy.install();
            let cleanup = Store::open(&harness.runtime).unwrap();
            let process = producer.then(|| supervisor(harness));
            let (mut client, stream) = UnixStream::pair().unwrap();
            let session = thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    serve_cleanup_fixture(stream, 1000, &policy.store, launcher, &cleanup)
                });
                v2_prepare(&mut client);
                client_credentials(&mut client);
                // The refusal travels as a pushed error, which also closes the
                // channel; the ready state arrives when the client asks.
                let until = Instant::now() + Duration::from_secs(8);
                let outcome = loop {
                    let _ = client.write_all(b"{\"op\":\"status\"}\n");
                    match response_with_timeout(&client, Duration::from_secs(1)) {
                        Response::NetworkReady { .. } => break Ok(()),
                        Response::Error { code } => break Err(code),
                        Response::Status {
                            state: State::NetworkReady,
                        } => break Ok(()),
                        Response::Status {
                            state: State::Starting,
                        } if Instant::now() < until => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        reply => panic!("unexpected reply: {reply:?}"),
                    }
                };
                let published = outcome.is_ok().then(|| lease_records(&harness.runtime));
                let effects;
                let mut session = {
                    let armed = kernel.lock().unwrap();
                    effects = armed.ops.len();
                    RunState {
                        outcome,
                        ops: armed.ops.clone(),
                        link: armed.link,
                        address: armed.address,
                        up: armed.up,
                        routes: armed.routes.clone(),
                        published,
                        left: None,
                    }
                };
                if session.outcome.is_ok() {
                    command(&mut client, b"{\"op\":\"stop\"}\n", State::Stopping);
                }
                drop(client);
                worker.join().unwrap().unwrap();
                let after = kernel.lock().unwrap();
                session.left = session.outcome.is_ok().then(|| Leftover {
                    revert: after.ops[effects..].to_vec(),
                    address: after.address,
                    link: after.link,
                    routes: after.routes.clone(),
                });
                drop(after);
                session
            });
            if let Some(mut process) = process {
                assert!(process.0.wait().unwrap().success());
            }
            session
        }

        #[test]
        fn an_ipsec_session_shares_the_virtual_address_of_an_established_fortinet() {
            let name = "an_ipsec_session_shares_the_virtual_address_of_an_established_fortinet";
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            let harness = Harness::new();
            harness.flag("negotiated-route", true);
            publish_claim(
                &harness.runtime,
                FORTINET,
                LeaseKind::Fortinet,
                &fortinet_claim("10.99.0.2/32"),
            );
            let sibling = harness.runtime.join("tunnel-leases").join(FORTINET);
            let sibling_before = fs::read(&sibling).unwrap();
            sibling_fortinet_receipt(&harness.runtime, FORTINET, "10.99.0.2", PPP_INDEX, true);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            establish_fortinet_in(&mut kernel.lock().unwrap(), "10.99.0.2");
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let session = admit_ipsec_beside(&harness, &launcher, &kernel, true);
            assert!(
                session.outcome.is_ok(),
                "the shared /32 must be admitted on the sibling's own proof: {:?} {:?}",
                session.outcome,
                session.ops
            );
            let records = session
                .published
                .as_ref()
                .expect("a ready session publishes a claim");
            assert!(
                records.pending.is_empty() && records.malformed.is_empty(),
                "{records:?}"
            );
            let own = records
                .ready
                .iter()
                .find(|claim| claim.kind == LeaseKind::Ipsec)
                .expect("the session publishes its own claim");
            assert!(
                own.scope
                    .routes
                    .iter()
                    .any(|route| route.prefix() == 32 && route.network().to_string() == "10.99.0.2"),
                "{:?}",
                own.scope.routes
            );
            // The shared row is installed on the XFRM link of this generation,
            // beside the sibling's own, and only the session's route is added.
            assert!(
                session.address && session.link && session.up,
                "{:?}",
                session.ops
            );
            assert_eq!(session.routes, ["10.20.0.0/16"]);
            assert!(
                session
                    .ops
                    .iter()
                    .any(|op| op == "-4 addr add 10.99.0.2/32 dev vpnti1 noprefixroute")
            );
            // The sibling's claim is byte-identical: sharing protected its row
            // without rewriting what the sibling published.
            assert_eq!(
                fs::read(&sibling).unwrap(),
                sibling_before,
                "a sibling's protected row must stay its own"
            );
            // The stop gave back only this session's effects: the sibling's
            // marked link and its host row of the shared address are still
            // there for the next admission of either side.
            session.assert_cleaned_only_its_own_link();
        }

        #[test]
        fn an_ipsec_session_beside_an_established_fortinet_keeps_its_distinct_address() {
            let name = "an_ipsec_session_beside_an_established_fortinet_keeps_its_distinct_address";
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            let harness = Harness::new();
            harness.flag("negotiated-route", true);
            publish_claim(
                &harness.runtime,
                FORTINET,
                LeaseKind::Fortinet,
                &fortinet_claim("10.99.0.7/32"),
            );
            sibling_fortinet_receipt(&harness.runtime, FORTINET, "10.99.0.7", PPP_INDEX, true);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            establish_fortinet_in(&mut kernel.lock().unwrap(), "10.99.0.7");
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            // Two distinct /32s need no exception at all: the addresses never
            // meet, and each session holds its own row.
            let session = admit_ipsec_beside(&harness, &launcher, &kernel, true);
            assert!(
                session.outcome.is_ok(),
                "{:?} {:?}",
                session.outcome,
                session.ops
            );
            assert!(session.address);
            assert!(
                session
                    .ops
                    .iter()
                    .any(|op| op == "-4 addr add 10.99.0.2/32 dev vpnti1 noprefixroute")
            );
            assert!(
                !session.ops.iter().any(|op| op.contains("10.99.0.7")),
                "{:?}",
                session.ops
            );
        }

        #[test]
        fn an_ipsec_session_takes_precedence_over_a_broader_established_openvpn_route() {
            let name = "an_ipsec_session_takes_precedence_over_a_broader_established_openvpn_route";
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            let harness = Harness::new();
            harness.flag("negotiated-route", true);
            publish_claim(
                &harness.runtime,
                "vpnt0",
                LeaseKind::Openvpn,
                &claim_scope(
                    &["10.0.0.0/8", "10.88.0.0/24", "10.88.0.2/32"],
                    &["192.168.9.1"],
                    &["sibling.example"],
                    Some(TUN_INDEX),
                ),
            );
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            {
                let mut kernel = kernel.lock().unwrap();
                kernel.foreign.push(helper_route("10.0.0.0/8", false));
                kernel.foreign.push(helper_route("10.88.0.0/24", true));
                kernel.links.push(helper_tun(TUN_INDEX));
            }
            let network = FakeNetwork::default();
            set_inventory(&network, &[("vpnt0", TUN_INDEX)]);
            let mut launcher =
                harness.launcher_with(network, false, harness.lock(), Limits::default());
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let session = admit_ipsec_beside(&harness, &launcher, &kernel, true);
            assert!(
                session.outcome.is_ok(),
                "a proven helper superprefix must not keep the narrower tunnel out: {:?} {:?}",
                session.outcome,
                session.ops
            );
            let records = session
                .published
                .as_ref()
                .expect("a ready session publishes a claim");
            let own = records
                .ready
                .iter()
                .find(|claim| claim.kind == LeaseKind::Ipsec)
                .expect("the session publishes its own claim");
            assert!(
                own.scope
                    .routes
                    .iter()
                    .any(|route| route.network().to_string() == "10.20.0.0" && route.prefix() == 16),
                "{:?}",
                own.scope.routes
            );
            assert_eq!(session.routes, ["10.20.0.0/16"]);
        }

        #[test]
        fn an_ipsec_session_shares_an_address_under_a_broader_openvpn_route() {
            let name = "an_ipsec_session_shares_an_address_under_a_broader_openvpn_route";
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            let harness = Harness::new();
            harness.flag("negotiated-route", true);
            publish_claim(
                &harness.runtime,
                FORTINET,
                LeaseKind::Fortinet,
                &fortinet_claim("10.99.0.2/32"),
            );
            publish_claim(
                &harness.runtime,
                "vpnt0",
                LeaseKind::Openvpn,
                &claim_scope(
                    &["10.0.0.0/8", "10.88.0.0/24", "10.88.0.2/32"],
                    &["192.168.9.1"],
                    &["sibling.example"],
                    Some(TUN_INDEX),
                ),
            );
            sibling_fortinet_receipt(&harness.runtime, FORTINET, "10.99.0.2", PPP_INDEX, true);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            establish_fortinet_in(&mut kernel.lock().unwrap(), "10.99.0.2");
            {
                let mut kernel = kernel.lock().unwrap();
                kernel.foreign.push(helper_route("10.0.0.0/8", false));
                kernel.foreign.push(helper_route("10.88.0.0/24", true));
                kernel.links.push(helper_tun(TUN_INDEX));
            }
            let network = FakeNetwork::default();
            set_inventory(&network, &[("vpnt0", TUN_INDEX)]);
            let mut launcher =
                harness.launcher_with(network, false, harness.lock(), Limits::default());
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let session = admit_ipsec_beside(&harness, &launcher, &kernel, true);
            assert!(
                session.outcome.is_ok(),
                "{:?} {:?}",
                session.outcome,
                session.ops
            );
            let records = session
                .published
                .as_ref()
                .expect("a ready session publishes a claim");
            let names: Vec<&str> = records
                .ready
                .iter()
                .map(|claim| claim.name.as_str())
                .collect();
            assert_eq!(names.len(), 3, "both siblings and this session: {names:?}");
            assert_eq!(session.routes, ["10.20.0.0/16"]);
            // Both siblings keep what they leave: the Fortinet row and link and
            // the helper's two routes plus its TUN. Only this session's device
            // was touched by its own stop.
            session.assert_cleaned_only_its_own_link();
        }

        /// How the proof of an established sibling can be absent, replaced or
        /// ambiguous. Each one must refuse the shared address with no effect of
        /// the new session at all.
        #[derive(Clone, Copy, Debug)]
        enum SiblingFlaw {
            /// The claim and the receipt are there; the kernel row is not.
            NoRow,
            /// The same destination is held by a foreign main-table route.
            ForeignTable,
            /// The host row is on another interface.
            ForeignInterface,
            /// The link answers to another generation's marker.
            ReplacedLink,
            /// The link is down.
            DownLink,
            /// A second link carries the sibling's index.
            AmbiguousLink,
            /// The sibling's receipt never confirmed an address.
            Unconfirmed,
            /// The receipt proved another address than the claim names.
            OtherAddress,
            /// Two ready claims name the negotiated address.
            TwoOwners,
        }

        #[test]
        fn an_unproven_sibling_address_is_refused_before_any_effect() {
            let name = "an_unproven_sibling_address_is_refused_before_any_effect";
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            for flaw in [
                SiblingFlaw::NoRow,
                SiblingFlaw::ForeignTable,
                SiblingFlaw::ForeignInterface,
                SiblingFlaw::ReplacedLink,
                SiblingFlaw::DownLink,
                SiblingFlaw::AmbiguousLink,
                SiblingFlaw::Unconfirmed,
                SiblingFlaw::OtherAddress,
                SiblingFlaw::TwoOwners,
            ] {
                let harness = Harness::new();
                harness.flag("negotiated-route", true);
                publish_claim(
                    &harness.runtime,
                    FORTINET,
                    LeaseKind::Fortinet,
                    &fortinet_claim("10.99.0.2/32"),
                );
                if matches!(flaw, SiblingFlaw::TwoOwners) {
                    publish_claim(
                        &harness.runtime,
                        OTHER_FORTINET,
                        LeaseKind::Fortinet,
                        &fortinet_claim("10.99.0.2/32"),
                    );
                }
                sibling_fortinet_receipt(
                    &harness.runtime,
                    FORTINET,
                    if matches!(flaw, SiblingFlaw::OtherAddress) {
                        "10.99.0.7"
                    } else {
                        "10.99.0.2"
                    },
                    PPP_INDEX,
                    !matches!(flaw, SiblingFlaw::Unconfirmed),
                );
                let kernel = Arc::new(Mutex::new(Kernel::default()));
                {
                    let mut kernel = kernel.lock().unwrap();
                    match flaw {
                        SiblingFlaw::NoRow => {}
                        SiblingFlaw::ForeignTable => {
                            kernel
                                .foreign
                                .push(sibling_local_route("10.99.0.2", "vpntp1", "main"))
                        }
                        SiblingFlaw::ForeignInterface => {
                            kernel
                                .foreign
                                .push(sibling_local_route("10.99.0.2", "veth9", "local"))
                        }
                        other => {
                            kernel.foreign.push(sibling_local_route(
                                "10.99.0.2",
                                "vpntp1",
                                "local",
                            ));
                            let alias = if matches!(other, SiblingFlaw::ReplacedLink) {
                                format!("vpnt:{OTHER_FORTINET}")
                            } else {
                                format!("vpnt:{FORTINET}")
                            };
                            kernel.links.push(ppp_link(
                                PPP_INDEX,
                                &alias,
                                !matches!(other, SiblingFlaw::DownLink),
                            ));
                            if matches!(other, SiblingFlaw::AmbiguousLink) {
                                kernel.links.push(ppp_link(PPP_INDEX, "other", true));
                            }
                        }
                    }
                }
                let mut launcher = harness.launcher(false);
                launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
                let session = admit_ipsec_beside(&harness, &launcher, &kernel, true);
                assert_eq!(
                    session.outcome,
                    Err(ErrorCode::TunnelLeasePresent),
                    "flaw {flaw:?}"
                );
                assert!(
                    harness.root.join("instance-stopped").is_file(),
                    "flaw {flaw:?}: the started producer must be stopped"
                );
                session.assert_no_effect();
                let records = lease_records(&harness.runtime);
                let names: Vec<String> = records
                    .ready
                    .iter()
                    .map(|claim| claim.name.clone())
                    .collect();
                if matches!(flaw, SiblingFlaw::TwoOwners) {
                    assert_eq!(names, [FORTINET.to_owned(), OTHER_FORTINET.to_owned()]);
                } else {
                    assert_eq!(names, [FORTINET.to_owned()]);
                }
            }
        }

        /// A row that is not the shape the helper leaves — the connected range
        /// of the same TUN, or a right-shaped row on a link no inventory proves
        /// — keeps the refusal of the broad overlap.
        #[test]
        fn an_unproven_broader_helper_route_is_refused_before_any_effect() {
            let name = "an_unproven_broader_helper_route_is_refused_before_any_effect";
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            for unproven in ["connected", "unlisted"] {
                let harness = Harness::new();
                harness.flag("negotiated-route", true);
                publish_claim(
                    &harness.runtime,
                    "vpnt0",
                    LeaseKind::Openvpn,
                    &claim_scope(
                        &["10.0.0.0/8", "10.88.0.0/24", "10.88.0.2/32"],
                        &["192.168.9.1"],
                        &["sibling.example"],
                        Some(TUN_INDEX),
                    ),
                );
                let kernel = Arc::new(Mutex::new(Kernel::default()));
                {
                    let mut kernel = kernel.lock().unwrap();
                    kernel
                        .foreign
                        .push(helper_route("10.0.0.0/8", unproven == "connected"));
                    kernel.foreign.push(helper_route("10.88.0.0/24", true));
                    if unproven == "connected" {
                        kernel.links.push(helper_tun(TUN_INDEX));
                    } else {
                        // Right shape, but the interface carrying it is not the
                        // helper link the claim and the inventory agree on.
                        kernel.links.push(ppp_link(TUN_INDEX, "vpnt:x", true));
                    }
                }
                let network = FakeNetwork::default();
                set_inventory(&network, &[("vpnt0", TUN_INDEX)]);
                let mut launcher =
                    harness.launcher_with(network, false, harness.lock(), Limits::default());
                launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
                let session = admit_ipsec_beside(&harness, &launcher, &kernel, false);
                assert_eq!(
                    session.outcome,
                    Err(ErrorCode::TunnelLeasePresent),
                    "unproven {unproven:?}"
                );
                assert!(harness.log().is_empty(), "{:?}", harness.log());
                session.assert_no_effect();
                assert_eq!(harness.leases(), ["vpnt0"]);
            }
        }

        #[test]
        fn a_destination_route_overlapping_an_established_claim_is_refused_before_effects() {
            exercise_scope_refusal_before_effects(
                "a_destination_route_overlapping_an_established_claim_is_refused_before_effects",
                "10.20.0.0/16",
            );
        }

        #[test]
        fn a_claim_capturing_the_transport_is_refused_before_effects() {
            exercise_scope_refusal_before_effects(
                "a_claim_capturing_the_transport_is_refused_before_effects",
                "192.0.2.0/24",
            );
        }

        /// The candidate and the established claim are compared in both
        /// directions before any effect: a shared destination and a claim
        /// that captures the transport both refuse with nothing written.
        fn exercise_scope_refusal_before_effects(name: &str, claim_route: &str) {
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            publish_claim(
                &harness.runtime,
                "vpnt0",
                LeaseKind::Openvpn,
                &claim_scope(
                    &[claim_route, "10.98.0.0/16"],
                    &["192.168.9.1"],
                    &["sibling.example"],
                    Some(7),
                ),
            );
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let network = FakeNetwork::default();
            set_inventory(&network, &[("vpnt0", 7)]);
            let mut launcher =
                harness.launcher_with(network, false, harness.lock(), Limits::default());
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let (mut client, stream) = UnixStream::pair().unwrap();
            thread::scope(|scope| {
                let worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut client);
                client_credentials(&mut client);
                assert!(
                    matches!(
                        response(&client),
                        Response::Error {
                            code: ErrorCode::TunnelLeasePresent
                        }
                    ),
                    "the overlap must refuse before any effect"
                );
                worker.join().unwrap().unwrap();
            });
            assert!(harness.log().is_empty(), "{:?}", harness.log());
            assert_eq!(harness.leases(), ["vpnt0"]);
            assert_no_install(&kernel.lock().unwrap());
            assert!(!harness.root.join("instance-stopped").is_file());
        }

        #[test]
        fn a_disjoint_ready_claim_passes_the_fortinet_gate() {
            exercise_fortinet_gate(
                "a_disjoint_ready_claim_passes_the_fortinet_gate",
                &["10.98.0.0/16"],
                &[],
                &[],
                ErrorCode::Backend,
                true,
            );
        }

        #[test]
        fn an_overlap_of_the_local_range_refuses_at_the_fortinet_gate() {
            // The helper publishes the very range this session will hold: the
            // reservation the gate keeps is what refuses the attempt, with nothing
            // installed and no unit started.
            exercise_fortinet_gate(
                "an_overlap_of_the_local_range_refuses_at_the_fortinet_gate",
                &["10.99.0.0/24"],
                &[],
                &[],
                ErrorCode::TunnelLeasePresent,
                false,
            );
        }

        #[test]
        fn an_overlapping_ready_claim_refuses_at_the_fortinet_gate() {
            // The same refusal for a helper route that only partially covers the
            // range: the two ranges cannot both hold, and the exception is strict
            // nesting and nothing less.
            exercise_fortinet_gate(
                "an_overlapping_ready_claim_refuses_at_the_fortinet_gate",
                &["10.99.0.128/25"],
                &[],
                &[],
                ErrorCode::TunnelLeasePresent,
                false,
            );
        }

        #[test]
        fn a_helper_destination_overlap_reaches_the_unit_at_the_fortinet_gate() {
            // The helper publishes one of the approved destinations and nothing of
            // the range this session will hold. The ceiling is an authorization to
            // select from, not an effect of this session, so the gate lets the
            // attempt through and the delivered selection is judged in the apply.
            exercise_fortinet_gate(
                "a_helper_destination_overlap_reaches_the_unit_at_the_fortinet_gate",
                &["10.20.0.0/16"],
                &[],
                &[],
                ErrorCode::Backend,
                true,
            );
        }

        #[test]
        fn a_cluster_destination_overlap_reaches_the_unit_at_the_fortinet_gate() {
            // The Cluster alone: its installed /24 sits inside one of the approved
            // ceilings and its negotiated address is elsewhere, outside the
            // approved local range. Sharing that address is not what this session
            // needs, so no VIP proof is asked for and the unit is reached: had the
            // /24 covered the local range, this is the path that would still have
            // to prove the sibling's address from its receipt and the kernel. The
            // ceiling of this attempt is 10.20.0.0/15, which contains that /24.
            exercise_fortinet_gate_beside(
                "a_cluster_destination_overlap_reaches_the_unit_at_the_fortinet_gate",
                LeaseKind::Ipsec,
                &["10.20.5.0/24", "10.20.5.7/32"],
                &[],
                &[],
                ErrorCode::Backend,
                true,
            );
        }

        #[test]
        fn a_helper_route_set_with_equal_and_narrower_rows_passes_the_fortinet_gate() {
            // The real helper shape: one broad pushed route over the whole approved
            // scope, beside pushed rows equal to and narrower than the approved
            // ceiling. The broad row covers the range this session will hold and
            // the kernel shows it over the tun the claim names, so the gate admits
            // the attempt and the planning proves that one row; the other rows are
            // destinations this session may never install, and an exception that
            // had to cover every one of them used to refuse the whole attempt.
            exercise_fortinet_gate(
                "a_helper_route_set_with_equal_and_narrower_rows_passes_the_fortinet_gate",
                &["10.0.0.0/8", "10.20.0.0/16", "10.30.0.0/24"],
                &[
                    serde_json::json!({
                        "dst": "10.0.0.0/8", "dev": "vpnt0", "type": "unicast",
                        "table": "main", "protocol": "boot", "scope": "link", "flags": []
                    }),
                    serde_json::json!({
                        "dst": "10.20.0.0/16", "dev": "vpnt0", "type": "unicast",
                        "table": "main", "protocol": "boot", "scope": "link", "flags": []
                    }),
                    serde_json::json!({
                        "dst": "10.30.0.0/24", "dev": "vpnt0", "type": "unicast",
                        "table": "main", "protocol": "boot", "scope": "link", "flags": []
                    }),
                ],
                &[serde_json::json!({
                    "ifname": "vpnt0", "ifindex": 7, "linkinfo": {"info_kind": "tun"},
                    "ifalias": "vpnt-helper",
                    "flags": ["NOARP", "POINTOPOINT", "UP"]
                })],
                ErrorCode::Backend,
                true,
            );
        }

        #[test]
        fn a_broad_helper_route_nesting_the_scope_passes_the_fortinet_gate() {
            // The Serpro order: the tunnel is already up, its pushed /8 covers
            // the approved range and the destinations, and the kernel shows the
            // row over the tun the claim names. The gate runs the admission and
            // the planning over the whole approved scope.
            exercise_fortinet_gate(
                "a_broad_helper_route_nesting_the_scope_passes_the_fortinet_gate",
                &["10.0.0.0/8"],
                &[serde_json::json!({
                    "dst": "10.0.0.0/8", "dev": "vpnt0", "type": "unicast",
                    "table": "main", "protocol": "boot", "scope": "link", "flags": []
                })],
                &[serde_json::json!({
                    "ifname": "vpnt0", "ifindex": 7, "linkinfo": {"info_kind": "tun"},
                    "ifalias": "vpnt-helper",
                    "flags": ["NOARP", "POINTOPOINT", "UP"]
                })],
                ErrorCode::Backend,
                true,
            );
        }

        #[test]
        fn a_broad_helper_route_of_an_unmarked_device_refuses_at_the_fortinet_gate() {
            // The same claim, the same /8 row, and a device the kernel does not
            // show as an up helper-owned tun: the claim alone authorizes
            // nothing, so the planning refuses and no unit is started.
            exercise_fortinet_gate(
                "a_broad_helper_route_of_an_unmarked_device_refuses_at_the_fortinet_gate",
                &["10.0.0.0/8"],
                &[serde_json::json!({
                    "dst": "10.0.0.0/8", "dev": "vpnt0", "type": "unicast",
                    "table": "main", "protocol": "boot", "scope": "link", "flags": []
                })],
                &[serde_json::json!({
                    "ifname": "vpnt0", "ifindex": 7, "linkinfo": {"info_kind": "tun"},
                    "ifalias": null,
                    "flags": ["NOARP", "POINTOPOINT", "UP"]
                })],
                ErrorCode::Backend,
                false,
            );
        }

        /// The live inventory row of the helper-owned tun the claim names.
        fn helper_inventory(name: &str, ifindex: u32) -> Vec<Existing> {
            vec![Existing {
                name: TunName::parse(name).unwrap(),
                owned: true,
                ifindex: std::num::NonZeroU32::new(ifindex).unwrap(),
                is_tun: true,
            }]
        }

        /// A Fortinet attempt beside one established sibling claim: the
        /// admission still refuses where a range this session is certain to hold
        /// overlaps a published route of the sibling — its local IPCP range or the
        /// address of its PPP peer — where the conflict is not a route at all, and
        /// where the sibling is of a kind that cannot be nested under or is not
        /// corroborated. The approved destination ceiling is not one of those
        /// refusals: the attempt installs no destination before the apply, so a
        /// sibling route inside it is compared with the routes the gateway really
        /// delivers, and `admit` below is the case that says so.
        #[test]
        fn a_helper_route_that_does_not_nest_refuses_the_fortinet_attempt() {
            use crate::tunneld::fortinet_network::fixture;
            if !namespaced_in(
                "a_helper_route_that_does_not_nest_refuses_the_fortinet_attempt",
                "tests::xfrm_tests",
            ) {
                return;
            }
            fn refuse(
                label: &str,
                kind: LeaseKind,
                routes: &[&str],
                domains: &[&str],
                tun_ifindex: Option<u32>,
                local: &str,
            ) {
                let harness = Harness::new();
                publish_claim(
                    &harness.runtime,
                    "vpnt0",
                    kind,
                    &claim_scope(routes, &["192.168.9.1"], domains, tun_ifindex),
                );
                let network = FakeNetwork::default();
                set_inventory(&network, &[("vpnt0", 7)]);
                let launcher =
                    harness.launcher_with(network, false, harness.lock(), Limits::default());
                let guard = (launcher.lock)(Instant::now() + Duration::from_secs(1)).unwrap();
                let state = guard.lease_state().unwrap();
                let attempt = Attempt::new(Backend::Fortinet, "fixture".into());
                let entry = fixture::entry(&["10.20.0.0/16"], &[], &["corp.example"]);
                let mut grant = fortinet_network::Grant::from_entry(&entry).unwrap();
                grant.fortinet_local_cidr = parse_cidr(local).unwrap();
                let mut setup = Setup::Fortinet(FortinetStart {
                    host: grant.hostname.clone(),
                    port: grant.port,
                    username: "fixture".into(),
                    certificate_sha256: grant.certificate_sha256.clone(),
                    remote: grant.transport_ipv4[0],
                    grant,
                    credentials: zeroize::Zeroizing::new(Vec::new()),
                });
                // The kernel shows the helper's tun only for a helper claim; an
                // IPsec sibling's interface is never ours to nest under.
                let inventory = match kind {
                    LeaseKind::Openvpn => helper_inventory("vpnt0", 7),
                    _ => Vec::new(),
                };
                let failure = match launcher.admit_beside(
                    &guard,
                    &attempt,
                    Some(&mut setup),
                    &state.ready,
                    &inventory,
                ) {
                    Err(failure) => failure,
                    Ok(_) => panic!("{label}: the attempt must stay refused"),
                };
                assert_eq!(failure.code, ErrorCode::TunnelLeasePresent, "{label}");
                let Setup::Fortinet(setup) = setup else {
                    unreachable!()
                };
                assert_eq!(
                    setup.grant.fortinet_local_cidr,
                    parse_cidr(local).unwrap(),
                    "{label}: a refused attempt narrows nothing"
                );
                harness.assert_no_effect(&["vpnt0"]);
            }
            // What the exception is about, and the boundary it does not cross: the
            // claim records a nesting only over a helper route that strictly
            // contains every range the attempt overlaps, and a single exception
            // that does not cover the whole set is no exception at all — the
            // attempt stands or falls as a whole. `exercise_fortinet_gate` shows
            // the same distinction under the full gate, where a planning that
            // accepted the scope is told apart from one that refused it by whether
            // the unit was reached.
            ///
            /// A helper destination inside the approved ceiling does not block
            /// admission. The grant keeps the ceiling for validation; the claim
            /// records the effective scope. Apply rejects a delivered route that
            /// shares that destination.
            fn admit(label: &str, routes: &[&str]) {
                let harness = Harness::new();
                publish_claim(
                    &harness.runtime,
                    "vpnt0",
                    LeaseKind::Openvpn,
                    &claim_scope(routes, &["192.168.9.1"], &[], Some(7)),
                );
                let network = FakeNetwork::default();
                set_inventory(&network, &[("vpnt0", 7)]);
                let launcher =
                    harness.launcher_with(network, false, harness.lock(), Limits::default());
                let guard = (launcher.lock)(Instant::now() + Duration::from_secs(1)).unwrap();
                let state = guard.lease_state().unwrap();
                let entry = fixture::entry(&["10.20.0.0/16"], &[], &["corp.example"]);
                let mut grant = fortinet_network::Grant::from_entry(&entry).unwrap();
                grant.fortinet_local_cidr = parse_cidr("10.99.0.0/24").unwrap();
                let mut setup = Setup::Fortinet(FortinetStart {
                    host: grant.hostname.clone(),
                    port: grant.port,
                    username: "fixture".into(),
                    certificate_sha256: grant.certificate_sha256.clone(),
                    remote: grant.transport_ipv4[0],
                    grant,
                    credentials: zeroize::Zeroizing::new(Vec::new()),
                });
                match launcher.admit_beside(
                    &guard,
                    &Attempt::new(Backend::Fortinet, "fixture".into()),
                    Some(&mut setup),
                    &state.ready,
                    &helper_inventory("vpnt0", 7),
                ) {
                    Ok(None) => {}
                    Ok(Some(_)) => panic!("{label}: no address is shared here"),
                    Err(failure) => panic!("{label}: refused with {:?}", failure.code),
                }
                let Setup::Fortinet(setup) = setup else {
                    unreachable!()
                };
                assert!(
                    setup.grant.nested.is_empty(),
                    "{label}: nothing here had to nest"
                );
                let reserved: Vec<String> = setup
                    .grant
                    .admission_scope()
                    .unwrap()
                    .routes
                    .iter()
                    .map(|route| format!("{}/{}", route.network(), route.prefix()))
                    .collect();
                assert!(
                    reserved.contains(&"10.20.0.0/16".to_string()),
                    "{label}: the approved ceiling stopped being reserved: {reserved:?}"
                );
                harness.assert_no_effect(&["vpnt0"]);
            }
            // The same destination on both sides, and a destination of the helper
            // inside the approved range: neither is an effect of this attempt, so
            // both are judged against the delivered selection in the apply — see
            // `a_selection_sharing_the_helper_destination_is_refused_before_any_write`
            // and `a_selection_inside_an_ipsec_destination_is_refused_before_any_write`.
            admit("equal destination", &["10.20.0.0/16"]);
            admit("narrower destination", &["10.20.5.0/24"]);
            // The whole approved range is the local range too: no host route can
            // nest under a route of the same length.
            refuse(
                "local as wide",
                LeaseKind::Openvpn,
                &["10.99.0.0/24"],
                &[],
                Some(7),
                "10.99.0.0/24",
            );
            // The sibling's route contains the physical gateway of this tunnel.
            refuse(
                "egress capture",
                LeaseKind::Openvpn,
                &["192.0.2.0/24"],
                &[],
                Some(7),
                "10.99.0.0/24",
            );
            // The nesting covers routes and nothing else: the search domain of
            // the name resolution still belongs to one tunnel.
            refuse(
                "dns collision",
                LeaseKind::Openvpn,
                &["10.0.0.0/8"],
                &["corp.example"],
                Some(7),
                "10.99.0.0/24",
            );
            // An IPsec sibling stays refused on a route of the range this session
            // will hold: only a helper claim names a device to nest under.
            refuse(
                "ipsec sibling",
                LeaseKind::Ipsec,
                &["10.99.0.0/25"],
                &[],
                None,
                "10.99.0.0/24",
            );
            // A second Fortinet session keeps failing closed on the same route.
            refuse(
                "fortinet sibling",
                LeaseKind::Fortinet,
                &["10.0.0.0/8"],
                &[],
                None,
                "10.99.0.0/24",
            );
            // A sibling whose device the kernel does not show establishes nothing.
            {
                let harness = Harness::new();
                publish_claim(
                    &harness.runtime,
                    "vpnt0",
                    LeaseKind::Openvpn,
                    &claim_scope(&["10.0.0.0/8"], &["192.168.9.1"], &[], Some(7)),
                );
                let network = FakeNetwork::default();
                let launcher =
                    harness.launcher_with(network, false, harness.lock(), Limits::default());
                let guard = (launcher.lock)(Instant::now() + Duration::from_secs(1)).unwrap();
                let state = guard.lease_state().unwrap();
                let entry = fixture::entry(&["10.20.0.0/16"], &[], &[]);
                let grant = fortinet_network::Grant::from_entry(&entry).unwrap();
                let mut setup = Setup::Fortinet(FortinetStart {
                    host: grant.hostname.clone(),
                    port: grant.port,
                    username: "fixture".into(),
                    certificate_sha256: grant.certificate_sha256.clone(),
                    remote: grant.transport_ipv4[0],
                    grant,
                    credentials: zeroize::Zeroizing::new(Vec::new()),
                });
                let failure = match launcher.admit_beside(
                    &guard,
                    &Attempt::new(Backend::Fortinet, "fixture".into()),
                    Some(&mut setup),
                    &state.ready,
                    &[],
                ) {
                    Err(failure) => failure,
                    Ok(_) => panic!("the sibling stays unproven"),
                };
                assert_eq!(failure.code, ErrorCode::Busy);
            }
        }

        /// A Fortinet attempt beside one established helper claim whose route
        /// covers the whole approved scope: the admission keeps the range and
        /// records the nesting for the planning to prove, without letting the
        /// exception outlive the identity it was taken from.
        #[test]
        fn a_broad_helper_route_nesting_the_scope_admits_the_fortinet_attempt() {
            use crate::tunneld::fortinet_network::fixture;
            if !namespaced_in(
                "a_broad_helper_route_nesting_the_scope_admits_the_fortinet_attempt",
                "tests::xfrm_tests",
            ) {
                return;
            }
            let harness = Harness::new();
            let sibling = LeaseClaim {
                name: "vpnt0".into(),
                kind: LeaseKind::Openvpn,
                scope: claim_scope(
                    &["10.0.0.0/8"],
                    &["192.168.9.1"],
                    &["sibling.example"],
                    Some(7),
                ),
            };
            publish_claim(
                &harness.runtime,
                "vpnt0",
                LeaseKind::Openvpn,
                &sibling.scope,
            );
            let network = FakeNetwork::default();
            set_inventory(&network, &[("vpnt0", 7)]);
            let launcher = harness.launcher_with(network, false, harness.lock(), Limits::default());
            let guard = (launcher.lock)(Instant::now() + Duration::from_secs(1)).unwrap();
            let state = guard.lease_state().unwrap();
            assert_eq!(state.ready.as_slice(), std::slice::from_ref(&sibling));
            let attempt = Attempt::new(Backend::Fortinet, "fixture".into());
            let entry = fixture::entry(&["10.20.0.0/16"], &[], &[]);
            let grant = fortinet_network::Grant::from_entry(&entry).unwrap();
            let mut setup = Setup::Fortinet(FortinetStart {
                host: grant.hostname.clone(),
                port: grant.port,
                username: "fixture".into(),
                certificate_sha256: grant.certificate_sha256.clone(),
                remote: grant.transport_ipv4[0],
                grant,
                credentials: zeroize::Zeroizing::new(Vec::new()),
            });
            let admission = launcher
                .admit_beside(
                    &guard,
                    &attempt,
                    Some(&mut setup),
                    &state.ready,
                    &helper_inventory("vpnt0", 7),
                )
                .unwrap_or_else(|failure| panic!("Fortinet admission failed: {:?}", failure.code));
            assert!(
                admission.is_none(),
                "a nested helper route takes no pin fallback"
            );
            let Setup::Fortinet(setup) = setup else {
                unreachable!()
            };
            assert_eq!(
                setup.grant.fortinet_local_cidr,
                parse_cidr("10.99.0.0/24").unwrap(),
                "the approved range stays authorized"
            );
            let scope = setup.grant.admission_scope().unwrap();
            assert!(
                !setup.grant.conflicts_with_sibling(&scope, &sibling),
                "the destination the claim published is the one that nests"
            );
            // The exception is tied to the identity the admission corroborated.
            let mut renamed = sibling.clone();
            renamed.name = "vpnt9".into();
            assert!(
                setup.grant.conflicts_with_sibling(&scope, &renamed),
                "another interface keeps the refusal"
            );
            let mut rotated = sibling.clone();
            rotated.scope.tun_ifindex = Some(12);
            assert!(
                setup.grant.conflicts_with_sibling(&scope, &rotated),
                "another device index keeps the refusal"
            );
            harness.assert_no_effect(&["vpnt0"]);
        }

        #[test]
        fn fortinet_admission_pins_an_established_ipsec_virtual_address() {
            use crate::tunneld::fortinet_network::fixture;
            if !namespaced_in(
                "fortinet_admission_pins_an_established_ipsec_virtual_address",
                "tests::xfrm_tests",
            ) {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            harness.flag("negotiated-route", true);
            let mut process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let (mut client, stream) = UnixStream::pair().unwrap();
            thread::scope(|threads| {
                let worker = threads.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut client);
                client_credentials(&mut client);
                command(&mut client, b"{\"op\":\"status\"}\n", State::NetworkReady);
                let candidate_with = |routes: &[&str], dns: &[&str], local: &str| {
                    let entry = fixture::entry(routes, dns, &[]);
                    let mut grant = fortinet_network::Grant::from_entry(&entry).unwrap();
                    grant.fortinet_local_cidr = parse_cidr(local).unwrap();
                    Setup::Fortinet(FortinetStart {
                        host: grant.hostname.clone(),
                        port: grant.port,
                        username: "fixture".into(),
                        certificate_sha256: grant.certificate_sha256.clone(),
                        remote: grant.transport_ipv4[0],
                        grant,
                        credentials: zeroize::Zeroizing::new(Vec::new()),
                    })
                };
                // The approved destinations are disjoint from the sibling: what
                // overlaps is the approved local range itself, which covers the
                // sibling's negotiated route beside the shared /32.
                let candidate = || candidate_with(&["10.21.0.0/16"], &[], "10.0.0.0/8");
                {
                    let guard = (launcher.lock)(Instant::now() + Duration::from_secs(1)).unwrap();
                    let state = guard.lease_state().unwrap();
                    let attempt = Attempt::new(Backend::Fortinet, "fixture".into());
                    let mut setup = candidate();
                    assert!(
                        launcher
                            .admit_beside(&guard, &attempt, Some(&mut setup), &state.ready, &[])
                            .unwrap_or_else(|failure| {
                                panic!("Fortinet admission failed: {:?}", failure.code)
                            })
                            .is_none(),
                        "a local range that overlaps the sibling beyond the shared \
                         /32 pins at once, whatever the approved destinations say"
                    );
                    let Setup::Fortinet(setup) = setup else {
                        unreachable!()
                    };
                    assert_eq!(
                        setup.grant.fortinet_local_cidr,
                        parse_cidr("10.99.0.2/32").unwrap()
                    );
                    assert!(setup.grant.shared_vip.is_some());

                    // A protected destination the sibling's tunnel really
                    // covers is not a ceiling: the pre-PPP cut leaves it in, the
                    // pin cannot dissolve it, so the attempt is refused.
                    let refusal = launcher.admit_beside(
                        &guard,
                        &attempt,
                        Some(&mut candidate_with(
                            &["10.21.0.0/16"],
                            &["10.20.1.1"],
                            "10.99.0.0/24",
                        )),
                        &state.ready,
                        &[],
                    );
                    assert!(matches!(
                        refusal,
                        Err(Failure {
                            code: ErrorCode::TunnelLeasePresent,
                            ..
                        })
                    ));
                    // Control: the same attempt with the fixed server outside
                    // every sibling route keeps the approved range.
                    let mut setup =
                        candidate_with(&["10.21.0.0/16"], &["10.21.1.1"], "10.99.0.0/24");
                    assert!(
                        launcher
                            .admit_beside(&guard, &attempt, Some(&mut setup), &state.ready, &[])
                            .unwrap_or_else(|failure| {
                                panic!("Fortinet admission failed: {:?}", failure.code)
                            })
                            .is_some(),
                        "a clear range stays authorized with the pin armed"
                    );

                    // A lease payload alone cannot authorize the exception.
                    kernel.lock().unwrap().address = false;
                    let refusal = launcher.admit_beside(
                        &guard,
                        &attempt,
                        Some(&mut candidate()),
                        &state.ready,
                        &[],
                    );
                    kernel.lock().unwrap().address = true;
                    assert!(matches!(
                        refusal,
                        Err(Failure {
                            code: ErrorCode::TunnelLeasePresent,
                            ..
                        })
                    ));
                }
                command(&mut client, b"{\"op\":\"stop\"}\n", State::Stopped);
                drop(client);
                assert!(matches!(
                    worker.join().unwrap(),
                    Ok(()) | Err(protocol::FrameError::Io(io::ErrorKind::UnexpectedEof))
                ));
            });
            assert!(process.0.wait().unwrap().success());
            assert!(harness.leases().is_empty());
        }

        #[test]
        fn fortinet_admission_keeps_the_range_beside_a_disjoint_ipsec_sibling() {
            use crate::tunneld::fortinet_network::fixture;
            if !namespaced_in(
                "fortinet_admission_keeps_the_range_beside_a_disjoint_ipsec_sibling",
                "tests::xfrm_tests",
            ) {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            harness.flag("negotiated-route", true);
            let mut process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let (mut client, stream) = UnixStream::pair().unwrap();
            thread::scope(|threads| {
                let worker = threads.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut client);
                client_credentials(&mut client);
                command(&mut client, b"{\"op\":\"status\"}\n", State::NetworkReady);
                let candidate = || {
                    // The approved ceiling covers the sibling's negotiated
                    // route and the approved range covers its shared /32:
                    // neither is an effect this attempt can produce before the
                    // daemon reads the selection, so the range stays authorized.
                    let entry = fixture::entry(&["10.20.0.0/15"], &[], &[]);
                    let grant = fortinet_network::Grant::from_entry(&entry).unwrap();
                    Setup::Fortinet(FortinetStart {
                        host: grant.hostname.clone(),
                        port: grant.port,
                        username: "fixture".into(),
                        certificate_sha256: grant.certificate_sha256.clone(),
                        remote: grant.transport_ipv4[0],
                        grant,
                        credentials: zeroize::Zeroizing::new(Vec::new()),
                    })
                };
                {
                    let guard = (launcher.lock)(Instant::now() + Duration::from_secs(1)).unwrap();
                    let state = guard.lease_state().unwrap();
                    let attempt = Attempt::new(Backend::Fortinet, "fixture".into());
                    let mut setup = candidate();
                    let admission = launcher
                        .admit_beside(&guard, &attempt, Some(&mut setup), &state.ready, &[])
                        .unwrap_or_else(|failure| {
                            panic!("Fortinet admission failed: {:?}", failure.code)
                        });
                    assert!(
                        admission.is_some(),
                        "the range stays authorized with the pin armed as fallback"
                    );
                    let Setup::Fortinet(setup) = setup else {
                        unreachable!()
                    };
                    assert_eq!(
                        setup.grant.fortinet_local_cidr,
                        parse_cidr("10.99.0.0/24").unwrap()
                    );
                    assert!(setup.grant.shared_vip.is_some());

                    let helper = LeaseClaim {
                        name: "vpnt0".into(),
                        kind: LeaseKind::Openvpn,
                        scope: claim_scope(
                            &["10.0.0.0/8"],
                            &["192.168.9.1"],
                            &["sibling.example"],
                            Some(7),
                        ),
                    };
                    let mut ready = state.ready.clone();
                    ready.push(helper.clone());
                    let mut beside_two = candidate();
                    let admission = launcher
                        .admit_beside(
                            &guard,
                            &attempt,
                            Some(&mut beside_two),
                            &ready,
                            &helper_inventory("vpnt0", 7),
                        )
                        .unwrap_or_else(|failure| {
                            panic!(
                                "Fortinet admission with IPsec and OpenVPN failed: {:?}",
                                failure.code
                            )
                        });
                    assert!(admission.is_some());
                    let Setup::Fortinet(beside_two) = beside_two else {
                        unreachable!()
                    };
                    let scope = beside_two.grant.admission_scope().unwrap();
                    assert!(!beside_two.grant.conflicts_with_sibling(&scope, &helper));

                    // The exception still rests on the kernel proof: without
                    // the address on the sibling's link there is no sharing.
                    kernel.lock().unwrap().address = false;
                    let refusal = launcher.admit_beside(
                        &guard,
                        &attempt,
                        Some(&mut candidate()),
                        &state.ready,
                        &[],
                    );
                    kernel.lock().unwrap().address = true;
                    assert!(matches!(
                        refusal,
                        Err(Failure {
                            code: ErrorCode::TunnelLeasePresent,
                            ..
                        })
                    ));
                }
                command(&mut client, b"{\"op\":\"stop\"}\n", State::Stopped);
                drop(client);
                assert!(matches!(
                    worker.join().unwrap(),
                    Ok(()) | Err(protocol::FrameError::Io(io::ErrorKind::UnexpectedEof))
                ));
            });
            assert!(process.0.wait().unwrap().success());
            assert!(harness.leases().is_empty());
        }

        #[test]
        fn fortinet_planning_falls_back_to_the_pin_when_the_range_is_taken() {
            use crate::tunneld::fortinet_network::fixture;
            if !namespaced_in(
                "fortinet_planning_falls_back_to_the_pin_when_the_range_is_taken",
                "tests::xfrm_tests",
            ) {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            harness.flag("negotiated-route", true);
            let mut process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let fkernel = Arc::new(Mutex::new(fixture::Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            launcher.fortinet = fixture::network(fkernel.clone(), Some(harness.runtime.clone()));
            let (mut client, stream) = UnixStream::pair().unwrap();
            thread::scope(|threads| {
                let worker = threads.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut client);
                client_credentials(&mut client);
                command(&mut client, b"{\"op\":\"status\"}\n", State::NetworkReady);
                {
                    let guard = (launcher.lock)(Instant::now() + Duration::from_secs(1)).unwrap();
                    let state = guard.lease_state().unwrap();
                    let attempt = Attempt::new(Backend::Fortinet, "fixture".into());
                    let entry = fixture::entry(&["10.21.0.0/16"], &[], &[]);
                    let grant = fortinet_network::Grant::from_entry(&entry).unwrap();
                    let mut setup = Setup::Fortinet(FortinetStart {
                        host: grant.hostname.clone(),
                        port: grant.port,
                        username: "fixture".into(),
                        certificate_sha256: grant.certificate_sha256.clone(),
                        remote: grant.transport_ipv4[0],
                        grant,
                        credentials: zeroize::Zeroizing::new(Vec::new()),
                    });
                    let admission = launcher
                        .admit_beside(&guard, &attempt, Some(&mut setup), &state.ready, &[])
                        .unwrap_or_else(|failure| {
                            panic!("Fortinet admission failed: {:?}", failure.code)
                        });
                    assert!(admission.is_some());
                    // The host inventory takes one address of the range
                    // after the admission's claim-level pass: the planning
                    // refuses the typed overlap and the proven pin takes
                    // over, all of it before any effect.
                    fkernel.lock().unwrap().foreign.push(serde_json::json!({
                        "dst": "10.99.0.7/32", "dev": "eth-fixture", "type": "unicast",
                        "table": "main", "protocol": "static", "scope": "global", "flags": []
                    }));
                    let Setup::Fortinet(setup) = &mut setup else {
                        unreachable!()
                    };
                    launcher
                        .plan_fortinet(&guard, "fixture", setup, admission)
                        .unwrap_or_else(|failure| {
                            panic!("Fortinet plan failed: {:?}", failure.code)
                        });
                    assert_eq!(
                        setup.grant.fortinet_local_cidr,
                        parse_cidr("10.99.0.2/32").unwrap()
                    );
                    assert!(setup.grant.shared_vip.is_some());
                    let ops = fkernel.lock().unwrap().ops.clone();
                    assert!(
                        !ops.iter().any(|op| {
                            op.contains(" route add ")
                                || op.contains(" addr add ")
                                || op.contains(" link set ")
                        }),
                        "{ops:?}"
                    );
                }
                command(&mut client, b"{\"op\":\"stop\"}\n", State::Stopped);
                drop(client);
                assert!(matches!(
                    worker.join().unwrap(),
                    Ok(()) | Err(protocol::FrameError::Io(io::ErrorKind::UnexpectedEof))
                ));
            });
            assert!(process.0.wait().unwrap().success());
            assert!(harness.leases().is_empty());
        }

        #[test]
        fn fortinet_fallback_refuses_when_the_pinned_scope_conflicts_again() {
            use crate::netlease::LeaseState;
            use crate::tunneld::fortinet_network::fixture;
            use crate::tunneld::network::lease_scope;
            if !namespaced_in(
                "fortinet_fallback_refuses_when_the_pinned_scope_conflicts_again",
                "tests::xfrm_tests",
            ) {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            harness.flag("negotiated-route", true);
            let mut process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let fkernel = Arc::new(Mutex::new(fixture::Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            launcher.fortinet = fixture::network(fkernel.clone(), Some(harness.runtime.clone()));
            let (mut client, stream) = UnixStream::pair().unwrap();
            thread::scope(|threads| {
                let worker = threads.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut client);
                client_credentials(&mut client);
                command(&mut client, b"{\"op\":\"status\"}\n", State::NetworkReady);
                {
                    let guard = (launcher.lock)(Instant::now() + Duration::from_secs(1)).unwrap();
                    let state: LeaseState = guard.lease_state().unwrap();
                    let attempt = Attempt::new(Backend::Fortinet, "fixture".into());
                    let entry = fixture::entry(&["10.21.0.0/16"], &[], &[]);
                    let grant = fortinet_network::Grant::from_entry(&entry).unwrap();
                    let mut setup = Setup::Fortinet(FortinetStart {
                        host: grant.hostname.clone(),
                        port: grant.port,
                        username: "fixture".into(),
                        certificate_sha256: grant.certificate_sha256.clone(),
                        remote: grant.transport_ipv4[0],
                        grant,
                        credentials: zeroize::Zeroizing::new(Vec::new()),
                    });
                    let admission = launcher
                        .admit_beside(&guard, &attempt, Some(&mut setup), &state.ready, &[])
                        .unwrap_or_else(|failure| {
                            panic!("Fortinet admission failed: {:?}", failure.code)
                        });
                    let Some(mut admission) = admission else {
                        unreachable!()
                    };
                    fkernel.lock().unwrap().foreign.push(serde_json::json!({
                        "dst": "10.99.0.7/32", "dev": "eth-fixture", "type": "unicast",
                        "table": "main", "protocol": "static", "scope": "global", "flags": []
                    }));
                    // A reservation of the shared address itself, not tied
                    // to the proven sibling's identity, also blocks the pin:
                    // the fallback re-runs the admission's own comparison.
                    admission.siblings.push(LeaseClaim {
                        name: "not-the-sibling".into(),
                        kind: LeaseKind::Ipsec,
                        scope: lease_scope(
                            [("10.99.0.2".parse::<Ipv4Addr>().unwrap(), 32)],
                            [],
                            vec![],
                        ),
                    });
                    let Setup::Fortinet(setup) = &mut setup else {
                        unreachable!()
                    };
                    assert!(matches!(
                        launcher.plan_fortinet(&guard, "fixture", setup, Some(admission)),
                        Err(Failure {
                            code: ErrorCode::TunnelLeasePresent,
                            ..
                        })
                    ));
                    let ops = fkernel.lock().unwrap().ops.clone();
                    assert!(
                        !ops.iter().any(|op| {
                            op.contains(" route add ")
                                || op.contains(" addr add ")
                                || op.contains(" link set ")
                        }),
                        "{ops:?}"
                    );
                }
                command(&mut client, b"{\"op\":\"stop\"}\n", State::Stopped);
                drop(client);
                assert!(matches!(
                    worker.join().unwrap(),
                    Ok(()) | Err(protocol::FrameError::Io(io::ErrorKind::UnexpectedEof))
                ));
            });
            assert!(process.0.wait().unwrap().success());
            assert!(harness.leases().is_empty());
        }

        /// A Fortinet admission compares its grant (configured routes, the
        /// approved local scope, the fixed PPP peer and the approved
        /// transports) with every established claim before any effect. The
        /// one-shot `fail-set-property` fault marks the end of the effectful
        /// admission: passing the gate surfaces as that unit-setup failure,
        /// refusing at the gate surfaces as `TunnelLeasePresent`.
        /// The Fortinet gate with one established helper claim: the attempt is
        /// prepared and started through the server, and `foreign`/`links` are
        /// what the kernel shows when the planning reads it. `reached_unit` is
        /// how the gate tells a planning that accepted the scope from one that
        /// refused it: only the former reaches the unit.
        fn exercise_fortinet_gate(
            name: &str,
            claim_routes: &[&str],
            foreign: &[serde_json::Value],
            links: &[serde_json::Value],
            expected: ErrorCode,
            reached_unit: bool,
        ) {
            exercise_fortinet_gate_beside(
                name,
                LeaseKind::Openvpn,
                claim_routes,
                foreign,
                links,
                expected,
                reached_unit,
            );
        }

        /// The same gate beside one established sibling of a given kind. Only a
        /// helper claim names a device, so only a helper claim brings the live
        /// inventory row of that device with it.
        fn exercise_fortinet_gate_beside(
            name: &str,
            kind: LeaseKind,
            claim_routes: &[&str],
            foreign: &[serde_json::Value],
            links: &[serde_json::Value],
            expected: ErrorCode,
            reached_unit: bool,
        ) {
            use crate::tunneld::{
                fortinet_network::fixture, policy::Policy, protocol::FortinetRequest,
                server::serve_cleanup_fixture,
            };
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            let bytes = fs::read(policy.path()).unwrap();
            let mut grants = Policy::from_disk(&bytes).unwrap();
            grants
                .apply(fixture::entry(&["10.20.0.0/15"], &[], &[]))
                .unwrap();
            fs::write(policy.path(), grants.bytes().unwrap()).unwrap();
            publish_claim(
                &harness.runtime,
                "vpnt0",
                kind,
                &claim_scope(
                    claim_routes,
                    &["192.168.9.1"],
                    &[],
                    (kind == LeaseKind::Openvpn).then_some(7),
                ),
            );
            harness.flag("fail-set-property", true);
            let fkernel = Arc::new(Mutex::new(fixture::Kernel::default()));
            {
                let mut kernel = fkernel.lock().unwrap();
                kernel.foreign = foreign.to_vec();
                kernel.links = links.to_vec();
            }
            let network = FakeNetwork::default();
            if kind == LeaseKind::Openvpn {
                set_inventory(&network, &[("vpnt0", 7)]);
            }
            let mut launcher =
                harness.launcher_with(network, false, harness.lock(), Limits::default());
            launcher.xfrm = fake_network(
                harness.runtime.clone(),
                Arc::new(Mutex::new(Kernel::default())),
            );
            launcher.fortinet = fixture::network(fkernel.clone(), Some(harness.runtime.clone()));
            let cleanup = Store::open(&harness.runtime).unwrap();
            let (mut client, stream) = UnixStream::pair().unwrap();
            thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    serve_cleanup_fixture(stream, 1000, &policy.store, &launcher, &cleanup)
                });
                v2_hello(&mut client);
                let offer = Prepare::Fortinet(
                    FortinetRequest::new(
                        protocol::Endpoint::new("vpn.example".into(), 443).unwrap(),
                        "alice".into(),
                        [0xab; 32],
                    )
                    .unwrap(),
                );
                protocol::write_control(&mut client, &protocol::Request::from(offer)).unwrap();
                let Response::Prepared {
                    generation: Some(_),
                } = response(&client)
                else {
                    panic!("Fortinet preparation failed");
                };
                Credentials::fortinet("fixture-password")
                    .unwrap()
                    .write(&mut client)
                    .unwrap();
                let reply = response(&client);
                assert!(
                    matches!(&reply, Response::Error { code } if *code == expected),
                    "{reply:?}"
                );
                worker.join().unwrap().unwrap();
            });
            let ops = fkernel.lock().unwrap().ops.clone();
            assert!(
                !ops.iter()
                    .any(|op| op.contains("route add") || op.contains("addr add")),
                "{ops:?}"
            );
            // The planning is the step between the two outcomes: only an
            // accepted scope reaches the unit, and only after the FIB was read.
            let started = harness
                .log()
                .iter()
                .any(|line| line.starts_with("set-property"));
            assert_eq!(
                started,
                reached_unit,
                "systemctl log {:?} with ops {ops:?}",
                harness.log()
            );
            if reached_unit {
                assert!(
                    ops.iter().any(|op| op.contains("route show table all")),
                    "the planning ran without reading the FIB: {ops:?}"
                );
            } else {
                assert!(harness.leases().contains(&"vpnt0".to_owned()));
            }
        }

        #[test]
        fn a_conflicting_claim_published_before_the_install_is_refused_before_writes() {
            use crate::tunneld::server::serve_cleanup_fixture;
            let name = "a_conflicting_claim_published_before_the_install_is_refused_before_writes";
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            harness.flag("negotiated-route", true);
            let mut process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let network = FakeNetwork::default();
            let inventory = network.inventory.clone();
            let mut launcher =
                harness.launcher_with(network, false, harness.lock(), Limits::default());
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            // A competing writer establishes its OpenVPN claim in the window
            // between this admission's gate checks and the install lock
            // second acquisition: the recheck must refuse before the first
            // write, against the exact negotiated install scope.
            let acquisitions = Arc::new(AtomicUsize::new(0));
            let runtime = harness.runtime.clone();
            launcher.lock = Box::new(move |deadline| {
                if acquisitions.fetch_add(1, Ordering::SeqCst) == 1 {
                    let guard = NetworkLock::acquire_test(&runtime, deadline)?;
                    guard.register("vpnt0")?;
                    guard.publish(
                        "vpnt0",
                        LeaseKind::Openvpn,
                        &claim_scope(
                            &["10.20.0.0/16"],
                            &["192.168.9.1"],
                            &["sibling.example"],
                            Some(7),
                        ),
                    )?;
                    drop(guard);
                    *inventory.lock().unwrap() = Some(vec![("vpnt0".to_owned(), 7, true)]);
                }
                NetworkLock::acquire_test(&runtime, deadline)
            });
            let cleanup = Store::open(&harness.runtime).unwrap();
            let (mut client, stream) = UnixStream::pair().unwrap();
            let generation = thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    serve_cleanup_fixture(stream, 1000, &policy.store, &launcher, &cleanup)
                });
                let id = v2_prepare(&mut client);
                client_credentials(&mut client);
                assert!(
                    matches!(
                        response(&client),
                        Response::Error {
                            code: ErrorCode::TunnelLeasePresent
                        }
                    ),
                    "the recheck must refuse before any install write"
                );
                drop(client);
                worker.join().unwrap().unwrap();
                id
            });
            assert!(process.0.wait().unwrap().success());
            assert!(
                harness.root.join("instance-stopped").is_file(),
                "the started producer is stopped on the refusal"
            );
            assert_no_install(&kernel.lock().unwrap());
            // The refusal released only its own marker; the sibling's claim,
            // established during the window, remains ready.
            assert_eq!(harness.leases(), ["vpnt0"]);
            let records = lease_records(&harness.runtime);
            assert!(records.pending.is_empty() && records.malformed.is_empty());
            assert!(
                !records
                    .ready
                    .iter()
                    .any(|claim| claim.name == generation.as_str())
            );
            assert_eq!(
                records
                    .ready
                    .iter()
                    .map(|claim| claim.name.as_str())
                    .collect::<Vec<_>>(),
                ["vpnt0"]
            );
        }

        #[test]
        fn a_failed_teardown_demotes_its_own_claim_and_keeps_the_sibling() {
            use crate::tunneld::server::serve_cleanup_fixture;
            let name = "a_failed_teardown_demotes_its_own_claim_and_keeps_the_sibling";
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            harness.flag("negotiated-route", true);
            harness.flag("fail-revert", true);
            let mut process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            publish_claim(
                &harness.runtime,
                "vpnt0",
                LeaseKind::Openvpn,
                &disjoint_openvpn_claim(),
            );
            let sibling = harness.runtime.join("tunnel-leases").join("vpnt0");
            let sibling_before = fs::read(&sibling).unwrap();
            let network = FakeNetwork::default();
            set_inventory(&network, &[("vpnt0", 7)]);
            let mut launcher =
                harness.launcher_with(network, false, harness.lock(), Limits::default());
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let cleanup = Arc::new(Store::open(&harness.runtime).unwrap());
            let (mut client, stream) = UnixStream::pair().unwrap();
            let generation = thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    serve_cleanup_fixture(stream, 1000, &policy.store, &launcher, &cleanup)
                });
                let id = v2_prepare(&mut client);
                client_credentials(&mut client);
                v2_ready(&mut client);
                assert!(
                    !fs::read(harness.runtime.join("tunnel-leases").join(id.as_str()))
                        .unwrap()
                        .is_empty(),
                    "an established generation carries a typed claim"
                );
                command(&mut client, b"{\"op\":\"stop\"}\n", State::Stopping);
                drop(client);
                worker.join().unwrap().unwrap();
                id
            });
            assert!(process.0.wait().unwrap().success());
            // The failed settlement left its own claim marked pending (the
            // typed payload demoted to the empty marker): never ready, never
            // removed, while cleanup is unproven. The sibling was untouched.
            assert_eq!(harness.leases(), [generation.as_str(), "vpnt0"]);
            let records = lease_records(&harness.runtime);
            assert_eq!(
                records.pending,
                [generation.as_str()],
                "the teardown marks only its own claim pending"
            );
            assert_eq!(records.malformed, Vec::<String>::new());
            assert_eq!(
                records
                    .ready
                    .iter()
                    .map(|claim| claim.name.as_str())
                    .collect::<Vec<_>>(),
                ["vpnt0"]
            );
            assert_eq!(
                fs::read(&sibling).unwrap(),
                sibling_before,
                "an unproven teardown must not unprotect a sibling"
            );
            harness.flag("fail-revert", false);
            launcher.recover_with(Some(&cleanup)).unwrap();
            assert_eq!(harness.leases(), ["vpnt0"]);
            let records = lease_records(&harness.runtime);
            assert_eq!(
                records
                    .ready
                    .iter()
                    .map(|claim| claim.name.as_str())
                    .collect::<Vec<_>>(),
                ["vpnt0"]
            );
            let kernel = kernel.lock().unwrap();
            assert!(kernel.routes.is_empty() && !kernel.link && !kernel.address);
        }

        #[test]
        fn policy_routes_reach_network_ready_and_stop() {
            exercise("policy_routes_reach_network_ready_and_stop", false, false);
        }

        #[test]
        fn cleanup_pending_until_absence_is_proven() {
            exercise("cleanup_pending_until_absence_is_proven", false, true);
        }

        #[test]
        fn instance_death_cleans_while_client_is_idle() {
            exercise("instance_death_cleans_while_client_is_idle", true, false);
        }

        #[test]
        fn instance_death_preserves_lease_when_cleanup_is_unproven() {
            exercise(
                "instance_death_preserves_lease_when_cleanup_is_unproven",
                true,
                true,
            );
        }

        #[test]
        fn ownership_mismatches_keep_the_lease_pending() {
            if !namespaced_in(
                "ownership_mismatches_keep_the_lease_pending",
                "tests::xfrm_tests",
            ) {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            harness.flag("negotiated-route", true);
            let mut process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            thread::scope(|scope| {
                let (mut client, stream) = UnixStream::pair().unwrap();
                let worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut client);
                client_credentials(&mut client);
                command(&mut client, b"{\"op\":\"status\"}\n", State::NetworkReady);
                for foreign_policy in [
                    "src 10.99.0.2/32 dst 10.20.0.0/16\n\tdir out priority 1 index 57\n\ttmpl src 192.0.2.2 dst 192.0.2.77\n\t\tproto esp reqid 1 mode tunnel\n\tif_id 0x1\n",
                    "src 10.99.0.2/32 dst 10.50.0.0/16\n\tdir out priority 1 index 57\n\ttmpl src 192.0.2.2 dst 192.0.2.20\n\t\tproto esp reqid 1 mode tunnel\n\tif_id 0x1\n",
                    "src 10.99.0.2/32 dst 10.20.0.0/16\n\tdir out priority 1 index 57\n\ttmpl src 192.0.2.2 dst 192.0.2.20\n\t\tproto esp reqid 1 mode tunnel\n\tmark 0x10/0xff\n\tif_id 0x1\n",
                ] {
                    kernel.lock().unwrap().foreign_policy = Some(foreign_policy);
                    command(&mut client, b"{\"op\":\"stop\"}\n", State::CleanupPending);
                    assert_eq!(harness.leases().len(), 1);
                    assert_eq!(kernel.lock().unwrap().foreign_policy, Some(foreign_policy));
                }
                {
                    let mut k = kernel.lock().unwrap();
                    k.foreign_policy = None;
                    k.foreign_state = true;
                }
                command(&mut client, b"{\"op\":\"stop\"}\n", State::CleanupPending);
                assert_eq!(harness.leases().len(), 1);
                assert!(kernel.lock().unwrap().foreign_state);
                {
                    let mut k = kernel.lock().unwrap();
                    k.foreign_state = false;
                    k.orphan_states[0] = true;
                    // IDs and the candidate each use one dump. Replace the
                    // candidate at the dump immediately before deletion.
                    k.replace_state_after_dumps = Some(2);
                }
                command(&mut client, b"{\"op\":\"stop\"}\n", State::CleanupPending);
                {
                    let mut k = kernel.lock().unwrap();
                    assert!(k.replace_state_after_dumps.is_none());
                    assert!(k.foreign_state);
                    assert!(!k.ops.iter().any(|op| op.starts_with("xfrm state delete ")));
                    k.foreign_state = false;
                }
                command(&mut client, b"{\"op\":\"stop\"}\n", State::Stopped);
                drop(client);
                let result = worker.join().unwrap();
                assert!(
                    result.is_ok()
                        || matches!(
                            result,
                            Err(protocol::FrameError::Io(io::ErrorKind::UnexpectedEof))
                        ),
                    "{result:?}"
                );
            });
            assert!(harness.leases().is_empty());
            assert!(process.0.wait().unwrap().success());
        }

        #[test]
        fn admission_retries_only_a_stopped_generation_with_pending_cleanup() {
            if !namespaced_in(
                "admission_retries_only_a_stopped_generation_with_pending_cleanup",
                "tests::xfrm_tests",
            ) {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            harness.flag("negotiated-route", true);
            let mut first_process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            thread::scope(|scope| {
                let connect = || UnixStream::pair().unwrap();
                let busy = |expected: ErrorCode| {
                    let (mut client, stream) = connect();
                    let worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                    client_prepare(&mut client);
                    client_credentials(&mut client);
                    let reply = response(&client);
                    assert!(
                        matches!(reply, Response::Error { code } if code == expected),
                        "{reply:?}"
                    );
                    worker.join().unwrap().unwrap();
                };
                let (mut first, stream) = connect();
                let first_worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut first);
                client_credentials(&mut first);
                command(&mut first, b"{\"op\":\"status\"}\n", State::NetworkReady);
                let original = harness.leases();
                let live_log = harness.log();
                busy(ErrorCode::TunnelLeasePresent);
                assert_eq!(harness.leases(), original);
                assert_eq!(harness.log(), live_log);

                kernel.lock().unwrap().leftover_state = true;
                command(&mut first, b"{\"op\":\"stop\"}\n", State::CleanupPending);
                assert!(first_process.0.wait().unwrap().success());
                busy(ErrorCode::Busy);
                assert_eq!(harness.leases(), original);
                kernel.lock().unwrap().leftover_state = false;

                let mut second_process = supervisor(&harness);
                let (mut second, stream) = connect();
                let second_worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut second);
                client_credentials(&mut second);
                command(&mut second, b"{\"op\":\"status\"}\n", State::NetworkReady);
                let replacement = harness.leases();
                assert_eq!(replacement.len(), 1);
                assert_ne!(replacement, original);

                // The old dialogue can still retry Stop. It cannot delete the
                // replacement generation's resources even when IDs were reused.
                command(&mut first, b"{\"op\":\"stop\"}\n", State::Stopped);
                assert_eq!(harness.leases(), replacement);
                assert!(kernel.lock().unwrap().link);
                command(&mut second, b"{\"op\":\"stop\"}\n", State::Stopped);
                drop(first);
                drop(second);
                for result in [first_worker.join().unwrap(), second_worker.join().unwrap()] {
                    assert!(
                        result.is_ok()
                            || matches!(
                                result,
                                Err(protocol::FrameError::Io(io::ErrorKind::UnexpectedEof))
                            ),
                        "{result:?}"
                    );
                }
                assert!(second_process.0.wait().unwrap().success());
            });
            assert!(harness.leases().is_empty());
        }

        #[test]
        fn a_proven_retry_confirms_a_deferred_attempt_without_its_receipt() {
            if !namespaced_in(
                "a_proven_retry_confirms_a_deferred_attempt_without_its_receipt",
                "tests::xfrm_tests",
            ) {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            harness.flag("negotiated-route", true);
            let mut first_process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            thread::scope(|scope| {
                let connect = || UnixStream::pair().unwrap();
                let busy = |expected: ErrorCode| {
                    let (mut client, stream) = connect();
                    let worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                    client_prepare(&mut client);
                    client_credentials(&mut client);
                    let reply = response(&client);
                    assert!(
                        matches!(reply, Response::Error { code } if code == expected),
                        "{reply:?}"
                    );
                    worker.join().unwrap().unwrap();
                };
                let (mut first, stream) = connect();
                let first_worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut first);
                client_credentials(&mut first);
                command(&mut first, b"{\"op\":\"status\"}\n", State::NetworkReady);
                let original = harness.leases();
                // The live dialogue's lease classifies as a present reservation.
                busy(ErrorCode::TunnelLeasePresent);
                assert_eq!(harness.leases(), original);

                kernel.lock().unwrap().leftover_state = true;
                command(&mut first, b"{\"op\":\"stop\"}\n", State::CleanupPending);
                assert!(first_process.0.wait().unwrap().success());
                let generation = generation_of(&started_unit(&harness.log).unwrap());
                // The unproven teardown of the pending generation keeps refusing Busy.
                busy(ErrorCode::Busy);
                assert_eq!(harness.leases(), original);
                kernel.lock().unwrap().leftover_state = false;

                let mut second_process = supervisor(&harness);
                let (mut second, stream) = connect();
                let second_worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut second);
                client_credentials(&mut second);
                command(&mut second, b"{\"op\":\"status\"}\n", State::NetworkReady);
                let replacement = harness.leases();
                assert_eq!(replacement.len(), 1);
                assert_ne!(replacement, original);

                // Remove the complete receipt the retry just saved: the
                // in-memory confirmation, not the file, must carry the proof.
                // The automatic prune may have already removed the file.
                let receipt = harness
                    .directory(&generation)
                    .join(crate::tunneld::network::RECEIPT);
                if receipt.exists() {
                    fs::remove_file(receipt).unwrap();
                }

                // The old dialogue closes on the confirmation alone. It must
                // not touch B.
                command(&mut first, b"{\"op\":\"stop\"}\n", State::Stopped);
                assert_eq!(harness.leases(), replacement);
                assert!(kernel.lock().unwrap().link);
                command(&mut second, b"{\"op\":\"stop\"}\n", State::Stopped);
                drop(first);
                drop(second);
                for result in [first_worker.join().unwrap(), second_worker.join().unwrap()] {
                    assert!(
                        result.is_ok()
                            || matches!(
                                result,
                                Err(protocol::FrameError::Io(io::ErrorKind::UnexpectedEof))
                            ),
                        "{result:?}"
                    );
                }
                assert!(second_process.0.wait().unwrap().success());
            });
            assert!(harness.leases().is_empty());
        }

        #[test]
        fn synthetic_receipt_removal_without_confirmation_keeps_the_error() {
            if !namespaced_in(
                "synthetic_receipt_removal_without_confirmation_keeps_the_error",
                "tests::xfrm_tests",
            ) {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            harness.flag("negotiated-route", true);
            let mut first_process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            thread::scope(|scope| {
                let (mut first, stream) = UnixStream::pair().unwrap();
                let first_worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut first);
                client_credentials(&mut first);
                command(&mut first, b"{\"op\":\"status\"}\n", State::NetworkReady);

                kernel.lock().unwrap().leftover_state = true;
                command(&mut first, b"{\"op\":\"stop\"}\n", State::CleanupPending);
                assert!(first_process.0.wait().unwrap().success());
                let generation = generation_of(&started_unit(&harness.log).unwrap());

                // Withdraw the lease itself, the way a proven retry would, and
                // remove the complete receipt, with no confirmation at all:
                // no retry ever ran.
                let guard = NetworkLock::acquire_test(
                    &harness.runtime,
                    Instant::now() + Duration::from_secs(1),
                )
                .unwrap();
                guard.withdraw(&generation).unwrap();
                drop(guard);
                fs::remove_file(
                    harness
                        .directory(&generation)
                        .join(crate::tunneld::network::RECEIPT),
                )
                .unwrap();

                // The missing file is not evidence: the stop must fail.
                command(&mut first, b"{\"op\":\"stop\"}\n", State::CleanupPending);
                drop(first);
                let result = first_worker.join().unwrap();
                assert!(
                    result.is_ok()
                        || matches!(
                            result,
                            Err(protocol::FrameError::Io(io::ErrorKind::UnexpectedEof))
                        ),
                    "the deferred attempt must surface its error"
                );
            });
            assert!(harness.leases().is_empty());
        }

        #[test]
        fn a_failed_retry_keeps_the_pending_and_never_confirms() {
            if !namespaced_in(
                "a_failed_retry_keeps_the_pending_and_never_confirms",
                "tests::xfrm_tests",
            ) {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            harness.flag("negotiated-route", true);
            let mut first_process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let deferred = thread::scope(|scope| {
                let (mut first, stream) = UnixStream::pair().unwrap();
                let first_worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut first);
                client_credentials(&mut first);
                command(&mut first, b"{\"op\":\"status\"}\n", State::NetworkReady);

                kernel.lock().unwrap().leftover_state = true;
                command(&mut first, b"{\"op\":\"stop\"}\n", State::CleanupPending);
                assert!(first_process.0.wait().unwrap().success());
                let generation = generation_of(&started_unit(&harness.log).unwrap());

                // A replacement admission retries the pending generation and
                // fails it: the pending proof must stay in the slot and the
                // confirmation must never be promoted.
                let (mut second, stream) = UnixStream::pair().unwrap();
                let second_worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut second);
                client_credentials(&mut second);
                assert!(matches!(
                    response(&second),
                    Response::Error {
                        code: ErrorCode::Busy
                    }
                ));
                second_worker.join().unwrap().unwrap();
                assert_eq!(harness.leases(), [generation.as_str()]);
                let pending = launcher.pending_cleanup.lock().unwrap();
                assert_eq!(pending.len(), 1, "only the pending generation is held");
                assert_eq!(
                    pending
                        .get(&generation)
                        .map(|pending| pending.confirmation.load(Ordering::Acquire)),
                    Some(false)
                );
                drop(pending);

                // The old dialogue still errors: no confirmation, and the
                // pending proof is kept for a later retry.
                command(&mut first, b"{\"op\":\"stop\"}\n", State::CleanupPending);
                let pending = launcher.pending_cleanup.lock().unwrap();
                assert_eq!(pending.len(), 1, "only the pending generation is held");
                assert_eq!(
                    pending
                        .get(&generation)
                        .map(|pending| pending.confirmation.load(Ordering::Acquire)),
                    Some(false)
                );
                drop(pending);
                drop(first);
                let result = first_worker.join().unwrap();
                assert!(
                    result.is_ok()
                        || matches!(
                            result,
                            Err(protocol::FrameError::Io(io::ErrorKind::UnexpectedEof))
                        ),
                    "the deferred attempt must surface its error"
                );
                generation
            });
            assert_eq!(harness.leases(), [deferred.as_str()]);
        }

        #[test]
        fn a_publication_failure_keeps_the_pending_and_never_confirms() {
            if !namespaced_in(
                "a_publication_failure_keeps_the_pending_and_never_confirms",
                "tests::xfrm_tests",
            ) {
                return;
            }
            use crate::tunneld::{protocol::CleanupState, server::serve_cleanup_fixture};

            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            harness.flag("negotiated-route", true);
            let mut first_process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let cleanup = Arc::new(Store::open(&harness.runtime).unwrap());
            launcher.cleanup = Some(cleanup.clone());

            thread::scope(|scope| {
                // v2 first attempt: the cleanup record lives in the Store.
                let (mut first, stream) = UnixStream::pair().unwrap();
                let first_worker = scope.spawn(|| {
                    serve_cleanup_fixture(stream, 1000, &policy.store, &launcher, &cleanup)
                });
                let generation = v2_prepare(&mut first);
                client_credentials(&mut first);
                v2_ready(&mut first);
                kernel.lock().unwrap().leftover_state = true;
                command(&mut first, b"{\"op\":\"stop\"}\n", State::Stopping);
                drop(first);
                first_worker.join().unwrap().unwrap();
                assert!(first_process.0.wait().unwrap().success());

                // Teardown failed before the receipt was completed: the lease
                // stays registered, the record stays Pending and the pending
                // slot holds no confirmation.
                assert_eq!(harness.leases(), [generation.as_str()]);
                assert_eq!(
                    v2_query(1000, &policy, &launcher, &cleanup, &generation),
                    CleanupState::Pending
                );
                let confirmation = Arc::clone(
                    &launcher
                        .pending_cleanup
                        .lock()
                        .unwrap()
                        .get(generation.as_str())
                        .expect("a failed teardown registers the pending")
                        .confirmation,
                );

                // The retry: the fake network confirms teardown, the lease is
                // withdrawn, but the durable final write fails because the
                // .tmp staging file is a directory. The admission proceeds:
                // the retry is registered in the queue with the observer,
                // the confirmation stays false. The replacement admission
                // needs its own instance.
                kernel.lock().unwrap().leftover_state = false;
                let staging = harness.runtime.join("tunneld-cleanup").join(".tmp");
                fs::create_dir(&staging).unwrap();
                let mut replacement = supervisor(&harness);
                let (mut second, stream) = UnixStream::pair().unwrap();
                let second_worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut second);
                client_credentials(&mut second);
                command(&mut second, b"{\"op\":\"status\"}\n", State::NetworkReady);

                // The old generation's lease is withdrawn; the admission has
                // its own lease.
                let replacement_leases = harness.leases();
                assert_eq!(replacement_leases.len(), 1);
                assert_ne!(replacement_leases, [generation.as_str()]);
                // The record stays Pending (the publication is deferred),
                // the confirmation stays false and the retry is registered
                // with the observer. The slot is released: the observer
                // continues in the queue, not in the pending slot.
                assert_eq!(
                    v2_query(1000, &policy, &launcher, &cleanup, &generation),
                    CleanupState::Pending
                );
                assert!(
                    !confirmation.load(Ordering::Acquire),
                    "marked confirmation before publishing the cleanup result"
                );
                let enqueued = cleanup.pending_generations();
                assert_eq!(enqueued, [generation.as_str()]);
                assert!(
                    launcher.pending_cleanup.lock().unwrap().is_empty(),
                    "the slot is released once the observer continues in the queue"
                );

                // Both records stay pending: not eligible for pruning while
                // the publication is deferred.
                assert!(
                    !cleanup.pruning_eligible(generation.as_str()).unwrap(),
                    "a deferred publication must block pruning"
                );

                // Publish the record: the deferred retry completes. Only now
                // does the confirmation flip and the record become eligible.
                fs::remove_dir(&staging).unwrap();
                cleanup.republish().unwrap();
                assert!(cleanup.pending_generations().is_empty());
                assert_eq!(
                    v2_query(1000, &policy, &launcher, &cleanup, &generation),
                    CleanupState::Stopped
                );
                assert!(confirmation.load(Ordering::Acquire));
                assert!(
                    cleanup.pruning_eligible(generation.as_str()).unwrap(),
                    "a fully published record must be eligible for pruning"
                );

                command(&mut second, b"{\"op\":\"stop\"}\n", State::Stopped);
                drop(second);
                let result = second_worker.join().unwrap();
                assert!(
                    result.is_ok()
                        || matches!(
                            result,
                            Err(protocol::FrameError::Io(io::ErrorKind::UnexpectedEof))
                        ),
                    "{result:?}"
                );
                assert!(replacement.0.wait().unwrap().success());
            });

            assert!(harness.leases().is_empty());
        }

        #[test]
        fn a_deferred_publication_leaves_a_neighboring_unproven_generation_alone() {
            if !namespaced_in(
                "a_deferred_publication_leaves_a_neighboring_unproven_generation_alone",
                "tests::xfrm_tests",
            ) {
                return;
            }
            use crate::tunneld::{protocol::CleanupState, server::serve_cleanup_fixture};

            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            harness.flag("negotiated-route", true);
            let mut first_process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let cleanup = Arc::new(Store::open(&harness.runtime).unwrap());
            launcher.cleanup = Some(cleanup.clone());
            let mut generation_b_final = String::new();

            thread::scope(|scope| {
                // A: the first v2 admission fails its teardown.
                let (mut first, stream) = UnixStream::pair().unwrap();
                let first_worker = scope.spawn(|| {
                    serve_cleanup_fixture(stream, 1000, &policy.store, &launcher, &cleanup)
                });
                let generation_a = v2_prepare(&mut first);
                client_credentials(&mut first);
                v2_ready(&mut first);
                kernel.lock().unwrap().leftover_state = true;
                command(&mut first, b"{\"op\":\"stop\"}\n", State::Stopping);
                drop(first);
                first_worker.join().unwrap().unwrap();
                assert!(first_process.0.wait().unwrap().success());
                assert_eq!(harness.leases(), [generation_a.as_str()]);

                // A's publication is deferred: the .tmp staging is a directory.
                let staging = harness.runtime.join("tunneld-cleanup").join(".tmp");
                fs::create_dir(&staging).unwrap();
                kernel.lock().unwrap().leftover_state = false;

                // B: the retry of A proceeds; its publication stays deferred.
                // B needs its own instance.
                let mut replacement = supervisor(&harness);
                let (mut second, stream) = UnixStream::pair().unwrap();
                let second_worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut second);
                client_credentials(&mut second);
                command(&mut second, b"{\"op\":\"status\"}\n", State::NetworkReady);
                let generation_b = harness.leases();
                assert_eq!(generation_b.len(), 1);
                assert_ne!(generation_b, [generation_a.as_str()]);
                generation_b_final = generation_b[0].clone();
                assert_eq!(
                    v2_query(1000, &policy, &launcher, &cleanup, &generation_a),
                    CleanupState::Pending
                );

                // B's own teardown is unproven: the next stop fails and keeps
                // the lease registered.
                kernel.lock().unwrap().leftover_state = true;
                command(&mut second, b"{\"op\":\"stop\"}\n", State::CleanupPending);
                drop(second);
                let result = second_worker.join().unwrap();
                assert!(
                    result.is_ok()
                        || matches!(
                            result,
                            Err(protocol::FrameError::Io(io::ErrorKind::UnexpectedEof))
                        ),
                    "{result:?}"
                );
                assert!(replacement.0.wait().unwrap().success());
                assert_eq!(harness.leases(), generation_b);
                let pending_b = launcher
                    .pending_cleanup
                    .lock()
                    .unwrap()
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>();
                assert_eq!(pending_b, vec![generation_b[0].clone()]);

                // A's publication concludes without altering B.
                fs::remove_dir(&staging).unwrap();
                cleanup.republish().unwrap();
                assert!(cleanup.pending_generations().is_empty());
                assert_eq!(
                    v2_query(1000, &policy, &launcher, &cleanup, &generation_a),
                    CleanupState::Stopped
                );
                assert!(harness.leases().contains(&generation_b[0]));

                // The retry of B continues Busy/PendingCleanup: B's network
                // proof cannot close.
                let (mut third, stream) = UnixStream::pair().unwrap();
                let third_worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut third);
                client_credentials(&mut third);
                assert!(matches!(
                    response(&third),
                    Response::Error {
                        code: ErrorCode::Busy
                    }
                ));
                third_worker.join().unwrap().unwrap();
                drop(third);

                // Pruning preserves B's receipt: B is a v1 attempt with an
                // unproven teardown, so the store holds no record for it and
                // the launcher's pending slot keeps it out of pruning. The
                // lease and the receipt stay in place; A's record is now
                // Stopped and eligible.
                assert!(harness.directory(&generation_b[0]).exists());
                assert!(harness.leases().contains(&generation_b[0]));
                assert!(cleanup.pruning_eligible(generation_a.as_str()).unwrap());
                assert!(harness.directory(generation_a.as_str()).exists());
            });

            // B's lease stays registered: B's teardown is unproven and no
            // admission completed.
            assert_eq!(harness.leases(), [generation_b_final.as_str()]);
        }

        #[test]
        fn a_second_pending_generation_never_evicts_or_settles_the_first() {
            if !namespaced_in(
                "a_second_pending_generation_never_evicts_or_settles_the_first",
                "tests::xfrm_tests",
            ) {
                return;
            }
            let harness = Harness::new();
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            // Two generations whose teardowns failed after the lease
            // registration and before the cleanup proof. Each one must keep
            // its pending cleanup independently of the other.
            let mut attempt_a = Attempt::new(Backend::Ipsec, generation().unwrap());
            let mut attempt_b = Attempt::new(Backend::Ipsec, generation().unwrap());
            attempt_a.registered = true;
            attempt_b.registered = true;
            let short = || {
                NetworkLock::acquire_test(&harness.runtime, Instant::now() + Duration::from_secs(1))
                    .unwrap()
            };

            // A's teardown fails unproven while its lease is still registered.
            short().register(&attempt_a.generation).unwrap();
            let unproven = launcher
                .with_cleanup_guard(&mut attempt_a, |_, _| {
                    Err(io::Error::other("leftover state"))
                })
                .expect_err("the teardown is unproven");
            assert_eq!(unproven.to_string(), "leftover state");
            let confirmation_a = launcher
                .pending_cleanup
                .lock()
                .unwrap()
                .get(&attempt_a.generation)
                .expect("a failed teardown registers the pending")
                .confirmation
                .clone();

            // A repeated failure of the same attempt re-registers the same
            // generation on the same confirmation: the retry the attempt
            // shares is the retry a later admission must mark.
            launcher
                .with_cleanup_guard(&mut attempt_a, |_, _| {
                    Err(io::Error::other("still unproven"))
                })
                .expect_err("the teardown is still unproven");
            let pending = launcher.pending_cleanup.lock().unwrap();
            assert_eq!(
                pending.len(),
                1,
                "the repeated failure re-registers the same generation, never a duplicate"
            );
            assert!(
                Arc::ptr_eq(
                    &pending
                        .get(&attempt_a.generation)
                        .expect("the same generation stays registered")
                        .confirmation,
                    &confirmation_a
                ),
                "the re-registration reuses the confirmation of the same generation"
            );
            drop(pending);

            // A's lease is withdrawn by a later network proof whose publication
            // stayed open: only the pending proof keeps its receipt alive.
            short().withdraw(&attempt_a.generation).unwrap();

            // B's teardown fails too and registers its own pending cleanup.
            short().register(&attempt_b.generation).unwrap();
            launcher
                .with_cleanup_guard(&mut attempt_b, |_, _| {
                    Err(io::Error::other("leftover state"))
                })
                .expect_err("the second teardown is unproven");
            let pending = launcher.pending_cleanup.lock().unwrap();
            assert_eq!(
                pending.len(),
                2,
                "a second pending generation must not evict the first"
            );
            assert!(
                pending.contains_key(&attempt_a.generation),
                "the first pending generation keeps its entry"
            );
            assert!(
                pending.contains_key(&attempt_b.generation),
                "the second pending generation is registered on its own"
            );
            drop(pending);

            // Pruning must keep the receipt of every pending generation and
            // still remove an aged, complete, eligible control.
            let directory_a = aged_receipt(&launcher, &harness, &attempt_a.generation, true);
            let directory_b = aged_receipt(&launcher, &harness, &attempt_b.generation, true);
            let control = generation().unwrap();
            let directory_c = aged_receipt(&launcher, &harness, &control, true);
            launcher.prune_completed_receipts(&short(), None, None);
            assert!(
                directory_a.join(crate::tunneld::network::RECEIPT).is_file(),
                "the first pending generation's receipt is kept while its proof is pending"
            );
            assert!(
                directory_b.join(crate::tunneld::network::RECEIPT).is_file(),
                "the second pending generation's receipt is kept"
            );
            assert!(!directory_c.exists(), "the eligible control is pruned");

            // B's cleanup is proven: settling B must consume only B's proof.
            launcher
                .with_cleanup_guard(&mut attempt_b, |attempt, guard| {
                    guard.withdraw(&attempt.generation)
                })
                .expect("the second cleanup is proven");
            assert!(
                harness.leases().is_empty(),
                "B's lease withdrew with its proof"
            );
            assert!(
                !confirmation_a.load(Ordering::Acquire),
                "settling a sibling never confirms another generation's cleanup"
            );
            let pending = launcher.pending_cleanup.lock().unwrap();
            assert_eq!(
                pending.keys().cloned().collect::<Vec<_>>(),
                vec![attempt_a.generation.clone()],
                "settling the sibling leaves exactly the first pending"
            );
            assert!(
                Arc::ptr_eq(
                    &pending
                        .get(&attempt_a.generation)
                        .expect("the first pending survived the sibling's settlement")
                        .confirmation,
                    &confirmation_a
                ),
                "the surviving entry keeps its own confirmation"
            );
            drop(pending);

            // The surviving pending generation is proved by the ordinary
            // retry: same generation, same confirmation, nothing else consumed.
            short().register(&attempt_a.generation).unwrap();
            let guard = short();
            assert!(
                launcher.retry_pending_generation(&guard).unwrap(),
                "the retry reports the pending generation's lease"
            );
            drop(guard);
            assert!(
                confirmation_a.load(Ordering::Acquire),
                "the retry marks the confirmation the attempt shares"
            );
            assert!(
                launcher.pending_cleanup.lock().unwrap().is_empty(),
                "the proved generation releases its pending"
            );
            assert!(harness.leases().is_empty(), "the proved lease withdrew");
        }

        #[test]
        fn a_v1_retry_with_a_store_installed_confirms_without_touching_the_store() {
            if !namespaced_in(
                "a_v1_retry_with_a_store_installed_confirms_without_touching_the_store",
                "tests::xfrm_tests",
            ) {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            harness.flag("negotiated-route", true);
            let mut first_process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let cleanup = Arc::new(Store::open(&harness.runtime).unwrap());
            launcher.cleanup = Some(cleanup.clone());

            thread::scope(|scope| {
                // A v1 admission: the launcher has a Store installed, but the
                // attempt has no cleanup record.
                let (mut first, stream) = UnixStream::pair().unwrap();
                let first_worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut first);
                client_credentials(&mut first);
                command(&mut first, b"{\"op\":\"status\"}\n", State::NetworkReady);

                kernel.lock().unwrap().leftover_state = true;
                command(&mut first, b"{\"op\":\"stop\"}\n", State::CleanupPending);
                let generation = generation_of(&started_unit(&harness.log).unwrap());

                let confirmation = launcher
                    .pending_cleanup
                    .lock()
                    .unwrap()
                    .get(&generation)
                    .expect("a failed teardown registers the pending")
                    .confirmation
                    .clone();
                let managed = launcher
                    .pending_cleanup
                    .lock()
                    .unwrap()
                    .get(&generation)
                    .expect("a failed teardown registers the pending")
                    .managed_cleanup;
                assert!(!managed, "a v1 admission must register a v1 pending");
                assert!(!confirmation.load(Ordering::Acquire));

                // The retry: teardown proves the same generation. The
                // confirmation is derived from the network proof alone: the
                // Store is never consulted for a v1 pending. The replacement
                // admission needs its own instance.
                kernel.lock().unwrap().leftover_state = false;
                let mut replacement = supervisor(&harness);
                let (mut second, stream) = UnixStream::pair().unwrap();
                let second_worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut second);
                client_credentials(&mut second);
                command(&mut second, b"{\"op\":\"status\"}\n", State::NetworkReady);

                assert!(
                    confirmation.load(Ordering::Acquire),
                    "the v1 confirmation is derived from the network proof"
                );
                assert!(
                    launcher.pending_cleanup.lock().unwrap().is_empty(),
                    "the slot is released after the proof"
                );
                assert!(
                    cleanup.pending_generations().is_empty(),
                    "a v1 retry must not publish through the Store"
                );
                let replacement_leases = harness.leases();
                assert_eq!(replacement_leases.len(), 1);
                assert_ne!(replacement_leases, [generation.as_str()]);

                // The old dialogue closes on the in-memory confirmation.
                command(&mut first, b"{\"op\":\"stop\"}\n", State::Stopped);
                drop(first);
                let result = first_worker.join().unwrap();
                assert!(
                    result.is_ok()
                        || matches!(
                            result,
                            Err(protocol::FrameError::Io(io::ErrorKind::UnexpectedEof))
                        ),
                    "{result:?}"
                );

                command(&mut second, b"{\"op\":\"stop\"}\n", State::Stopped);
                drop(second);
                let result = second_worker.join().unwrap();
                assert!(
                    result.is_ok()
                        || matches!(
                            result,
                            Err(protocol::FrameError::Io(io::ErrorKind::UnexpectedEof))
                        ),
                    "{result:?}"
                );
                assert!(replacement.0.wait().unwrap().success());
                assert!(first_process.0.wait().unwrap().success());
            });

            assert!(harness.leases().is_empty());
        }

        #[test]
        fn a_complete_receipt_closes_the_old_dialogue_without_a_confirmation() {
            if !namespaced_in(
                "a_complete_receipt_closes_the_old_dialogue_without_a_confirmation",
                "tests::xfrm_tests",
            ) {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            harness.flag("negotiated-route", true);
            let mut first_process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());

            thread::scope(|scope| {
                let (mut first, stream) = UnixStream::pair().unwrap();
                let first_worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut first);
                client_credentials(&mut first);
                command(&mut first, b"{\"op\":\"status\"}\n", State::NetworkReady);

                kernel.lock().unwrap().leftover_state = true;
                command(&mut first, b"{\"op\":\"stop\"}\n", State::CleanupPending);
                let generation = generation_of(&started_unit(&harness.log).unwrap());

                // The retry proves the same generation: the receipt is completed
                // and the lease is withdrawn, but no confirmation is ever
                // marked. The boundary test must not touch the successor's
                // lease or markers.
                kernel.lock().unwrap().leftover_state = false;
                let guard = NetworkLock::acquire_test(
                    &harness.runtime,
                    Instant::now() + Duration::from_secs(1),
                )
                .unwrap();
                let directory = harness.directory(&generation);
                launcher
                    .recover_generation(&guard, &directory, &generation, None, None)
                    .unwrap();
                let receipt = crate::tunneld::network::Receipt::load(&directory, &guard).unwrap();
                drop(guard);
                assert!(
                    receipt.complete,
                    "the receipt is complete after the retry proof"
                );
                assert!(
                    directory.join(crate::tunneld::network::RECEIPT).is_file(),
                    "the receipt belongs to the old generation"
                );

                // The confirmation never fires: the boundary of cleanup closes
                // on the complete receipt, not on the flag. The copy is taken
                // while the guard is alive; the Stop call below must not hold it.
                let confirmation = {
                    let pending = launcher.pending_cleanup.lock().unwrap();
                    pending
                        .get(&generation)
                        .expect("a failed teardown registers the pending")
                        .confirmation
                        .clone()
                };
                assert!(
                    !confirmation.load(Ordering::Acquire),
                    "the confirmation is not marked by the proof alone"
                );

                command(&mut first, b"{\"op\":\"stop\"}\n", State::Stopped);
                drop(first);
                let result = first_worker.join().unwrap();
                assert!(
                    result.is_ok()
                        || matches!(
                            result,
                            Err(protocol::FrameError::Io(io::ErrorKind::UnexpectedEof))
                        ),
                    "{result:?}"
                );
                assert!(first_process.0.wait().unwrap().success());
            });

            assert!(harness.leases().is_empty());
        }

        #[test]
        fn a_v2_retry_with_a_missing_record_is_not_success() {
            if !namespaced_in(
                "a_v2_retry_with_a_missing_record_is_not_success",
                "tests::xfrm_tests",
            ) {
                return;
            }
            use crate::tunneld::server::serve_cleanup_fixture;

            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            harness.flag("negotiated-route", true);
            let mut first_process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let cleanup = Arc::new(Store::open(&harness.runtime).unwrap());
            launcher.cleanup = Some(cleanup.clone());

            thread::scope(|scope| {
                // v2 first admission: the cleanup record lives in the Store.
                let (mut first, stream) = UnixStream::pair().unwrap();
                let first_worker = scope.spawn(|| {
                    serve_cleanup_fixture(stream, 1000, &policy.store, &launcher, &cleanup)
                });
                let generation = v2_prepare(&mut first);
                client_credentials(&mut first);
                v2_ready(&mut first);

                kernel.lock().unwrap().leftover_state = true;
                command(&mut first, b"{\"op\":\"stop\"}\n", State::Stopping);
                drop(first);
                first_worker.join().unwrap().unwrap();
                assert!(first_process.0.wait().unwrap().success());
                assert_eq!(harness.leases(), [generation.as_str()]);

                let confirmation = launcher
                    .pending_cleanup
                    .lock()
                    .unwrap()
                    .get(generation.as_str())
                    .expect("a failed teardown registers the pending")
                    .confirmation
                    .clone();

                // The v2 record the retry expected is gone.
                let record = harness
                    .runtime
                    .join("tunneld-cleanup")
                    .join(generation.as_str());
                fs::remove_file(&record).unwrap();
                kernel.lock().unwrap().leftover_state = false;

                let (mut second, stream) = UnixStream::pair().unwrap();
                let second_worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut second);
                client_credentials(&mut second);
                // The missing expected record is an error, not a success.
                assert!(matches!(
                    response(&second),
                    Response::Error {
                        code: ErrorCode::Busy
                    }
                ));
                second_worker.join().unwrap().unwrap();
                drop(second);

                // The pending is not consumed, the confirmation never fires
                // and nothing is enqueued: the failed retry stays honest.
                let pending = launcher
                    .pending_cleanup
                    .lock()
                    .unwrap()
                    .get(generation.as_str())
                    .map(|pending| pending.managed_cleanup);
                assert_eq!(
                    pending,
                    Some(true),
                    "the failed v2 retry keeps the pending slot"
                );
                assert!(
                    !confirmation.load(Ordering::Acquire),
                    "the confirmation must not be marked without a durable publication"
                );
                assert!(
                    cleanup.pending_generations().is_empty(),
                    "the failed v2 retry must not enqueue a deferred retry"
                );
                assert_eq!(harness.leases(), Vec::<String>::new());
            });
        }

        #[test]
        fn oversized_ipsec_grant_on_disk_is_refused_before_backend_setup() {
            use crate::tunneld::{admin::IPSEC_SNAPSHOT, policy::canonical_snapshot};

            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            let mut snapshot: serde_json::Value = serde_json::from_slice(IPSEC_SNAPSHOT).unwrap();
            let mut routes: Vec<_> = (0..64).map(|i| format!("10.25.0.{i}/32")).collect();
            routes.push("10.20.0.0/15".into());
            snapshot["entries"][0]["route_cidrs"] = serde_json::json!(routes);
            let bytes = canonical_snapshot(snapshot.to_string().as_bytes()).unwrap();
            fs::write(policy.path(), &bytes).unwrap();

            let mut launcher = harness.launcher(false);
            launcher.xfrm =
                Network::fake(|_, args| panic!("oversized grant reached backend setup: {args:?}"));
            let (mut client, stream) = UnixStream::pair().unwrap();
            thread::scope(|scope| {
                let worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut client);
                client_credentials(&mut client);
                assert!(matches!(
                    response(&client),
                    Response::Error {
                        code: ErrorCode::PermissionDenied
                    }
                ));
                worker.join().unwrap().unwrap();
            });
            harness.assert_no_effect(&[]);
            assert_eq!(fs::read(policy.path()).unwrap(), bytes);
        }

        #[test]
        fn revocation_before_commit_prevents_lease_and_unit_request() {
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            let mut launcher = harness.launcher(false);
            launcher.xfrm =
                Network::fake(|_, args| panic!("network operation after revoke: {args:?}"));
            let (mut client, stream) = UnixStream::pair().unwrap();
            thread::scope(|scope| {
                let worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut client);
                policy.revoke();
                client_credentials(&mut client);
                let reply = response(&client);
                assert!(
                    matches!(
                        reply,
                        Response::Error {
                            code: ErrorCode::PolicyReapprovalRequired
                        }
                    ),
                    "{reply:?}"
                );
                drop(client);
                assert!(worker.join().unwrap().is_ok());
            });
            harness.assert_no_effect(&[]);
        }

        #[test]
        fn policy_lock_orders_revocation_after_unit_request() {
            if !namespaced_in(
                "policy_lock_orders_revocation_after_unit_request",
                "tests::xfrm_tests",
            ) {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            let script = format!(
                r#"#!/bin/sh
if [ "$1" = start ]; then
  : > '{root}/start-entered'
  while [ ! -f '{root}/allow-start' ]; do /usr/bin/sleep 0.01; done
fi
printf '%s\n' "$*" >> '{log}'
"#,
                root = harness.root.display(),
                log = harness.log.display(),
            );
            fs::write(harness.root.join("systemctl"), script).unwrap();
            fs::write(harness.root.join("pause-before-established"), b"").unwrap();

            let mut process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel);
            let (mut client, stream) = UnixStream::pair().unwrap();
            thread::scope(|scope| {
                let worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut client);
                client_credentials(&mut client);
                wait_for_file(&harness.root.join("start-entered"));
                assert_eq!(harness.leases().len(), 1);
                // Only the property call preceded the start the manager has not accepted.
                let log = harness.log();
                assert!(
                    log.len() == 1 && log[0].starts_with("set-property --runtime "),
                    "the fake manager has not accepted the request: {log:?}"
                );

                let contender = File::open(policy.lock_path()).unwrap();
                // SAFETY: the descriptor exclusively belongs to this contender.
                let locked =
                    unsafe { libc::flock(contender.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
                let lock_result = io::Error::last_os_error().kind();
                drop(contender);
                // Unblock the fixture even if the assertion below fails.
                fs::write(harness.root.join("allow-start"), b"").unwrap();
                assert_eq!(
                    locked, -1,
                    "revocation could commit before unit start was accepted"
                );
                assert_eq!(lock_result, io::ErrorKind::WouldBlock);
                wait_for_file(&harness.root.join("received-start"));
                policy.revoke();
                assert_eq!(harness.leases().len(), 1);
                fs::write(harness.root.join("allow-established"), b"").unwrap();
                command(&mut client, b"{\"op\":\"status\"}\n", State::NetworkReady);
                command(&mut client, b"{\"op\":\"stop\"}\n", State::Stopped);
                drop(client);
                assert!(worker.join().is_ok());
            });
            assert!(process.0.wait().unwrap().success());
            assert!(harness.leases().is_empty());
        }

        fn exercise_setup_deadline(name: &str, seconds: u64, expect_timeout: bool) {
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            fs::write(harness.root.join("setup-delay"), seconds.to_string()).unwrap();
            if expect_timeout {
                harness.flag("expect-setup-timeout", true);
            }
            let mut process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let cleanup = Store::open(&harness.runtime).unwrap();
            let (mut client, stream) = UnixStream::pair().unwrap();
            thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    if expect_timeout {
                        super::super::super::server::serve_cleanup_fixture(
                            stream,
                            1000,
                            &policy.store,
                            &launcher,
                            &cleanup,
                        )
                    } else {
                        serve_fixture(stream, &policy.store, &launcher)
                    }
                });
                let generation = if expect_timeout {
                    Some(v2_prepare(&mut client))
                } else {
                    client_prepare(&mut client);
                    None
                };
                let start = Instant::now();
                client_credentials(&mut client);
                let deadline = start + Duration::from_secs(45);
                let reply = loop {
                    client
                        .write_all(b"{\"op\":\"status\"}\n")
                        .or_else(|error| {
                            // The server may have already sent the typed rejection.
                            if expect_timeout && error.kind() == io::ErrorKind::BrokenPipe {
                                Ok(())
                            } else {
                                Err(error)
                            }
                        })
                        .unwrap();
                    let reply =
                        read_control(&mut timed(&client, deadline).unwrap(), decode_response)
                            .unwrap();
                    if expect_timeout
                        && matches!(
                            reply,
                            Response::Status {
                                state: State::Starting
                            }
                        )
                    {
                        thread::sleep(Duration::from_millis(100));
                    } else {
                        break reply;
                    }
                };
                if expect_timeout {
                    assert!(
                        matches!(
                            reply,
                            Response::Error {
                                code: ErrorCode::Timeout
                            }
                        ),
                        "{reply:?}"
                    );
                    assert!(
                        start.elapsed() >= Duration::from_secs(35),
                        "setup timed out at {:?}",
                        start.elapsed()
                    );
                    assert!(harness.leases().is_empty(), "timeout retained lease");
                    assert!(
                        harness
                            .log()
                            .iter()
                            .any(|entry| entry.starts_with("stop -- "))
                    );
                    assert!(!kernel.lock().unwrap().link);
                    assert_eq!(
                        v2_query(
                            1000,
                            &policy,
                            &launcher,
                            &cleanup,
                            generation.as_ref().unwrap()
                        ),
                        protocol::CleanupState::Stopped
                    );
                } else {
                    assert!(
                        matches!(
                            reply,
                            Response::Status {
                                state: State::NetworkReady
                            }
                        ),
                        "{reply:?}"
                    );
                    assert!(start.elapsed() >= Duration::from_secs(seconds));
                    command(&mut client, b"{\"op\":\"stop\"}\n", State::Stopped);
                }
                drop(client);
                assert!(worker.join().is_ok());
            });
            assert!(process.0.wait().unwrap().success());
        }

        #[test]
        fn ten_second_negotiation_reaches_network_ready() {
            exercise_setup_deadline("ten_second_negotiation_reaches_network_ready", 10, false);
        }

        #[test]
        fn negotiation_past_thirty_five_seconds_times_out_and_cleans() {
            exercise_setup_deadline(
                "negotiation_past_thirty_five_seconds_times_out_and_cleans",
                38,
                true,
            );
        }

        #[test]
        fn internal_channel_eof_cleans_while_client_and_supervisor_live() {
            if !namespaced_in(
                "internal_channel_eof_cleans_while_client_and_supervisor_live",
                "tests::xfrm_tests",
            ) {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            harness.flag("close-channel-after-setup", true);
            let mut process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let (mut client, stream) = UnixStream::pair().unwrap();
            thread::scope(|scope| {
                let worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut client);
                client_credentials(&mut client);
                command(&mut client, b"{\"op\":\"status\"}\n", State::NetworkReady);
                harness.flag("close-now", true);
                wait_for_file(&harness.root.join("channel-closed"));
                let limit = Instant::now() + Duration::from_secs(5);
                while !harness.leases().is_empty() {
                    assert!(
                        process.0.try_wait().unwrap().is_none(),
                        "supervisor exited before EOF cleanup"
                    );
                    assert!(
                        Instant::now() < limit,
                        "internal EOF retained the lease with both peers alive"
                    );
                    thread::sleep(Duration::from_millis(10));
                }
                assert!(process.0.try_wait().unwrap().is_none());
                assert!(!kernel.lock().unwrap().link);
                command(&mut client, b"{\"op\":\"status\"}\n", State::Stopped);
                harness.flag("exit-now", true);
                drop(client);
                assert!(worker.join().is_ok());
            });
            assert!(process.0.wait().unwrap().success());
        }

        #[test]
        fn orphan_is_reconciled_before_admission() {
            let harness = Harness::new();
            let mut launcher = harness.launcher(false);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let generation = generation().unwrap();
            let directory = launcher.create_directory(&generation).unwrap();
            {
                let guard = NetworkLock::acquire_test(
                    &harness.runtime,
                    Instant::now() + Duration::from_secs(1),
                )
                .unwrap();
                let remote = Ipv4Addr::new(192, 0, 2, 20);
                let routes = ["10.20.0.0/15", "172.16.0.0/12"]
                    .into_iter()
                    .map(parse_cidr)
                    .collect::<io::Result<_>>()
                    .unwrap();
                let mut receipt = launcher
                    .xfrm
                    .plan(&guard, &generation, remote, &[remote], routes)
                    .unwrap();
                receipt.save(&directory, &guard).unwrap();
                guard.register(&generation).unwrap();
                // The dead writer published the accepted selection exactly the
                // way admission does: after the registration and before the
                // first network effect. The fixture models that sequence.
                let published = witness::publish(
                    &directory,
                    &receipt,
                    Ipv4Addr::new(10, 99, 0, 2),
                    Instant::now() + Duration::from_secs(2),
                    &SetupCancellation::default(),
                )
                .unwrap();
                assert_eq!(
                    published.generation(),
                    generation.as_str(),
                    "the witness is bound to the generation directory"
                );
                launcher
                    .xfrm
                    .install(
                        &guard,
                        &directory,
                        &mut receipt,
                        Ipv4Addr::new(10, 99, 0, 2),
                        &[remote],
                    )
                    .unwrap();
            }
            assert_eq!(harness.leases(), [generation.as_str()]);
            launcher.recover().unwrap();
            assert!(harness.leases().is_empty());
            assert!(!kernel.lock().unwrap().link);
            // The dead writer may have left the runtime drop-in: recovery reverts it
            // after the stop.
            assert_eq!(
                harness.log(),
                [
                    format!("stop -- vpnt-tunneld-ipsec@{generation}.service"),
                    format!("revert -- vpnt-tunneld-ipsec@{generation}.service")
                ]
            );
            launcher.recover().unwrap();
            assert_eq!(harness.log().len(), 2);
        }

        #[test]
        fn a_stop_cancels_and_reaps_the_proof_worker_before_teardown() {
            // A session with a proof round in flight: stop must cancel the
            // worker and reap it before the teardown touches the network.
            let root = std::env::temp_dir()
                .join(format!("vpt44-proof-stop-{}", &generation().unwrap()[..8]));
            let launcher = Launcher::for_test(
                root.join("run"),
                root.join("systemctl"),
                FakeNetwork::default(),
                FakeAttestor {
                    log: root.join("systemctl.log"),
                    fail: false,
                },
                Box::new(move |_deadline| NetworkLock::acquire_test(&root.join("run"), _deadline)),
                Limits::default(),
            );
            let cancel = Arc::new(SetupCancellation::default());
            let observed = Arc::new(AtomicBool::new(false));
            let flag_for_worker = observed.clone();
            let cancel_for_worker = cancel.clone();
            let (read, write) = completion_pipe().unwrap();
            let handle = thread::spawn(move || {
                while !cancel_for_worker.is_cancelled() {
                    thread::sleep(Duration::from_millis(1));
                }
                flag_for_worker.store(true, Ordering::SeqCst);
                drop(write);
            });
            let mut session = Session {
                launcher: &launcher,
                attempt: Attempt::new(Backend::Ipsec, "test-generation".to_owned()),
                channel: None,
                peer: None,
                state: State::Starting,
                approved: Vec::new(),
                observer: None,
                proof_tracker: Some(ProofTracker::new("test-generation", Instant::now())),
                current_proof: Some(CurrentProof {
                    cancel: cancel.clone(),
                    reader: read,
                    join: Some(handle),
                    sequence_at_spawn: 0,
                    generation: "test-generation".to_owned(),
                    completed_at: Arc::new(Mutex::new(None)),
                }),
                test_runner: None,
                proof_fixture: None,
            };
            let state = session.stop();
            assert!(
                observed.load(Ordering::SeqCst),
                "stop must cancel the proof worker"
            );
            assert_eq!(state, State::Stopped);
            assert!(
                session.current_proof.is_none(),
                "stop must retire the finished round"
            );
        }

        /// Wait until the pipe's read end has a byte readable (or a bound
        /// passes). The pipe is non-blocking, exactly like the real dialogue's
        /// wake.
        fn verdict_pipe_readable(reader: &OwnedFd, timeout: Duration) -> bool {
            use std::os::fd::AsRawFd;
            let deadline = Instant::now() + timeout;
            loop {
                let mut pfd = libc::pollfd {
                    fd: reader.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: poll describes one live pipe descriptor, timeout 0.
                if unsafe { libc::poll(&mut pfd, 1, 0) } > 0 {
                    return true;
                }
                if Instant::now() >= deadline {
                    return false;
                }
                thread::sleep(Duration::from_millis(1));
            }
        }

        #[test]
        fn write_round_verdict_publishes_the_verdict_byte_and_the_completion_instant() {
            // VPT-54 F1: the presence half of the publication contract,
            // without contention: a proven outcome writes exactly one byte
            // (verdict 1) and the slot holds the completion instant — the
            // writer's own, bounded between the writer's start and the
            // reader's observation.
            use std::os::fd::AsRawFd;
            let (read, write) = completion_pipe().unwrap();
            let slot = Arc::new(Mutex::new(None));
            let slot_for_writer = Arc::clone(&slot);
            let started = Instant::now();
            let writer = thread::spawn(move || {
                write_round_verdict(write, Ok(()), &slot_for_writer);
            });
            assert!(
                verdict_pipe_readable(&read, Duration::from_secs(5)),
                "the verdict byte never arrived"
            );
            let mut buffer = [0u8; 1];
            // SAFETY: read describes one live pipe descriptor for one byte.
            let count = unsafe {
                libc::read(
                    read.as_raw_fd(),
                    buffer.as_mut_ptr().cast::<libc::c_void>(),
                    1,
                )
            };
            assert_eq!(count, 1, "a proven verdict is exactly one byte");
            assert_eq!(buffer[0], 1u8, "a proven outcome writes verdict 1");
            let completed = slot.lock().unwrap().expect("the completion instant");
            assert!(
                completed >= started,
                "the instant is the writer's own: it cannot predate the writer's start"
            );
            assert!(
                completed <= Instant::now(),
                "the instant is stamped no later than the reader observed it"
            );
            writer.join().unwrap();
        }

        #[test]
        fn write_round_verdict_holds_back_the_verdict_byte_while_the_instant_lock_is_held() {
            // VPT-54 F1.2: the ordering half of the publication contract —
            // the instant must be published before the verdict byte, because
            // the reader wakes on the byte and reads the slot right after.
            // The test holds the slot's lock before the writer starts: a
            // correct writer blocks at the stamping and cannot reach the
            // pipe write, so no byte may be readable while the lock is
            // held. A writer that wrote the byte first would expose it
            // immediately; the bounded observation window catches it
            // deterministically. Every bound is short and finite; no fixed
            // long sleep.
            use std::os::fd::AsRawFd;
            let (read, write) = completion_pipe().unwrap();
            let slot = Arc::new(Mutex::new(None));
            // Hold the lock before the writer exists: the correct writer can
            // only stamp after the release below.
            let held = slot.lock().unwrap();
            let slot_for_writer = Arc::clone(&slot);
            let writer = thread::spawn(move || {
                write_round_verdict(write, Ok(()), &slot_for_writer);
            });
            // Bounded observation: while the lock is held, no byte may be
            // readable.
            let deadline = Instant::now() + Duration::from_millis(500);
            loop {
                let mut pfd = libc::pollfd {
                    fd: read.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: poll describes one live pipe descriptor, timeout 0.
                let ready =
                    unsafe { libc::poll(&mut pfd, 1, 0) } > 0 && (pfd.revents & libc::POLLIN) != 0;
                assert!(
                    !ready,
                    "the verdict byte became readable while the slot's lock was held: the instant was not published first"
                );
                if Instant::now() >= deadline {
                    break;
                }
                thread::sleep(Duration::from_millis(1));
            }
            // The release lets the correct writer stamp and write; both must
            // arrive, byte and instant together.
            drop(held);
            assert!(
                verdict_pipe_readable(&read, Duration::from_secs(5)),
                "the verdict byte never arrived after the lock was released"
            );
            let mut buffer = [0u8; 1];
            // SAFETY: read describes one live pipe descriptor for one byte.
            let count = unsafe {
                libc::read(
                    read.as_raw_fd(),
                    buffer.as_mut_ptr().cast::<libc::c_void>(),
                    1,
                )
            };
            assert_eq!(count, 1, "the verdict must be exactly one byte");
            assert_eq!(buffer[0], 1u8, "a proven outcome writes verdict 1");
            assert!(
                slot.lock().unwrap().is_some(),
                "the completion instant must be published with the verdict"
            );
            writer.join().unwrap();
        }

        /// Wait until the worker has written its verdict (or a bound passes).
        fn wait_for_verdict(proof: &CurrentProof, timeout: Duration) -> bool {
            verdict_pipe_readable(&proof.reader, timeout)
        }

        #[test]
        fn a_stale_completion_verdict_is_discarded_without_counting() {
            // A worker writes a verdict for a round that already crossed an
            // invalidation: the stale verdict must be discarded, count toward
            // neither the negative cap nor the window, and be reaped.
            let root = std::env::temp_dir()
                .join(format!("vpt44-proof-stale-{}", &generation().unwrap()[..8]));
            let launcher = Launcher::for_test(
                root.join("run"),
                root.join("systemctl"),
                FakeNetwork::default(),
                FakeAttestor {
                    log: root.join("systemctl.log"),
                    fail: false,
                },
                Box::new(move |_deadline| NetworkLock::acquire_test(&root.join("run"), _deadline)),
                Limits::default(),
            );
            let cancel = Arc::new(SetupCancellation::default());
            let (read, write) = completion_pipe().unwrap();
            let handle = thread::spawn(move || {
                use std::io::Write as _;
                let mut write = write;
                let _ = write.write_all(&[1u8]);
            });
            let mut session = Session {
                launcher: &launcher,
                attempt: Attempt::new(Backend::Ipsec, "test-generation".to_owned()),
                channel: None,
                peer: None,
                state: State::NetworkReady,
                approved: Vec::new(),
                observer: None,
                proof_tracker: Some(ProofTracker::new("test-generation", Instant::now())),
                current_proof: Some(CurrentProof {
                    cancel: cancel.clone(),
                    reader: read,
                    join: Some(handle),
                    sequence_at_spawn: 7,
                    generation: "test-generation".to_owned(),
                    completed_at: Arc::new(Mutex::new(None)),
                }),
                test_runner: None,
                proof_fixture: None,
            };
            // The spawned round recorded sequence 7; the (absent) observer
            // reports 0, so the verdict is stale. No verdict is applied.
            let proof = session.current_proof.as_ref().expect("round in flight");
            assert!(
                wait_for_verdict(proof, Duration::from_secs(5)),
                "worker never wrote the verdict"
            );
            assert!(!session.process_completion_wake(Instant::now()));
            let tracker = session.proof_tracker.as_ref().expect("tracker");
            assert_eq!(
                tracker.failed_rounds(),
                0,
                "a stale verdict must not count toward the negative cap"
            );
            assert_eq!(tracker.stale_rounds(), 1);
            assert!(
                tracker.restart_pending(),
                "a stale verdict asks for a fresh round"
            );
            assert!(
                !tracker.window_expired(Instant::now()),
                "a stale verdict must never reset the window"
            );
            assert!(
                session.current_proof.is_none(),
                "the completed worker must be retired and reaped"
            );
        }

        #[test]
        fn a_current_verdict_marks_a_valid_proof() {
            // A worker writing a verdict whose sequence still matches: the
            // round is proven, the tracker resets the period and the verdict
            // is not counted as non-convergence.
            let root = std::env::temp_dir().join(format!(
                "vpt44-proof-current-{}",
                &generation().unwrap()[..8]
            ));
            let launcher = Launcher::for_test(
                root.join("run"),
                root.join("systemctl"),
                FakeNetwork::default(),
                FakeAttestor {
                    log: root.join("systemctl.log"),
                    fail: false,
                },
                Box::new(move |_deadline| NetworkLock::acquire_test(&root.join("run"), _deadline)),
                Limits::default(),
            );
            let cancel = Arc::new(SetupCancellation::default());
            let (read, write) = completion_pipe().unwrap();
            let completed_at = Arc::new(Mutex::new(None));
            let completed_for_worker = Arc::clone(&completed_at);
            let handle = thread::spawn(move || {
                write_round_verdict(write, Ok(()), &completed_for_worker);
            });
            let mut session = Session {
                launcher: &launcher,
                attempt: Attempt::new(Backend::Ipsec, "test-generation".to_owned()),
                channel: None,
                peer: None,
                state: State::NetworkReady,
                approved: Vec::new(),
                observer: None,
                proof_tracker: Some(ProofTracker::new("test-generation", Instant::now())),
                current_proof: Some(CurrentProof {
                    cancel: cancel.clone(),
                    reader: read,
                    join: Some(handle),
                    sequence_at_spawn: 0,
                    generation: "test-generation".to_owned(),
                    completed_at,
                }),
                test_runner: None,
                proof_fixture: None,
            };
            let proof = session.current_proof.as_ref().expect("round in flight");
            assert!(
                wait_for_verdict(proof, Duration::from_secs(5)),
                "worker never wrote the verdict"
            );
            assert!(!session.process_completion_wake(Instant::now()));
            let tracker = session.proof_tracker.as_ref().expect("tracker");
            assert_eq!(tracker.failed_rounds(), 0);
            assert_eq!(tracker.capacity_losses(), 0);
            assert!(
                !tracker.window_expired(Instant::now()),
                "a fresh proof anchors the window at now"
            );
            assert!(session.current_proof.is_none());
        }

        /// A session with a hand-scripted round in flight: the worker thread
        /// writes the verdict byte through the real pipe, and the completion
        /// instant is whatever the test stamps into the round's slot after
        /// the byte is visible — the decision under test reads the slot, so
        /// the test controls the instant the worker "completed at". The
        /// tracker is anchored at `anchor`, the instant the window is judged
        /// from.
        fn scripted_round(
            launcher: &Launcher<FakeNetwork, FakeAttestor>,
            anchor: Instant,
            verdict: u8,
        ) -> (
            Session<'_, FakeNetwork, FakeAttestor>,
            Arc<Mutex<Option<Instant>>>,
        ) {
            let cancel = Arc::new(SetupCancellation::default());
            let (read, write) = completion_pipe().unwrap();
            let completed_at = Arc::new(Mutex::new(None));
            let handle = thread::spawn(move || {
                use std::io::Write as _;
                let mut write = write;
                let _ = write.write_all(&[verdict]);
            });
            let session = Session {
                launcher,
                attempt: Attempt::new(Backend::Ipsec, "test-generation".to_owned()),
                channel: None,
                peer: None,
                state: State::NetworkReady,
                approved: Vec::new(),
                observer: None,
                proof_tracker: Some(ProofTracker::new("test-generation", anchor)),
                current_proof: Some(CurrentProof {
                    cancel,
                    reader: read,
                    join: Some(handle),
                    sequence_at_spawn: 0,
                    generation: "test-generation".to_owned(),
                    completed_at: Arc::clone(&completed_at),
                }),
                test_runner: None,
                proof_fixture: None,
            };
            (session, completed_at)
        }

        #[test]
        fn a_verdict_completed_after_the_window_never_renews_the_window() {
            // VPT-54 (a): a positive verdict whose worker completion instant
            // falls after the window edge is treated like a stale verdict —
            // it counts neither toward the negative cap nor as a renewal,
            // the window stays expired and the session tears down. The
            // post-command clock alone never renews the window.
            let root = std::env::temp_dir().join(format!(
                "vpt54-proof-after-window-{}",
                &generation().unwrap()[..8]
            ));
            let launcher = inert_launcher(root);
            let anchor = Instant::now();
            let window = crate::tunneld::observer::WINDOW;
            let (mut session, completed_at) = scripted_round(&launcher, anchor, 1);
            let proof = session.current_proof.as_ref().expect("round in flight");
            assert!(
                wait_for_verdict(proof, Duration::from_secs(5)),
                "worker never wrote the verdict"
            );
            // The worker completed one second past the window edge; the
            // dialogue's post-command clock is one second later still.
            let completed = anchor + window + Duration::from_secs(1);
            *completed_at.lock().unwrap() = Some(completed);
            assert!(
                session.process_completion_wake(completed + Duration::from_secs(1)),
                "a completion outside the window must tear the session down like a stale verdict"
            );
            let tracker = session.proof_tracker.as_ref().expect("tracker");
            assert_eq!(
                tracker.failed_rounds(),
                0,
                "a late positive verdict is stale, not a negative round"
            );
            assert_eq!(tracker.stale_rounds(), 1);
            assert!(
                tracker.window_expired(completed),
                "the window must stay expired: a late completion never renews it"
            );
            assert!(
                session.current_proof.is_none(),
                "the completed round must be retired and reaped"
            );
        }

        #[test]
        fn a_verdict_within_the_window_renews_from_the_worker_completion_instant() {
            // VPT-54 (a), control: a positive verdict completed inside the
            // window is accepted, and the renewed window is anchored at the
            // worker's completion instant — never at the post-command clock
            // the dialogue passes (here 28 s ahead of the completion).
            let root = std::env::temp_dir().join(format!(
                "vpt54-proof-within-window-{}",
                &generation().unwrap()[..8]
            ));
            let launcher = inert_launcher(root);
            let anchor = Instant::now();
            let (mut session, completed_at) = scripted_round(&launcher, anchor, 1);
            let proof = session.current_proof.as_ref().expect("round in flight");
            assert!(
                wait_for_verdict(proof, Duration::from_secs(5)),
                "worker never wrote the verdict"
            );
            let completed = anchor + Duration::from_secs(1);
            let now = anchor + Duration::from_secs(29);
            *completed_at.lock().unwrap() = Some(completed);
            assert!(
                !session.process_completion_wake(now),
                "a completion inside the window must keep the session"
            );
            let tracker = session.proof_tracker.as_ref().expect("tracker");
            assert_eq!(
                tracker.failed_rounds(),
                0,
                "an accepted verdict is not non-convergence"
            );
            assert!(
                !tracker.window_expired(anchor + Duration::from_secs(30)),
                "the renewed window must stay open 30 s after the anchor"
            );
            assert!(
                tracker.window_expired(anchor + Duration::from_secs(31)),
                "the renewed window must expire at the completion instant plus the window: a post-command-clock anchor would still be open here"
            );
            assert!(session.current_proof.is_none());
        }

        #[test]
        fn a_verdict_completed_exactly_at_the_window_edge_is_treated_as_expired() {
            // [boundary]: exactly at `last_valid_proof + WINDOW` the window is
            // expired — the `>=` rule of `window_expired` — so the positive
            // verdict follows the stale path; one nanosecond inside keeps the
            // session.
            let root = std::env::temp_dir().join(format!(
                "vpt54-proof-window-edge-{}",
                &generation().unwrap()[..8]
            ));
            let launcher = inert_launcher(root);
            let anchor = Instant::now();
            let window = crate::tunneld::observer::WINDOW;
            let (mut session, completed_at) = scripted_round(&launcher, anchor, 1);
            let proof = session.current_proof.as_ref().expect("round in flight");
            assert!(
                wait_for_verdict(proof, Duration::from_secs(5)),
                "worker never wrote the verdict"
            );
            let edge = anchor + window;
            *completed_at.lock().unwrap() = Some(edge);
            assert!(
                session.process_completion_wake(edge),
                "exactly at the window edge the verdict must follow the stale path"
            );
            let tracker = session.proof_tracker.as_ref().expect("tracker");
            assert_eq!(
                tracker.failed_rounds(),
                0,
                "the edge verdict is stale, not a negative round"
            );
            assert_eq!(tracker.stale_rounds(), 1);
            // One nanosecond inside the edge: the same round shape accepts.
            let (mut session, completed_at) = scripted_round(&launcher, anchor, 1);
            let proof = session.current_proof.as_ref().expect("round in flight");
            assert!(
                wait_for_verdict(proof, Duration::from_secs(5)),
                "worker never wrote the verdict"
            );
            *completed_at.lock().unwrap() = Some(edge - Duration::from_nanos(1));
            assert!(
                !session.process_completion_wake(edge),
                "one nanosecond inside the window edge must keep the session"
            );
            let tracker = session.proof_tracker.as_ref().expect("tracker");
            assert_eq!(
                tracker.failed_rounds(),
                0,
                "the inside-edge verdict must not count toward non-convergence"
            );
        }

        #[test]
        fn a_pending_worker_survives_a_no_data_wake_and_is_consumed_once_it_writes() {
            // A wake carrying no byte yet must leave the round in flight: the
            // proof is not removed, the worker keeps running and the tracker
            // is untouched. When the verdict lands, the round is consumed.
            let root = std::env::temp_dir().join(format!(
                "vpt44-proof-pending-{}",
                &generation().unwrap()[..8]
            ));
            let launcher = Launcher::for_test(
                root.join("run"),
                root.join("systemctl"),
                FakeNetwork::default(),
                FakeAttestor {
                    log: root.join("systemctl.log"),
                    fail: false,
                },
                Box::new(move |_deadline| NetworkLock::acquire_test(&root.join("run"), _deadline)),
                Limits::default(),
            );
            let cancel = Arc::new(SetupCancellation::default());
            let (read, write) = completion_pipe().unwrap();
            let release = Arc::new(AtomicBool::new(false));
            let release_for_worker = release.clone();
            let cancel_for_worker = cancel.clone();
            let completed_at = Arc::new(Mutex::new(None));
            let completed_for_worker = Arc::clone(&completed_at);
            let handle = thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(5);
                while !release_for_worker.load(Ordering::SeqCst)
                    && !cancel_for_worker.is_cancelled()
                    && Instant::now() < deadline
                {
                    thread::sleep(Duration::from_millis(1));
                }
                write_round_verdict(write, Ok(()), &completed_for_worker);
            });
            let mut session = Session {
                launcher: &launcher,
                attempt: Attempt::new(Backend::Ipsec, "test-generation".to_owned()),
                channel: None,
                peer: None,
                state: State::NetworkReady,
                approved: Vec::new(),
                observer: None,
                proof_tracker: Some(ProofTracker::new("test-generation", Instant::now())),
                current_proof: Some(CurrentProof {
                    cancel: cancel.clone(),
                    reader: read,
                    join: Some(handle),
                    sequence_at_spawn: 0,
                    generation: "test-generation".to_owned(),
                    completed_at,
                }),
                test_runner: None,
                proof_fixture: None,
            };
            // A wake before the worker writes: no byte, no removal, no reap.
            assert!(!session.process_completion_wake(Instant::now()));
            let proof = session
                .current_proof
                .as_ref()
                .expect("round must stay in flight");
            assert!(
                !proof.join.as_ref().expect("join").is_finished(),
                "the worker must keep running through a no-data wake"
            );
            let tracker = session.proof_tracker.as_ref().expect("tracker");
            assert_eq!(
                tracker.failed_rounds(),
                0,
                "a no-data wake must not advance the tracker"
            );
            // Let the worker write the verdict, wait for the byte and consume it.
            release.store(true, Ordering::SeqCst);
            let proof = session
                .current_proof
                .as_ref()
                .expect("round must still be in flight");
            assert!(
                wait_for_verdict(proof, Duration::from_secs(5)),
                "worker never wrote the verdict"
            );
            assert!(!session.process_completion_wake(Instant::now()));
            let tracker = session.proof_tracker.as_ref().expect("tracker");
            assert_eq!(
                tracker.failed_rounds(),
                0,
                "a valid verdict is not counted as non-convergence"
            );
            assert!(
                !tracker.window_expired(Instant::now()),
                "a valid verdict anchors the window at now"
            );
            assert!(
                session.current_proof.is_none(),
                "the completed round must be retired and reaped"
            );
        }

        // The strictly inert fixture for the Fortinet session proof: no
        // netlink, no iproute2, no resolver, no process. The injected runner
        // records the backend that selected it and the round deadline the
        // worker received, then returns what the fixture scripts; the verdict
        // and the wake stay the production path.
        fn inert_session<'a>(
            launcher: &'a Launcher<FakeNetwork, FakeAttestor>,
            backend: Backend,
            runner: Option<TestRunner>,
        ) -> Session<'a, FakeNetwork, FakeAttestor> {
            Session {
                launcher,
                attempt: Attempt::new(backend, "test-generation".to_owned()),
                channel: None,
                peer: None,
                state: State::NetworkReady,
                approved: Vec::new(),
                observer: None,
                proof_tracker: Some(ProofTracker::new("test-generation", Instant::now())),
                current_proof: None,
                test_runner: runner,
                proof_fixture: None,
            }
        }

        fn inert_launcher(root: PathBuf) -> Launcher<FakeNetwork, FakeAttestor> {
            Launcher::for_test(
                root.join("run"),
                root.join("systemctl"),
                FakeNetwork::default(),
                FakeAttestor {
                    log: root.join("systemctl.log"),
                    fail: false,
                },
                Box::new(move |_deadline| NetworkLock::acquire_test(&root.join("run"), _deadline)),
                Limits::default(),
            )
        }

        // -----------------------------------------------------------------
        // Proof-round fixtures (cfg(test) only): the launch path and the
        // completion pipeline against a fixture-admissible receipt, an
        // in-memory reader and a read-only fixture network. No test here
        // touches the kernel, the network or the real reader.
        // -----------------------------------------------------------------

        fn framed(bytes: u32, flags: i32) -> io::Result<(u32, i32)> {
            Ok((bytes, flags))
        }

        fn loss(code: i32) -> io::Result<(u32, i32)> {
            Err(io::Error::from_raw_os_error(code))
        }

        #[test]
        fn a_session_without_an_observer_refuses_to_launch_a_proof() {
            let root = std::env::temp_dir().join(format!(
                "vpt44-fortinet-gate-{}",
                &generation().unwrap()[..8]
            ));
            let launcher = inert_launcher(root.clone());
            let runner = Arc::new(|_backend, _deadline, _cancel| Ok(()));
            let mut session = inert_session(&launcher, Backend::Fortinet, Some(runner));
            assert!(
                !session.launch_proof(Instant::now()).unwrap(),
                "a session without an observer must not launch a proof round"
            );
        }

        /// Build a session whose only network proof is the per-instance
        /// fixture: the closure is stored on the session, cloned into the
        /// worker at the spawn and unreadable by any other context.
        fn fixture_session<'a>(
            generation: &str,
            receipt: Receipt,
            netns: (u64, u64),
            script: std::collections::VecDeque<io::Result<(u32, i32)>>,
            tracker_generation: &str,
            launcher: &'a Launcher<FakeNetwork, FakeAttestor>,
            fixture: Option<ProofFixture>,
        ) -> Session<'a, FakeNetwork, FakeAttestor> {
            let mut attempt = Attempt::new(Backend::Ipsec, generation.to_owned());
            attempt.receipt = Some(receipt);
            Session {
                launcher,
                attempt,
                channel: None,
                peer: None,
                state: State::NetworkReady,
                approved: Vec::new(),
                observer: Some(Observer::for_test(netns, generation, 0, script).unwrap()),
                proof_tracker: Some(ProofTracker::new(tracker_generation, Instant::now())),
                current_proof: None,
                test_runner: None,
                proof_fixture: fixture,
            }
        }

        #[test]
        fn a_launch_proof_reaches_the_production_guards_verdict_and_tracker() {
            let generation = generation().unwrap();
            let remote = Ipv4Addr::new(192, 0, 2, 20);
            let vip = Ipv4Addr::new(10, 99, 0, 2);
            let admissible = admissible_fixture(&generation, remote, vip).unwrap();
            let fixture = fixture_network(&admissible.receipt, false);
            let calls = fixture.calls.clone();
            let root =
                std::env::temp_dir().join(format!("vpt44-proof-launch-{}", &generation[..8]));
            let launcher = inert_launcher(root);
            let mut session = fixture_session(
                &generation,
                admissible.receipt,
                admissible.netns,
                std::collections::VecDeque::new(),
                &generation,
                &launcher,
                Some(fixture.run),
            );
            let started = Instant::now();
            let window = crate::tunneld::observer::WINDOW;
            session.proof_tracker = Some(ProofTracker::new(&generation, started));
            let original_expiry = started + window;
            assert!(
                session.launch_proof(Instant::now()).unwrap(),
                "the real launch path must start a round"
            );
            assert!(
                !session.launch_proof(Instant::now()).unwrap(),
                "a pending round is refused"
            );
            let proof = session.current_proof.as_ref().expect("round in flight");
            assert!(
                wait_for_verdict(proof, Duration::from_secs(5)),
                "worker never wrote the verdict"
            );
            assert!(!session.process_completion_wake(started + window / 2));
            let tracker = session.proof_tracker.as_ref().expect("tracker");
            assert_eq!(
                tracker.failed_rounds(),
                0,
                "a current verdict is not non-convergence"
            );
            assert_eq!(tracker.capacity_losses(), 0);
            assert!(
                !tracker.window_expired(original_expiry),
                "a valid proof renews the window beyond the original expiry"
            );
            assert!(
                session.current_proof.is_none(),
                "the completed round is retired and reaped"
            );
            let calls = calls.lock().unwrap();
            assert!(
                calls.iter().any(|call| call == "-j -d link show"),
                "the production guards ran: {calls:?}"
            );
            assert!(
                calls.iter().any(|call| call.contains("route get")),
                "the egress guard ran: {calls:?}"
            );
        }

        /// Build an aged generation with a valid, saved IPsec network receipt:
        /// private directory, valid name and — when `complete` — a receipt
        /// that recovery would leave as proven. Returns the directory.
        fn aged_receipt(
            launcher: &Launcher<FakeNetwork, FakeAttestor>,
            harness: &Harness,
            generation: &str,
            complete: bool,
        ) -> PathBuf {
            let directory = launcher.create_directory(generation).unwrap();
            let guard = NetworkLock::acquire_test(
                &harness.runtime,
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
            let remote = Ipv4Addr::new(192, 0, 2, 20);
            let routes = ["10.20.0.0/15", "172.16.0.0/12"]
                .into_iter()
                .map(parse_cidr)
                .collect::<io::Result<_>>()
                .unwrap();
            let mut receipt = launcher
                .xfrm
                .plan(&guard, generation, remote, &[remote], routes)
                .unwrap();
            receipt.complete = complete;
            receipt.save(&directory, &guard).unwrap();
            directory
        }

        /// Build an aged generation with a valid, saved Fortinet PPP receipt:
        /// private directory, valid name and — when `complete` — a receipt
        /// that recovery would leave as proven. Returns the directory.
        fn aged_fortinet_receipt(
            launcher: &Launcher<FakeNetwork, FakeAttestor>,
            harness: &Harness,
            generation: &str,
            complete: bool,
        ) -> PathBuf {
            use crate::tunneld::fortinet_network::fixture;
            let directory = launcher.create_directory(generation).unwrap();
            let guard = NetworkLock::acquire_test(
                &harness.runtime,
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
            let remote = Ipv4Addr::new(192, 0, 2, 20);
            let grant =
                fortinet_network::Grant::from_entry(&fixture::entry(&[], &[], &[])).unwrap();
            let mut receipt = launcher
                .fortinet
                .plan(&guard, generation, remote, &grant)
                .unwrap();
            receipt.complete = complete;
            receipt.save(&directory, &guard).unwrap();
            directory
        }

        #[test]
        fn startup_prune_removes_aged_complete_generations() {
            if !namespaced_in(
                "startup_prune_removes_aged_complete_generations",
                "tests::xfrm_tests",
            ) {
                return;
            }
            let harness = Harness::new();
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let first = generation().unwrap();
            let second = generation().unwrap();
            let first_directory = aged_receipt(&launcher, &harness, &first, true);
            let second_directory = aged_receipt(&launcher, &harness, &second, true);
            // The production startup path is what server.rs calls.
            launcher.recover_and_prune(None).unwrap();
            assert!(!first_directory.exists(), "first aged receipt removed");
            assert!(!second_directory.exists(), "second aged receipt removed");
        }

        #[test]
        fn startup_prune_leaves_the_proof_for_the_fixtures_that_re_read_it() {
            if !namespaced_in(
                "startup_prune_leaves_the_proof_for_the_fixtures_that_re_read_it",
                "tests::xfrm_tests",
            ) {
                return;
            }
            let harness = Harness::new();
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let generation = generation().unwrap();
            let directory = aged_receipt(&launcher, &harness, &generation, true);
            // The proof-only function is the one the fixtures keep using:
            // it must not delete a receipt they need to re-read.
            launcher.recover_with(None).unwrap();
            assert!(directory.exists(), "proof recovery keeps the receipt");
            assert!(
                directory.join(crate::tunneld::network::RECEIPT).is_file(),
                "proof recovery keeps the receipt file"
            );
        }

        #[test]
        fn a_fortinet_proof_session_launches_the_fortinet_worker_and_keeps_the_session() {
            let root = std::env::temp_dir().join(format!(
                "vpt44-fortinet-selection-{}",
                &generation().unwrap()[..8]
            ));
            let launcher = inert_launcher(root.clone());
            let calls = Arc::new(Mutex::new(Vec::new()));
            let calls_for_worker = calls.clone();
            let runner = Arc::new(move |backend, deadline, _cancel| {
                calls_for_worker.lock().unwrap().push((backend, deadline));
                Ok(())
            });
            let mut session = inert_session(&launcher, Backend::Fortinet, Some(runner));
            let now = Instant::now();
            assert!(
                session
                    .spawn_proof("test-generation".to_owned(), 0, now)
                    .unwrap(),
                "the Fortinet session must launch a proof round"
            );
            assert!(session.proof_pending(), "the round must be in flight");
            let proof = session.current_proof.as_ref().expect("round in flight");
            assert!(
                wait_for_verdict(proof, Duration::from_secs(5)),
                "worker never wrote the verdict"
            );
            assert!(
                !session.process_completion_wake(Instant::now()),
                "a positive round must not stop the session"
            );

            let calls = calls.lock().unwrap().clone();
            assert_eq!(
                calls.len(),
                1,
                "the inert runner must have run exactly once: {calls:?}"
            );
            assert_eq!(
                calls[0].0,
                Backend::Fortinet,
                "the Fortinet session must select the Fortinet worker"
            );
            let deadline = calls[0]
                .1
                .expect("the round deadline must be passed to the worker");
            assert!(
                deadline > now,
                "the round deadline must be in the future: {deadline:?}"
            );
            assert_eq!(
                deadline,
                round_deadline(now),
                "the worker must carry the bounded round deadline"
            );
            let tracker = session.proof_tracker.as_ref().expect("tracker");
            assert_eq!(tracker.failed_rounds(), 0);
            assert_eq!(tracker.capacity_losses(), 0);
            assert!(
                !tracker.window_expired(Instant::now()),
                "a positive round anchors the window at now"
            );
            assert!(
                !session.proof_pending(),
                "the completed round must be retired and reaped"
            );
            assert!(
                !session.proof_window_expired(Instant::now()),
                "the session must be kept, not torn down, after a positive proof"
            );
        }

        #[test]
        fn an_event_crossing_the_round_discards_the_verdict_without_counting() {
            let generation = generation().unwrap();
            let admissible = admissible_fixture(
                &generation,
                Ipv4Addr::new(192, 0, 2, 20),
                Ipv4Addr::new(10, 99, 0, 2),
            )
            .unwrap();
            let fixture = fixture_network(&admissible.receipt, false);
            let _calls = fixture.calls.clone();
            let root = std::env::temp_dir().join(format!("vpt44-proof-stale-{}", &generation[..8]));
            let launcher = inert_launcher(root);
            // An event crosses the round: the worker is proving while the
            // scripted queue carries one frame for the post-round drain.
            let mut session = fixture_session(
                &generation,
                admissible.receipt,
                admissible.netns,
                std::collections::VecDeque::from(vec![framed(8, 0)]),
                &generation,
                &launcher,
                Some(fixture.run),
            );
            let started = Instant::now();
            let window = crate::tunneld::observer::WINDOW;
            session.proof_tracker = Some(ProofTracker::new(&generation, started));
            let original_expiry = started + window;
            assert!(session.launch_proof(Instant::now()).unwrap());
            let proof = session.current_proof.as_ref().expect("round in flight");
            assert!(
                wait_for_verdict(proof, Duration::from_secs(5)),
                "worker never wrote the verdict"
            );
            assert!(!session.process_completion_wake(started + window / 2));
            let tracker = session.proof_tracker.as_ref().expect("tracker");
            assert_eq!(
                tracker.failed_rounds(),
                0,
                "a stale verdict must not count toward the negative cap"
            );
            assert_eq!(tracker.stale_rounds(), 1);
            assert!(
                tracker.window_expired(original_expiry),
                "a stale verdict must preserve the original expiry"
            );
            assert!(session.current_proof.is_none(), "the round is retired");
            assert_eq!(
                session.observer.as_ref().expect("observer").sequence(),
                1,
                "the post-round drain bumped the sequence, so the verdict is not current"
            );
        }

        #[test]
        fn many_event_crossed_rounds_keep_the_session_until_a_clean_round() {
            // [E1] 200 events in 10 s, distilled: every round is crossed by
            // one scripted frame. Eight stale rounds in a row keep the
            // session; a following clean round renews the window.
            let generation = generation().unwrap();
            let admissible = admissible_fixture(
                &generation,
                Ipv4Addr::new(192, 0, 2, 20),
                Ipv4Addr::new(10, 99, 0, 2),
            )
            .unwrap();
            let fixture = fixture_network(&admissible.receipt, false);
            let root =
                std::env::temp_dir().join(format!("vpt202-proof-many-stale-{}", &generation[..8]));
            let launcher = inert_launcher(root);
            let mut session = fixture_session(
                &generation,
                admissible.receipt,
                admissible.netns,
                std::collections::VecDeque::new(),
                &generation,
                &launcher,
                Some(fixture.run),
            );
            let started = Instant::now();
            let window = crate::tunneld::observer::WINDOW;
            session.proof_tracker = Some(ProofTracker::new(&generation, started));
            let original_expiry = started + window;
            for round in 1..=8u32 {
                // One scripted frame per round: a drain consumes the whole
                // queue, so the observer is refilled before each launch,
                // keeping its sequence. Spaced launches, as the minimum
                // interval requires.
                let sequence = session
                    .observer
                    .as_ref()
                    .map(|observer| observer.sequence())
                    .unwrap_or(0);
                session.observer = Some(
                    Observer::for_test(
                        admissible.netns,
                        &generation,
                        sequence,
                        std::collections::VecDeque::from(vec![framed(8, 0)]),
                    )
                    .unwrap(),
                );
                let at = started + Duration::from_millis(300 * u64::from(round));
                assert!(
                    session.launch_proof(at).unwrap(),
                    "stale round {round} must launch"
                );
                let proof = session.current_proof.as_ref().expect("round in flight");
                assert!(
                    wait_for_verdict(proof, Duration::from_secs(5)),
                    "stale round {round} never wrote the verdict"
                );
                assert!(
                    !session.process_completion_wake(at),
                    "stale round {round} must not tear the session down"
                );
            }
            let tracker = session.proof_tracker.as_ref().expect("tracker");
            assert_eq!(tracker.failed_rounds(), 0);
            assert_eq!(tracker.stale_rounds(), 8);
            assert!(
                tracker.window_expired(original_expiry),
                "stale rounds preserve the original expiry"
            );
            // The script is exhausted: the next round drains quiet and
            // renews the window.
            assert!(
                session
                    .launch_proof(started + Duration::from_millis(300 * 9))
                    .unwrap()
            );
            let proof = session.current_proof.as_ref().expect("round in flight");
            assert!(wait_for_verdict(proof, Duration::from_secs(5)));
            assert!(!session.process_completion_wake(started + window / 2));
            let tracker = session.proof_tracker.as_ref().expect("tracker");
            assert_eq!(
                tracker.stale_rounds(),
                0,
                "a valid proof clears the stale count"
            );
            assert!(
                !tracker.window_expired(original_expiry),
                "a clean round renews the window beyond the original expiry"
            );
        }

        #[test]
        fn stale_rounds_do_not_reset_eight_negatives() {
            // [E2] Two stale rounds, then eight negative rounds through the
            // production launch/completion path: the session ends on the
            // eighth negative, not before and not on a stale round.
            let generation = generation().unwrap();
            let admissible = admissible_fixture(
                &generation,
                Ipv4Addr::new(192, 0, 2, 20),
                Ipv4Addr::new(10, 99, 0, 2),
            )
            .unwrap();
            let fixture = fixture_network(&admissible.receipt, true);
            let root =
                std::env::temp_dir().join(format!("vpt202-proof-negatives-{}", &generation[..8]));
            let launcher = inert_launcher(root);
            let mut session = fixture_session(
                &generation,
                admissible.receipt,
                admissible.netns,
                std::collections::VecDeque::new(),
                &generation,
                &launcher,
                Some(fixture.run),
            );
            let started = Instant::now();
            let window = crate::tunneld::observer::WINDOW;
            session.proof_tracker = Some(ProofTracker::new(&generation, started));
            // 10 rounds: 2 stale (a frame crosses them, refilled per
            // round), then 8 negative with a quiet drain.
            for round in 1..=10u32 {
                let sequence = session
                    .observer
                    .as_ref()
                    .map(|observer| observer.sequence())
                    .unwrap_or(0);
                let script = if round <= 2 {
                    std::collections::VecDeque::from(vec![framed(8, 0)])
                } else {
                    std::collections::VecDeque::new()
                };
                session.observer = Some(
                    Observer::for_test(admissible.netns, &generation, sequence, script).unwrap(),
                );
                let at = started + Duration::from_millis(300 * u64::from(round));
                assert!(
                    session.launch_proof(at).unwrap(),
                    "round {round} must launch"
                );
                let proof = session.current_proof.as_ref().expect("round in flight");
                assert!(
                    wait_for_verdict(proof, Duration::from_secs(5)),
                    "round {round} never wrote the verdict"
                );
                let torn = session.process_completion_wake(at);
                if round < 10 {
                    assert!(!torn, "round {round} must not tear the session down");
                } else {
                    assert!(torn, "the eighth negative round must tear the session down");
                }
            }
            let tracker = session.proof_tracker.as_ref().expect("tracker");
            assert_eq!(tracker.failed_rounds(), 8);
            assert_eq!(tracker.stale_rounds(), 2);
            assert!(tracker.cap_reached());
            assert!(tracker.window_expired(started + window / 2 + window));
        }

        #[test]
        fn a_launch_inside_the_minimum_interval_is_deferred() {
            // [E4] The second launch, inside PROOF_MIN_INTERVAL of the
            // first, is deferred with a restart request; once the interval
            // passes, the launch goes through.
            let generation = generation().unwrap();
            let admissible = admissible_fixture(
                &generation,
                Ipv4Addr::new(192, 0, 2, 20),
                Ipv4Addr::new(10, 99, 0, 2),
            )
            .unwrap();
            let fixture = fixture_network(&admissible.receipt, false);
            let root =
                std::env::temp_dir().join(format!("vpt202-proof-spacing-{}", &generation[..8]));
            let launcher = inert_launcher(root);
            let mut session = fixture_session(
                &generation,
                admissible.receipt,
                admissible.netns,
                std::collections::VecDeque::new(),
                &generation,
                &launcher,
                Some(fixture.run),
            );
            let first = Instant::now();
            assert!(session.launch_proof(first).unwrap());
            let proof = session.current_proof.as_ref().expect("round in flight");
            assert!(wait_for_verdict(proof, Duration::from_secs(5)));
            assert!(!session.process_completion_wake(first));
            assert!(
                !session
                    .launch_proof(first + Duration::from_millis(100))
                    .unwrap(),
                "a launch inside the minimum interval must be deferred"
            );
            assert!(
                session.proof_restart_pending(),
                "a deferred launch asks for a restart on the short re-check"
            );
            assert!(
                session
                    .launch_proof(first + crate::tunneld::observer::PROOF_MIN_INTERVAL)
                    .unwrap(),
                "a launch at the minimum interval must go through"
            );
            assert!(
                !session.proof_restart_pending(),
                "a launched round clears the restart request"
            );
            let proof = session.current_proof.as_ref().expect("round in flight");
            assert!(wait_for_verdict(proof, Duration::from_secs(5)));
            assert!(!session.process_completion_wake(Instant::now()));
        }

        #[test]
        fn a_new_admission_prunes_aged_complete_generations() {
            if !namespaced_in(
                "a_new_admission_prunes_aged_complete_generations",
                "tests::xfrm_tests",
            ) {
                return;
            }
            let mut harness = Harness::new();
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let generation = generation().unwrap();
            let aged = aged_receipt(&launcher, &harness, &generation, true);
            harness.instance(Backend::Ipsec);
            let running = admitted(launcher.launch(Backend::Ipsec));
            assert!(!aged.exists(), "aged receipt pruned at admission");
            drop(running);
        }

        #[test]
        fn prune_preserves_generations_whose_proof_is_not_complete() {
            if !namespaced_in(
                "prune_preserves_generations_whose_proof_is_not_complete",
                "tests::xfrm_tests",
            ) {
                return;
            }
            let harness = Harness::new();
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            // An aged, leased generation must never be removed.
            let leased_generation = generation().unwrap();
            let leased_directory = aged_receipt(&launcher, &harness, &leased_generation, true);
            // An aged receipt that is not complete must be preserved.
            let partial_generation = generation().unwrap();
            let partial_directory = aged_receipt(&launcher, &harness, &partial_generation, false);
            // An aged receipt whose generation is in the retry pending must be
            // preserved as well.
            let pending_generation = generation().unwrap();
            let pending_directory = aged_receipt(&launcher, &harness, &pending_generation, true);
            // An aged receipt whose directory carries unknown content is kept,
            // although the known receipt file is removed.
            let unknown_generation = generation().unwrap();
            let unknown_directory = aged_receipt(&launcher, &harness, &unknown_generation, true);
            fs::write(unknown_directory.join("helper.json"), b"{}").unwrap();
            // An aged, complete and otherwise eligible receipt: the control.
            let eligible_generation = generation().unwrap();
            let eligible_directory = aged_receipt(&launcher, &harness, &eligible_generation, true);
            let mut slot = launcher.pending_cleanup.lock().unwrap();
            slot.insert(
                pending_generation.clone(),
                PendingCleanup {
                    allowed: false,
                    network_recovered: false,
                    confirmation: Arc::new(AtomicBool::new(false)),
                    managed_cleanup: false,
                },
            );
            drop(slot);
            let guard = NetworkLock::acquire_test(
                &harness.runtime,
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
            guard.register(&leased_generation).unwrap();
            launcher.prune_completed_receipts(&guard, None, None);
            assert!(leased_directory.exists(), "leased generation preserved");
            assert!(
                leased_directory
                    .join(crate::tunneld::network::RECEIPT)
                    .is_file(),
                "receipt file of a leased generation kept"
            );
            assert!(
                partial_directory
                    .join(crate::tunneld::network::RECEIPT)
                    .is_file(),
                "partial receipt kept"
            );
            assert!(
                pending_directory
                    .join(crate::tunneld::network::RECEIPT)
                    .is_file(),
                "pending generation kept"
            );
            assert!(
                unknown_directory.join("helper.json").is_file(),
                "unknown content preserved"
            );
            assert!(
                !unknown_directory
                    .join(crate::tunneld::network::RECEIPT)
                    .exists(),
                "known receipt of unknown-content generation removed"
            );
            assert!(!eligible_directory.exists(), "eligible generation removed");
            // Re-entry is idempotent: nothing changes when the prune runs
            // again over the same directory.
            launcher.prune_completed_receipts(&guard, None, None);
            assert!(leased_directory.exists());
            assert!(
                pending_directory
                    .join(crate::tunneld::network::RECEIPT)
                    .is_file()
            );
            assert!(unknown_directory.join("helper.json").is_file());
            assert!(
                !eligible_directory.exists(),
                "nothing re-enters after the removal"
            );
        }

        #[test]
        fn a_verdict_for_a_different_generation_is_discarded() {
            let generation = generation().unwrap();
            let admissible = admissible_fixture(
                &generation,
                Ipv4Addr::new(192, 0, 2, 20),
                Ipv4Addr::new(10, 99, 0, 2),
            )
            .unwrap();
            let fixture = fixture_network(&admissible.receipt, false);
            let _calls = fixture.calls.clone();
            let root =
                std::env::temp_dir().join(format!("vpt44-proof-generation-{}", &generation[..8]));
            let launcher = inert_launcher(root);
            let mut session = fixture_session(
                &generation,
                admissible.receipt,
                admissible.netns,
                std::collections::VecDeque::new(),
                "00000000000000000000000000000000",
                &launcher,
                Some(fixture.run),
            );
            let started = Instant::now();
            let window = crate::tunneld::observer::WINDOW;
            session.proof_tracker = Some(ProofTracker::new(
                "00000000000000000000000000000000",
                started,
            ));
            let original_expiry = started + window;
            assert!(session.launch_proof(Instant::now()).unwrap());
            let proof = session.current_proof.as_ref().expect("round in flight");
            assert!(
                wait_for_verdict(proof, Duration::from_secs(5)),
                "worker never wrote the verdict"
            );
            assert!(!session.process_completion_wake(started + window / 2));
            let tracker = session.proof_tracker.as_ref().expect("tracker");
            assert_eq!(
                tracker.failed_rounds(),
                0,
                "a generation-mismatched verdict is stale, not a negative round"
            );
            assert_eq!(tracker.stale_rounds(), 1);
            assert!(
                tracker.window_expired(original_expiry),
                "a generation-mismatched verdict must preserve the original expiry"
            );
            assert!(session.current_proof.is_none(), "the round is retired");
        }

        #[test]
        fn a_failed_round_writes_zero_and_counts_nonconvergence() {
            let generation = generation().unwrap();
            let admissible = admissible_fixture(
                &generation,
                Ipv4Addr::new(192, 0, 2, 20),
                Ipv4Addr::new(10, 99, 0, 2),
            )
            .unwrap();
            let fixture = fixture_network(&admissible.receipt, true);
            let _calls = fixture.calls.clone();
            let root =
                std::env::temp_dir().join(format!("vpt44-proof-failed-{}", &generation[..8]));
            let launcher = inert_launcher(root);
            let mut session = fixture_session(
                &generation,
                admissible.receipt,
                admissible.netns,
                std::collections::VecDeque::new(),
                &generation,
                &launcher,
                Some(fixture.run),
            );
            assert!(session.launch_proof(Instant::now()).unwrap());
            let proof = session.current_proof.as_ref().expect("round in flight");
            assert!(
                wait_for_verdict(proof, Duration::from_secs(5)),
                "worker never wrote the verdict"
            );
            assert!(!session.process_completion_wake(Instant::now()));
            let tracker = session.proof_tracker.as_ref().expect("tracker");
            assert_eq!(
                tracker.failed_rounds(),
                1,
                "a failed round counts toward non-convergence"
            );
            assert_eq!(tracker.capacity_losses(), 0);
            assert!(
                session.current_proof.is_none(),
                "the failed round is retired and reaped"
            );
        }

        #[test]
        fn a_ipsec_proof_session_launches_the_ipsec_worker() {
            // The control for the selection: the same fixture must pick the
            // IPsec worker for the IPsec session.
            let root = std::env::temp_dir().join(format!(
                "vpt44-ipsec-selection-{}",
                &generation().unwrap()[..8]
            ));
            let launcher = inert_launcher(root.clone());
            let calls = Arc::new(Mutex::new(Vec::new()));
            let calls_for_worker = calls.clone();
            let runner = Arc::new(move |backend, deadline, _cancel| {
                calls_for_worker.lock().unwrap().push((backend, deadline));
                Ok(())
            });
            let mut session = inert_session(&launcher, Backend::Ipsec, Some(runner));
            let now = Instant::now();
            assert!(
                session
                    .spawn_proof("test-generation".to_owned(), 0, now)
                    .unwrap(),
                "the IPsec session must launch a proof round"
            );
            let proof = session.current_proof.as_ref().expect("round in flight");
            assert!(
                wait_for_verdict(proof, Duration::from_secs(5)),
                "worker never wrote the verdict"
            );
            assert!(!session.process_completion_wake(Instant::now()));
            let calls = calls.lock().unwrap().clone();
            assert_eq!(calls.len(), 1);
            assert_eq!(
                calls[0].0,
                Backend::Ipsec,
                "the IPsec session must select the IPsec worker"
            );
        }

        #[test]
        fn a_namespace_mismatch_refuses_the_round_before_any_read() {
            let generation = generation().unwrap();
            let admissible = refuted_fixture(
                &generation,
                Ipv4Addr::new(192, 0, 2, 20),
                Ipv4Addr::new(10, 99, 0, 2),
            )
            .unwrap();
            let fixture = fixture_network(&admissible.receipt, false);
            let calls = fixture.calls.clone();
            let root =
                std::env::temp_dir().join(format!("vpt44-proof-refuted-{}", &generation[..8]));
            let launcher = inert_launcher(root);
            let mut session = fixture_session(
                &generation,
                admissible.receipt,
                admissible.netns,
                std::collections::VecDeque::new(),
                &generation,
                &launcher,
                Some(fixture.run),
            );
            assert!(session.launch_proof(Instant::now()).unwrap());
            let proof = session.current_proof.as_ref().expect("round in flight");
            assert!(
                wait_for_verdict(proof, Duration::from_secs(5)),
                "worker never wrote the verdict"
            );
            assert!(!session.process_completion_wake(Instant::now()));
            let tracker = session.proof_tracker.as_ref().expect("tracker");
            assert_eq!(
                tracker.failed_rounds(),
                1,
                "a refused round counts toward non-convergence"
            );
            assert!(
                calls.lock().unwrap().is_empty(),
                "the namespace guard refuses before any network read: {calls:?}"
            );
        }

        #[test]
        fn a_fortinet_negative_proof_is_refused_and_counts_toward_nonconvergence() {
            let root = std::env::temp_dir().join(format!(
                "vpt44-fortinet-negative-{}",
                &generation().unwrap()[..8]
            ));
            let launcher = inert_launcher(root.clone());
            let runner = Arc::new(move |_backend, _deadline, _cancel| {
                Err(io::Error::other("divergent PPP fixture"))
            });
            let mut session = inert_session(&launcher, Backend::Fortinet, Some(runner));
            assert!(
                session
                    .spawn_proof("test-generation".to_owned(), 0, Instant::now())
                    .unwrap()
            );
            let proof = session.current_proof.as_ref().expect("round in flight");
            assert!(
                wait_for_verdict(proof, Duration::from_secs(5)),
                "worker never wrote the verdict"
            );
            assert!(
                !session.process_completion_wake(Instant::now()),
                "a negative round must not stop the session by itself"
            );
            let tracker = session.proof_tracker.as_ref().expect("tracker");
            assert_eq!(
                tracker.failed_rounds(),
                1,
                "a failed round must count toward non-convergence"
            );
            assert!(
                !tracker.window_expired(Instant::now()),
                "a failed round must not reset the window"
            );
            assert!(session.current_proof.is_none());
        }

        #[test]
        fn a_fortinet_stop_cancels_and_reaps_the_proof_worker_before_teardown() {
            let root = std::env::temp_dir().join(format!(
                "vpt44-fortinet-cancel-{}",
                &generation().unwrap()[..8]
            ));
            let launcher = inert_launcher(root.clone());
            let worker_saw_cancel = Arc::new(AtomicBool::new(false));
            let flag_for_runner = worker_saw_cancel.clone();
            let runner: TestRunner = Arc::new(move |_backend, _deadline, cancel| {
                let deadline = Instant::now() + Duration::from_secs(10);
                while !cancel.is_cancelled() && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(1));
                }
                if !cancel.is_cancelled() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                flag_for_runner.store(true, Ordering::SeqCst);
                Err(io::ErrorKind::ConnectionAborted.into())
            });
            let mut session = inert_session(&launcher, Backend::Fortinet, Some(runner));
            assert!(
                session
                    .spawn_proof("test-generation".to_owned(), 0, Instant::now())
                    .unwrap()
            );
            let state = session.stop();
            assert!(
                worker_saw_cancel.load(Ordering::SeqCst),
                "stop must cancel the in-flight proof worker"
            );
            assert_eq!(state, State::Stopped);
            assert!(
                session.current_proof.is_none(),
                "stop must retire and reap the finished round"
            );
        }

        #[test]
        fn a_bad_readiness_reopens_once_per_period_and_launches_a_fresh_round() {
            let generation = generation().unwrap();
            let admissible = admissible_fixture(
                &generation,
                Ipv4Addr::new(192, 0, 2, 20),
                Ipv4Addr::new(10, 99, 0, 2),
            )
            .unwrap();
            let fixture = fixture_network(&admissible.receipt, false);
            let _calls = fixture.calls.clone();
            let root =
                std::env::temp_dir().join(format!("vpt44-proof-reopen-{}", &generation[..8]));
            let launcher = inert_launcher(root);
            let mut session = fixture_session(
                &generation,
                admissible.receipt,
                admissible.netns,
                std::collections::VecDeque::from(vec![framed(6, 0)]),
                &generation,
                &launcher,
                Some(fixture.run),
            );
            assert!(
                !session.process_observer_wake(Instant::now(), true),
                "the reopen path must not tear down"
            );
            let tracker = session.proof_tracker.as_ref().expect("tracker");
            assert!(
                tracker.reopen_used(),
                "the reopen is recorded once per period"
            );
            assert_eq!(
                tracker.capacity_losses(),
                0,
                "a reopen resets the loss counter"
            );
            assert!(
                session.current_proof.is_some(),
                "the reopen must launch a fresh round"
            );
            let observer = session.observer.as_ref().expect("observer");
            assert_eq!(
                observer.sequence(),
                2,
                "the drain and the reopen bump the sequence"
            );
            let proof = session.current_proof.as_ref().expect("fresh round");
            assert!(
                wait_for_verdict(proof, Duration::from_secs(5)),
                "fresh round worker never wrote the verdict"
            );
            assert!(!session.process_completion_wake(Instant::now()));
            let tracker = session.proof_tracker.as_ref().expect("tracker");
            assert!(
                !tracker.reopen_used(),
                "a valid proof re-arms the reopen for the next period"
            );
            assert_eq!(tracker.failed_rounds(), 0);
            assert!(
                !tracker.window_expired(Instant::now()),
                "a valid proof anchors the window"
            );
        }

        #[test]
        fn a_second_bad_readiness_in_one_period_tears_down_conservatively() {
            let generation = generation().unwrap();
            let admissible = admissible_fixture(
                &generation,
                Ipv4Addr::new(192, 0, 2, 20),
                Ipv4Addr::new(10, 99, 0, 2),
            )
            .unwrap();
            let fixture = fixture_network(&admissible.receipt, false);
            let _calls = fixture.calls.clone();
            let root =
                std::env::temp_dir().join(format!("vpt44-proof-teardown-{}", &generation[..8]));
            let launcher = inert_launcher(root);
            let mut session = fixture_session(
                &generation,
                admissible.receipt,
                admissible.netns,
                std::collections::VecDeque::from(vec![framed(6, 0)]),
                &generation,
                &launcher,
                Some(fixture.run),
            );
            assert!(!session.process_observer_wake(Instant::now(), true));
            assert!(
                session
                    .proof_tracker
                    .as_ref()
                    .expect("tracker")
                    .reopen_used(),
                "the first reopen must be recorded"
            );
            assert!(
                session.process_observer_wake(Instant::now(), true),
                "a second bad readiness without reopen record ends the period conservatively"
            );
            assert!(
                session
                    .proof_tracker
                    .as_ref()
                    .expect("tracker")
                    .reopen_used(),
                "the same reopen is never reused"
            );
            session.cancel_and_join_proof();
            assert!(
                session.current_proof.is_none(),
                "the pending round is reaped"
            );
        }

        #[test]
        fn a_fortinet_stop_cleans_only_this_generation_directory() {
            let root = std::env::temp_dir().join(format!(
                "vpt44-fortinet-clean-{}",
                &generation().unwrap()[..8]
            ));
            let runtime = root.join("run");
            let instance_dir = runtime.join(INSTANCE_DIRECTORY);
            let generation_dir = instance_dir.join("test-generation");
            let sibling_dir = instance_dir.join("other-generation");
            fs::create_dir_all(&generation_dir).unwrap();
            fs::create_dir_all(&sibling_dir).unwrap();
            let sibling_probe = sibling_dir.join("keep-me");
            fs::write(&sibling_probe, b"kept").unwrap();
            let launcher = inert_launcher(root.clone());
            let mut session = inert_session(&launcher, Backend::Fortinet, None);
            session.attempt.directory = true;
            let state = session.stop();
            assert_eq!(state, State::Stopped);
            assert!(
                !generation_dir.exists(),
                "teardown must remove only this generation's directory"
            );
            assert!(
                sibling_probe.is_file(),
                "teardown must not touch another generation's directory"
            );
        }

        #[test]
        fn a_second_capacity_loss_reopens_once_per_period() {
            let generation = generation().unwrap();
            let admissible = admissible_fixture(
                &generation,
                Ipv4Addr::new(192, 0, 2, 20),
                Ipv4Addr::new(10, 99, 0, 2),
            )
            .unwrap();
            let fixture = fixture_network(&admissible.receipt, false);
            let _calls = fixture.calls.clone();
            let root =
                std::env::temp_dir().join(format!("vpt44-proof-capacity-{}", &generation[..8]));
            let launcher = inert_launcher(root);
            let mut session = fixture_session(
                &generation,
                admissible.receipt,
                admissible.netns,
                std::collections::VecDeque::from(vec![loss(libc::ENOBUFS)]),
                &generation,
                &launcher,
                Some(fixture.run),
            );
            // One capacity loss in the period, then the second wake's drain.
            session.proof_tracker.as_mut().unwrap().note_loss(true);
            assert!(
                !session.process_observer_wake(Instant::now(), false),
                "the reopen path must not tear down"
            );
            let tracker = session.proof_tracker.as_ref().expect("tracker");
            assert!(
                tracker.reopen_used(),
                "the reopen is recorded once per period"
            );
            assert_eq!(
                tracker.capacity_losses(),
                0,
                "a reopen resets the loss counter"
            );
            assert!(
                session.current_proof.is_some(),
                "the reopen must launch a fresh round"
            );
            assert_eq!(
                session.observer.as_ref().expect("observer").sequence(),
                2,
                "the drain and the reopen bump the sequence"
            );
            let proof = session.current_proof.as_ref().expect("fresh round");
            assert!(
                wait_for_verdict(proof, Duration::from_secs(5)),
                "fresh round worker never wrote the verdict"
            );
            assert!(!session.process_completion_wake(Instant::now()));
            let tracker = session.proof_tracker.as_ref().expect("tracker");
            assert!(
                !tracker.reopen_used(),
                "a valid proof re-arms the reopen for the next period"
            );
            assert_eq!(tracker.capacity_losses(), 0);
            assert_eq!(tracker.failed_rounds(), 0);
        }

        #[test]
        fn a_single_capacity_loss_launches_a_fresh_round_without_reopening() {
            let generation = generation().unwrap();
            let admissible = admissible_fixture(
                &generation,
                Ipv4Addr::new(192, 0, 2, 20),
                Ipv4Addr::new(10, 99, 0, 2),
            )
            .unwrap();
            let fixture = fixture_network(&admissible.receipt, false);
            let _calls = fixture.calls.clone();
            let root =
                std::env::temp_dir().join(format!("vpt44-proof-single-loss-{}", &generation[..8]));
            let launcher = inert_launcher(root);
            let mut session = fixture_session(
                &generation,
                admissible.receipt,
                admissible.netns,
                std::collections::VecDeque::from(vec![loss(libc::ENOBUFS)]),
                &generation,
                &launcher,
                Some(fixture.run),
            );
            assert!(
                !session.process_observer_wake(Instant::now(), false),
                "a single loss must not tear down"
            );
            let tracker = session.proof_tracker.as_ref().expect("tracker");
            assert!(
                !tracker.reopen_used(),
                "a single capacity loss never reopens"
            );
            assert_eq!(tracker.capacity_losses(), 1);
            assert!(
                session.current_proof.is_some(),
                "a capacity loss launches a fresh round"
            );
            let proof = session.current_proof.as_ref().expect("fresh round");
            assert!(
                wait_for_verdict(proof, Duration::from_secs(5)),
                "fresh round worker never wrote the verdict"
            );
            assert!(!session.process_completion_wake(Instant::now()));
            let tracker = session.proof_tracker.as_ref().expect("tracker");
            assert_eq!(tracker.failed_rounds(), 0);
            assert_eq!(
                tracker.capacity_losses(),
                0,
                "a valid proof resets the loss counter"
            );
        }

        #[test]
        fn a_launch_without_a_receipt_does_nothing() {
            let generation = generation().unwrap();
            let root =
                std::env::temp_dir().join(format!("vpt44-proof-no-receipt-{}", &generation[..8]));
            let launcher = inert_launcher(root);
            let mut attempt = Attempt::new(Backend::Ipsec, generation.clone());
            attempt.receipt = None;
            let mut session = Session {
                launcher: &launcher,
                attempt,
                channel: None,
                peer: None,
                state: State::NetworkReady,
                approved: Vec::new(),
                observer: Some(
                    Observer::for_test((1, 2), &generation, 0, std::collections::VecDeque::new())
                        .unwrap(),
                ),
                proof_tracker: Some(ProofTracker::new(&generation, Instant::now())),
                current_proof: None,
                test_runner: None,
                proof_fixture: None,
            };
            assert!(
                !session.launch_proof(Instant::now()).unwrap(),
                "a session without a receipt must not launch a round"
            );
            assert!(session.current_proof.is_none());
        }

        // With no inert runner the production precheck applies: a session
        // without the in-memory Fortinet receipt or the minimal ActiveScope
        // must not launch the production round at all — no pipe, no thread,
        // no verdict. The seam's function is untouched: the clock and
        // cancellation tests keep their injected runner.
        #[test]
        fn a_fortinet_proof_without_the_in_memory_evidence_is_not_launched() {
            let root = std::env::temp_dir().join(format!(
                "vpt44-fortinet-no-evidence-{}",
                &generation().unwrap()[..8]
            ));
            let launcher = inert_launcher(root.clone());
            let mut session = inert_session(&launcher, Backend::Fortinet, None);
            assert!(
                !session
                    .spawn_proof("test-generation".to_owned(), 0, Instant::now())
                    .unwrap(),
                "a session without the in-memory receipt and ActiveScope must not launch the production round"
            );
            assert!(
                !session.proof_pending(),
                "a refused launch must leave no round in flight"
            );
        }

        #[test]
        fn prune_retries_after_the_pre_removal_validation_fails_and_keeps_the_stop_proof() {
            if !namespaced_in(
                "prune_retries_after_the_pre_removal_validation_fails_and_keeps_the_stop_proof",
                "tests::xfrm_tests",
            ) {
                return;
            }
            use crate::tunneld::protocol::CleanupState;
            let harness = Harness::new();
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let cleanup = Arc::new(Store::open(&harness.runtime).unwrap());
            let mut reservation = cleanup.reserve(1000).unwrap();
            let generation = reservation.generation().clone().as_str().to_owned();
            let directory = aged_receipt(&launcher, &harness, &generation, true);
            reservation.begin_network().unwrap();
            reservation.arm().unwrap();
            reservation.stopped().unwrap();
            let guard = NetworkLock::acquire_test(
                &harness.runtime,
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
            // This is the pre-removal validation failing (a directory that is
            // not private), not a removal syscall. The receipt and the
            // directory survive; the proof is untouched.
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
            launcher.prune_completed_receipts(&guard, Some(cleanup.as_ref()), None);
            assert!(directory.join(crate::tunneld::network::RECEIPT).is_file());
            assert!(directory.exists(), "not-private directory preserved");
            assert_eq!(
                cleanup.status(1000, reservation.generation()),
                CleanupState::Stopped,
                "the stop proof survives the skipped validation"
            );
            // Restored, the retry removes the receipt and the empty
            // directory; the durable stop proof is untouched.
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
            launcher.prune_completed_receipts(&guard, Some(cleanup.as_ref()), None);
            assert!(!directory.exists(), "aged complete receipt pruned");
            assert_eq!(
                cleanup.status(1000, reservation.generation()),
                CleanupState::Stopped,
                "the stop proof survives the retry"
            );
        }

        #[test]
        fn prune_retries_after_a_failed_remove_and_keeps_the_stop_proof() {
            if !namespaced_in(
                "prune_retries_after_a_failed_remove_and_keeps_the_stop_proof",
                "tests::xfrm_tests",
            ) {
                return;
            }
            use crate::tunneld::protocol::CleanupState;
            let harness = Harness::new();
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let cleanup = Arc::new(Store::open(&harness.runtime).unwrap());
            let mut reservation = cleanup.reserve(1000).unwrap();
            let generation = reservation.generation().clone().as_str().to_owned();
            let directory = aged_receipt(&launcher, &harness, &generation, true);
            reservation.begin_network().unwrap();
            reservation.arm().unwrap();
            reservation.stopped().unwrap();
            // A bind mount makes remove_file fail with EBUSY: the real removal
            // syscall cannot delete the mounted file.
            let source = harness.root.join("receipt-mount-source");
            fs::write(
                &source,
                fs::read(directory.join(crate::tunneld::network::RECEIPT)).unwrap(),
            )
            .unwrap();
            fs::set_permissions(&source, fs::Permissions::from_mode(0o600)).unwrap();
            let target = directory.join(crate::tunneld::network::RECEIPT);
            let cpath = |path: &Path| std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
            use std::os::unix::ffi::OsStrExt;
            // SAFETY: both paths are NUL-terminated and the other arguments are null.
            let mounted = unsafe {
                libc::mount(
                    cpath(&source).as_ptr(),
                    cpath(&target).as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                )
            };
            if mounted != 0 {
                let error = io::Error::last_os_error();
                assert!(
                    std::env::var_os("VPNT_REQUIRE_USERNS").is_none(),
                    "bind mounts are required here: {error}"
                );
                eprintln!("skipped: bind mounts are unavailable here: {error}");
                return;
            }
            let guard = NetworkLock::acquire_test(
                &harness.runtime,
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
            launcher.prune_completed_receipts(&guard, Some(cleanup.as_ref()), None);
            assert!(
                directory.join(crate::tunneld::network::RECEIPT).is_file(),
                "the receipt survives the failed removal"
            );
            assert!(directory.exists(), "not-empty directory preserved");
            assert_eq!(
                cleanup.status(1000, reservation.generation()),
                CleanupState::Stopped,
                "the stop proof survives the failure"
            );
            // SAFETY: target is a NUL-terminated mount point created above.
            assert_eq!(unsafe { libc::umount2(cpath(&target).as_ptr(), 0) }, 0);
            launcher.prune_completed_receipts(&guard, Some(cleanup.as_ref()), None);
            assert!(
                !directory.exists(),
                "aged complete receipt pruned after the retry"
            );
            assert_eq!(
                cleanup.status(1000, reservation.generation()),
                CleanupState::Stopped,
                "the stop proof survives the retry"
            );
        }

        /// Publish the witness for a receipt exactly the way the admission
        /// path does — save the durable receipt and publish without holding
        /// the guard.
        fn publish_witness(harness: &Harness, directory: &Path) {
            let guard = NetworkLock::acquire_test(
                &harness.runtime,
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
            let receipt = Receipt::load(directory, &guard).unwrap();
            let witness = witness::publish(
                directory,
                &receipt,
                Ipv4Addr::new(10, 99, 0, 2),
                Instant::now() + Duration::from_secs(2),
                &SetupCancellation::default(),
            )
            .unwrap();
            assert_eq!(
                witness.generation(),
                directory.file_name().unwrap().to_str().unwrap(),
                "the witness is bound to the generation directory"
            );
        }

        #[test]
        fn witness_is_conserved_after_acceptance_before_the_first_effect() {
            let name = "witness_is_conserved_after_acceptance_before_the_first_effect";
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            harness.flag("negotiated-route", true);
            let mut process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let (mut client, stream) = UnixStream::pair().unwrap();
            thread::scope(|scope| {
                let worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut client);
                client_credentials(&mut client);
                command(&mut client, b"{\"op\":\"status\"}\n", State::NetworkReady);
                command(&mut client, b"{\"op\":\"stop\"}\n", State::Stopped);
                drop(client);
                assert!(worker.join().is_ok());
            });
            assert!(process.0.wait().unwrap().success());
            assert!(harness.leases().is_empty());
            // The evidence is readable back, after the stop, from the
            // generation's private directory.
            let generations: Vec<String> = fs::read_dir(harness.runtime.join(INSTANCE_DIRECTORY))
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            assert_eq!(generations.len(), 1, "one generation directory");
            let directory = harness
                .runtime
                .join(INSTANCE_DIRECTORY)
                .join(&generations[0]);
            let guard = NetworkLock::acquire_test(
                &harness.runtime,
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
            let receipt = Receipt::load(&directory, &guard).unwrap();
            let found = witness::load(
                &directory,
                &guard,
                &receipt,
                Instant::now() + Duration::from_secs(2),
                &SetupCancellation::default(),
            )
            .unwrap()
            .expect("the witness is retained after the stop");
            let selected = [parse_cidr("10.20.0.0/16").unwrap()];
            assert_eq!(found.selectors(), &selected[..]);
            assert!(!directory.join(witness::WITNESS_TEMP).exists());
        }

        #[test]
        fn witness_publication_refusal_keeps_the_evidence_for_cleanup() {
            let name = "witness_publication_refusal_keeps_the_evidence_for_cleanup";
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            let harness = Harness::new();
            let policy = PolicyFixture::new();
            policy.install();
            // A one-shot refusal planted between the build and the write: the
            // admission fails at the durable publication with the accepted
            // evidence already retained.
            let mut process = supervisor(&harness);
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            launcher
                .witness_write_fault
                .store(true, std::sync::atomic::Ordering::SeqCst);
            // Barrier: the supervisor pauses just after the Start order and
            // before Established, so the residual objects are introduced
            // deterministically after the receipt is planned and before the
            // fixture's write is refused.
            harness.flag("pause-before-established", true);
            let (mut client, stream) = UnixStream::pair().unwrap();
            thread::scope(|scope| {
                let worker = scope.spawn(|| serve_fixture(stream, &policy.store, &launcher));
                client_prepare(&mut client);
                client_credentials(&mut client);
                wait_for_file(&harness.root.join("received-start"));
                // A residual owned ESP state and a residual policy bound to
                // the same accepted selector: the teardown must reverse both
                // through the retained evidence, and leave the independent
                // residual alone.
                {
                    let mut k = kernel.lock().unwrap();
                    k.leftover_policy = true;
                    k.orphan_states = [true, false, false];
                }
                fs::write(harness.root.join("allow-established"), b"").unwrap();
                // The refused publication is the setup error: the admission
                // is not accepted as NetworkReady.
                assert!(matches!(
                    response(&client),
                    Response::Error {
                        code: ErrorCode::Backend
                    }
                ));
                drop(client);
                assert!(worker.join().is_ok());
            });
            assert!(process.0.wait().unwrap().success());
            // The instance had to be stopped and its runtime drop-in reverted
            // even though the establishment failed.
            assert!(harness.root.join("instance-stopped").is_file());
            let log = harness.log();
            assert!(
                log.iter().any(|line| line.starts_with("stop -- ")),
                "unit stopped: {log:?}"
            );
            assert!(
                log.iter().any(|line| line.starts_with("revert -- ")),
                "runtime drop-in reverted: {log:?}"
            );
            // No network effect happened before the failure.
            {
                let k = kernel.lock().unwrap();
                assert_no_install(&k);
            }
            // The refused write published nothing.
            let generations: Vec<String> = fs::read_dir(harness.runtime.join(INSTANCE_DIRECTORY))
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            assert_eq!(generations.len(), 1, "one generation directory");
            let directory = harness
                .runtime
                .join(INSTANCE_DIRECTORY)
                .join(&generations[0]);
            assert!(
                !directory.join(witness::WITNESS).exists(),
                "the refused write publishes nothing"
            );
            assert!(
                !directory.join(witness::WITNESS_TEMP).exists(),
                "the refused write leaves no temp"
            );
            // The retained evidence is consumed in the cleanup after Stop:
            // the residual ESP state and the residual policy for the accepted
            // selector are deleted, and the independent residual policy is
            // never touched.
            let k = kernel.lock().unwrap();
            assert!(
                !k.leftover_policy,
                "the residual policy is deleted through the retained evidence"
            );
            assert_eq!(k.orphan_states, [false, false, false]);
            assert!(
                k.ops
                    .iter()
                    .any(|op| op.starts_with("xfrm policy delete index 17 dir out if_id 1")),
                "the evidence narrows the cleanup: {:?}",
                k.ops
            );
            assert!(
                !k.ops.iter().any(|op| {
                    op.starts_with("xfrm policy delete index 33")
                        || op.starts_with("xfrm policy delete index 49")
                }),
                "the independent residual policy is preserved: {:?}",
                k.ops
            );
            drop(k);
            // The teardown saved the receipt as proven.
            let guard = NetworkLock::acquire_test(
                &harness.runtime,
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
            assert!(
                Receipt::load(&directory, &guard).unwrap().complete,
                "the teardown proves the cleanup even though the write failed"
            );
            assert!(harness.leases().is_empty(), "the lease is withdrawn");
        }

        #[test]
        fn recovery_uses_only_the_witness_of_the_correct_generation() {
            let name = "recovery_uses_only_the_witness_of_the_correct_generation";
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            let harness = Harness::new();
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let witnessed = generation().unwrap();
            let witnessed_directory = aged_receipt(&launcher, &harness, &witnessed, false);
            publish_witness(&harness, &witnessed_directory);
            let unwitnessed = generation().unwrap();
            let unwitnessed_directory = aged_receipt(&launcher, &harness, &unwitnessed, false);
            launcher.recover_with(None).unwrap();
            let guard = NetworkLock::acquire_test(
                &harness.runtime,
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
            assert!(
                Receipt::load(&witnessed_directory, &guard)
                    .unwrap()
                    .complete,
                "the witnessed generation recovered"
            );
            assert!(
                Receipt::load(&unwitnessed_directory, &guard)
                    .unwrap()
                    .complete,
                "the unwitnessed generation used the compatible path"
            );
            assert!(
                witness::load(
                    &witnessed_directory,
                    &guard,
                    &Receipt::load(&witnessed_directory, &guard).unwrap(),
                    Instant::now() + Duration::from_secs(2),
                    &SetupCancellation::default(),
                )
                .unwrap()
                .is_some(),
                "the witnessed generation keeps its evidence"
            );
            assert!(!unwitnessed_directory.join(witness::WITNESS).exists());
        }

        #[test]
        fn recovery_retains_the_lease_when_the_witness_contradicts_the_plan() {
            let name = "recovery_retains_the_lease_when_the_witness_contradicts_the_plan";
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            let harness = Harness::new();
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let generation = generation().unwrap();
            let directory = aged_receipt(&launcher, &harness, &generation, false);
            publish_witness(&harness, &directory);
            let path = directory.join(witness::WITNESS);
            let mut document: serde_json::Value =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            document["boot"] = serde_json::json!("bogus-boot-id");
            fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
            {
                let guard = NetworkLock::acquire_test(
                    &harness.runtime,
                    Instant::now() + Duration::from_secs(1),
                )
                .unwrap();
                guard.register(&generation).unwrap();
            }
            assert_eq!(harness.leases(), [generation.as_str()]);
            assert!(launcher.recover_with(None).is_err());
            assert_eq!(
                harness.leases(),
                [generation.as_str()],
                "ambiguous evidence retains the lease"
            );
            let guard = NetworkLock::acquire_test(
                &harness.runtime,
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
            assert!(
                !Receipt::load(&directory, &guard).unwrap().complete,
                "the receipt is not complete after the failed proof"
            );
        }

        #[test]
        fn recovery_prefers_the_later_receipt_over_the_witness() {
            let name = "recovery_prefers_the_later_receipt_over_the_witness";
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            let harness = Harness::new();
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let generation = generation().unwrap();
            let directory = aged_receipt(&launcher, &harness, &generation, false);
            publish_witness(&harness, &directory);
            // A stale, contradictory witness: the cleanup must not be held
            // hostage by evidence from a different publication moment. The
            // later intact receipt governs alone in recovery.
            let witness_path = directory.join(witness::WITNESS);
            let mut evidence: serde_json::Value =
                serde_json::from_slice(&fs::read(&witness_path).unwrap()).unwrap();
            evidence["boot"] = serde_json::json!("bogus-boot-id");
            fs::write(&witness_path, serde_json::to_vec(&evidence).unwrap()).unwrap();
            // The disk receipt is "later": it carries effect signals and no
            // longer precedes the publication moment — the receipt stands
            // alone and the witness is not consulted for it.
            let path = directory.join(crate::tunneld::network::RECEIPT);
            let bytes = fs::read(&path).unwrap();
            let mut document: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            document["vip"] = serde_json::json!("10.99.0.2");
            document["creating"] = serde_json::json!(true);
            document["routes_intended"] = serde_json::json!(2);
            document["address_intended"] = serde_json::json!(true);
            document["confirmed"] = serde_json::json!(true);
            fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
            launcher.recover_with(None).unwrap();
            let guard = NetworkLock::acquire_test(
                &harness.runtime,
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
            let receipt = Receipt::load(&directory, &guard).unwrap();
            assert!(
                receipt.complete,
                "the later receipt stands alone through the recovery"
            );
            assert!(
                directory.join(witness::WITNESS).is_file(),
                "the stale witness is left alone for the prune to remove"
            );
        }

        #[test]
        fn old_receipts_without_a_witness_use_the_compatible_path() {
            let name = "old_receipts_without_a_witness_use_the_compatible_path";
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            let harness = Harness::new();
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let generation = generation().unwrap();
            let directory = aged_receipt(&launcher, &harness, &generation, false);
            assert!(!directory.join(witness::WITNESS).exists());
            launcher.recover_with(None).unwrap();
            let guard = NetworkLock::acquire_test(
                &harness.runtime,
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
            assert!(
                Receipt::load(&directory, &guard).unwrap().complete,
                "an old receipt with no witness completes through the existing path"
            );
            assert!(!directory.join(witness::WITNESS).exists());
        }

        #[test]
        fn prune_removes_the_known_witness_and_temp_before_the_receipt() {
            let name = "prune_removes_the_known_witness_and_temp_before_the_receipt";
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            let harness = Harness::new();
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let generation = generation().unwrap();
            let directory = aged_receipt(&launcher, &harness, &generation, true);
            publish_witness(&harness, &directory);
            fs::write(directory.join(witness::WITNESS_TEMP), b"junk").unwrap();
            fs::write(directory.join("helper.json"), b"{}").unwrap();
            let guard = NetworkLock::acquire_test(
                &harness.runtime,
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
            launcher.prune_completed_receipts(&guard, None, None);
            assert!(
                !directory.join(witness::WITNESS).exists(),
                "the witness is removed before the receipt"
            );
            assert!(
                !directory.join(witness::WITNESS_TEMP).exists(),
                "the temp is removed before the receipt"
            );
            assert!(
                !directory.join(crate::tunneld::network::RECEIPT).exists(),
                "the eligible receipt is removed"
            );
            assert!(
                directory.join("helper.json").is_file(),
                "unknown names are never touched"
            );
        }

        #[test]
        fn prune_retries_after_the_witness_removal_fails_and_preserves_the_receipt() {
            let name = "prune_retries_after_the_witness_removal_fails_and_preserves_the_receipt";
            if !namespaced_in(name, "tests::xfrm_tests") {
                return;
            }
            let harness = Harness::new();
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let generation = generation().unwrap();
            let directory = aged_receipt(&launcher, &harness, &generation, true);
            publish_witness(&harness, &directory);
            // A witness that cannot be unlinked (a directory): the removal
            // fails and the receipt must survive for the next prune pass.
            let witness_path = directory.join(witness::WITNESS);
            fs::remove_file(&witness_path).unwrap();
            fs::create_dir(&witness_path).unwrap();
            let guard = NetworkLock::acquire_test(
                &harness.runtime,
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
            launcher.prune_completed_receipts(&guard, None, None);
            assert!(
                directory.join(crate::tunneld::network::RECEIPT).is_file(),
                "the receipt survives the failed witness removal"
            );
            assert!(
                directory.join(witness::WITNESS).is_dir(),
                "the broken witness is preserved"
            );
            // Restored, the retry converges.
            fs::remove_dir(&witness_path).unwrap();
            launcher.prune_completed_receipts(&guard, None, None);
            assert!(
                !directory.exists(),
                "witness, temp and receipt are removed after the retry"
            );
        }

        #[test]
        fn prune_observes_cancellation_and_writes_nothing() {
            if !namespaced_in(
                "prune_observes_cancellation_and_writes_nothing",
                "tests::xfrm_tests",
            ) {
                return;
            }
            let harness = Harness::new();
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let first_directory = aged_receipt(&launcher, &harness, &generation().unwrap(), true);
            let second_directory = aged_receipt(&launcher, &harness, &generation().unwrap(), true);
            let cancel = SetupCancellation::default();
            cancel.cancel();
            let guard = NetworkLock::acquire_test(
                &harness.runtime,
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
            launcher.prune_completed_receipts(&guard, None, Some(&cancel));
            assert!(
                first_directory.exists(),
                "cancellation stops the first iteration"
            );
            assert!(
                second_directory.exists(),
                "cancellation stops the whole batch"
            );
        }

        #[test]
        fn prune_keeps_pending_and_prepared_store_records_out_of_the_way() {
            if !namespaced_in(
                "prune_keeps_pending_and_prepared_store_records_out_of_the_way",
                "tests::xfrm_tests",
            ) {
                return;
            }
            let harness = Harness::new();
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            let cleanup = Arc::new(Store::open(&harness.runtime).unwrap());
            let prepared_reservation = cleanup.reserve(1000).unwrap();
            let prepared_generation = prepared_reservation
                .generation()
                .clone()
                .as_str()
                .to_owned();
            // Preserve the prepared record untouched (drop without arming).
            std::mem::forget(prepared_reservation);
            let prepared_directory = aged_receipt(&launcher, &harness, &prepared_generation, true);
            let mut pending_reservation = cleanup.reserve(1000).unwrap();
            let pending_generation = pending_reservation.generation().clone().as_str().to_owned();
            pending_reservation.begin_network().unwrap();
            pending_reservation.arm().unwrap();
            let pending_directory = aged_receipt(&launcher, &harness, &pending_generation, true);
            // The prepared record is kept, and the pending one too: neither
            // is a durable Stopped proof.
            let guard = NetworkLock::acquire_test(
                &harness.runtime,
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
            launcher.prune_completed_receipts(&guard, Some(cleanup.as_ref()), None);
            assert!(
                prepared_directory
                    .join(crate::tunneld::network::RECEIPT)
                    .is_file(),
                "prepared record keeps the receipt"
            );
            assert!(
                pending_directory
                    .join(crate::tunneld::network::RECEIPT)
                    .is_file(),
                "pending record keeps the receipt"
            );
        }

        #[test]
        fn prune_removes_only_the_fortinet_receipt_for_a_proven_stop() {
            if !namespaced_in(
                "prune_removes_only_the_fortinet_receipt_for_a_proven_stop",
                "tests::xfrm_tests",
            ) {
                return;
            }
            use crate::tunneld::{fortinet_network::fixture, protocol::CleanupState};
            let harness = Harness::new();
            let kernel = Arc::new(Mutex::new(fixture::Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.fortinet = fixture::network(kernel.clone(), Some(harness.runtime.clone()));
            // A real store wired into the launcher, the same way
            // `Launcher::system` sets it: the admission or recovery path
            // hands it to the prune. Reserve, then walk the formal
            // in-memory transitions to a durable Stopped proof.
            let cleanup = Arc::new(Store::open(&harness.runtime).unwrap());
            let mut reservation = cleanup.reserve(1000).unwrap();
            let generation = reservation.generation().clone().as_str().to_owned();
            launcher.cleanup = Some(cleanup.clone());
            let directory = aged_fortinet_receipt(&launcher, &harness, &generation, true);
            reservation.begin_network().unwrap();
            reservation.arm().unwrap();
            reservation.stopped().unwrap();
            // A neighbor in the directory must survive the prune.
            fs::write(directory.join("helper.json"), b"{}").unwrap();
            // The production recovery path, with the launcher's store.
            launcher
                .recover_and_prune(launcher.cleanup.as_deref())
                .unwrap();
            assert!(
                !directory
                    .join(crate::tunneld::fortinet_network::RECEIPT)
                    .exists(),
                "the prune removes only the Fortinet receipt name"
            );
            assert!(
                directory.join("helper.json").is_file(),
                "the neighbor file survives the prune"
            );
            assert!(
                directory.exists(),
                "the directory survives while it holds a neighbor"
            );
            assert_eq!(
                cleanup.status(1000, reservation.generation()),
                CleanupState::Stopped,
                "the stop proof survives the prune"
            );
        }

        #[test]
        fn prune_preserves_both_receipts_when_one_directory_holds_two() {
            if !namespaced_in(
                "prune_preserves_both_receipts_when_one_directory_holds_two",
                "tests::xfrm_tests",
            ) {
                return;
            }
            use crate::tunneld::fortinet_network::fixture;
            let harness = Harness::new();
            let kernel = Arc::new(Mutex::new(Kernel::default()));
            let fortinet_kernel = Arc::new(Mutex::new(fixture::Kernel::default()));
            let mut launcher = harness.launcher(false);
            launcher.xfrm = fake_network(harness.runtime.clone(), kernel.clone());
            launcher.fortinet =
                fixture::network(fortinet_kernel.clone(), Some(harness.runtime.clone()));
            let generation = generation().unwrap();
            // The IPsec receipt, built through the fixture builder.
            let directory = aged_receipt(&launcher, &harness, &generation, true);
            // The Fortinet receipt in the same directory: each one valid on
            // its own, with the same directory identity.
            let guard = NetworkLock::acquire_test(
                &harness.runtime,
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
            let grant =
                fortinet_network::Grant::from_entry(&fixture::entry(&[], &[], &[])).unwrap();
            let mut fortinet = launcher
                .fortinet
                .plan(&guard, &generation, Ipv4Addr::new(192, 0, 2, 20), &grant)
                .unwrap();
            fortinet.complete = true;
            fortinet.save(&directory, &guard).unwrap();
            // The fixture's proof: both receipts load and validate against
            // the directory before the direct prune runs. Preservation must
            // come from the incomplete receipt set, not from a receipt that
            // cannot be read.
            assert!(Receipt::load(&directory, &guard).is_ok());
            assert!(fortinet_network::Receipt::load(&directory, &guard).is_ok());
            launcher.prune_completed_receipts(&guard, None, None);
            assert!(
                directory.join(crate::tunneld::network::RECEIPT).is_file(),
                "the IPsec receipt is preserved"
            );
            assert!(
                directory
                    .join(crate::tunneld::fortinet_network::RECEIPT)
                    .is_file(),
                "the Fortinet receipt is preserved"
            );
            assert!(directory.exists(), "the directory survives the prune");
        }
    }
}
