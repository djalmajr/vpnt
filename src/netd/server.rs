//! Linux netd socket admission, interface reservations, and session cleanup.
use super::{
    iproute::{Backend, Egress, Existing, IpRoute, PartialCreate},
    protocol::{
        Config, ErrorCode, Request, Response, Route, TunName, VERSION, encode_response,
        parse_request, read_line, supported_transport,
    },
};
use crate::{
    helper::local_socket::peer_uid,
    netlease::{
        LeaseClaim, LeaseKind, LeaseScope, LeaseState, NetworkGuard, NetworkLock, RouteRange,
    },
};
use std::{
    collections::{HashMap, HashSet},
    ffi::{CString, OsString},
    fs::{self, DirBuilder},
    io::{self, BufReader, Read, Write},
    net::Ipv4Addr,
    num::NonZeroU32,
    os::{
        fd::FromRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Component, Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const FRAME_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const NETWORK_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const OPEN_LOCK_TIMEOUT: Duration = Duration::from_secs(4);
const RETRY_BUDGET: Duration = Duration::from_secs(2);
const RETRY_ITEM_PAUSE: Duration = Duration::from_millis(50);

fn retry_delays() -> impl Iterator<Item = Duration> {
    [250, 500, 1000, 2000]
        .into_iter()
        .chain(std::iter::repeat(5000))
        .map(Duration::from_millis)
}

fn admit(uid: u32) -> Result<(), ErrorCode> {
    if uid == 0 {
        Err(ErrorCode::NotOwned)
    } else {
        Ok(())
    }
}

/// Clean up previously marked links. Return links whose deletion failed so the
/// server can keep their names reserved and retry after startup.
#[doc(hidden)]
pub fn cleanup_startup(backend: &impl Backend) -> io::Result<Vec<TunName>> {
    let mut pending = Vec::new();
    for entry in backend.existing()? {
        if !entry.owned {
            log_tun("startup_name_conflict", 0, &entry.name);
        } else if backend.delete_tun(&entry.name).is_err() {
            log_tun("startup_delete_failed", 0, &entry.name);
            pending.push(entry.name);
        }
    }
    Ok(pending)
}

/// Check kernel ownership under the shared network lock before admitting a
/// new tunnel. An owned link remains a receipt even across a netd restart.
pub fn ovpn_present(backend: &impl Backend) -> io::Result<bool> {
    Ok(backend.existing()?.iter().any(|entry| entry.owned))
}

#[derive(Clone, Copy)]
enum CleanupProof {
    Marked,
    // Process-local evidence. After restart an unmarked link is reported
    // as a name conflict and will not be deleted.
    Created { ifindex: NonZeroU32 },
}
impl CleanupProof {
    fn matches(self, entry: &Existing) -> bool {
        match self {
            Self::Marked => entry.owned,
            Self::Created { ifindex } => entry.is_tun && entry.ifindex == ifindex,
        }
    }
}

enum RetryOutcome {
    Deadline,
    Unattempted,
    NoDeletion,
    Deleted,
}

/// One entry of the cleanup queue: the proof that authorizes the deletion and
/// the generation this deferral was queued under. An entry leaves the queue
/// only after the pass proved the link deleted or absent and withdrew the
/// marker, so "this generation is gone" is itself the proof of a completed
/// withdrawal — and a later entry under the same name never speaks for the
/// generation a session holds.
#[derive(Clone, Copy)]
struct PendingCleanup {
    proof: CleanupProof,
    generation: u64,
}

pub(super) struct Server<B> {
    backend: B,
    reserved: Mutex<HashSet<TunName>>,
    active: Mutex<HashMap<u32, usize>>,
    pending: Mutex<HashMap<TunName, PendingCleanup>>,
    cleanup_generation: AtomicU64,
    retry_running: AtomicBool,
    lock_timeout: Duration,
    open_lock_timeout: Duration,
    #[cfg(test)]
    network_directory: Option<PathBuf>,
    hello_timeout: Duration,
    idle_timeout: Duration,
    frame_timeout: Duration,
}
impl<B: Backend + 'static> Server<B> {
    pub(super) fn new(backend: B, hello_timeout: Duration) -> Self {
        Self {
            backend,
            reserved: Mutex::new(HashSet::new()),
            active: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            cleanup_generation: AtomicU64::new(1),
            retry_running: AtomicBool::new(false),
            lock_timeout: NETWORK_LOCK_TIMEOUT,
            open_lock_timeout: OPEN_LOCK_TIMEOUT,
            #[cfg(test)]
            network_directory: None,
            hello_timeout,
            idle_timeout: IDLE_TIMEOUT,
            frame_timeout: FRAME_TIMEOUT,
        }
    }
    fn network_lock(&self, deadline: Instant) -> io::Result<NetworkGuard> {
        #[cfg(test)]
        if let Some(directory) = &self.network_directory {
            return NetworkLock::acquire_test(directory, deadline);
        }
        NetworkLock::acquire(deadline)
    }

    fn lock_deadline(&self) -> Instant {
        Instant::now() + self.lock_timeout
    }

    fn request_lock(&self, deadline: Instant) -> Result<NetworkGuard, ErrorCode> {
        self.network_lock(deadline)
            .map_err(|error| network_error("network_lock_failed", error))
    }

    fn startup(&self) -> io::Result<()> {
        let lock = self.network_lock(self.lock_deadline())?;
        let pending = cleanup_startup(&self.backend)?;
        self.reserved
            .lock()
            .expect("reservation mutex")
            .extend(pending.iter().cloned());
        self.pending
            .lock()
            .expect("pending mutex")
            .extend(pending.into_iter().map(|name| {
                (
                    name,
                    PendingCleanup {
                        proof: CleanupProof::Marked,
                        generation: self.next_generation(),
                    },
                )
            }));
        if let Err(error) = self.sweep_stale_leases(&lock) {
            // An unverifiable registry keeps blocking admission; startup does
            // not delete anything it cannot prove helper-owned.
            let _ = writeln!(io::stderr().lock(), "lease_sweep_failed: {error}");
        }
        Ok(())
    }

    /// Names this helper owns or is cleaning up: reservations cover created,
    /// deferred and pending-cleanup TUNs, and TUN names are also the keys of
    /// this helper's lease claims.
    fn lease_names(&self) -> HashSet<String> {
        self.reserved
            .lock()
            .expect("reservation mutex")
            .iter()
            .map(|name| name.as_str().to_owned())
            .collect()
    }

    /// After startup link cleanup, withdraw markers in the helper's own TUN
    /// name namespace whose link provably does not exist and is not reserved
    /// for a cleanup retry. A name alone never authorizes removal: a live or
    /// unresolved link keeps its marker, and tunneld generation markers
    /// (non-TUN keys of any payload) are never touched.
    fn sweep_stale_leases(&self, lock: &NetworkGuard) -> io::Result<()> {
        let state = lock.lease_state()?;
        let existing = self.backend.existing()?;
        let reserved = self.lease_names();
        let stale = state
            .ready
            .iter()
            .filter(|claim| claim.kind == LeaseKind::Openvpn)
            .map(|claim| claim.name.as_str())
            .chain(state.pending.iter().map(String::as_str))
            .chain(state.malformed.iter().map(String::as_str))
            .filter(|key| TunName::parse(key).is_ok())
            .filter(|key| {
                !existing.iter().any(|entry| entry.name.as_str() == *key)
                    && !reserved.contains(*key)
            })
            .collect::<Vec<_>>();
        for key in stale {
            lock.withdraw(key)?;
            log_tun(
                "lease_stale_withdrawn",
                0,
                &TunName::parse(key).expect("filtered name"),
            );
        }
        Ok(())
    }

    /// Kernel identity of the owned, marked TUN for this name. Reads the
    /// inventory; call only while holding the network lock.
    fn verified_ifindex(&self, name: &TunName) -> Option<NonZeroU32> {
        self.backend
            .existing()
            .ok()?
            .into_iter()
            .find(|entry| &entry.name == name)
            .filter(|entry| entry.owned && entry.is_tun)
            .map(|entry| entry.ifindex)
    }

    /// Kernel-and-wire proof that this configuration could share the FIB:
    /// the observed transport resolves through the kernel to a usable
    /// unicast gateway egressing on a device outside every vpnt-managed
    /// family, the observation is unambiguous, and the owned link identity
    /// is verifiable. The pushed and connected ranges must not capture the
    /// configuration's own physical facts. Every gap (old client without
    /// the observation, missing route, wrong or ambiguous observation,
    /// hostile kernel data, self-capturing routes, unmarked or replaced
    /// link) means "no sharing", never a failed singleton configure. The
    /// scope is a candidate for the pre-write conflict check; publishing
    /// additionally requires the post-write verification of the returned
    /// pre-write identity, the previously published identity, and the
    /// still-equal transport egress.
    fn transport_candidate(
        &self,
        config: &Config,
        verified: Option<NonZeroU32>,
        published: Option<NonZeroU32>,
    ) -> Option<(LeaseScope, NonZeroU32, Option<NonZeroU32>, Egress)> {
        let transport = config.transport?;
        let verified = verified?;
        let egress = self.backend.transport_egress(transport).ok().flatten()?;
        let reserved = self.reserved.lock().expect("reservation mutex");
        if is_vpnt_managed_device(&egress.dev)
            || reserved.iter().any(|name| name.as_str() == egress.dev)
        {
            drop(reserved);
            log_tun("transport_egress_wrong_device", 0, &config.name);
            return None;
        }
        drop(reserved);
        let gateway = match egress.via {
            Some(via) if supported_transport(via) => via,
            Some(_) => {
                log_tun("transport_egress_unusable_gateway", 0, &config.name);
                return None;
            }
            None => transport,
        };
        // The remote endpoint, the kernel-proved IPv4 preferred source and
        // the optional next hop are physical gateway facts: they join the
        // protected gateway list and are never ranges routed into the TUN.
        let mut facts = vec![transport];
        if gateway != transport {
            facts.push(gateway);
        }
        if let Some(src) = egress.src.filter(|src| supported_transport(*src))
            && !facts.contains(&src)
        {
            facts.push(src);
        }
        let scope = scope_from(config, &facts, verified)?;
        Some((scope, verified, published, egress))
    }
    fn retry_pending(self: &Arc<Self>) {
        {
            let pending = self.pending.lock().expect("pending mutex");
            if pending.is_empty() || self.retry_running.swap(true, Ordering::Relaxed) {
                return;
            }
        }
        let server = Arc::downgrade(self);
        if let Err(error) = thread::Builder::new().spawn(move || {
            let mut resume = None;
            let mut delays = retry_delays();
            loop {
                thread::sleep(delays.next().expect("retry delays never end"));
                let Some(server) = server.upgrade() else {
                    break;
                };
                if !server.retry_needed() {
                    break;
                }
                if server.retry_background_pass(&mut resume) {
                    delays = retry_delays();
                }
                if !server.retry_needed() {
                    break;
                }
            }
        }) {
            let _pending = self.pending.lock().expect("pending mutex");
            self.retry_running.store(false, Ordering::Relaxed);
            network_error("cleanup_worker_failed", error);
        }
    }

    fn retry_needed(&self) -> bool {
        let pending = self.pending.lock().expect("pending mutex");
        if pending.is_empty() {
            // Serialize relinquishing the worker with enqueue and startup so a
            // concurrent deferral either has a worker or starts a new one.
            self.retry_running.store(false, Ordering::Relaxed);
            return false;
        }
        true
    }

    fn pending_names(&self) -> Vec<TunName> {
        let mut names: Vec<_> = self
            .pending
            .lock()
            .expect("pending mutex")
            .keys()
            .cloned()
            .collect();
        names.sort_unstable_by(|left, right| left.as_str().cmp(right.as_str()));
        names
    }

    fn retry_background_pass(&self, resume: &mut Option<TunName>) -> bool {
        let names = self.pending_names();
        let mut unattempted = None;
        let mut deleted = false;
        for remaining in (0..names.len()).rev() {
            // If the cursor was cleared by inline cleanup, use its successor.
            let index = resume.as_ref().map_or(0, |name| {
                names.partition_point(|pending| pending.as_str() < name.as_str())
            }) % names.len();
            let name = &names[index];
            let Ok(lock) = self.request_lock(Instant::now() + self.open_lock_timeout) else {
                *resume = Some(name.clone());
                return false;
            };
            // Hold the guard for one item: inventory, DNS revert and link
            // deletion, each bounded by the backend's command timeout.
            let outcome = self.retry_item(&lock, name, None);
            drop(lock);

            match outcome {
                RetryOutcome::Deleted => deleted = true,
                RetryOutcome::Unattempted => {
                    unattempted.get_or_insert(name);
                }
                RetryOutcome::NoDeletion | RetryOutcome::Deadline => {}
            }
            *resume = Some(names[(index + 1) % names.len()].clone());
            if remaining > 0 {
                thread::sleep(RETRY_ITEM_PAUSE);
            }
        }
        if let Some(name) = unattempted {
            *resume = Some(name.clone());
        }
        deleted
    }

    fn retry_inline(&self, lock: &NetworkGuard, deadline: Instant) {
        let deadline = deadline.min(Instant::now() + self.backend.retry_wait());
        for name in self.pending_names() {
            if let RetryOutcome::Deadline = self.retry_item(lock, &name, Some(deadline)) {
                break;
            }
        }
    }

    fn retry_item(
        &self,
        lock: &NetworkGuard,
        name: &TunName,
        deadline: Option<Instant>,
    ) -> RetryOutcome {
        if deadline.is_some_and(|end| Instant::now() >= end) {
            return RetryOutcome::Deadline;
        }
        let Some(entry) = self
            .pending
            .lock()
            .expect("pending mutex")
            .get(name)
            .copied()
        else {
            return RetryOutcome::NoDeletion;
        };
        let proof = entry.proof;
        let Ok(existing) = self.backend.existing() else {
            log_tun("cleanup_inventory_failed", 0, name);
            return RetryOutcome::Unattempted;
        };
        let deleted = match existing.iter().find(|entry| entry.name == *name) {
            Some(entry) if !proof.matches(entry) => {
                log_tun("cleanup_name_conflict", 0, name);
                return RetryOutcome::Unattempted;
            }
            Some(_) if deadline.is_some_and(|end| Instant::now() >= end) => {
                return RetryOutcome::Deadline;
            }
            Some(_) => {
                if self.backend.delete_tun(name).is_err() {
                    log_tun("cleanup_retry_failed", 0, name);
                    return RetryOutcome::NoDeletion;
                }
                true
            }
            None => false,
        };
        // The lease may go only now that this pass proved the link deleted
        // or absent. A withdrawal failure keeps the entry for the next pass
        // (the link check then proves absence again, so it converges).
        if let Err(error) = lock.withdraw(name.as_str()) {
            log_tun("lease_withdraw_failed", 0, name);
            let _ = writeln!(io::stderr().lock(), "lease_withdraw_failed: {error}");
            return RetryOutcome::Unattempted;
        }
        self.pending.lock().expect("pending mutex").remove(name);
        self.release(name);
        log_tun("cleanup_released", 0, name);
        if deleted {
            RetryOutcome::Deleted
        } else {
            RetryOutcome::NoDeletion
        }
    }
    pub(super) fn dispatch(
        self: &Arc<Self>,
        stream: UnixStream,
        identify: impl FnOnce(&UnixStream) -> io::Result<u32> + Send + 'static,
    ) -> Option<thread::JoinHandle<()>> {
        let accepted = Instant::now();
        let uid = identify(&stream).ok()?;
        {
            let mut active = self.active.lock().expect("connection count mutex");
            if active.values().sum::<usize>() >= 8 || active.get(&uid).copied().unwrap_or(0) >= 2 {
                return None;
            }
            *active.entry(uid).or_default() += 1;
        }
        let slot = OwnedSlot {
            server: Arc::clone(self),
            uid,
        };
        thread::Builder::new()
            .spawn(move || {
                if admit(uid).is_ok() {
                    slot.server.retry_pending();
                }
                let _ = slot.server.session(&stream, uid, accepted);
            })
            .ok()
    }
    fn session(
        self: &Arc<Self>,
        mut stream: &UnixStream,
        uid: u32,
        accepted: Instant,
    ) -> io::Result<()> {
        stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
        if let Err(error) = admit(uid) {
            return reply(stream, Response::Error(error));
        }
        let mut reader = BufReader::new(SessionReader {
            stream,
            deadline: None,
            frame_start: None,
            last_read: None,
            frame_timeout: self.frame_timeout,
        });
        let hello = read_frame(&mut reader, Some(accepted + self.hello_timeout))?;
        if hello.is_empty() {
            return Ok(());
        }
        let mut last_request = Instant::now();
        let version = match parse_request(&hello) {
            // Echo exactly the version accepted for this session.
            Ok(Request::Hello { version }) => {
                reply(stream, Response::Version(version))?;
                version
            }
            Err(ErrorCode::UnsupportedVersion) => {
                return reply(stream, Response::Error(ErrorCode::UnsupportedVersion));
            }
            _ => return reply(stream, Response::Error(ErrorCode::BadRequest)),
        };
        let mut lease = Session {
            server: self,
            uid,
            version,
            owned: Vec::new(),
            close_failed: Vec::new(),
            delegated: HashMap::new(),
        };
        loop {
            let idle = lease
                .owned
                .is_empty()
                .then(|| last_request + self.idle_timeout);
            let line = read_frame(&mut reader, idle)?;
            last_request = Instant::now();
            if line.is_empty() {
                return Ok(());
            }
            let request = match parse_request(&line) {
                Ok(request) => request,
                Err(error) => return reply(stream, Response::Error(error)),
            };
            stream.write_all(&encode_response(&lease.handle(request)))?;
        }
    }
    /// Pick a name, seed the protective lease marker and create the inert
    /// TUN, all under the caller's network lock. The marker precedes the
    /// create so a crash can never leave a link without its entry; a failed
    /// create rolls the marker back with the name reservation.
    fn create(
        &self,
        lock: &NetworkGuard,
        uid: u32,
        delegated: &HashMap<TunName, u64>,
    ) -> Result<TunName, ErrorCode> {
        let existing = self.backend.existing().map_err(|_| ErrorCode::Backend)?;
        // Snapshot the registry after any inline retry ran: it just may have
        // withdrawn a completed cleanup, freeing that name for reuse.
        let state = lock
            .lease_state()
            .map_err(|error| network_error("lease_registry_failed", error))?;
        let mut reserved = self.reserved.lock().expect("reservation mutex");
        let taken: HashSet<&str> = state
            .ready
            .iter()
            .map(|claim| claim.name.as_str())
            .chain(state.pending.iter().map(String::as_str))
            .chain(state.malformed.iter().map(String::as_str))
            .collect();
        let name = (0..100)
            .map(|index| TunName::parse(&format!("vpnt{index}")).expect("generated name"))
            .find(|name| {
                !reserved.contains(name)
                    && !delegated.contains_key(name)
                    && !taken.contains(name.as_str())
                    && !existing.iter().any(|entry| &entry.name == name)
            })
            .ok_or(ErrorCode::Limit)?;
        reserved.insert(name.clone());
        drop(reserved);
        lock.register(name.as_str())
            .map_err(|error| network_error("lease_register_failed", error))?;
        if let Err(error) = self.backend.create_tun(&name, uid) {
            if let Some(partial) = error
                .get_ref()
                .and_then(|source| source.downcast_ref::<PartialCreate>())
            {
                self.defer(
                    &name,
                    CleanupProof::Created {
                        ifindex: partial.ifindex,
                    },
                );
                log_tun("create_cleanup_pending", uid, &name);
            } else {
                withdraw_quiet(lock, &name, uid);
                self.release(&name);
                log_tun("create_failed", uid, &name);
            }
            return Err(ErrorCode::Backend);
        }
        log_tun("created", uid, &name);
        Ok(name)
    }
    /// Queue one cleanup and name the generation it was queued under.
    fn defer(&self, name: &TunName, proof: CleanupProof) -> u64 {
        let generation = self.next_generation();
        self.pending
            .lock()
            .expect("pending mutex")
            .insert(name.clone(), PendingCleanup { proof, generation });
        generation
    }
    fn next_generation(&self) -> u64 {
        self.cleanup_generation.fetch_add(1, Ordering::Relaxed)
    }
    /// True while this exact deferral is still owed a proven pass. A queue
    /// entry of another generation means ours already converged.
    fn cleanup_pending(&self, name: &TunName, generation: u64) -> bool {
        self.pending
            .lock()
            .expect("pending mutex")
            .get(name)
            .is_some_and(|entry| entry.generation == generation)
    }
    fn release(&self, name: &TunName) {
        self.reserved
            .lock()
            .expect("reservation mutex")
            .remove(name);
    }
}
struct OwnedSlot<B> {
    server: Arc<Server<B>>,
    uid: u32,
}
impl<B> Drop for OwnedSlot<B> {
    fn drop(&mut self) {
        let mut active = self.server.active.lock().expect("connection count mutex");
        let count = active.get_mut(&self.uid).expect("allocated slot");
        *count -= 1;
        if *count == 0 {
            active.remove(&self.uid);
        }
    }
}

struct SessionReader<'a> {
    stream: &'a UnixStream,
    deadline: Option<Instant>,
    frame_start: Option<Instant>,
    last_read: Option<Instant>,
    frame_timeout: Duration,
}
impl SessionReader<'_> {
    fn remaining(&self) -> io::Result<Option<Duration>> {
        let frame_limit = self.frame_start.map(|start| start + self.frame_timeout);
        let deadline = self.deadline.into_iter().chain(frame_limit).min();
        deadline
            .map(|deadline| {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                Ok(remaining)
            })
            .transpose()
    }
}
impl Read for SessionReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(self.remaining()?)?;
        let count = self.stream.read(buffer)?;
        self.remaining()?;
        if count != 0 {
            let now = Instant::now();
            self.last_read = Some(now);
            self.frame_start.get_or_insert(now);
        }
        Ok(count)
    }
}
fn read_frame(
    reader: &mut BufReader<SessionReader<'_>>,
    deadline: Option<Instant>,
) -> io::Result<Vec<u8>> {
    // Bytes already buffered with their terminator completed on the last read.
    // Time spent processing the preceding request does not make that line partial.
    if reader.buffer().contains(&b'\n') {
        return read_line(reader);
    }
    let buffered = !reader.buffer().is_empty();
    let state = reader.get_mut();
    state.deadline = deadline;
    state.frame_start = if buffered { state.last_read } else { None };
    state.remaining()?;
    read_line(reader)
}
fn reply(mut stream: &UnixStream, response: Response) -> io::Result<()> {
    stream.write_all(&encode_response(&response))
}
fn log_tun(event: &str, uid: u32, name: &TunName) {
    // A closed journal stream must not interrupt resource cleanup.
    let _ = writeln!(io::stderr().lock(), "{event} uid={uid} tun={name}");
}

fn network_error(event: &str, error: io::Error) -> ErrorCode {
    let _ = writeln!(io::stderr().lock(), "{event}: {error}");
    ErrorCode::Backend
}

fn error_code_reason(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::BadRequest => "bad_request",
        ErrorCode::UnsupportedVersion => "unsupported_version",
        ErrorCode::NotOwned => "not_owned",
        ErrorCode::Limit => "limit",
        ErrorCode::InvalidAddress => "invalid_address",
        ErrorCode::InvalidRoute => "invalid_route",
        ErrorCode::RouteConflict => "route_conflict",
        ErrorCode::InvalidDns => "invalid_dns",
        ErrorCode::Backend => "backend",
    }
}
fn registry_blocker(state: &LeaseState, own: &HashSet<String>) -> Option<(String, String)> {
    if let Some(name) = state.malformed.iter().find(|name| !own.contains(*name)) {
        return Some((name.clone(), "malformed".to_owned()));
    }
    if let Some(name) = state.pending.iter().find(|name| !own.contains(*name)) {
        return Some((name.clone(), "pending".to_owned()));
    }
    state
        .ready
        .iter()
        .find(|claim| claim.kind == LeaseKind::Openvpn && !own.contains(&claim.name))
        .map(|claim| (claim.name.clone(), claim.kind.as_str().to_owned()))
}
fn classify_refusal_reason(state: &LeaseState, own: &HashSet<String>) -> Option<String> {
    registry_blocker(state, own)
        .map(|(name, kind)| format!("route_conflict name={name} kind={kind}"))
}
fn log_configure_refused(uid: u32, tun: Option<&TunName>, reason: &str) {
    let tun = tun
        .map(ToString::to_string)
        .unwrap_or_else(|| "none".to_owned());
    let _ = writeln!(
        io::stderr().lock(),
        "configure_refused {reason} uid={uid} tun={tun}"
    );
}
fn configure_failed_reason(error: &io::Error) -> String {
    format!("error_kind={:?} error={error}", error.kind())
}
/// Registry admission shared by OpenTun and Configure. Names this helper
/// owns (created, deferred, or pending cleanup) never block it. Established
/// sibling scopes are compatible with both the inert open and a later
/// proven Configure; legacy or pending markers, malformed content and any
/// OpenVPN generation this helper cannot back with its own reserved link
/// keep blocking, fail closed.
fn classify_registry(
    state: &LeaseState,
    own: &HashSet<String>,
    uid: u32,
    tun: Option<&TunName>,
) -> Result<(), ErrorCode> {
    if let Some(reason) = classify_refusal_reason(state, own) {
        // Shared by OpenTun and Configure: the event names the registry, not
        // one request.
        let tun = tun
            .map(ToString::to_string)
            .unwrap_or_else(|| "none".to_owned());
        let _ = writeln!(
            io::stderr().lock(),
            "registry_refused {reason} uid={uid} tun={tun}"
        );
        return Err(ErrorCode::RouteConflict);
    }
    Ok(())
}

/// Make the protective marker exist: `publish` never creates one and the
/// protective entry must not be absent while a writer is in flight. An
/// existing entry of any content is left untouched.
fn ensure_marker(lock: &NetworkGuard, name: &TunName) -> io::Result<()> {
    match lock.register(name.as_str()) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

fn publish_scope(lock: &NetworkGuard, name: &TunName, scope: &LeaseScope) -> io::Result<()> {
    match lock.publish(name.as_str(), LeaseKind::Openvpn, scope) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // The entry vanished since the suspend: re-seed the protective
            // marker under the same guard and publish into it.
            ensure_marker(lock, name)?;
            lock.publish(name.as_str(), LeaseKind::Openvpn, scope)
        }
        result => result,
    }
}

/// Return this key's claim to its pending state before a write. A malformed
/// own entry is refused by `suspend` and stays exactly as blocking as it is;
/// hard registry failures must stop the write, which the caller decides.
fn suspend_quiet(lock: &NetworkGuard, name: &TunName, uid: u32) {
    if let Err(error) = lock.suspend(name.as_str()) {
        log_tun("lease_suspend_refused", uid, name);
        let _ = writeln!(io::stderr().lock(), "lease_suspend_refused: {error}");
    }
}

/// Withdraw after the caller proved the link behind the key is gone. A
/// failure leaves the marker blocking and is reported; it never unwinds
/// completed link cleanup.
fn withdraw_quiet(lock: &NetworkGuard, name: &TunName, uid: u32) {
    if let Err(error) = lock.withdraw(name.as_str()) {
        log_tun("lease_withdraw_failed", uid, name);
        let _ = writeln!(io::stderr().lock(), "lease_withdraw_failed: {error}");
    }
}

/// Pushed and connected routes, plus the physical transport and DNS endpoints
/// a sibling must not capture. DNS reserves its routing domains or the default
/// routing scope when servers are present without domains.
///
/// A candidate whose pushed or connected range captures one of its own
/// physical facts would route its own transport into the TUN; it is not
/// offered for coexistence (`None`), keeping the compatible unproven path.
fn scope_from(config: &Config, gateways: &[Ipv4Addr], ifindex: NonZeroU32) -> Option<LeaseScope> {
    let mut ranges: Vec<RouteRange> = config
        .routes
        .iter()
        .filter_map(|Route { network, prefix }| RouteRange::new(*network, *prefix).ok())
        .collect();
    // Connected ranges cannot fail: validation keeps prefixes within 1..=32.
    ranges
        .push(RouteRange::new(config.address, config.prefix).expect("validated connected prefix"));
    if ranges
        .iter()
        .any(|range| gateways.iter().any(|fact| range.contains(*fact)))
    {
        log_tun("scope_self_capture", 0, &config.name);
        return None;
    }
    Some(LeaseScope {
        routes: ranges,
        gateways: gateways
            .iter()
            .chain(&config.dns.servers)
            .copied()
            .collect(),
        dns_domains: config.dns.domains.clone(),
        default_dns: !config.dns.servers.is_empty() && config.dns.domains.is_empty(),
        tun_ifindex: Some(ifindex.get()),
    })
}

/// Identify the narrower destinations that must keep winning after the
/// candidate's pushed routes are installed. The helper's connected range
/// cannot take part in this exception, even if it was also pushed.
fn preserved_partner_routes(
    config: &Config,
    candidate: &LeaseScope,
    partner: &LeaseClaim,
) -> Option<Vec<RouteRange>> {
    let connected = RouteRange::new(config.address, config.prefix).ok()?;
    let mut preserved = Vec::new();
    let conflict = candidate.conflicts_except_routes(&partner.scope, |ours, theirs| {
        if ours.prefix() >= theirs.prefix()
            || *ours == connected
            || !matches!(partner.kind, LeaseKind::Ipsec | LeaseKind::Fortinet)
            || !config
                .routes
                .iter()
                .any(|route| route.network == ours.network() && route.prefix == ours.prefix())
        {
            return false;
        }
        if !preserved.contains(theirs) {
            preserved.push(*theirs);
        }
        true
    });
    (!conflict).then_some(preserved)
}

/// Devices of every vpnt-managed family: helper TUNs (`vpnt<index>`),
/// IPsec (`vpnti<index>`) and Fortinet (`vpntp<index>`) links. Transport
/// egressing through any of them already travels inside a vpnt-managed
/// tunnel; that can never prove a physical transport path for sharing.
fn is_vpnt_managed_device(dev: &str) -> bool {
    dev.starts_with("vpnt")
}

struct Session<'a, B: Backend + 'static> {
    server: &'a Arc<Server<B>>,
    uid: u32,
    /// The wire version this session's Hello negotiated. It authorizes a
    /// request schema only, never ownership or route validity.
    version: u32,
    owned: Vec<TunName>,
    /// Owned names whose close_tun failed. Another actor may have replaced the
    /// device since, so any later delete, retry or disconnect, checks the mark.
    close_failed: Vec<TunName>,
    /// Cleanup generations that this channel has not acknowledged. CloseTun
    /// names only a device, so this channel cannot reopen a name it still
    /// needs to close. The allocator's 100 names also bound this map.
    delegated: HashMap<TunName, u64>,
}
impl<B: Backend + 'static> Session<'_, B> {
    fn handle(&mut self, request: Request) -> Response {
        match self.apply(request) {
            Ok(response) => response,
            Err(error) => Response::Error(error),
        }
    }
    fn apply(&mut self, request: Request) -> Result<Response, ErrorCode> {
        match request {
            Request::Hello { .. } => Err(ErrorCode::BadRequest),
            Request::OpenTun => {
                if self.owned.len() >= 2 {
                    return Err(ErrorCode::Limit);
                }
                let deadline = Instant::now() + self.server.open_lock_timeout;
                let lock = self.server.request_lock(deadline)?;
                // Reject an occupied or unsafe registry before any backend
                // write, including a retry. The guard keeps that decision
                // current. Established sibling (IPsec/Fortinet) scopes are
                // admitted: the open has no network effect and the scope
                // check runs per Configure before any FIB write. Legacy,
                // pending, malformed or unproven OpenVPN generations keep
                // blocking.
                let state = lock
                    .lease_state()
                    .map_err(|error| network_error("lease_registry_failed", error))?;
                classify_registry(&state, &self.server.lease_names(), self.uid, None)?;
                self.server
                    .retry_inline(&lock, Instant::now() + RETRY_BUDGET);
                let name = self.server.create(&lock, self.uid, &self.delegated)?;
                self.owned.push(name.clone());
                Ok(Response::Opened(name))
            }
            Request::Configure(request) => {
                let name = match TunName::parse(&request.ifname) {
                    Ok(name) => name,
                    Err(code) => {
                        log_configure_refused(self.uid, None, error_code_reason(code));
                        return Err(code);
                    }
                };
                if !self.owned.contains(&name) {
                    log_configure_refused(
                        self.uid,
                        Some(&name),
                        error_code_reason(ErrorCode::NotOwned),
                    );
                    return Err(ErrorCode::NotOwned);
                }
                let config = match request.validate() {
                    Ok(config) => config,
                    Err(code) => {
                        log_configure_refused(self.uid, Some(&name), error_code_reason(code));
                        return Err(code);
                    }
                };
                // A legacy-version session never carries scope metadata:
                // the field belongs to version two's schema, so offering
                // it here is answered with the same pre-effect shape
                // refusal the old parser gave, before any lock or backend
                // effect is reached.
                if self.version == VERSION && config.transport.is_some() {
                    log_configure_refused(
                        self.uid,
                        Some(&name),
                        error_code_reason(ErrorCode::BadRequest),
                    );
                    return Err(ErrorCode::BadRequest);
                }
                let lock = self.server.request_lock(self.server.lock_deadline())?;
                let state = lock
                    .lease_state()
                    .map_err(|error| network_error("lease_registry_failed", error))?;
                let own = self.server.lease_names();
                classify_registry(&state, &own, self.uid, Some(&name))?;
                let own_claim = state.ready.iter().find(|claim| claim.name == name.as_str());
                let published =
                    own_claim.and_then(|claim| NonZeroU32::new(claim.scope.tun_ifindex?));
                let verified = if published.is_some() || config.transport.is_some() {
                    self.server.verified_ifindex(&name)
                } else {
                    None
                };
                // A prior ready claim names the kernel link it was
                // published for. When the owned link now carries another
                // ifindex, the identity behind the claim was substituted:
                // a known conflict, refused before any write and never
                // downgraded to legacy singleton behavior.
                if let (Some(previous), Some(current)) = (published, verified)
                    && current != previous
                {
                    log_tun("lease_ifindex_substituted", self.uid, &name);
                    return Err(ErrorCode::RouteConflict);
                }
                // Partner scopes are the sibling claims this helper does not
                // own; other tunnels of this same helper keep the existing
                // OpenVPN-only behavior and are not compared here.
                let partners: Vec<&LeaseClaim> = state
                    .ready
                    .iter()
                    .filter(|claim| claim.name != name.as_str() && !own.contains(&claim.name))
                    .collect();
                let candidate = self
                    .server
                    .transport_candidate(&config, verified, published);
                if candidate.is_none() && !partners.is_empty() {
                    // Without proof the previously supported singleton path
                    // stands; sharing with tunneld is refused.
                    log_tun("scope_sharing_unproven", self.uid, &name);
                    return Err(ErrorCode::RouteConflict);
                }
                let mut precedence = Vec::new();
                if let Some((scope, _, _, _)) = &candidate {
                    for partner in &partners {
                        let Some(preserved) = preserved_partner_routes(&config, scope, partner)
                        else {
                            log_tun("scope_conflict", self.uid, &name);
                            return Err(ErrorCode::RouteConflict);
                        };
                        if !preserved.is_empty() {
                            if !self
                                .server
                                .backend
                                .proves_partner_routes(partner, &preserved)
                                .unwrap_or(false)
                            {
                                log_tun("scope_precedence_unproven", self.uid, &name);
                                return Err(ErrorCode::RouteConflict);
                            }
                            precedence.push((*partner, preserved));
                        }
                    }
                }
                // From here effects are allowed: the claim goes pending
                // before any write and a marker is never absent in flight.
                ensure_marker(&lock, &name)
                    .map_err(|error| network_error("lease_register_failed", error))?;
                // Suspending this helper's own claim is part of the effect
                // contract: a failure (a malformed own marker, a registry
                // problem) stops every write. Only proven cleanup clears a
                // blocker; logging a failure is not continuing past it.
                if let Err(error) = lock.suspend(name.as_str()) {
                    log_tun("lease_suspend_failed", self.uid, &name);
                    let _ = writeln!(io::stderr().lock(), "lease_suspend_failed: {error}");
                    return Err(if error.kind() == io::ErrorKind::PermissionDenied {
                        ErrorCode::RouteConflict
                    } else {
                        ErrorCode::Backend
                    });
                }
                self.server.backend.configure(&config).map_err(|error| {
                    let _ = writeln!(
                        io::stderr().lock(),
                        "configure_failed uid={} tun={name} {}",
                        self.uid,
                        configure_failed_reason(&error)
                    );
                    if error.kind() == io::ErrorKind::AlreadyExists {
                        ErrorCode::RouteConflict
                    } else {
                        ErrorCode::Backend
                    }
                })?;
                if let Some((scope, verified, published, egress)) = &candidate {
                    // Publish the actual resulting scope only for the link
                    // whose identity was verified before the write and still
                    // matches afterwards (never over a substituted link this
                    // helper published under another ifindex), and only
                    // while the transport egress still proves the same
                    // physical facts the checked candidate was built from.
                    let identity = matches!(
                        self.server.verified_ifindex(&name),
                        Some(current) if current == *verified
                            && published.is_none_or(|previous| current == previous)
                    );
                    let egress_still_proven = config.transport.is_some_and(|transport| {
                        self.server
                            .backend
                            .transport_egress(transport)
                            .ok()
                            .flatten()
                            .as_ref()
                            == Some(egress)
                    });
                    let precedence_still_proven = precedence.iter().all(|(partner, routes)| {
                        self.server
                            .backend
                            .proves_partner_routes(partner, routes)
                            .unwrap_or(false)
                    });
                    let mut published_ok =
                        identity && egress_still_proven && precedence_still_proven;
                    if published_ok {
                        if let Err(error) = publish_scope(&lock, &name, scope) {
                            log_tun("lease_publish_failed", self.uid, &name);
                            let _ = writeln!(io::stderr().lock(), "lease_publish_failed: {error}");
                            published_ok = false;
                        }
                    } else {
                        log_tun("lease_publish_refused", self.uid, &name);
                    }
                    if !published_ok {
                        // A scoped Configure only succeeds once its READY
                        // claim is published. A queued sibling can rely on
                        // that result even when it has not started yet.
                        log_tun("scope_publish_blocked", self.uid, &name);
                        let generation = self
                            .server
                            .defer(&name, CleanupProof::Created { ifindex: *verified });
                        self.delegated.insert(name.clone(), generation);
                        self.owned.retain(|owned| owned != &name);
                        self.close_failed.retain(|failed| failed != &name);
                        drop(lock);
                        self.server.retry_pending();
                        return Err(ErrorCode::Backend);
                    }
                }
                log_tun("configured", self.uid, &name);
                Ok(Response::Ok)
            }
            Request::CloseTun { ifname } => {
                let name = TunName::parse(&ifname)?;
                if !self.owned.contains(&name) {
                    return self.confirm_delegated(&name);
                }
                let lock = self.server.request_lock(self.server.lock_deadline())?;
                // Teardown suspends the claim before any delete write, so a
                // crash below here leaves a blocking marker, never a ready
                // claim for a torn-down scope.
                suspend_quiet(&lock, &name, self.uid);
                let proven = match self.delete_marked(&name) {
                    Ok(proven) => proven,
                    Err(error) => {
                        if !self.close_failed.contains(&name) {
                            self.close_failed.push(name);
                        }
                        return Err(error);
                    }
                };
                if proven {
                    withdraw_quiet(&lock, &name, self.uid);
                }
                self.server.release(&name);
                self.owned.retain(|owned| *owned != name);
                self.close_failed.retain(|failed| *failed != name);
                Ok(Response::Ok)
            }
        }
    }
    /// CloseTun on the channel that created the tunnel and delegated its
    /// cleanup to the queue. Completion is that queue's own state for this
    /// exact generation: the entry left it only after the pass proved the link
    /// deleted or absent and withdrew the marker. Nothing here reads or deletes
    /// a device, so a close that arrives after the name was reused can neither
    /// tear down nor withdraw a newer owner's link and claim, and no other
    /// channel — same UID included — is authorized by this path.
    fn confirm_delegated(&mut self, name: &TunName) -> Result<Response, ErrorCode> {
        let Some(&generation) = self.delegated.get(name) else {
            return Err(ErrorCode::NotOwned);
        };
        if self.server.cleanup_pending(name, generation) {
            log_tun("close_cleanup_pending", self.uid, name);
            return Err(ErrorCode::NotOwned);
        }
        self.delegated.remove(name);
        log_tun("close_delegated_confirmed", self.uid, name);
        Ok(Response::Ok)
    }
    /// Deletes the device only while it is still a marked helper tun.
    /// `Ok(true)` proves cleanup (deleted, or already absent); `Ok(false)`
    /// leaves an unmarked replacement alone and withdraws nothing: a name
    /// alone never authorizes removing the protective lease.
    fn delete_marked(&self, name: &TunName) -> Result<bool, ErrorCode> {
        let existing = self
            .server
            .backend
            .existing()
            .map_err(|_| ErrorCode::Backend)?;
        match existing.iter().find(|entry| entry.name == *name) {
            None => Ok(true),
            Some(entry) if !CleanupProof::Marked.matches(entry) => {
                log_tun("close_name_conflict", self.uid, name);
                Ok(false)
            }
            Some(_) => {
                // The helper trusts other CAP_NET_ADMIN actors: they could
                // replace a link between this inventory and deletion by name.
                self.server.backend.delete_tun(name).map_err(|_| {
                    log_tun("delete_failed", self.uid, name);
                    ErrorCode::Backend
                })?;
                Ok(true)
            }
        }
    }
    fn delete(&self, name: &TunName, lock: &NetworkGuard) -> Result<(), ErrorCode> {
        self.server.backend.delete_tun(name).map_err(|_| {
            self.server.defer(name, CleanupProof::Marked);
            log_tun("delete_failed", self.uid, name);
            ErrorCode::Backend
        })?;
        // The lease may go only with the proven deletion of the link it guards.
        withdraw_quiet(lock, name, self.uid);
        self.server.release(name);
        log_tun("deleted", self.uid, name);
        Ok(())
    }
}
impl<B: Backend + 'static> Drop for Session<'_, B> {
    fn drop(&mut self) {
        if self.owned.is_empty() {
            return;
        }
        let Ok(lock) = self.server.request_lock(self.server.lock_deadline()) else {
            // The kernel marks remain the ownership proof for a later retry.
            for name in &self.owned {
                self.server.defer(name, CleanupProof::Marked);
                log_tun("cleanup_lock_pending", self.uid, name);
            }
            self.server.retry_pending();
            return;
        };
        for name in &self.owned {
            // Teardown suspends the claim before any delete write.
            suspend_quiet(&lock, name, self.uid);
            if !self.close_failed.contains(name) {
                let _ = self.delete(name, &lock);
            } else {
                match self.delete_marked(name) {
                    Ok(proven) => {
                        if proven {
                            withdraw_quiet(&lock, name, self.uid);
                        }
                        self.server.release(name);
                        log_tun("deleted", self.uid, name);
                    }
                    Err(_) => {
                        self.server.defer(name, CleanupProof::Marked);
                    }
                }
            }
        }
        drop(lock);
        self.server.retry_pending();
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Activated,
    Development { path: PathBuf, owner: u32 },
}
fn mode(args: &[OsString], activated: bool) -> Option<Mode> {
    match args {
        [] if activated => Some(Mode::Activated),
        [flag, path, owner_flag, owner]
            if flag == "--socket"
                && owner_flag == "--socket-owner"
                && !path.is_empty()
                && !activated =>
        {
            let owner = owner.to_str()?;
            if owner.is_empty() || !owner.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            let owner = owner.parse().ok()?;
            if owner == u32::MAX {
                return None;
            }
            Some(Mode::Development {
                path: PathBuf::from(path),
                owner,
            })
        }
        _ => None,
    }
}

fn check_listener(fd: std::os::fd::RawFd) -> io::Result<()> {
    for (option, expected) in [
        (libc::SO_DOMAIN, libc::AF_UNIX),
        (libc::SO_TYPE, libc::SOCK_STREAM),
        (libc::SO_ACCEPTCONN, 1),
    ] {
        let mut value: libc::c_int = 0;
        let mut len = std::mem::size_of_val(&value) as libc::socklen_t;
        // SAFETY: the output buffer has the expected size for the integer option.
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                option,
                (&mut value as *mut libc::c_int).cast(),
                &mut len,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if value != expected || len as usize != std::mem::size_of_val(&value) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
    }
    Ok(())
}

fn development_listener(path: &Path, owner: u32) -> io::Result<UnixListener> {
    let path = std::path::absolute(path)?;
    if path
        .components()
        .any(|part| matches!(part, Component::ParentDir))
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let mut directory = PathBuf::new();
    for component in parent.components() {
        directory.push(component);
        let metadata = match fs::symlink_metadata(&directory) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                DirBuilder::new().mode(0o755).create(&directory)?;
                fs::set_permissions(&directory, fs::Permissions::from_mode(0o755))?;
                fs::symlink_metadata(&directory)?
            }
            Err(error) => return Err(error),
        };
        // Protect unlink, bind, chown and chmod from pathname replacement.
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_socket() => fs::remove_file(&path)?,
        Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let cpath =
        CString::new(path.as_os_str().as_bytes()).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: called only at standalone startup before worker threads exist.
    let previous = unsafe { libc::umask(0o177) };
    let listener = UnixListener::bind(&path);
    // SAFETY: restore the process umask immediately after bind.
    unsafe { libc::umask(previous) };
    let listener = listener?;
    // SAFETY: cpath is NUL terminated and its ancestors cannot be replaced by the client.
    let ownership = if unsafe { libc::chown(cpath.as_ptr(), owner, 0) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    };
    if let Err(error) =
        ownership.and_then(|()| fs::set_permissions(&path, fs::Permissions::from_mode(0o600)))
    {
        let _ = fs::remove_file(&path);
        return Err(error);
    }
    Ok(listener)
}

/// Run the standalone Linux helper.
///
/// # Safety
/// Call only from the standalone main thread before worker threads start.
/// With activation, descriptor 3 must belong exclusively to this process entry point.
pub unsafe fn run_linux(args: &[OsString]) -> i32 {
    let activated = activation_requested();
    // SAFETY: standalone single-threaded startup, as required by the caller contract.
    unsafe {
        std::env::remove_var("LISTEN_PID");
        std::env::remove_var("LISTEN_FDS");
        std::env::remove_var("LISTEN_FDNAMES");
    }
    let Some(mode) = mode(args, activated) else {
        return 64;
    };
    // SAFETY: no arguments or memory requirements.
    if unsafe { libc::geteuid() } != 0 {
        return 77;
    }
    let listener = match mode {
        Mode::Activated => {
            if check_listener(3).is_err() {
                return 1;
            }
            // SAFETY: activation supplied fd 3, validated above, and transfers ownership.
            let listener = unsafe { UnixListener::from_raw_fd(3) };
            // SAFETY: fd 3 is owned by listener. Keep it out of backend subprocesses.
            if unsafe { libc::fcntl(3, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                return 1;
            }
            Ok(listener)
        }
        Mode::Development { path, owner } => development_listener(&path, owner),
    };
    let Ok(listener) = listener else {
        return 1;
    };
    let server = Arc::new(Server::new(IpRoute::system(), HELLO_TIMEOUT));
    if server.startup().is_err() {
        return 1;
    }
    for connection in listener.incoming() {
        match connection {
            Ok(stream) => {
                server.dispatch(stream, peer_uid);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return 1,
        }
    }
    0
}
fn activation_requested() -> bool {
    std::env::var("LISTEN_PID")
        .ok()
        .and_then(|pid| pid.parse::<u32>().ok())
        == Some(std::process::id())
        && std::env::var("LISTEN_FDS").as_deref() == Ok("1")
}

#[cfg(test)]
#[path = "server_tests.rs"]
pub(super) mod tests;
