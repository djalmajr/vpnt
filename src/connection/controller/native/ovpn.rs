//! OpenVPN session and network lifecycle for the native controller.
use super::remote_signer::SignContext;
use super::*;
use crate::{
    connection::{
        fence::{self, Fence, Interface, ProcessIdentity},
        macos::{
            process::Process,
            routing::ResourceFence,
            vip::ovpn_link::{OvpnUtun, read_interfaces},
        },
        ovpn::{
            management::Reason as OvpnReason,
            network::{NetworkConfig, NetworkError},
            profile::inspect,
            session::{
                ConfigSource, Launch, LogTarget, Progress, RestartPolicy, Session, SignError,
                Signatures, Signer,
            },
            signing::Padding,
        },
        routes::{AbandonedRoute, Error as RouteError},
    },
    helper::{paths, ppp_supervisor::ServiceId, runtime::Program},
    model::OvpnTls,
};
use std::{
    io,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

const RESTART_WITHDRAWAL_TIMEOUT: Duration = Duration::from_secs(5);
const STOP_WAIT: Duration = Duration::from_secs(10);
const RECONFIGURE_BUDGET: Duration = Duration::from_secs(10);
const INITIAL_EPOCH: u64 = 0;

pub(super) trait OvpnSigners: Send + Sync {
    fn signer(&self, profile: &str, generation: u64, context: Arc<SignContext>) -> Box<dyn Signer>;
}

// Session takes an owned implementation of Signer, while the factory does
// not know the provider's concrete type.
struct BoxedSigner(Box<dyn Signer>);
impl Signer for BoxedSigner {
    fn certificate(&mut self) -> Result<Vec<u8>, SignError> {
        self.0.certificate()
    }

    fn sign(&mut self, padding: Padding, data: &[u8]) -> Result<Vec<u8>, SignError> {
        self.0.sign(padding, data)
    }
}

trait Tunnel {
    fn next(&mut self) -> Option<Progress>;
    fn approval_pending(&self) -> bool;
    fn exited(&self) -> Option<Option<OvpnReason>>;
    fn restart_hold_expired(&self) -> bool;
    fn release_restart_hold(&mut self, epoch: u64);
    fn has_session(&self) -> bool;
    fn stop(&mut self) -> io::Result<()>;
    fn reap(&mut self);
    fn force_stop(&mut self);
    fn confirm_absent(&self) -> bool;
}

trait Network {
    fn canceled(&self) -> bool;
    fn interfaces(&mut self) -> std::io::Result<Interfaces>;
    fn address(
        &mut self,
        link: &OvpnUtun,
        config: &NetworkConfig,
        expires: Instant,
        diagnostics: &Diagnostics,
    ) -> Result<(), Failure>;
    fn mtu(
        &mut self,
        link: &OvpnUtun,
        mtu: u16,
        expires: Instant,
        diagnostics: &Diagnostics,
    ) -> Result<(), Failure>;
    fn routes(
        &mut self,
        link: &OvpnUtun,
        config: &NetworkConfig,
        expires: Instant,
        diagnostics: &Diagnostics,
    ) -> Result<(), Failure>;
    fn publish_dns(
        &mut self,
        service: &ServiceId,
        servers: &[Ipv4Addr],
        domains: &[String],
    ) -> Result<(), Failure>;
    fn close_dns(&mut self) -> Result<(), Failure>;
    fn withdraw_routes(&mut self, diagnostics: &Diagnostics) -> Result<bool, Failure>;
    fn journal_cleanup(&mut self, _diagnostics: &Diagnostics) -> Result<(), Failure> {
        Ok(())
    }
    fn journal_withdrawn(&mut self, _diagnostics: &Diagnostics) -> Result<(), Failure> {
        Ok(())
    }
    fn now(&self) -> Instant {
        Instant::now()
    }
    fn pause(&mut self, expires: Instant) {
        thread::sleep(
            expires
                .saturating_duration_since(self.now())
                .min(Duration::from_millis(25)),
        );
    }
    fn finish(&mut self, diagnostics: &Diagnostics) -> Result<(), Failure>;
    fn validate_routes(&mut self) -> Result<(), Failure>;
    fn probe(
        &mut self,
        link: &OvpnUtun,
        address: Ipv4Addr,
        profile: &Profile,
        canceled: &AtomicBool,
        timeout: Duration,
    ) -> Result<bool, Failure>;
}

struct Cycle<T, N> {
    session: T,
    network: N,
    signing: Arc<SignContext>,
    before: Interfaces,
    dns_service: Option<ServiceId>,
    last_up: Option<(OvpnUtun, NetworkConfig)>,
    network_active: bool,
    phase: Option<ConnectionState>,
    restart_epoch: u64,
    stopped: bool,
    initial_deadline: Option<Instant>,
    /// True once a tunnel came up in this attempt. A cancelled signature
    /// before that point is the approval that never arrived; after it, the
    /// same refusal during a restart keeps the authentication refusal.
    authenticated: bool,
}

impl<T: Tunnel, N: Network> Cycle<T, N> {
    fn new(session: T, network: N, signing: Arc<SignContext>) -> Self {
        Self {
            session,
            network,
            signing,
            before: Interfaces::default(),
            dns_service: None,
            last_up: None,
            network_active: false,
            phase: None,
            restart_epoch: INITIAL_EPOCH,
            stopped: false,
            initial_deadline: None,
            authenticated: false,
        }
    }

    fn phase(&self) -> Option<ConnectionState> {
        if self.session.approval_pending() {
            Some(ConnectionState::AwaitingApproval)
        } else {
            self.phase
        }
    }

    fn prove(&mut self, device: Option<&str>) -> Result<OvpnUtun, Failure> {
        let failure = || Failure::at(Step::Tunnel);
        let device = device.ok_or_else(failure)?;
        let current = self.network.interfaces().map_err(|_| failure())?;
        OvpnUtun::prove(device, &self.before, &current).ok_or_else(failure)
    }

    fn apply_network(
        &mut self,
        profile: &Profile,
        config: NetworkConfig,
        diagnostics: &Diagnostics,
    ) -> Result<(), Failure> {
        let link = self.prove(config.device.as_deref())?;
        if let Some((configured, previous)) = &self.last_up {
            if configured == &link && previous == &config {
                return Ok(());
            }
            // A replacement must first withdraw the previous configuration.
            return Err(Failure::at(Step::Tunnel));
        }
        let expires = self
            .initial_deadline
            .unwrap_or_else(|| Instant::now() + RECONFIGURE_BUDGET);
        self.network.address(&link, &config, expires, diagnostics)?;
        self.network
            .mtu(&link, config.mtu.unwrap_or(1500), expires, diagnostics)?;
        self.network.routes(&link, &config, expires, diagnostics)?;
        let domains = if profile.dns_domains.is_empty() {
            &config.dns_domains
        } else {
            &profile.dns_domains
        };
        if !config.dns_servers.is_empty() && !domains.is_empty() {
            if self.dns_service.is_none() {
                self.dns_service = Some(ServiceId::random().map_err(|_| Failure::at(Step::Dns))?);
            }
            self.network.publish_dns(
                self.dns_service.as_ref().unwrap(),
                &config.dns_servers,
                domains,
            )?;
        }
        self.last_up = Some((link, config));
        self.authenticated = true;
        self.network_active = true;
        self.initial_deadline = None;
        Ok(())
    }

    fn can_continue(&self) -> Result<bool, Failure> {
        if self.network.canceled() {
            return Ok(false);
        }
        match self.session.exited() {
            Some(Some(OvpnReason::AuthFailure)) => Err(rejected()),
            Some(_) => Err(Failure::at(Step::Tunnel)),
            None if self.session.restart_hold_expired() => Err(Failure::at(Step::Tunnel)),
            None => Ok(true),
        }
    }

    fn withdraw_config(&mut self, diagnostics: &Diagnostics) -> Result<bool, Failure> {
        self.network_active = false;
        let expires = self.network.now() + RESTART_WITHDRAWAL_TIMEOUT;
        let journaled = self.network.journal_cleanup(diagnostics);
        self.network.close_dns()?;

        loop {
            if !self.can_continue()? {
                return Ok(false);
            }
            if self.network.now() >= expires {
                log_routes_failure_kind(diagnostics, "withdraw_timeout", "expired");
                return Err(Failure::at(Step::Routes));
            }
            let link_gone = if let Some((link, _)) = &self.last_up {
                match self.network.interfaces() {
                    Ok(interfaces) => link.absent(&interfaces),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => false,
                    Err(error) => {
                        log_routes_failure(diagnostics, "withdraw_interfaces", &error);
                        return Err(Failure::at(Step::Routes));
                    }
                }
            } else {
                true
            };
            if link_gone && self.network.withdraw_routes(diagnostics)? {
                if self.network.now() >= expires {
                    log_routes_failure_kind(diagnostics, "withdraw_timeout", "expired");
                    return Err(Failure::at(Step::Routes));
                }
                // Finish withdrawing the old network even if the write
                // failed. Keep HOLD closed and stop through normal cleanup.
                journaled?;
                self.network.journal_withdrawn(diagnostics)?;
                if self.network.now() >= expires {
                    log_routes_failure_kind(diagnostics, "withdraw_timeout", "expired");
                    return Err(Failure::at(Step::Routes));
                }
                self.last_up = None;
                return Ok(true);
            }
            self.network.pause(expires);
        }
    }

    fn poll(&mut self, profile: &Profile, diagnostics: &Diagnostics) -> Result<(), Failure> {
        let exit = self.session.exited();
        while let Some(event) = self.session.next() {
            match event {
                Progress::Refused(SignError::Canceled) => {
                    return Err(if self.authenticated {
                        rejected()
                    } else {
                        approval_not_received()
                    });
                }
                Progress::Refused(_) => return Err(Failure::at(Step::Tunnel)),
                Progress::BadNetwork(error) => {
                    log_bad_network(diagnostics, &error);
                    return Err(Failure::at(Step::Routes));
                }
                Progress::State(state) | Progress::Restarting { state, .. }
                    if state.reason == Some(OvpnReason::AuthFailure) =>
                {
                    return Err(rejected());
                }
                _ if exit.is_some() => {}
                // Only the session's live flag shows the approval. The wait
                // event keeps the establishment cycle to return to once the
                // signing ends: Connecting before the first UP, Reconnecting
                // once a tunnel came up (a restart already set it). A latch on
                // the approval itself would outlive the signing and hold the
                // phase there for the rest of the handshake without an UP.
                // A renegotiation signs on a live tunnel and sends no new UP,
                // so there the stored phase stays cleared.
                Progress::AwaitingApproval if !self.network_active => {
                    if self.phase.is_none() {
                        self.phase = Some(if self.last_up.is_some() {
                            ConnectionState::Reconnecting
                        } else {
                            ConnectionState::Connecting
                        });
                    }
                }
                Progress::AwaitingApproval => {}
                Progress::Restarting { epoch, .. } => {
                    self.phase = Some(ConnectionState::Reconnecting);
                    self.restart_epoch = epoch;
                    if !self.withdraw_config(diagnostics)? || !self.can_continue()? {
                        return Ok(());
                    }
                    self.signing.set_epoch(epoch);
                    self.session.release_restart_hold(epoch);
                }
                Progress::Up(config) => {
                    if !self.can_continue()? {
                        self.network_active = false;
                        return Ok(());
                    }
                    self.apply_network(profile, config, diagnostics)?;
                    self.phase = None;
                }
                // DOWN can precede the close of the utun and the Restarting
                // event. Keep its proof until that event observes absence.
                Progress::Down => self.network_active = false,
                Progress::State(_) => {}
            }
        }
        match self.session.exited().or(exit) {
            Some(Some(OvpnReason::AuthFailure)) => Err(rejected()),
            Some(_) if !self.stopped => Err(Failure::at(Step::Tunnel)),
            _ if self.session.restart_hold_expired() => Err(Failure::at(Step::Tunnel)),
            _ => Ok(()),
        }
    }

    fn ready(&mut self, profile: &Profile, diagnostics: &Diagnostics) -> Result<bool, Failure> {
        self.poll(profile, diagnostics)?;
        self.validate_network()?;
        Ok(self.network_active)
    }

    fn validate_network(&mut self) -> Result<(), Failure> {
        if self.network_active
            && let Some((link, _)) = &self.last_up
        {
            let current = self
                .network
                .interfaces()
                .map_err(|_| Failure::at(Step::Health))?;
            if !link.matches(&current) {
                return Err(Failure::at(Step::Health));
            }
            self.network.validate_routes()?;
        }
        Ok(())
    }

    fn probe(
        &mut self,
        profile: &Profile,
        canceled: &AtomicBool,
        timeout: Duration,
        diagnostics: &Diagnostics,
    ) -> Result<bool, Failure> {
        self.poll(profile, diagnostics)?;
        if !self.network_active {
            return Ok(false);
        }
        let Some((link, config)) = &self.last_up else {
            return Ok(false);
        };
        let epoch = self.restart_epoch;
        let response = self
            .network
            .probe(link, config.address, profile, canceled, timeout)?;
        self.poll(profile, diagnostics)?;
        Ok(response && self.network_active && self.restart_epoch == epoch)
    }

    fn cleanup(&mut self, diagnostics: &Diagnostics) -> bool {
        self.signing.cancel();
        self.network_active = false;
        let _ = self.network.journal_cleanup(diagnostics);
        let dns_closed = self.network.close_dns().is_ok();
        if !self.stopped {
            self.stopped = true;
            if self.session.has_session() {
                self.stop_session(diagnostics);
            }
        }
        if !self.session.confirm_absent() {
            return false;
        }
        let network_closed = self.network.finish(diagnostics).is_ok();
        dns_closed && network_closed
    }

    fn stop_session(&mut self, diagnostics: &Diagnostics) {
        if let Err(error) = self.session.stop() {
            // VPT-120: the line goes to the diagnostics sink (the ENGINE
            // sink in production, `helper.log` on macOS). The runtime
            // child's stderr goes to `/dev/null`, so `eprintln!` was lost.
            diagnostics.record(format!("ovpn_stop_failed: {:?}", error.kind()));
            self.session.force_stop();
            return;
        }
        let expires = self.network.now() + STOP_WAIT;
        loop {
            if self.session.exited().is_some() {
                self.session.reap();
                return;
            }
            if self.network.now() >= expires {
                self.session.force_stop();
                return;
            }
            self.network.pause(expires);
        }
    }
}

/// The remote signature was cancelled or timed out before the tunnel ever
/// came up: the approval on the phone never arrived. The state stays the
/// credentials-rejected end state; only the code names the cause.
fn approval_not_received() -> Failure {
    Failure {
        state: ConnectionState::CredentialsRejected,
        error: ErrorCode::ApprovalNotReceived,
        step: Step::Tunnel,
        conflict: None,
    }
}

fn rejected() -> Failure {
    Failure {
        state: ConnectionState::CredentialsRejected,
        error: ErrorCode::InvalidSecret,
        step: Step::Tunnel,
        conflict: None,
    }
}

struct RealTunnel {
    session: Option<Session>,
    pid: Option<u32>,
    // Retained until absence is confirmed. Never used to signal a process.
    identity: Option<Process>,
    reaped: bool,
    /// VPT-120: where this tunnel's lifecycle lines go — the `ENGINE` sink
    /// in production (`helper.log` on macOS). The `Tunnel` trait methods
    /// carry no `Diagnostics`, so the tunnel owns one, like the attempt.
    diagnostics: Diagnostics,
}

impl Default for RealTunnel {
    fn default() -> Self {
        Self {
            session: None,
            pid: None,
            identity: None,
            reaped: false,
            diagnostics: Diagnostics::Engine,
        }
    }
}

impl Tunnel for RealTunnel {
    fn next(&mut self) -> Option<Progress> {
        self.session.as_ref()?.progress().try_recv().ok()
    }

    fn approval_pending(&self) -> bool {
        self.session.as_ref().is_some_and(Session::approval_pending)
    }

    fn exited(&self) -> Option<Option<OvpnReason>> {
        self.session.as_ref()?.exited()
    }

    fn restart_hold_expired(&self) -> bool {
        self.session
            .as_ref()
            .is_some_and(Session::restart_hold_expired)
    }

    fn release_restart_hold(&mut self, epoch: u64) {
        if let Some(session) = &self.session {
            session.release_restart_hold(epoch);
        }
    }

    fn has_session(&self) -> bool {
        self.session.is_some()
    }

    fn stop(&mut self) -> io::Result<()> {
        self.session.as_ref().map_or(Ok(()), Session::stop)
    }

    fn reap(&mut self) {
        if let Some(session) = self.session.take() {
            match session.wait() {
                Ok(_) => self.reaped = true,
                Err(error) => self
                    .diagnostics
                    .record(format!("ovpn_wait_failed: {:?}", error.kind())),
            }
        }
    }

    fn force_stop(&mut self) {
        drop(self.session.take());
    }

    fn confirm_absent(&self) -> bool {
        if self.reaped {
            return true;
        }
        let Some(pid) = self.pid else {
            return true;
        };
        match Process::read(pid) {
            Err(error) => {
                error.kind() == io::ErrorKind::NotFound
                    // proc_pidpath can return NotFound while the PID still exists.
                    // SAFETY: pid came from the owned Child, and signal zero only checks existence.
                    && unsafe { libc::kill(pid as i32, 0) } != 0
                    && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            }
            Ok(current) => self.identity.as_ref().is_some_and(|expected| {
                if current.identity == expected.identity
                    && current.executable != expected.executable
                {
                    self.diagnostics
                        .record("ovpn_process_executable_changed".to_owned());
                }
                current.identity != expected.identity
            }),
        }
    }
}

struct NativeNetwork<'a> {
    owner: Owner,
    routes: Routes<'a>,
    canceled: Arc<AtomicBool>,
    address: Option<(OvpnUtun, Ipv4Addr, u8)>,
    token: Option<InterfaceToken>,
    lease: Option<Lease>,
    fence: Option<ResourceFence>,
    dns: Option<DnsLease>,
    journal: Journal,
}

struct Journal {
    root: PathBuf,
    owner: u32,
    record: Option<Fence>,
}

impl Journal {
    fn new((root, owner): (PathBuf, u32)) -> Self {
        Self {
            root,
            owner,
            record: None,
        }
    }

    fn begin(&mut self, owner: &Owner, directory: &Path, process: &Process) -> io::Result<()> {
        let invalid = || io::Error::from(io::ErrorKind::InvalidData);
        let written_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| invalid())?;
        let record = Fence {
            version: 1,
            uid: owner.uid,
            profile: owner.profile.clone(),
            generation: owner.generation,
            kind: fence::Kind::Ovpn,
            reason: crate::helper::runtime::cleanup::Reason::Journal.id().into(),
            incomplete: true,
            written_unix_ms: u64::try_from(written_unix_ms.as_millis()).map_err(|_| invalid())?,
            boot_session: crate::connection::macos::boot::boot_session().ok(),
            service_id: None,
            dns_key: None,
            session_dir: Some(directory.to_str().ok_or_else(invalid)?.into()),
            processes: vec![ProcessIdentity {
                pid: process.identity.pid,
                start_sec: i64::try_from(process.identity.start.0).map_err(|_| invalid())?,
                start_usec: i32::try_from(process.identity.start.1).map_err(|_| invalid())?,
                program: process.executable.to_str().ok_or_else(invalid)?.into(),
            }],
            interface: None,
            sink: None,
            retired: Vec::new(),
            routes: Vec::new(),
        };
        fence::write(&self.root, self.owner, &record)?;
        self.record = Some(record);
        Ok(())
    }

    fn update(&mut self, change: impl FnOnce(&mut Fence)) -> io::Result<()> {
        if let Some(record) = &mut self.record {
            let mut next = record.clone();
            change(&mut next);
            fence::write(&self.root, self.owner, &next)?;
            *record = next;
        }
        Ok(())
    }

    fn remove(&mut self) -> Result<(), fence::Error> {
        if let Some(record) = &self.record {
            fence::remove(
                &self.root,
                self.owner,
                record.uid,
                &record.profile,
                record.generation,
            )?;
            self.record = None;
        }
        Ok(())
    }
}

/// The `BadNetwork` refusal line, byte-identical to the `eprintln!` it
/// replaces: the `NetworkError` variant `Debug` carries no address, route
/// or secret, so the line stays privacy-safe.
fn log_bad_network(diagnostics: &Diagnostics, error: &NetworkError) {
    diagnostics.record(format!(
        "vpnt: ovpn routes refused: bad_network variant={error:?}"
    ));
}

fn route_result(diagnostics: &Diagnostics, op: &str, error: RouteError) -> Failure {
    route_acquire_failure_op(diagnostics, op, error.into())
}

fn route_guard(expires: Instant, canceled: &AtomicBool) -> Result<(), RouteError> {
    if canceled.load(Ordering::Acquire) {
        return Err(RouteError::Canceled);
    }
    if Instant::now() >= expires {
        return Err(RouteError::TimedOut);
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    static FIXTURE_SNAPSHOT: std::cell::RefCell<
        Option<Vec<crate::connection::macos::routing::Record>>,
    > = const { std::cell::RefCell::new(None) };
    static DNS_USE_FIXTURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static DNS_FIXTURE_STATE: std::cell::RefCell<
        Option<std::sync::Arc<std::sync::Mutex<Option<String>>>>,
    > = const { std::cell::RefCell::new(None) };
    static DNS_KEY_PRESENT: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Test-only seam: substitute the kernel route table for `withdraw_routes`,
/// like the interface fixture in `ovpn_link`. Production always reads the
/// kernel. The value lives on the calling test thread and dies with it.
#[cfg(test)]
fn set_fixture_snapshot(records: Option<Vec<crate::connection::macos::routing::Record>>) {
    FIXTURE_SNAPSHOT.with(|slot| *slot.borrow_mut() = records);
}

fn read_snapshot() -> Result<Snapshot, RouteError> {
    #[cfg(test)]
    if let Some(records) = FIXTURE_SNAPSHOT.with(|slot| slot.borrow().clone()) {
        return Ok(Snapshot { records });
    }
    Snapshot::read()
}

/// Test-only switch for the DNS lease creation seam: when set, `publish_dns`
/// builds `DnsLease::fixture` instead of the real lease and records the
/// fixture state for the test. Production always builds the real lease.
#[cfg(test)]
fn use_fixture_dns_lease(use_fixture: bool) {
    DNS_USE_FIXTURE.with(|slot| slot.set(use_fixture));
}

#[cfg(test)]
fn fixture_dns_state() -> Option<std::sync::Arc<std::sync::Mutex<Option<String>>>> {
    DNS_FIXTURE_STATE.with(|slot| slot.borrow().clone())
}

/// Test-only switch for the DNS close observation: when set, `close_dns`
/// closes the lease for real and then sees the key as present or absent
/// instead of querying the system store. Production always queries.
#[cfg(test)]
fn set_fixture_dns_key_present(present: Option<bool>) {
    DNS_KEY_PRESENT.with(|slot| slot.set(present));
}

fn create_dns_lease(
    service: &ServiceId,
) -> Result<DnsLease, crate::connection::macos::store::Unavailable> {
    #[cfg(test)]
    if DNS_USE_FIXTURE.with(std::cell::Cell::get) {
        let (lease, state) = DnsLease::fixture(service.clone());
        DNS_FIXTURE_STATE.with(|slot| *slot.borrow_mut() = Some(state));
        return Ok(lease);
    }
    DnsLease::new(service.clone())
}

/// Close the lease and observe whether its key is still present. The
/// observation only ever clears the lease's own values; a key retained by
/// another program is left untouched, so the close does not conclude.
fn close_dns_lease(
    lease: &mut DnsLease,
) -> Result<bool, crate::connection::macos::store::Unavailable> {
    #[cfg(test)]
    if let Some(present) = DNS_KEY_PRESENT.with(std::cell::Cell::get) {
        return lease.fixture_close_and_observe(present);
    }
    lease.close_and_observe()
}

impl NativeNetwork<'_> {
    fn journal_spawn(&mut self, directory: &Path, identity: &Process) -> Result<(), Failure> {
        self.journal
            .begin(&self.owner, directory, identity)
            .map_err(|_| Failure::at(Step::Spawn))
    }
}

/// One privacy-safe `Routes` failure for an address assignment error: the
/// refusal keeps its `{address, interface}` pair for the note; the
/// diagnostics line only ever carries the fixed kind, never the address or
/// the interface (the controller's privacy rule).
fn assign_address_failure(
    diagnostics: &Diagnostics,
    error: crate::connection::ipsec::Error,
) -> Failure {
    let (kind, conflict) = match error {
        crate::connection::ipsec::Error::AddressConflict(conflict) => ("Busy", Some(conflict)),
        other => (ipsec_error_kind(other), None),
    };
    log_routes_failure_kind(diagnostics, "assign_address", kind);
    let mut failure = Failure::at(Step::Routes);
    failure.conflict = conflict;
    failure
}

impl Network for NativeNetwork<'_> {
    fn canceled(&self) -> bool {
        self.canceled.load(Ordering::Acquire)
    }

    fn interfaces(&mut self) -> std::io::Result<Interfaces> {
        read_interfaces()
    }

    fn address(
        &mut self,
        link: &OvpnUtun,
        config: &NetworkConfig,
        expires: Instant,
        diagnostics: &Diagnostics,
    ) -> Result<(), Failure> {
        check(expires, &self.canceled, Step::Routes, diagnostics)?;
        if let Some((previous, address, prefix)) = &self.address {
            if previous == link {
                if *address != config.address || *prefix != config.prefix {
                    log_routes_failure_kind(diagnostics, "address_mismatch", "Changed");
                    return Err(Failure::at(Step::Routes));
                }
                if link.address_current(*address) {
                    return Ok(());
                }
            } else if !previous.index_absent().map_err(|error| {
                log_routes_failure(diagnostics, "previous_index_absent", &error);
                Failure::at(Step::Routes)
            })? {
                log_routes_failure_kind(diagnostics, "previous_still_present", "present");
                return Err(Failure::at(Step::Routes));
            }
        }
        let name = config.device.as_ref().ok_or_else(|| {
            log_routes_failure_kind(diagnostics, "device_missing", "missing");
            Failure::at(Step::Routes)
        })?;
        self.journal
            .update(|record| {
                record.incomplete = true;
                record.interface = Some(Interface {
                    name: name.clone(),
                    index: link.index(),
                });
            })
            .map_err(|error| {
                log_routes_failure(diagnostics, "journal", &error);
                Failure::at(Step::Routes)
            })?;
        self.address = Some((link.clone(), config.address, config.prefix));
        link.assign_address(config.address, config.prefix, expires, &self.canceled)
            .map_err(|error| assign_address_failure(diagnostics, error))
    }

    fn mtu(
        &mut self,
        link: &OvpnUtun,
        mtu: u16,
        expires: Instant,
        diagnostics: &Diagnostics,
    ) -> Result<(), Failure> {
        check(expires, &self.canceled, Step::Routes, diagnostics)?;
        link.set_mtu(mtu).map_err(|error| {
            log_routes_failure(diagnostics, "set_mtu", &error);
            Failure::at(Step::Routes)
        })
    }

    fn routes(
        &mut self,
        link: &OvpnUtun,
        config: &NetworkConfig,
        expires: Instant,
        diagnostics: &Diagnostics,
    ) -> Result<(), Failure> {
        if config.routes.is_empty() {
            // An empty push means no routes. TunnelPlan uses empty for full tunnel.
            // The server still publishes: no route of another VPN may win
            // the path to it while this tunnel is up.
            let mut routes = self.routes.lock().map_err(|_| {
                log_routes_failure_kind(diagnostics, "routes_lock", "poisoned");
                Failure::at(Step::Routes)
            })?;
            routes.publish_server(self.owner.clone(), config.server);
            return Ok(());
        }
        let mut routes = self.routes.lock().map_err(|_| {
            log_routes_failure_kind(diagnostics, "routes_lock", "poisoned");
            Failure::at(Step::Routes)
        })?;
        let guard = || route_guard(expires, &self.canceled);
        guard().map_err(|error| route_result(diagnostics, "route_guard", error))?;
        let (fence, work) = ResourceFence::begin(&self.owner)
            .map_err(|error| route_result(diagnostics, "resource_fence", error))?;
        let networks: Vec<_> = config
            .routes
            .iter()
            .map(|route| format!("{}/{}", route.network, route.prefix))
            .collect();
        let (token, plan) = routes
            .backend_mut()
            .register_ovpn_utun(
                link,
                config.address,
                self.owner.clone(),
                &networks,
                &self.canceled,
                work,
            )
            .map_err(|error| route_result(diagnostics, "register_ovpn_utun", error))?;
        self.token = Some(token);
        self.fence = Some(fence);
        // The registered backend plan bounds even a partially applied acquire.
        self.journal
            .update(|record| {
                record.routes = plan
                    .iter()
                    .map(|&route| AbandonedRoute {
                        route,
                        created: false,
                    })
                    .collect();
            })
            .map_err(|error| {
                log_routes_failure(diagnostics, "journal", &error);
                Failure::at(Step::Routes)
            })?;
        let result = routes.acquire_guarded(self.owner.clone(), &plan, guard);
        // Publish only after the acquisition succeeds, so a failure in the
        // middle leaves no server behind.
        if result.is_ok() {
            routes.publish_server(self.owner.clone(), config.server);
        }
        // Keep the live lease before any subsequent I/O can fail.
        let result = result.map(|lease| self.lease = Some(lease));
        let written = self
            .journal
            .update(|record| record.routes = routes.inventory(&self.owner));
        result.map_err(|error| route_acquire_failure_op(diagnostics, "route_acquire", error))?;
        written.map_err(|error| {
            log_routes_failure(diagnostics, "journal", &error);
            Failure::at(Step::Routes)
        })?;
        Ok(())
    }

    fn publish_dns(
        &mut self,
        service: &ServiceId,
        servers: &[Ipv4Addr],
        domains: &[String],
    ) -> Result<(), Failure> {
        let at = || Failure::at(Step::Dns);
        if self.canceled.load(Ordering::Acquire) {
            return Err(at());
        }
        let lease = self
            .dns
            .insert(create_dns_lease(service).map_err(|_| at())?);
        self.journal
            .update(|record| {
                record.service_id = Some(service.as_str().into());
                record.dns_key = Some(lease.key());
            })
            .map_err(|_| at())?;
        lease.publish(servers, domains).map_err(|_| at())
    }

    fn close_dns(&mut self) -> Result<(), Failure> {
        if let Some(lease) = &mut self.dns {
            if !close_dns_lease(lease).map_err(|_| Failure::at(Step::Dns))? {
                return Err(Failure::at(Step::Dns));
            }
            self.dns = None;
        }
        Ok(())
    }

    fn withdraw_routes(&mut self, diagnostics: &Diagnostics) -> Result<bool, Failure> {
        if let Some((link, _, _)) = &self.address
            && read_snapshot()
                .map_err(|error| route_result(diagnostics, "snapshot_read", error))?
                .records
                .iter()
                .any(|record| u32::from(record.interface) == link.index())
        {
            return Ok(false);
        }
        if let Some(token) = &self.token {
            let mut routes = match self.routes.try_lock() {
                Ok(routes) => routes,
                Err(std::sync::TryLockError::WouldBlock) => return Ok(false),
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    log_routes_failure_kind(diagnostics, "routes_lock", "poisoned");
                    return Err(Failure::at(Step::Routes));
                }
            };
            if !routes
                .backend_mut()
                .begin_cleanup(token)
                .map_err(|error| route_result(diagnostics, "begin_cleanup", error))?
            {
                return Ok(false);
            }
            if let Some(lease) = self.lease.take() {
                routes
                    .release(lease)
                    .map_err(|error| route_result(diagnostics, "route_release", error))?;
            }
            if routes.has_owner(&self.owner) {
                NativeBackend::retry_observed_cleanup(&mut routes);
                if routes.has_owner(&self.owner) {
                    return Ok(false);
                }
            }
            match routes.backend_mut().finish_cleanup(token) {
                Ok(()) => {}
                Err(RouteError::Busy) => return Ok(false),
                Err(error) => return Err(route_result(diagnostics, "finish_cleanup", error)),
            }
            self.token = None;
            if !self.fence.take().is_some_and(|fence| fence.is_complete()) {
                log_routes_failure_kind(diagnostics, "fence_incomplete", "incomplete");
                return Err(Failure::at(Step::Routes));
            }
        }
        // The lease release above already withdraws the publication when
        // the claim is gone; this covers the no-routes UP, where no lease
        // ever existed. A pending withdrawal returned above and keeps it.
        if let Ok(mut routes) = self.routes.lock() {
            routes.clear_server(&self.owner);
        }
        self.address = None;
        Ok(true)
    }

    fn finish(&mut self, diagnostics: &Diagnostics) -> Result<(), Failure> {
        if let Some((link, _, _)) = &self.address
            && link.matches(&read_interfaces().map_err(|error| {
                log_routes_failure(diagnostics, "interfaces_read", &error);
                Failure::at(Step::Routes)
            })?)
        {
            log_routes_failure_kind(diagnostics, "link_still_present", "present");
            return Err(Failure::at(Step::Routes));
        }
        if !self.withdraw_routes(diagnostics)? {
            log_routes_failure_kind(diagnostics, "withdraw_incomplete", "incomplete");
            return Err(Failure::at(Step::Routes));
        }
        Ok(())
    }

    fn journal_cleanup(&mut self, diagnostics: &Diagnostics) -> Result<(), Failure> {
        self.journal
            .update(|record| record.incomplete = false)
            .map_err(|error| {
                log_routes_failure(diagnostics, "journal_cleanup", &error);
                Failure::at(Step::Routes)
            })
    }

    fn journal_withdrawn(&mut self, diagnostics: &Diagnostics) -> Result<(), Failure> {
        self.journal
            .update(|record| {
                record.incomplete = true;
                record.interface = None;
                record.routes.clear();
                record.service_id = None;
                record.dns_key = None;
            })
            .map_err(|error| {
                log_routes_failure(diagnostics, "journal_withdrawn", &error);
                Failure::at(Step::Routes)
            })
    }

    fn validate_routes(&mut self) -> Result<(), Failure> {
        if let Some(lease) = &self.lease {
            let at = || Failure::at(Step::Health);
            self.routes
                .lock()
                .map_err(|_| at())?
                .validate(lease)
                .map_err(|_| at())?;
        }
        Ok(())
    }

    fn probe(
        &mut self,
        link: &OvpnUtun,
        address: Ipv4Addr,
        profile: &Profile,
        canceled: &AtomicBool,
        timeout: Duration,
    ) -> Result<bool, Failure> {
        link.probe(address, profile, canceled, timeout)
            .map_err(|_| Failure::at(Step::Health))
    }
}

pub(super) struct NativeOvpnAttempt<'a> {
    profile: Profile,
    profiles: Arc<Profiles>,
    signer: Option<Box<dyn Signer>>,
    cycle: Cycle<RealTunnel, NativeNetwork<'a>>,
    profile_use: Option<ProfileUse>,
    /// Where this attempt's diagnostic lines go: the production `ENGINE`
    /// sink, or a prepared sink a test injected.
    diagnostics: Diagnostics,
}

impl<'a> NativeOvpnAttempt<'a> {
    pub(super) fn new(
        profile: Profile,
        profiles: Arc<Profiles>,
        signers: &dyn OvpnSigners,
        owner: Owner,
        routes: Routes<'a>,
        canceled: Arc<AtomicBool>,
        storage: (PathBuf, u32),
    ) -> Self {
        let signing = Arc::new(SignContext::new(INITIAL_EPOCH, canceled.clone()));
        let signer = signers.signer(&owner.profile, owner.generation, signing.clone());
        Self {
            profile,
            profiles,
            signer: Some(signer),
            cycle: Cycle::new(
                RealTunnel::default(),
                NativeNetwork {
                    owner,
                    routes,
                    canceled,
                    address: None,
                    token: None,
                    lease: None,
                    fence: None,
                    dns: None,
                    journal: Journal::new(storage),
                },
                signing,
            ),
            profile_use: None,
            diagnostics: Diagnostics::Engine,
        }
    }

    /// Test-only seam: replace the production `ENGINE` sink with a prepared
    /// sink the test observes, like the Linux controller's `with_diagnostics`.
    #[cfg(test)]
    fn with_diagnostics(mut self, diagnostics: Diagnostics) -> Self {
        self.diagnostics = diagnostics;
        self
    }

    fn read_config(&self) -> Result<(ConfigSource, Signatures), Failure> {
        let invalid = || Failure {
            state: ConnectionState::Dropped,
            error: ErrorCode::UntrustedConfiguration,
            step: Step::Profile,
            conflict: None,
        };
        if self.profile.kind != VpnKind::Ovpn || self.profile.validate().is_err() {
            return Err(invalid());
        }
        let settings = self.profile.ovpn.as_ref().ok_or_else(invalid)?;
        let usage = self.profile_use.as_ref().ok_or_else(invalid)?;
        let bytes = self
            .profiles
            .read_ovpn_config(&self.profile.id, usage)
            .map_err(|_| invalid())?
            .ok_or_else(invalid)?;
        let inspected = inspect(&bytes).map_err(|_| invalid())?;
        let signatures = match settings.tls {
            OvpnTls::Any => Signatures::Any,
            OvpnTls::Pkcs1Only => Signatures::Pkcs1Only,
        };
        // validate() already checks certificate_id. The injected signer
        // resolves that certificate for this profile/generation.
        // Reopening the utun without persist-tun requires root. The inspector
        // rejects user, group and chroot before preparing this launch copy.
        Ok((
            ConfigSource::private(without_persist_tun(&inspected.normalized).as_bytes()),
            signatures,
        ))
    }

    fn validate_profile_use(&self) -> Result<(), Failure> {
        let at = || Failure::at(Step::Profile);
        self.profile_use
            .as_ref()
            .ok_or_else(at)?
            .validate()
            .map_err(|_| at())
    }
}

/// The inspector has already validated and normalized the file. Preserve
/// inline blocks byte for byte and remove only the top-level directive.
fn without_persist_tun(normalized: &str) -> String {
    let mut inline = false;
    normalized
        .split_inclusive('\n')
        .filter(|line| {
            let line = line.trim_start_matches([' ', '\t']);
            if inline {
                if line.starts_with("</") {
                    inline = false;
                }
                return true;
            }
            if line.starts_with('<') {
                inline = true;
                return true;
            }
            let word = line.split_ascii_whitespace().next().unwrap_or_default();
            word.strip_prefix("--").unwrap_or(word) != "persist-tun"
        })
        .collect()
}

impl NativeOvpnAttempt<'_> {
    fn start_using(
        &mut self,
        canceled: &AtomicBool,
        expires: Instant,
        launch: impl FnOnce(&mut Self, ConfigSource, Signatures) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        check(expires, canceled, Step::Profile, &self.diagnostics)?;
        self.profile
            .validate()
            .map_err(|_| Failure::at(Step::Profile))?;
        if self.profile.kind != VpnKind::Ovpn || self.profile_use.is_some() || self.cycle.stopped {
            return Err(Failure::at(Step::Profile));
        }
        if !self.profile.networks.is_empty() {
            return Err(Failure {
                state: ConnectionState::Dropped,
                error: ErrorCode::Unavailable,
                step: Step::Profile,
                conflict: None,
            });
        }
        self.profile_use = Some(
            self.profiles
                .begin(&self.profile, self.cycle.network.owner.generation)
                .map_err(|error| Failure {
                    state: ConnectionState::Dropped,
                    error: match error {
                        StoreError::Busy => ErrorCode::ProfileBusy,
                        StoreError::NotFound => ErrorCode::ProfileNotFound,
                        _ => ErrorCode::UntrustedConfiguration,
                    },
                    step: Step::Profile,
                    conflict: None,
                })?,
        );
        let (config, signatures) = self.read_config()?;
        launch(self, config, signatures)
    }

    fn start_session(
        &mut self,
        canceled: &AtomicBool,
        expires: Instant,
        config: ConfigSource,
        signatures: Signatures,
    ) -> Result<(), Failure> {
        check(expires, canceled, Step::Runtime, &self.diagnostics)?;
        let runtime = Runtime::installed().map_err(|error| Failure {
            state: if error == RuntimeError::Missing {
                ConnectionState::MissingProgram
            } else {
                ConnectionState::Dropped
            },
            conflict: None,
            error: if error == RuntimeError::Missing {
                ErrorCode::MissingProgram
            } else {
                ErrorCode::UntrustedConfiguration
            },
            step: Step::Runtime,
        })?;
        let openvpn = runtime.program(Program::Openvpn);
        let base = paths::ovpn_sessions_directory();
        super::ovpn_base::ensure_base(&base, 0).map_err(|_| Failure::at(Step::Runtime))?;

        let at = || Failure::at(Step::Spawn);
        check(expires, canceled, Step::Spawn, &self.diagnostics)?;
        self.cycle.before = self.cycle.network.interfaces().map_err(|_| at())?;
        check(expires, canceled, Step::Spawn, &self.diagnostics)?;
        let signer = self.signer.take().ok_or_else(at)?;
        let launch = Launch {
            openvpn: openvpn.clone(),
            config,
            dev: None,
            signatures,
            extra: vec![],
            env: vec![],
            // macOS diagnostic log: STATE is the validated state directory
            // and its logs are root-owned in production (owner 0).
            log: Some(LogTarget::File {
                state: PathBuf::from(paths::STATE),
                owner: 0,
            }),
        };
        self.cycle.session.session = Some(
            Session::start_with(
                launch,
                BoxedSigner(signer),
                &base,
                RestartPolicy::CallerOrStop,
            )
            .map_err(|_| at())?,
        );
        let session = self.cycle.session.session.as_ref().unwrap();
        let pid = session.pid().ok_or_else(at)?;
        self.cycle.session.pid = Some(pid);
        let identity = self
            .cycle
            .session
            .identity
            .insert(Process::read(pid).map_err(|_| at())?);
        if session.pid() != Some(pid)
            || !identity.running
            || identity.parent != std::process::id()
            || identity.uid != 0
            || identity.real_uid != 0
            || identity.executable != openvpn
        {
            return Err(at());
        }
        self.cycle
            .network
            .journal_spawn(session.directory(), identity)?;
        self.cycle.initial_deadline = Some(expires);
        Ok(())
    }
}

impl Attempt for NativeOvpnAttempt<'_> {
    fn start(&mut self, canceled: &AtomicBool, expires: Instant) -> Result<(), Failure> {
        self.start_using(canceled, expires, |attempt, config, signatures| {
            attempt.start_session(canceled, expires, config, signatures)
        })
        .inspect_err(|_| self.cycle.signing.cancel())
    }

    fn ready(&mut self) -> Result<bool, Failure> {
        self.validate_profile_use()
            .and_then(|()| self.cycle.ready(&self.profile, &self.diagnostics))
            .inspect_err(|_| self.cycle.signing.cancel())
    }

    fn phase(&self) -> Option<ConnectionState> {
        self.cycle.phase()
    }

    fn restart_epoch(&self) -> u64 {
        self.cycle.restart_epoch
    }

    fn healthy(&mut self) -> Result<(), Failure> {
        self.validate_profile_use()
            .and_then(|()| self.cycle.poll(&self.profile, &self.diagnostics))
            .and_then(|()| self.cycle.validate_network())
            .inspect_err(|_| self.cycle.signing.cancel())
    }

    fn probe(&mut self, canceled: &AtomicBool, timeout: Duration) -> Result<bool, Failure> {
        self.validate_profile_use()
            .and_then(|()| {
                self.cycle
                    .probe(&self.profile, canceled, timeout, &self.diagnostics)
            })
            .inspect_err(|_| self.cycle.signing.cancel())
    }

    fn cleanup(&mut self) -> bool {
        if !self.cycle.cleanup(&self.diagnostics) {
            return false;
        }
        if self.cycle.network.journal.remove().is_err() {
            return false;
        }
        self.cycle.session.identity = None;
        self.cycle.session.pid = None;
        if let Some(reservation) = &self.profile_use {
            if reservation.complete().is_err() {
                return false;
            }
            self.profile_use = None;
        }
        true
    }
}

impl Drop for NativeOvpnAttempt<'_> {
    fn drop(&mut self) {
        self.cycle.signing.cancel();
    }
}

#[cfg(test)]
mod tests;

/// VPT-120: the session lifecycle lines reach the diagnostics sink through
/// the production path that emits them, with the text the `eprintln!` used
/// to write. The fakes live here because the shared ones in `tests` are
/// private to that module. The `ovpn_wait_failed` line of `RealTunnel::reap`
/// needs `Session::wait` to fail at the OS level (the child already reaped),
/// which no fake can produce, so it stays unproven here.
#[cfg(test)]
mod lifecycle_sink {
    use super::*;
    use std::{cell::RefCell, io::Write, process::Child, process::Command, rc::Rc};

    /// A tunnel whose `stop` fails: the production cleanup path logs
    /// `ovpn_stop_failed` and force-stops.
    struct StopFails {
        effects: Rc<RefCell<Vec<&'static str>>>,
    }

    impl Tunnel for StopFails {
        fn next(&mut self) -> Option<Progress> {
            None
        }

        fn approval_pending(&self) -> bool {
            false
        }

        fn exited(&self) -> Option<Option<OvpnReason>> {
            None
        }

        fn restart_hold_expired(&self) -> bool {
            false
        }

        fn release_restart_hold(&mut self, _epoch: u64) {}

        fn has_session(&self) -> bool {
            true
        }

        fn stop(&mut self) -> io::Result<()> {
            self.effects.borrow_mut().push("stop");
            Err(io::Error::from(io::ErrorKind::Interrupted))
        }

        fn reap(&mut self) {
            self.effects.borrow_mut().push("reap");
        }

        fn force_stop(&mut self) {
            self.effects.borrow_mut().push("force_stop");
        }

        fn confirm_absent(&self) -> bool {
            true
        }
    }

    /// A network that only answers the cleanup path and records nothing
    /// through it, so the sink holds exactly the lifecycle line.
    struct SinkNet;

    impl Network for SinkNet {
        fn canceled(&self) -> bool {
            false
        }

        fn interfaces(&mut self) -> io::Result<Interfaces> {
            Ok(Interfaces::default())
        }

        fn address(
            &mut self,
            _: &OvpnUtun,
            _: &NetworkConfig,
            _: Instant,
            _: &Diagnostics,
        ) -> Result<(), Failure> {
            Ok(())
        }

        fn mtu(
            &mut self,
            _: &OvpnUtun,
            _: u16,
            _: Instant,
            _: &Diagnostics,
        ) -> Result<(), Failure> {
            Ok(())
        }

        fn routes(
            &mut self,
            _: &OvpnUtun,
            _: &NetworkConfig,
            _: Instant,
            _: &Diagnostics,
        ) -> Result<(), Failure> {
            Ok(())
        }

        fn publish_dns(
            &mut self,
            _: &ServiceId,
            _: &[Ipv4Addr],
            _: &[String],
        ) -> Result<(), Failure> {
            Ok(())
        }

        fn close_dns(&mut self) -> Result<(), Failure> {
            Ok(())
        }

        fn withdraw_routes(&mut self, _: &Diagnostics) -> Result<bool, Failure> {
            Ok(false)
        }

        fn finish(&mut self, _: &Diagnostics) -> Result<(), Failure> {
            Ok(())
        }

        fn validate_routes(&mut self) -> Result<(), Failure> {
            Ok(())
        }

        fn probe(
            &mut self,
            _: &OvpnUtun,
            _: Ipv4Addr,
            _: &Profile,
            _: &AtomicBool,
            _: Duration,
        ) -> Result<bool, Failure> {
            Ok(false)
        }
    }

    /// Collects the lines the sink's writer thread writes.
    struct Collect(Arc<Mutex<String>>);

    impl Write for Collect {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .push_str(&String::from_utf8_lossy(buf));
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// The prepared sink pair the VPT-118 tests inject: prepared before the
    /// first recorded line, observed through the buffer.
    fn sink_pair() -> (Arc<Mutex<String>>, Diagnostics) {
        let log = Arc::new(Mutex::new(String::new()));
        let sink = crate::diagnostic_sink::StderrSink::new("vpnt-native-lifecycle-test");
        let buffer = Arc::clone(&log);
        sink.prepare(move || Collect(buffer));
        (log, Diagnostics::Injected(Mutex::new(sink)))
    }

    /// The drain is asynchronous: poll the buffer for a whole line instead
    /// of a fixed long sleep, exactly like the VPT-118 tests.
    fn wait_for_sink_line(log: &Arc<Mutex<String>>, needle: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let text = log
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .clone();
            if text.lines().any(|line| line == needle) {
                return text;
            }
            assert!(
                Instant::now() < deadline,
                "the sink never recorded {needle:?}; got: {text:?}"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// No IP address and no home path rides a lifecycle line: these are the
    /// needles a leak would carry.
    const LEAK_NEEDLES: [&str; 4] = ["10.90.0.8", "10.90.0.53", "192.0.2.2", "/Users/"];

    fn assert_privacy_safe(text: &str) {
        for needle in LEAK_NEEDLES {
            assert!(
                !text.contains(needle),
                "the lifecycle line must not carry {needle:?}: {text:?}"
            );
        }
    }

    /// Kills and reaps the fixture child even when an assertion fails.
    struct ReapOnDrop(Child);

    impl Drop for ReapOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// VPT-120: a failed session stop is announced through the sink with
    /// the byte-identical text the `eprintln!` used, through the production
    /// cleanup path (`Cycle::cleanup` -> `stop_session`), and the session
    /// is still force-stopped.
    #[test]
    fn stop_failure_line_is_recorded_in_the_sink() {
        let (log, diagnostics) = sink_pair();
        let effects = Rc::new(RefCell::new(Vec::new()));
        let mut cycle = Cycle::new(
            StopFails {
                effects: Rc::clone(&effects),
            },
            SinkNet,
            Arc::new(SignContext::new(
                INITIAL_EPOCH,
                Arc::new(AtomicBool::new(false)),
            )),
        );
        assert!(cycle.cleanup(&diagnostics));
        assert_eq!(*effects.borrow(), ["stop", "force_stop"]);
        let expected = "ovpn_stop_failed: Interrupted";
        let text = wait_for_sink_line(&log, expected);
        assert_eq!(
            text.lines().collect::<Vec<_>>(),
            [expected],
            "the sink must hold exactly the lifecycle line"
        );
        assert_privacy_safe(&text);
    }

    /// VPT-120: a retained identity whose executable differs — the PID-reuse
    /// guard — is announced through the sink, through `Cycle::cleanup`, the
    /// production caller of `confirm_absent`. The tunnel's sink is the
    /// injected one; the cycle-level argument stays `Engine`, the production
    /// shape where both are the same sink. Absence is not confirmed, so the
    /// cleanup stops before finishing the network.
    #[test]
    fn executable_change_line_is_recorded_in_the_sink() {
        let child = ReapOnDrop(
            Command::new("/bin/sleep")
                .arg("30")
                .spawn()
                .expect("spawn the fixture child"),
        );
        let pid = child.0.id();
        let current = Process::read(pid).expect("read the fixture child");
        let expected = Process {
            identity: current.identity.clone(),
            parent: current.parent,
            uid: current.uid,
            real_uid: current.real_uid,
            running: current.running,
            // A different executable for the same identity: the reuse guard.
            executable: PathBuf::from("/usr/bin/false"),
        };
        let (log, diagnostics) = sink_pair();
        let tunnel = RealTunnel {
            pid: Some(pid),
            identity: Some(expected),
            diagnostics,
            ..RealTunnel::default()
        };
        let mut cycle = Cycle::new(
            tunnel,
            SinkNet,
            Arc::new(SignContext::new(
                INITIAL_EPOCH,
                Arc::new(AtomicBool::new(false)),
            )),
        );
        assert!(!cycle.cleanup(&Diagnostics::Engine));
        let text = wait_for_sink_line(&log, "ovpn_process_executable_changed");
        assert_eq!(
            text.lines().collect::<Vec<_>>(),
            ["ovpn_process_executable_changed"],
            "the sink must hold exactly the lifecycle line"
        );
        assert_privacy_safe(&text);
    }
}

#[cfg(test)]
mod journal_boot_tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    #[test]
    fn journal_begin_stamps_the_current_boot_session() {
        let root = std::env::current_dir()
            .unwrap()
            .join(format!(".ovpn-journal-boot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let uid = unsafe { libc::geteuid() };
        let owner = Owner {
            uid,
            profile: "ovpn".into(),
            generation: 1,
        };
        let process = Process {
            identity: crate::connection::macos::process::Identity {
                pid: 321,
                start: (123, 456),
            },
            parent: 111,
            uid: 0,
            real_uid: 0,
            running: true,
            executable: PathBuf::from("/fixture/runtime/bin/openvpn"),
        };
        let directory = paths::ovpn_sessions_directory().join("vpnt-ovpn-111-a-0");
        let mut journal = Journal::new((root.clone(), uid));
        journal.begin(&owner, &directory, &process).unwrap();
        let written = fence::read(&root, uid, uid, "ovpn", 1).unwrap().unwrap();
        assert_eq!(
            written.boot_session.as_deref(),
            crate::connection::macos::boot::boot_session()
                .ok()
                .as_deref(),
            "constructor must stamp the current boot session"
        );
        assert!(written.boot_session.is_some());
        let _ = std::fs::remove_dir_all(&root);
    }
}
