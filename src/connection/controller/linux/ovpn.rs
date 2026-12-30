//! The worker thread owns the OpenVPN child for its entire lifetime. This is
//! required because Linux PDEATHSIG follows the thread that spawned it.
use super::super::ovpn_route_evidence::{
    Configuration, MAX_OBSERVED_PREFIXES, Observation, Prefix,
};
use super::super::{Attempt, Failure};
use crate::{
    connection::ovpn::{
        management::{Phase, Reason},
        network::{NetworkConfig, NetworkError},
        pkcs11::TokenKey,
        session::{
            ConfigSource, Launch, LogTarget, Progress, RestartPolicy, Session, SignError,
            Signatures, StallRestart,
        },
    },
    helper::protocol::{ErrorCode, Step},
    model::{OvpnSettings, OvpnTls, Profile, VpnKind},
    netd::{
        client::{Client, ClientError, SOCKET_PATH},
        protocol::{Config, Dns, ErrorCode as NetCode, Route, TunName, supported_transport},
    },
    session::ConnectionState,
    storage::ProfileStore,
};
use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs,
    io::Read,
    net::{Ipv4Addr, TcpStream, ToSocketAddrs},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug)]
enum NetFailure {
    Backend,
    RouteConflict,
    Dns,
    Transport,
    Other,
    /// The client refused the request locally, before it reached the wire.
    Validation(NetCode),
}
trait Network {
    fn open_tun(&mut self) -> Result<String, NetFailure>;
    fn configure(&mut self, config: &Config) -> Result<(), NetFailure>;
    fn close_tun(&mut self, name: &str) -> Result<(), NetFailure>;
}
trait Tunnel {
    fn next(&mut self) -> Option<Progress>;
    fn exited(&self) -> Option<Option<Reason>>;
    fn stop(&mut self, diagnostics: &Diagnostics);
    fn wait(&mut self, timeout: Duration) -> bool;
    fn release_restart_hold(&self, epoch: u64);
    fn approval_pending(&self) -> Option<bool> {
        None
    }
}
pub(super) struct RealNetwork(Client);
fn net_code_reason(code: NetCode) -> &'static str {
    match code {
        NetCode::BadRequest => "bad_request",
        NetCode::UnsupportedVersion => "unsupported_version",
        NetCode::NotOwned => "not_owned",
        NetCode::Limit => "limit",
        NetCode::InvalidAddress => "invalid_address",
        NetCode::InvalidRoute => "invalid_route",
        NetCode::RouteConflict => "route_conflict",
        NetCode::InvalidDns => "invalid_dns",
        NetCode::Backend => "backend",
    }
}
fn net_failure_reason(error: &NetFailure) -> String {
    match error {
        NetFailure::Backend => "backend".to_owned(),
        NetFailure::RouteConflict => "route_conflict".to_owned(),
        NetFailure::Dns => "dns".to_owned(),
        NetFailure::Transport => "transport".to_owned(),
        NetFailure::Other => "other".to_owned(),
        NetFailure::Validation(code) => format!("validation code={}", net_code_reason(*code)),
    }
}
/// Where the controller's diagnostic lines go. Production records through
/// the engine's `ENGINE` sink — the same sink the engine prepares for
/// `<app_dir>/logs/helper.log`, falling back to stderr when the preparation
/// fails — so the lines arrive in helper.log like the engine's own lines.
/// Tests inject a sink they prepared, because the global is shared by
/// parallel tests.
enum Diagnostics {
    /// The engine's shared `ENGINE` sink.
    Engine,
    /// A prepared sink injected by a test.
    #[cfg(test)]
    Injected(Mutex<crate::diagnostic_sink::StderrSink>),
}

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
fn log_routes_refused(diagnostics: &Diagnostics, reason: &str) {
    diagnostics.record(format!("vpnt: ovpn routes refused: {reason}"));
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RoutesPrecheck {
    TunNameMissing,
    TunNameInvalid,
    NetworkMissing,
    DeviceMismatch,
}
fn routes_precheck_reason(precheck: RoutesPrecheck) -> &'static str {
    match precheck {
        RoutesPrecheck::TunNameMissing => "tun_name_missing",
        RoutesPrecheck::TunNameInvalid => "tun_name_invalid",
        RoutesPrecheck::NetworkMissing => "network_missing",
        RoutesPrecheck::DeviceMismatch => "device_mismatch",
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
enum ExtraRoutesRefusal {
    PeerMissing,
    PeerNotUnicast(Ipv4Addr),
    ExtraInvalid(String),
    ExtraCoversPeer { cidr: String, peer: Ipv4Addr },
    RouteLimit(usize),
}
impl ExtraRoutesRefusal {
    fn reason(&self) -> String {
        match self {
            Self::PeerMissing => "peer_missing".to_owned(),
            Self::PeerNotUnicast(peer) => format!("peer_not_unicast peer={peer}"),
            Self::ExtraInvalid(cidr) => format!("extra_invalid {cidr}"),
            Self::ExtraCoversPeer { cidr, peer } => {
                format!("extra_covers_peer {cidr} peer {peer}")
            }
            Self::RouteLimit(limit) => format!("route_limit {limit}"),
        }
    }
    fn log(&self, diagnostics: &Diagnostics) {
        log_routes_refused(diagnostics, &self.reason());
    }
}
fn bad_network_reason(error: NetworkError) -> String {
    format!("bad_network variant={error:?}")
}
fn connected_reapply_reason(remote: Option<Ipv4Addr>, transport: Option<Ipv4Addr>) -> String {
    match remote {
        None => "connected_peer_missing".to_owned(),
        Some(raw) if !supported_transport(raw) => {
            format!("connected_peer_not_unicast remote={raw}")
        }
        Some(raw) => match transport {
            None => "connected_transport_missing".to_owned(),
            Some(transport) if transport != raw => {
                format!("connected_peer_mismatch remote={raw} transport={transport}")
            }
            Some(_) => "connected_peer_eligible".to_owned(),
        },
    }
}
fn net_error(e: ClientError) -> NetFailure {
    match e {
        ClientError::Io(_) | ClientError::Protocol => NetFailure::Transport,
        // A request the client refused before the wire never reached the
        // helper: its origin is local, not a helper answer.
        ClientError::Validation(code) => NetFailure::Validation(code),
        ClientError::Refused(NetCode::Backend) => NetFailure::Backend,
        ClientError::Refused(NetCode::RouteConflict) => NetFailure::RouteConflict,
        ClientError::Refused(NetCode::InvalidDns) => NetFailure::Dns,
        ClientError::Refused(_) => NetFailure::Other,
    }
}
impl Network for RealNetwork {
    fn open_tun(&mut self) -> Result<String, NetFailure> {
        self.0.open_tun().map(|v| v.to_string()).map_err(net_error)
    }
    fn configure(&mut self, config: &Config) -> Result<(), NetFailure> {
        self.0.configure(config).map_err(net_error)
    }
    fn close_tun(&mut self, name: &str) -> Result<(), NetFailure> {
        let name = TunName::parse(name).map_err(|_| NetFailure::Other)?;
        self.0.close_tun(&name).map_err(net_error)
    }
}
pub(super) struct RealTunnel {
    session: Option<Session>,
    waiting: Option<mpsc::Receiver<bool>>,
    wait_failed: bool,
}
impl Tunnel for RealTunnel {
    fn next(&mut self) -> Option<Progress> {
        self.session.as_ref()?.progress().try_recv().ok()
    }
    fn exited(&self) -> Option<Option<Reason>> {
        self.session.as_ref()?.exited()
    }
    fn approval_pending(&self) -> Option<bool> {
        self.session.as_ref().map(Session::approval_pending)
    }
    fn release_restart_hold(&self, epoch: u64) {
        if let Some(session) = &self.session {
            session.release_restart_hold(epoch);
        }
    }
    fn stop(&mut self, diagnostics: &Diagnostics) {
        if let Some(s) = &self.session
            && s.stop().is_err()
        {
            diagnostics.record("openvpn stop request failed".to_owned());
        }
    }
    fn wait(&mut self, timeout: Duration) -> bool {
        if self.wait_failed {
            return false;
        }
        if let Some(session) = self.session.take() {
            let (send, recv) = mpsc::sync_channel(1);
            if thread::Builder::new()
                .name("vpnt-ovpn-wait".into())
                .spawn(move || {
                    let _ = send.send(session.wait().is_ok());
                })
                .is_err()
            {
                self.wait_failed = true;
                return false;
            }
            self.waiting = Some(recv);
        }
        match self.waiting.as_ref().map(|recv| recv.recv_timeout(timeout)) {
            Some(Ok(true)) => {
                self.waiting = None;
                true
            }
            Some(Err(mpsc::RecvTimeoutError::Timeout)) => false,
            Some(_) => {
                self.wait_failed = true;
                false
            }
            None => true,
        }
    }
}
fn read_profile(path: &Path, uid: u32) -> Result<ConfigSource, Failure> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Failure::at(Step::Profile))?;
    let metadata = file.metadata().map_err(|_| Failure::at(Step::Profile))?;
    if !metadata.is_file()
        || metadata.uid() != uid
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(Failure::at(Step::Profile));
    }
    const LIMIT: u64 = 256 * 1024;
    let mut bytes = Vec::new();
    file.take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Failure::at(Step::Profile))?;
    if bytes.len() as u64 > LIMIT {
        return Err(Failure::at(Step::Profile));
    }
    let inspected = crate::connection::ovpn::profile::inspect(&bytes)
        .map_err(|_| Failure::at(Step::Profile))?;
    ConfigSource::sealed(inspected.normalized.as_bytes()).map_err(|_| Failure::at(Step::Profile))
}

trait Starter<N, T> {
    type Key;
    fn connect(&mut self) -> Result<N, Failure>;
    fn token(
        &mut self,
        settings: &OvpnSettings,
        id: &[u8],
        canceled: &AtomicBool,
        expires: Instant,
    ) -> Result<Self::Key, Failure>;
    fn session(
        &mut self,
        config: ConfigSource,
        settings: &OvpnSettings,
        name: String,
        key: Self::Key,
    ) -> Result<T, Failure>;
}
/// The Linux launch: openvpn output goes to the per-user diagnostic log
/// (`LogTarget::File` under `<app_dir>/logs/openvpn.log`), in the same
/// directory as `helper.log` and `app.log`, resolved with the profile
/// store's path rules and owned by the euid; no `--log`/`--verb` option
/// is involved, the session pipes stdout/stderr through the redacted
/// writer. When the directory cannot be resolved the launch proceeds
/// with `log: None` (output discarded): the connection is neither
/// failed nor announced for the missing log.
fn launch_for(
    program: PathBuf,
    config: ConfigSource,
    settings: &OvpnSettings,
    name: String,
    xdg_data_home: Option<OsString>,
    home: Option<OsString>,
    euid: u32,
) -> Launch<ConfigSource> {
    let log = crate::storage::linux_app_dir_for_env(xdg_data_home, home, euid)
        .ok()
        .map(|state| LogTarget::File { state, owner: euid });
    Launch {
        openvpn: program,
        config,
        signatures: match settings.tls {
            OvpnTls::Any => Signatures::Any,
            OvpnTls::Pkcs1Only => Signatures::Pkcs1Only,
        },
        dev: Some(name),
        extra: vec![],
        env: vec![],
        log,
    }
}

/// The launch `RealStart::session` hands the session: `launch_for` with
/// `$XDG_DATA_HOME`, `$HOME` and the euid for the openvpn log path, read
/// through an injected variable reader so the whole call, argument order
/// included, is unit-testable without touching the test process
/// environment (VPT-110).
fn launch_from_environment(
    get: impl Fn(&str) -> Option<OsString>,
    euid: u32,
    program: PathBuf,
    config: ConfigSource,
    settings: &OvpnSettings,
    name: String,
) -> Launch<ConfigSource> {
    launch_for(
        program,
        config,
        settings,
        name,
        get("XDG_DATA_HOME"),
        get("HOME"),
        euid,
    )
}

pub(super) struct RealStart;
impl Starter<RealNetwork, RealTunnel> for RealStart {
    type Key = TokenKey;
    fn connect(&mut self) -> Result<RealNetwork, Failure> {
        Client::connect(Path::new(SOCKET_PATH))
            .map(RealNetwork)
            .map_err(|_| {
                state_failure(
                    ConnectionState::HelperMissing,
                    ErrorCode::Unavailable,
                    Step::Runtime,
                )
            })
    }
    fn token(
        &mut self,
        settings: &OvpnSettings,
        id: &[u8],
        canceled: &AtomicBool,
        expires: Instant,
    ) -> Result<TokenKey, Failure> {
        let token = TokenKey::open_until(Path::new(&settings.module), id, canceled, expires)
            .map_err(|error| match error {
                crate::connection::ovpn::pkcs11::TokenError::ModuleMissing => {
                    token_module_failure(ErrorCode::TokenModuleMissing)
                }
                crate::connection::ovpn::pkcs11::TokenError::ModuleRefused => {
                    token_module_failure(ErrorCode::TokenModuleRefused)
                }
                _ => Failure::at(Step::Profile),
            })?;
        token.ok_or_else(|| {
            state_failure(
                ConnectionState::GatewayTimeout,
                ErrorCode::BackendFailure,
                Step::Tunnel,
            )
        })
    }
    fn session(
        &mut self,
        config: ConfigSource,
        settings: &OvpnSettings,
        name: String,
        key: TokenKey,
    ) -> Result<RealTunnel, Failure> {
        let program = Path::new("/usr/bin/openvpn");
        if !program.is_file() {
            return Err(state_failure(
                ConnectionState::MissingProgram,
                ErrorCode::MissingProgram,
                Step::Spawn,
            ));
        }
        // Linux keeps its existing /tmp directories and the controller-owned
        // acknowledgement of each restart. A reconnect that stalls because the
        // way to the server changed gets one restart request; the other
        // platforms keep the stall restart off.
        let session = Session::start_with_stall(
            launch_from_environment(
                |name| std::env::var_os(name),
                unsafe { libc::geteuid() },
                program.into(),
                config,
                settings,
                name,
            ),
            key,
            Path::new("/tmp"),
            RestartPolicy::Caller,
            StallRestart::enabled(),
        )
        .map_err(|_| Failure::at(Step::Spawn))?;
        Ok(RealTunnel {
            session: Some(session),
            waiting: None,
            wait_failed: false,
        })
    }
}

static PROBES: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
struct ProbeSlot(String);
impl ProbeSlot {
    fn acquire(id: &str) -> Option<Self> {
        let mut slots = PROBES.lock().unwrap_or_else(|e| e.into_inner());
        slots.insert(id.to_owned()).then(|| Self(id.to_owned()))
    }
}
impl Drop for ProbeSlot {
    fn drop(&mut self) {
        PROBES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.0);
    }
}

fn rejected(step: Step) -> Failure {
    Failure {
        state: ConnectionState::CredentialsRejected,
        error: ErrorCode::InvalidSecret,
        step,
        conflict: None,
    }
}
/// The token module did not load. The state and step stay those of a
/// dropped tunnel failure; only the code names which of the two went wrong.
fn token_module_failure(code: ErrorCode) -> Failure {
    Failure {
        state: ConnectionState::Dropped,
        error: code,
        step: Step::Tunnel,
        conflict: None,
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
fn state_failure(state: ConnectionState, error: ErrorCode, step: Step) -> Failure {
    Failure {
        state,
        error,
        step,
        conflict: None,
    }
}

const RECONNECT_GRACE: Duration = Duration::from_secs(120);

pub(super) struct OvpnAttempt<N, T, S = RealStart> {
    profile: Profile,
    uid: u32,
    network: Option<N>,
    tunnel: Option<T>,
    name: Option<String>,
    last_config: Option<Config>,
    config_withdrawn: bool,
    phase: Option<ConnectionState>,
    reconnect_started: Option<Instant>,
    restart_epoch: u64,
    down: bool,
    /// True once a tunnel came up in this attempt. A cancelled signature
    /// before that point is the approval that never arrived; after it, the
    /// same refusal during a restart keeps the authentication refusal.
    authenticated: bool,
    stopped: bool,
    probe_job: Arc<dyn Fn(String, u16, Instant) -> bool + Send + Sync>,
    probe_inflight: Option<(mpsc::Receiver<bool>, thread::JoinHandle<()>)>,
    probe_busy: bool,
    starter: S,
    config_path: Option<PathBuf>,
    /// The generation's route-evidence observation. The engine installs it
    /// into the worker's cell before the worker runs; it lives in memory only
    /// while the attempt lives and never crosses the wire as a CIDR list.
    evidence: Arc<Mutex<Observation>>,
    /// Where the controller's diagnostic lines go: the engine's `ENGINE`
    /// sink in production, a sink injected by a test.
    diagnostics: Diagnostics,
}
fn probe_connection(host: String, port: u16, deadline: Instant) -> bool {
    let addresses = match (host.as_str(), port).to_socket_addrs() {
        Ok(addresses) => addresses,
        Err(_) => return false,
    };
    for address in addresses {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if !remaining.is_zero() && TcpStream::connect_timeout(&address, remaining).is_ok() {
            return true;
        }
    }
    false
}
impl<N, T, S> OvpnAttempt<N, T, S> {
    fn with_start(profile: Profile, uid: u32, config_path: Option<PathBuf>, starter: S) -> Self {
        let evidence = Arc::new(Mutex::new(Observation::fresh()));
        Self {
            profile,
            uid,
            network: None,
            tunnel: None,
            name: None,
            last_config: None,
            config_withdrawn: false,
            phase: None,
            reconnect_started: None,
            restart_epoch: 0,
            down: false,
            authenticated: false,
            stopped: false,
            probe_job: Arc::new(probe_connection),
            probe_inflight: None,
            probe_busy: false,
            starter,
            config_path,
            evidence,
            diagnostics: Diagnostics::Engine,
        }
    }
    /// Update the generation's in-memory observation. Nothing recorded here
    /// crosses the wire; queries map it to the closed enums.
    fn record(&self, update: impl FnOnce(&mut Observation)) {
        update(
            &mut self
                .evidence
                .lock()
                .unwrap_or_else(|error| error.into_inner()),
        );
    }
    /// Observe the latest UP's pushed routes before any profile union: the
    /// coverage is what the server pushed, capped at the network limit. Any
    /// new offer invalidates the previous result first: even with identical
    /// routes it may carry a new address, MTU or DNS, so the previous
    /// `Applied` is never combined with this observation; `Applied` returns
    /// only after the acceptance of this offer's configuration.
    fn observe_up(&self, net: &NetworkConfig) {
        let interface = self.name.clone();
        let routes: Vec<Prefix> = net
            .routes
            .iter()
            .take(MAX_OBSERVED_PREFIXES)
            .map(|route| Prefix::new(route.network, route.prefix))
            .collect();
        self.record(|observation| {
            observation.interface = interface;
            observation.routes = Some(routes);
            if matches!(
                observation.configuration,
                Configuration::Applied | Configuration::Withdrawn
            ) {
                observation.configuration = Configuration::Unknown;
            }
        });
    }
}
impl OvpnAttempt<RealNetwork, RealTunnel> {
    pub(super) fn new(profile: Profile, uid: u32) -> Self {
        Self::with_start(profile, uid, None, RealStart)
    }
}
#[allow(private_bounds)]
impl<N: Network, T: Tunnel, S: Starter<N, T>> OvpnAttempt<N, T, S> {
    fn open(&mut self, canceled: &AtomicBool, expires: Instant) -> Result<(), Failure> {
        if self.profile.kind != VpnKind::Ovpn || self.profile.validate().is_err() {
            return Err(Failure::at(Step::Profile));
        }
        let settings = self
            .profile
            .ovpn
            .as_ref()
            .ok_or_else(|| Failure::at(Step::Profile))?;
        let path = match &self.config_path {
            Some(path) => path.clone(),
            None => ProfileStore::for_current_user()
                .and_then(|s| s.ovpn_dir())
                .map_err(|_| Failure::at(Step::Profile))?
                .join(format!("{}.ovpn", self.profile.id)),
        };
        let config = read_profile(&path, self.uid)?;
        self.network = Some(self.starter.connect()?);
        let name = self
            .network
            .as_mut()
            .unwrap()
            .open_tun()
            .map_err(|_| Failure::at(Step::Tunnel))?;
        self.name = Some(name.clone());
        // The attempt's own interface becomes readable; a name from the
        // profile is never a substitute.
        let interface = self.name.clone();
        self.record(|observation| observation.interface = interface);
        let bytes = settings
            .certificate_id
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap_or(""), 16))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Failure::at(Step::Profile))?;
        let key = self.starter.token(settings, &bytes, canceled, expires)?;
        if canceled.load(Ordering::Acquire) || Instant::now() >= expires {
            return Err(Failure::at(Step::Tunnel));
        }
        self.tunnel = Some(self.starter.session(config, settings, name, key)?);
        Ok(())
    }
    fn configure(&mut self, net: NetworkConfig) -> Result<(), Failure> {
        let Some(raw_name) = self.name.as_deref() else {
            log_routes_refused(
                &self.diagnostics,
                routes_precheck_reason(RoutesPrecheck::TunNameMissing),
            );
            self.record_local_rejection();
            return Err(Failure::at(Step::Routes));
        };
        let name = match TunName::parse(raw_name) {
            Ok(name) => name,
            Err(_) => {
                log_routes_refused(
                    &self.diagnostics,
                    routes_precheck_reason(RoutesPrecheck::TunNameInvalid),
                );
                self.record_local_rejection();
                return Err(Failure::at(Step::Routes));
            }
        };
        // The UP's `dev` names the interface the server expects this
        // tunnel to own. It arrives already validated as an interface
        // name, so the comparison against this attempt's own tun is
        // exact — no case or whitespace normalization — and a mismatch
        // refuses the UP before any route or DNS is assembled and before
        // the helper is called. A missing `dev` stays accepted. The
        // received name never reaches the log.
        if let Some(device) = net.device.as_deref()
            && device != raw_name
        {
            log_routes_refused(
                &self.diagnostics,
                routes_precheck_reason(RoutesPrecheck::DeviceMismatch),
            );
            self.record_local_rejection();
            return Err(Failure::at(Step::Routes));
        }
        if self.network.is_none() {
            log_routes_refused(
                &self.diagnostics,
                routes_precheck_reason(RoutesPrecheck::NetworkMissing),
            );
            self.record_local_rejection();
            return Err(Failure::at(Step::Routes));
        }
        let domains = if self.profile.dns_domains.is_empty() {
            net.dns_domains
        } else {
            self.profile.dns_domains.clone()
        };
        // The observed server endpoint from this UP. It describes the
        // connection and carries no ownership; an observation that is
        // not a usable unicast IPv4 is ignored and the single-tunnel
        // configuration stands as before.
        let transport = net.server.filter(|address| supported_transport(*address));
        let routes = if self.profile.networks.is_empty() {
            net.routes
                .into_iter()
                .map(|r| Route {
                    network: r.network,
                    prefix: r.prefix,
                })
                .collect()
        } else {
            // An extras refusal is local: the attempt itself would not
            // prepare this configuration (no usable peer, an extra covering
            // the peer, a malformed extra or the route limit), so it is
            // recorded as a local rejection before the helper is called.
            match self.extra_routes(net.routes, net.server) {
                Ok(routes) => routes,
                Err(error) => {
                    self.record_local_rejection();
                    return Err(error);
                }
            }
        };
        let config = Config {
            name,
            address: net.address,
            prefix: net.prefix,
            mtu: net.mtu.unwrap_or(1500),
            routes,
            dns: Dns {
                servers: net.dns_servers,
                domains,
            },
            transport,
        };
        // The request is about to reach the helper: until it answers, the
        // configuration of this offer is neither applied nor rejected.
        self.record(|observation| observation.configuration = Configuration::Unknown);
        match Self::apply_config(&mut self.network, &config) {
            Ok(()) => {
                self.last_config = Some(config);
                self.config_withdrawn = false;
                self.record(|observation| observation.configuration = Configuration::Applied);
                Ok(())
            }
            Err(error) => Err(self.configuration_failure(error)),
        }
    }
    /// Classifies one failed configuration call and records only what its
    /// origin proves. A local validation refusal never reached the helper: it
    /// is the attempt's own rejection, while a wire refusal is the helper's.
    /// The DNS step keeps its classification for both origins.
    fn configuration_failure(&self, error: NetFailure) -> Failure {
        // Not every NetFailure is a routes refusal (DNS, an unreachable
        // helper), so this line names the configuration call instead.
        self.diagnostics.record(format!(
            "vpnt: ovpn net configure failed: {}",
            net_failure_reason(&error)
        ));
        match error {
            NetFailure::Validation(NetCode::InvalidDns) => {
                self.record_local_rejection();
                Failure::at(Step::Dns)
            }
            NetFailure::Validation(_) => {
                self.record_local_rejection();
                Failure::at(Step::Routes)
            }
            NetFailure::Dns => {
                self.record_helper_rejection();
                Failure::at(Step::Dns)
            }
            NetFailure::RouteConflict | NetFailure::Backend | NetFailure::Other => {
                self.record_helper_rejection();
                Failure::at(Step::Routes)
            }
            // A transport failure proves neither application nor refusal.
            NetFailure::Transport => Failure::at(Step::Routes),
        }
    }
    fn record_local_rejection(&self) {
        self.record(|observation| observation.configuration = Configuration::LocalRejected);
    }
    fn record_helper_rejection(&self) {
        self.record(|observation| observation.configuration = Configuration::HelperRejected);
    }
    /// The routes an UP block pushed, followed by the profile's extra
    /// networks. Extras ride only on a usable peer observation from this
    /// same UP: an extra that would contain the peer, or a missing
    /// observation, is refused before the helper is called. Identical CIDRs
    /// are deduplicated and the union keeps the helper's 256-distinct-route
    /// limit.
    fn extra_routes(
        &self,
        routes: Vec<crate::connection::ovpn::network::Route>,
        server: Option<Ipv4Addr>,
    ) -> Result<Vec<Route>, Failure> {
        let server = match server {
            None => {
                ExtraRoutesRefusal::PeerMissing.log(&self.diagnostics);
                return Err(Failure::at(Step::Routes));
            }
            Some(peer) if !supported_transport(peer) => {
                ExtraRoutesRefusal::PeerNotUnicast(peer).log(&self.diagnostics);
                return Err(Failure::at(Step::Routes));
            }
            Some(peer) => peer,
        };
        let mut routes: Vec<Route> = routes
            .into_iter()
            .map(|r| Route {
                network: r.network,
                prefix: r.prefix,
            })
            .collect();
        for network in &self.profile.networks {
            macro_rules! refuse_extra_invalid {
                () => {{
                    ExtraRoutesRefusal::ExtraInvalid(network.clone()).log(&self.diagnostics);
                    return Err(Failure::at(Step::Routes));
                }};
            }
            let Some((address, prefix)) = network.split_once('/') else {
                refuse_extra_invalid!()
            };
            let Ok(network_address) = address.parse() else {
                refuse_extra_invalid!()
            };
            let Ok(parsed_prefix) = prefix.parse() else {
                refuse_extra_invalid!()
            };
            let route = Route {
                network: network_address,
                prefix: parsed_prefix,
            };
            // The profile validator already holds extras to /8–/32 with a
            // canonical network address; the range is rechecked so this
            // guard never trusts a profile that skipped validation.
            if !(8..=32).contains(&route.prefix) {
                refuse_extra_invalid!()
            }
            let mask = u32::MAX
                .checked_shl(32 - u32::from(route.prefix))
                .unwrap_or(0);
            if u32::from(server) & mask == u32::from(route.network) {
                ExtraRoutesRefusal::ExtraCoversPeer {
                    cidr: network.clone(),
                    peer: server,
                }
                .log(&self.diagnostics);
                return Err(Failure::at(Step::Routes));
            }
            if !routes.contains(&route) {
                if routes.len() == 256 {
                    ExtraRoutesRefusal::RouteLimit(routes.len()).log(&self.diagnostics);
                    return Err(Failure::at(Step::Routes));
                }
                routes.push(route);
            }
        }
        Ok(routes)
    }
    fn apply_config(network: &mut Option<N>, config: &Config) -> Result<(), NetFailure> {
        network
            .as_mut()
            .ok_or(NetFailure::Other)
            .and_then(|network| network.configure(config))
    }
    fn withdraw_config(&mut self) -> Result<(), Failure> {
        // The epoch change discards the coverage before the helper is waited
        // on; a withdrawal in flight is not a certainty, so the previous
        // result is invalidated too and `Withdrawn` follows only a proven
        // withdrawal.
        let has_config = self.last_config.is_some();
        self.record(|observation| {
            observation.routes = None;
            if has_config {
                observation.configuration = Configuration::Unknown;
            }
        });
        let Some(config) = &self.last_config else {
            return Ok(());
        };
        // A persisted TUN may still route the token's traffic into the stalled VPN.
        let withdrawn = Config {
            name: config.name.clone(),
            address: config.address,
            prefix: config.prefix,
            mtu: config.mtu,
            routes: Vec::new(),
            dns: Dns {
                servers: Vec::new(),
                domains: Vec::new(),
            },
            // The observed endpoint survives the withdrawal: routes and DNS
            // are what the withdrawal removes, the transport observation is
            // what follow-on checks protect with.
            transport: config.transport,
        };
        Self::apply_config(&mut self.network, &withdrawn).map_err(|error| {
            log_routes_refused(
                &self.diagnostics,
                &format!("withdraw {}", net_failure_reason(&error)),
            );
            Failure::at(Step::Routes)
        })?;
        self.config_withdrawn = true;
        self.record(|observation| {
            observation.configuration = Configuration::Withdrawn;
        });
        Ok(())
    }
    fn process(&mut self, ready: bool) -> Result<bool, Failure> {
        while let Some(event) = self.tunnel.as_mut().and_then(Tunnel::next) {
            match event {
                Progress::AwaitingApproval if ready || self.reconnect_started.is_some() => {
                    self.phase = Some(ConnectionState::AwaitingApproval);
                }
                Progress::AwaitingApproval => {}
                Progress::Up(net) => {
                    // The coverage is the UP's pushed routes, observed before
                    // any profile union and before the configure decision.
                    self.observe_up(&net);
                    self.phase = None;
                    if ready || self.down || self.config_withdrawn {
                        self.configure(net)?;
                        self.authenticated = true;
                        self.down = false;
                        if ready {
                            return Ok(true);
                        }
                    }
                }
                Progress::Down => self.down = true,
                Progress::BadNetwork(error) => {
                    log_routes_refused(&self.diagnostics, &bad_network_reason(error));
                    // The parser rejection eliminates the old coverage too.
                    self.record(|observation| {
                        observation.configuration = Configuration::ParserRejected;
                        observation.routes = None;
                    });
                    return Err(Failure::at(Step::Routes));
                }
                Progress::Refused(SignError::Canceled) => {
                    return Err(if self.authenticated {
                        rejected(Step::Tunnel)
                    } else {
                        approval_not_received()
                    });
                }
                Progress::Refused(_) => return Err(Failure::at(Step::Tunnel)),
                Progress::State(s) if s.reason == Some(Reason::AuthFailure) => {
                    return Err(rejected(Step::Tunnel));
                }
                Progress::Restarting { state, epoch } => {
                    if state.reason == Some(Reason::AuthFailure) {
                        return Err(rejected(Step::Tunnel));
                    }
                    if self.reconnect_started.is_none() {
                        self.reconnect_started = Some(Instant::now());
                        self.restart_epoch = self.restart_epoch.wrapping_add(1);
                    }
                    // An intervening UP can have reapplied the network without
                    // a CONNECTED state closing the recovery window.
                    if !self.config_withdrawn {
                        self.withdraw_config()?;
                    }
                    if let Some(tunnel) = &self.tunnel {
                        tunnel.release_restart_hold(epoch);
                    }
                }
                Progress::State(s) if s.phase == Phase::Connected => {
                    if self.config_withdrawn
                        && let Some(config) = &self.last_config
                    {
                        // persist-tun can reconnect without a new UP.
                        // Without extras the withdrawn configuration simply
                        // returns. With extras it may only return on this
                        // event's own observation of the same usable peer
                        // the withdrawn config's transport was validated
                        // against in the UP; a missing, unusable or
                        // different peer keeps the refusal and lets normal
                        // cleanup act. That refusal is local: the attempt
                        // itself will not re-apply stale extras, and no
                        // helper call is made for them.
                        let eligible = if self.profile.networks.is_empty() {
                            true
                        } else {
                            let remote = s
                                .remote_ipv4
                                .filter(|address| supported_transport(*address));
                            matches!(
                                (remote, config.transport),
                                (Some(remote), Some(transport)) if remote == transport
                            )
                        };
                        if !eligible {
                            log_routes_refused(
                                &self.diagnostics,
                                &format!(
                                    "connected_reapply {}",
                                    connected_reapply_reason(s.remote_ipv4, config.transport)
                                ),
                            );
                            self.record_local_rejection();
                            return Err(Failure::at(Step::Routes));
                        }
                        // The withdrawn configuration is being re-applied:
                        // until the helper acknowledges it its state is
                        // unknown, never the previous `Withdrawn`.
                        self.record(|observation| {
                            observation.configuration = Configuration::Unknown
                        });
                        match Self::apply_config(&mut self.network, config) {
                            Ok(()) => {
                                self.config_withdrawn = false;
                                // Re-applying the withdrawn configuration is not
                                // a fresh UP: the coverage stays discarded until
                                // one arrives. `Applied` follows the ACK.
                                self.record(|observation| {
                                    observation.configuration = Configuration::Applied
                                });
                            }
                            Err(error) => return Err(self.configuration_failure(error)),
                        }
                    }
                    self.reconnect_started = None;
                    self.phase = None;
                }
                Progress::State(_) => {}
            }
        }
        if let Some(reason) = self.tunnel.as_ref().and_then(Tunnel::exited) {
            if reason == Some(Reason::AuthFailure) {
                return Err(rejected(if ready { Step::Tunnel } else { Step::Health }));
            }
            return Err(Failure::at(if ready { Step::Tunnel } else { Step::Health }));
        }
        Ok(false)
    }
    #[cfg(test)]
    fn fixture(profile: Profile, network: N, tunnel: T, starter: S) -> Self {
        let mut result = Self::with_start(profile, 0, None, starter);
        result.network = Some(network);
        result.tunnel = Some(tunnel);
        result.name = Some("vpnt0".into());
        result
    }
    /// Replaces the diagnostic sink of a test attempt; the production
    /// default (`Diagnostics::Engine`) stays the default everywhere else.
    #[cfg(test)]
    fn with_diagnostics(mut self, diagnostics: Diagnostics) -> Self {
        self.diagnostics = diagnostics;
        self
    }
}
impl<N: Network, T: Tunnel, S: Starter<N, T>> Attempt for OvpnAttempt<N, T, S> {
    fn start(&mut self, canceled: &AtomicBool, expires: Instant) -> Result<(), Failure> {
        self.authenticated = false;
        if canceled.load(Ordering::Acquire) || Instant::now() >= expires {
            return Err(Failure::at(Step::Tunnel));
        }
        self.open(canceled, expires)
    }
    fn ready(&mut self) -> Result<bool, Failure> {
        self.process(true)
    }
    fn phase(&self) -> Option<ConnectionState> {
        let Some(started) = self.reconnect_started else {
            return self.phase;
        };
        if started.elapsed() >= RECONNECT_GRACE {
            return None;
        }
        let approval = self
            .tunnel
            .as_ref()
            .and_then(Tunnel::approval_pending)
            .unwrap_or(self.phase == Some(ConnectionState::AwaitingApproval));
        Some(if approval {
            ConnectionState::AwaitingApproval
        } else {
            ConnectionState::Reconnecting
        })
    }
    fn healthy(&mut self) -> Result<(), Failure> {
        self.process(false).map(|_| ())
    }
    fn restart_epoch(&self) -> u64 {
        self.restart_epoch
    }
    fn probe_busy(&self) -> bool {
        self.probe_busy
    }
    fn probe(&mut self, canceled: &AtomicBool, timeout: Duration) -> Result<bool, Failure> {
        self.probe_busy = true;
        if self.config_withdrawn || canceled.load(Ordering::Acquire) || timeout.is_zero() {
            return Ok(false);
        }
        if let Some((_, worker)) = self.probe_inflight.as_ref() {
            if !worker.is_finished() {
                return Ok(false);
            }
            let (_, worker) = self.probe_inflight.take().unwrap();
            let _ = worker.join();
        }
        let Some(slot) = ProbeSlot::acquire(&self.profile.id) else {
            return Ok(false);
        };
        let deadline = Instant::now() + timeout;
        let job = self.probe_job.clone();
        let host = self.profile.probe_host.clone();
        let port = self.profile.probe_port;
        let (send, recv) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("vpnt-ovpn-probe".into())
            .spawn(move || {
                let _slot = slot;
                let _ = send.send(job(host, port, deadline));
            })
            .map_err(|_| Failure::at(Step::Verify))?;
        self.probe_busy = false;
        self.probe_inflight = Some((recv, worker));
        let (recv, _) = self.probe_inflight.as_ref().unwrap();
        loop {
            if canceled.load(Ordering::Acquire) {
                return Ok(false);
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Ok(false);
            };
            if remaining.is_zero() {
                return Ok(false);
            }
            match recv.recv_timeout(remaining.min(Duration::from_millis(50))) {
                Ok(result) => {
                    return Ok(result
                        && !canceled.load(Ordering::Acquire)
                        && Instant::now() < deadline);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(false),
            }
        }
    }
    fn cleanup(&mut self) -> bool {
        // The attempt is ending: its interface and coverage are no longer
        // live, and an application or withdrawal result is not a certainty
        // that survives it. Only a legitimate refusal classification is kept
        // for the join; anything else becomes unknown.
        self.record(|observation| {
            observation.interface = None;
            observation.routes = None;
            if !matches!(
                observation.configuration,
                Configuration::ParserRejected
                    | Configuration::LocalRejected
                    | Configuration::HelperRejected
            ) {
                observation.configuration = Configuration::Unknown;
            }
        });
        if let Some(tunnel) = self.tunnel.as_mut() {
            if !self.stopped {
                tunnel.stop(&self.diagnostics);
                self.stopped = true;
            }
            if !tunnel.wait(Duration::from_secs(10)) {
                return false;
            }
        }
        self.tunnel = None;
        if let (Some(network), Some(name)) = (self.network.as_mut(), self.name.as_ref()) {
            match network.close_tun(name) {
                Ok(()) => {}
                // A lost transport closes the client; netd cleans disconnected
                // sessions and retries any deletion it cannot finish immediately.
                Err(NetFailure::Transport) => {}
                Err(_) => return false,
            }
        }
        self.network = None;
        self.name = None;
        true
    }
    /// The attempt's own observation, published through the worker's cell;
    /// prefixes never leave the attempt.
    fn route_evidence(&self) -> Option<Arc<Mutex<Observation>>> {
        Some(self.evidence.clone())
    }
}
#[cfg(test)]
#[path = "ovpn_model_tests.rs"]
mod model_tests;
#[cfg(test)]
#[path = "ovpn_tests.rs"]
mod tests;
