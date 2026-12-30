pub(super) struct NoStart;
impl<N, T> super::Starter<N, T> for NoStart {
    type Key = ();
    fn connect(&mut self) -> Result<N, super::Failure> {
        Err(super::Failure::at(super::Step::Runtime))
    }
    fn token(
        &mut self,
        _: &crate::model::OvpnSettings,
        _: &[u8],
        _: &AtomicBool,
        _: Instant,
    ) -> Result<(), super::Failure> {
        Ok(())
    }
    fn session(
        &mut self,
        _: super::ConfigSource,
        _: &crate::model::OvpnSettings,
        _: String,
        _: (),
    ) -> Result<T, super::Failure> {
        Err(super::Failure::at(super::Step::Spawn))
    }
}
fn valid_profile() -> &'static str {
    "client\nremote vpn.example.test 1194\n<ca>\nfixture\n</ca>\n"
}
use super::*;
use crate::connection::controller::{ProbeClock, Timing, worker};
use crate::connection::ovpn::management::State;
use crate::netd::protocol::Configure;
use std::{
    collections::VecDeque,
    fs,
    net::{Ipv4Addr, TcpListener},
    os::unix::fs::PermissionsExt,
    sync::{Arc, Mutex, atomic::AtomicUsize},
};

/// Synchronization guard, not a latency requirement: a loaded runner may
/// delay the worker thread, while a stalled step still fails with the state
/// it observed.
const SYNC_GUARD: Duration = Duration::from_secs(15);

#[derive(Default)]
pub(super) struct Observed {
    pub(super) configs: Vec<Config>,
    pub(super) applied: Option<Config>,
    opened: std::collections::BTreeSet<String>,
    events: Vec<&'static str>,
    open_error: Option<NetFailure>,
    closes: usize,
    stops: usize,
    close_error: Option<NetFailure>,
    configure_error: Option<NetFailure>,
    /// The helper applies the configuration and the reply is lost.
    applied_error: Option<NetFailure>,
    before_configure: Option<Box<dyn FnOnce() + Send>>,
    /// Restart-hold releases as `(epoch, configs applied so far)`, so a
    /// test can prove the withdrawal landed before the hold went.
    pub(super) holds: Vec<(u64, usize)>,
}
pub(super) struct FakeNetwork(Arc<Mutex<Observed>>);
impl Network for FakeNetwork {
    fn open_tun(&mut self) -> Result<String, NetFailure> {
        let mut s = self.0.lock().unwrap();
        s.events.push("open");
        if let Some(error) = s.open_error.take() {
            return Err(error);
        }
        assert!(s.opened.insert("vpnt0".into()));
        Ok("vpnt0".into())
    }
    fn configure(&mut self, c: &Config) -> Result<(), NetFailure> {
        let before = self.0.lock().unwrap().before_configure.take();
        if let Some(before) = before {
            before();
        }
        let mut s = self.0.lock().unwrap();
        s.configs.push(c.clone());
        if let Some(error) = s.configure_error.take() {
            return Err(error);
        }
        s.applied = Some(c.clone());
        if let Some(error) = s.applied_error.take() {
            return Err(error);
        }
        Ok(())
    }
    fn close_tun(&mut self, _: &str) -> Result<(), NetFailure> {
        let mut s = self.0.lock().unwrap();
        s.closes += 1;
        s.events.push("close");
        if let Some(error) = s.close_error.take() {
            return Err(error);
        }
        s.opened.remove("vpnt0");
        s.applied = None;
        Ok(())
    }
}
pub(super) struct FakeTunnel {
    state: Arc<Mutex<Observed>>,
    pub(super) events: VecDeque<Progress>,
    exit: Option<Option<Reason>>,
    approval_pending: Option<bool>,
}
impl Tunnel for FakeTunnel {
    fn next(&mut self) -> Option<Progress> {
        self.events.pop_front()
    }
    fn exited(&self) -> Option<Option<Reason>> {
        self.exit
    }
    fn approval_pending(&self) -> Option<bool> {
        self.approval_pending
    }
    fn release_restart_hold(&self, epoch: u64) {
        let mut s = self.state.lock().unwrap();
        let applied = s.configs.len();
        s.holds.push((epoch, applied));
    }
    fn stop(&mut self, _: &Diagnostics) {
        self.state.lock().unwrap().stops += 1;
    }
    fn wait(&mut self, _: Duration) -> bool {
        true
    }
}
pub(super) fn profile() -> Profile {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let id = format!("fixture-{}", NEXT.fetch_add(1, Ordering::Relaxed));
    serde_json::from_value(serde_json::json!({"id":id, "name":"fixture", "kind":"ovpn", "gateway":"vpn.example.test", "username":"", "networks":[], "port":443, "certificate":"", "probeHost":"127.0.0.1", "probePort":1234, "probeMethod":"tcp", "ovpn":{"certificateId":"01", "module":"/fixture.so"}})).unwrap()
}
pub(super) fn network() -> NetworkConfig {
    NetworkConfig {
        address: "10.1.2.3".parse().unwrap(),
        prefix: 24,
        mtu: None,
        routes: vec![],
        dns_servers: vec![],
        dns_domains: vec!["pushed.test".into()],
        server: None,
        device: None,
    }
}
pub(super) fn attempt(
    p: Profile,
    events: Vec<Progress>,
    exit: Option<Option<Reason>>,
) -> (
    OvpnAttempt<FakeNetwork, FakeTunnel, NoStart>,
    Arc<Mutex<Observed>>,
) {
    let state = Arc::new(Mutex::new(Observed::default()));
    state.lock().unwrap().opened.insert("vpnt0".into());
    let a = OvpnAttempt::fixture(
        p,
        FakeNetwork(state.clone()),
        FakeTunnel {
            state: state.clone(),
            events: events.into(),
            exit,
            approval_pending: None,
        },
        NoStart,
    );
    (a, state)
}
#[test]
fn approval_domains_reconfigure_and_cleanup_retry() {
    let mut p = profile();
    p.dns_domains = vec!["profile.test".into()];
    let (mut a, state) = attempt(p, vec![Progress::AwaitingApproval], None);
    assert!(!a.ready().unwrap());
    assert_eq!(a.phase(), Some(ConnectionState::AwaitingApproval));
    a.tunnel
        .as_mut()
        .unwrap()
        .events
        .push_back(Progress::Up(network()));
    assert!(a.ready().unwrap());
    assert_eq!(a.phase(), None);
    {
        let s = state.lock().unwrap();
        assert_eq!(s.configs.len(), 1);
        assert_eq!(s.configs[0].dns.domains, ["profile.test"]);
        assert_eq!(s.configs[0].mtu, 1500);
    }
    let tunnel = a.tunnel.as_mut().unwrap();
    tunnel.events.push_back(Progress::Down);
    tunnel.events.push_back(Progress::Up(network()));
    a.healthy().unwrap();
    assert_eq!(state.lock().unwrap().configs.len(), 2);
    state.lock().unwrap().close_error = Some(NetFailure::Backend);
    assert!(!a.cleanup());
    assert!(a.cleanup());
    let s = state.lock().unwrap();
    assert_eq!(s.closes, 2);
    assert_eq!(s.stops, 1);
}

/// The helper took the write but could not publish the scoped claim: it
/// answers Backend and confirms that delegated cleanup only once its own
/// queue proved the withdrawal. The refusal in between keeps the worker in
/// cleanup, and the retry on the same channel reopens, reconfigures and
/// re-authenticates nothing.
#[test]
fn a_backend_configure_failure_ends_cleanup_only_on_the_confirmed_close() {
    let (mut a, state) = attempt(profile(), vec![Progress::Up(network())], None);
    state.lock().unwrap().configure_error = Some(NetFailure::Backend);
    assert_eq!(a.ready().unwrap_err().step, Step::Routes);
    state.lock().unwrap().close_error = Some(NetFailure::Other);
    assert!(
        !a.cleanup(),
        "an unconfirmed withdrawal must not end cleanup"
    );
    assert!(
        a.cleanup(),
        "the confirmed close on the same channel ends cleanup"
    );
    let s = state.lock().unwrap();
    assert_eq!(s.closes, 2);
    assert_eq!(s.stops, 1, "the tunnel is stopped once, not per retry");
    assert!(s.opened.is_empty());
    assert_eq!(s.configs.len(), 1, "cleanup never reconfigures");
    assert_eq!(s.events, ["close", "close"], "nothing is reopened");
}

#[test]
fn connected_clears_approval_without_an_up_event() {
    let (mut a, observed) = attempt(profile(), vec![Progress::Up(network())], None);
    assert!(a.ready().unwrap());
    a.restart_epoch = u64::MAX;
    let tunnel = a.tunnel.as_mut().unwrap();
    tunnel.events.push_back(state_event(Phase::Reconnecting));
    tunnel.events.push_back(Progress::AwaitingApproval);
    a.healthy().unwrap();
    assert_eq!(a.phase(), Some(ConnectionState::AwaitingApproval));
    assert_eq!(a.restart_epoch(), 0);

    a.tunnel
        .as_mut()
        .unwrap()
        .events
        .push_back(Progress::State(State {
            phase: Phase::Connected,
            reason: None,
            tunnel_ipv4: Some(network().address),
            remote_ipv4: None,
        }));
    a.healthy().unwrap();
    assert_eq!(a.phase(), None);
    assert_eq!(a.restart_epoch(), 0);
    let observed = observed.lock().unwrap();
    assert_eq!(observed.configs.len(), 3);
    assert_eq!(observed.closes, 0);
}

pub(super) fn pushed_network() -> NetworkConfig {
    NetworkConfig {
        mtu: Some(1420),
        routes: vec![crate::connection::ovpn::network::Route {
            network: "192.0.2.0".parse().unwrap(),
            prefix: 24,
        }],
        dns_servers: vec!["192.0.2.53".parse().unwrap()],
        ..network()
    }
}

pub(super) type FixtureAttempt = OvpnAttempt<FakeNetwork, FakeTunnel, NoStart>;

fn configured_attempt() -> (FixtureAttempt, Arc<Mutex<Observed>>) {
    let (mut a, observed) = attempt(profile(), vec![Progress::Up(pushed_network())], None);
    assert!(a.ready().unwrap());
    (a, observed)
}

fn state_event(phase: Phase) -> Progress {
    let state = State {
        tunnel_ipv4: (phase == Phase::Connected).then_some(network().address),
        phase,
        reason: None,
        remote_ipv4: None,
    };
    if phase == Phase::Reconnecting {
        Progress::Restarting { state, epoch: 1 }
    } else {
        Progress::State(state)
    }
}

fn process_health(
    a: &mut FixtureAttempt,
    events: impl IntoIterator<Item = Progress>,
) -> Result<(), Failure> {
    a.tunnel.as_mut().unwrap().events.extend(events);
    a.healthy()
}

fn wire(config: &Config) -> Vec<u8> {
    serde_json::to_vec(&Configure::from(config)).unwrap()
}

#[test]
fn reconnect_withdraws_only_routes_and_dns() {
    let (mut a, observed) = configured_attempt();
    process_health(&mut a, [state_event(Phase::Reconnecting)]).unwrap();
    let s = observed.lock().unwrap();
    let [original, withdrawn] = s.configs.as_slice() else {
        panic!(
            "expected one withdrawal, saw {} configure calls",
            s.configs.len()
        );
    };
    assert!(!original.routes.is_empty());
    assert!(!original.dns.servers.is_empty());
    assert!(!original.dns.domains.is_empty());
    assert_eq!(withdrawn.name, original.name);
    assert_eq!(withdrawn.address, original.address);
    assert_eq!(withdrawn.prefix, original.prefix);
    assert_eq!(withdrawn.mtu, original.mtu);
    assert!(withdrawn.routes.is_empty());
    assert!(withdrawn.dns.servers.is_empty());
    assert!(withdrawn.dns.domains.is_empty());
    Configure::from(withdrawn).validate().unwrap();
    assert_eq!(wire(s.applied.as_ref().unwrap()), wire(withdrawn));
    assert!(s.opened.contains("vpnt0"));
    assert_eq!(s.closes, 0);
}

#[test]
fn connected_restores_the_original_config_without_up() {
    let (mut a, observed) = configured_attempt();
    process_health(&mut a, [state_event(Phase::Connected)]).unwrap();
    assert_eq!(observed.lock().unwrap().configs.len(), 1);
    process_health(&mut a, [state_event(Phase::Reconnecting)]).unwrap();
    process_health(&mut a, [state_event(Phase::Connected)]).unwrap();
    assert_eq!(a.phase(), None);
    process_health(&mut a, [state_event(Phase::Connected)]).unwrap();
    let s = observed.lock().unwrap();
    let [original, _, restored] = s.configs.as_slice() else {
        panic!(
            "expected a restored configuration, saw {} configure calls",
            s.configs.len()
        );
    };
    assert_eq!(wire(restored), wire(original));
    assert_eq!(wire(s.applied.as_ref().unwrap()), wire(original));
}

#[test]
fn new_up_replaces_withdrawn_config_before_connected() {
    let changed = NetworkConfig {
        address: "198.51.100.2".parse().unwrap(),
        prefix: 30,
        mtu: Some(1450),
        routes: vec![crate::connection::ovpn::network::Route {
            network: "203.0.113.0".parse().unwrap(),
            prefix: 24,
        }],
        dns_servers: vec!["203.0.113.53".parse().unwrap()],
        dns_domains: vec!["new.test".into()],
        ..pushed_network()
    };
    for emits_down in [true, false] {
        let (mut a, observed) = configured_attempt();
        process_health(&mut a, [state_event(Phase::Reconnecting)]).unwrap();
        if emits_down {
            process_health(&mut a, [Progress::Down]).unwrap();
        }
        process_health(&mut a, [Progress::Up(changed.clone())]).unwrap();
        assert_eq!(a.phase(), Some(ConnectionState::Reconnecting));
        let replacement = wire(observed.lock().unwrap().applied.as_ref().unwrap());
        process_health(&mut a, [state_event(Phase::Connected)]).unwrap();
        {
            let s = observed.lock().unwrap();
            let [original, _, applied] = s.configs.as_slice() else {
                panic!(
                    "expected only the new config after withdrawal, saw {} configure calls",
                    s.configs.len()
                );
            };
            assert_eq!(applied.name, original.name);
            assert_eq!(applied.address, changed.address);
            assert_eq!(applied.prefix, changed.prefix);
            assert_eq!(applied.mtu, changed.mtu.unwrap());
            assert_eq!(applied.routes.len(), 1);
            assert_eq!(applied.routes[0].network, changed.routes[0].network);
            assert_eq!(applied.routes[0].prefix, changed.routes[0].prefix);
            assert_eq!(applied.dns.servers, changed.dns_servers);
            assert_eq!(applied.dns.domains, changed.dns_domains);
            assert_eq!(wire(applied), replacement);
        }
        process_health(
            &mut a,
            [
                state_event(Phase::Reconnecting),
                state_event(Phase::Connected),
            ],
        )
        .unwrap();
        let s = observed.lock().unwrap();
        assert_eq!(s.configs.len(), 5);
        assert_eq!(wire(s.applied.as_ref().unwrap()), replacement);
    }
}

#[test]
fn repeated_reconnecting_withdraws_only_once() {
    let (mut a, observed) = configured_attempt();
    let epoch = a.restart_epoch();
    process_health(&mut a, [state_event(Phase::Reconnecting)]).unwrap();
    let started = a.reconnect_started;
    process_health(&mut a, [state_event(Phase::Reconnecting)]).unwrap();
    assert_eq!(a.reconnect_started, started);
    assert_eq!(a.restart_epoch(), epoch + 1);
    assert_eq!(observed.lock().unwrap().configs.len(), 2);
}

#[test]
fn observed_transport_survives_withdrawal_and_follows_the_next_up() {
    let endpoint: std::net::Ipv4Addr = "203.0.113.7".parse().unwrap();
    let first = NetworkConfig {
        server: Some(endpoint),
        ..pushed_network()
    };
    let (mut a, observed) = attempt(profile(), vec![Progress::Up(first)], None);
    assert!(a.ready().unwrap());
    assert_eq!(
        observed.lock().unwrap().configs[0].transport,
        Some(endpoint)
    );
    // A reconnect withdrawal keeps the observed endpoint so follow-on
    // shared scope checks can still protect the transport while the
    // routes are pulled.
    process_health(&mut a, [state_event(Phase::Reconnecting)]).unwrap();
    {
        let s = observed.lock().unwrap();
        let withdrawn = &s.configs[1];
        assert!(withdrawn.routes.is_empty());
        assert_eq!(withdrawn.transport, Some(endpoint));
    }
    // The Connected re-apply of the original config carries it again.
    process_health(&mut a, [state_event(Phase::Connected)]).unwrap();
    {
        let s = observed.lock().unwrap();
        let restored = &s.configs[2];
        assert!(!restored.routes.is_empty());
        assert_eq!(restored.transport, Some(endpoint));
    }
    // A new UP updates it to the newly observed endpoint…
    let second = NetworkConfig {
        server: Some("198.51.100.7".parse().unwrap()),
        ..pushed_network()
    };
    process_health(&mut a, [Progress::Down, Progress::Up(second)]).unwrap();
    assert_eq!(
        observed.lock().unwrap().configs.last().unwrap().transport,
        Some("198.51.100.7".parse().unwrap())
    );
    // …and drops it when the new UP observes none.
    let third = NetworkConfig {
        server: None,
        ..pushed_network()
    };
    process_health(&mut a, [Progress::Down, Progress::Up(third)]).unwrap();
    let s = observed.lock().unwrap();
    assert_eq!(s.configs.last().unwrap().transport, None);
    assert!(
        !String::from_utf8(wire(s.applied.as_ref().unwrap()))
            .unwrap()
            .contains("transport")
    );
}

#[test]
fn unsupported_transport_observations_keep_the_single_tunnel() {
    for observation in ["127.0.0.1", "0.1.2.3", "224.0.0.1", "255.255.255.255"] {
        let net = NetworkConfig {
            server: observation.parse().ok(),
            ..pushed_network()
        };
        assert!(net.server.is_some());
        let (mut a, observed) = attempt(profile(), vec![Progress::Up(net)], None);
        assert!(a.ready().unwrap(), "{observation}");
        let s = observed.lock().unwrap();
        assert_eq!(s.configs.len(), 1, "{observation}");
        assert_eq!(s.configs[0].transport, None, "{observation}");
        assert!(s.applied.is_some(), "{observation}");
        assert!(
            !String::from_utf8(wire(s.applied.as_ref().unwrap()))
                .unwrap()
                .contains("transport"),
            "{observation}"
        );
    }
}

#[test]
fn failed_withdrawal_reports_routes_and_cleans_the_session() {
    let (mut a, observed) = configured_attempt();
    observed.lock().unwrap().configure_error = Some(NetFailure::Dns);
    let failure = process_health(&mut a, [state_event(Phase::Reconnecting)]).unwrap_err();
    assert_eq!(failure.step, Step::Routes);
    {
        let s = observed.lock().unwrap();
        assert_eq!(s.configs.len(), 2);
        assert_eq!(wire(s.applied.as_ref().unwrap()), wire(&s.configs[0]));
    }
    assert!(a.cleanup());
    assert_clean(&observed);
}

#[test]
fn failed_reapplication_keeps_the_routes_and_dns_error_mapping() {
    for (error, step) in [
        (NetFailure::RouteConflict, Step::Routes),
        (NetFailure::Dns, Step::Dns),
    ] {
        let (mut a, observed) = configured_attempt();
        process_health(&mut a, [state_event(Phase::Reconnecting)]).unwrap();
        observed.lock().unwrap().configure_error = Some(error);
        let failure = process_health(&mut a, [state_event(Phase::Connected)]).unwrap_err();
        assert_eq!(failure.step, step);
        assert_eq!(
            observed_route_evidence(&a).configuration,
            Configuration::HelperRejected,
            "{error:?}"
        );
        assert_eq!(a.phase(), Some(ConnectionState::Reconnecting));
        {
            let s = observed.lock().unwrap();
            assert_eq!(s.configs.len(), 3);
            assert_eq!(wire(&s.configs[2]), wire(&s.configs[0]));
            assert_eq!(wire(s.applied.as_ref().unwrap()), wire(&s.configs[1]));
        }
        assert!(a.cleanup());
        assert_clean(&observed);
    }
}

#[test]
fn reconnect_expiry_and_unpaired_down_do_not_restore_routes() {
    let (mut a, observed) = configured_attempt();
    process_health(&mut a, [state_event(Phase::Reconnecting), Progress::Down]).unwrap();
    a.reconnect_started = Some(Instant::now() - RECONNECT_GRACE);
    a.healthy().unwrap();
    assert_eq!(a.phase(), None);
    {
        let s = observed.lock().unwrap();
        assert_eq!(s.configs.len(), 2);
        assert!(s.applied.as_ref().unwrap().routes.is_empty());
    }
    process_health(&mut a, [state_event(Phase::Reconnecting)]).unwrap();
    assert_eq!(observed.lock().unwrap().configs.len(), 2);
    process_health(&mut a, [Progress::Up(pushed_network())]).unwrap();
    process_health(&mut a, [state_event(Phase::Connected)]).unwrap();
    let s = observed.lock().unwrap();
    assert_eq!(s.configs.len(), 3);
    assert_eq!(wire(s.applied.as_ref().unwrap()), wire(&s.configs[0]));
}

fn extras_profile() -> Profile {
    let mut p = profile();
    p.networks = vec!["198.51.100.128/25".into()];
    p
}

fn server_network(server: &str) -> NetworkConfig {
    NetworkConfig {
        server: Some(server.parse().unwrap()),
        ..pushed_network()
    }
}

fn connected_with_remote(remote: Option<Ipv4Addr>) -> Progress {
    Progress::State(State {
        phase: Phase::Connected,
        reason: None,
        tunnel_ipv4: Some(network().address),
        remote_ipv4: remote,
    })
}

#[test]
fn extras_follow_the_pushed_routes_and_dedup_identical_cidrs() {
    let mut p = extras_profile();
    // The second extra repeats the pushed route and must not duplicate it.
    p.networks = vec!["198.51.100.128/25".into(), "192.0.2.0/24".into()];
    let (mut a, observed) = attempt(p, vec![Progress::Up(server_network("203.0.113.7"))], None);
    assert!(a.ready().unwrap());
    let evidence = observed_route_evidence(&a);
    assert_eq!(evidence.configuration, Configuration::Applied);
    assert_eq!(evidence.covers("192.0.2.1".parse().unwrap()), Some(true));
    assert_eq!(
        evidence.covers("198.51.100.129".parse().unwrap()),
        Some(false),
        "a configured profile extra is not a received route"
    );
    let s = observed.lock().unwrap();
    assert_eq!(s.configs.len(), 1);
    assert_eq!(
        s.configs[0].routes,
        vec![
            Route {
                network: "192.0.2.0".parse().unwrap(),
                prefix: 24,
            },
            Route {
                network: "198.51.100.128".parse().unwrap(),
                prefix: 25,
            },
        ]
    );
    assert_eq!(s.configs[0].transport, Some("203.0.113.7".parse().unwrap()));
}

#[test]
fn extras_without_a_usable_peer_observation_refuse_before_configure() {
    for observation in [
        None,
        Some("127.0.0.1"),
        Some("0.1.2.3"),
        Some("224.0.0.1"),
        Some("255.255.255.255"),
    ] {
        let net = NetworkConfig {
            server: observation.and_then(|s| s.parse().ok()),
            ..pushed_network()
        };
        let (mut a, observed) = attempt(extras_profile(), vec![Progress::Up(net)], None);
        let failure = a.ready().unwrap_err();
        assert_eq!(failure.step, Step::Routes, "{observation:?}");
        assert_eq!(
            observed_route_evidence(&a).configuration,
            Configuration::LocalRejected,
            "{observation:?}"
        );
        let s = observed.lock().unwrap();
        assert!(s.configs.is_empty(), "{observation:?}");
        assert!(s.applied.is_none(), "{observation:?}");
    }
}

#[test]
fn an_extra_that_covers_the_peer_refuses_before_configure() {
    for (extra, network, prefix, covers) in [
        ("203.0.113.0/24", "203.0.113.0", 24u8, true),
        ("203.0.113.6/31", "203.0.113.6", 31, true),
        ("203.0.113.8/31", "203.0.113.8", 31, false),
        ("192.0.2.0/24", "192.0.2.0", 24, false),
    ] {
        let mut p = extras_profile();
        p.networks = vec![extra.into()];
        let (mut a, observed) = attempt(p, vec![Progress::Up(server_network("203.0.113.7"))], None);
        let result = a.ready();
        if covers {
            assert_eq!(result.unwrap_err().step, Step::Routes, "{extra}");
            let evidence = observed_route_evidence(&a);
            assert_eq!(
                evidence.configuration,
                Configuration::LocalRejected,
                "{extra}"
            );
            assert_eq!(evidence.covers("203.0.113.7".parse().unwrap()), Some(false));
            assert!(observed.lock().unwrap().configs.is_empty(), "{extra}");
        } else {
            assert!(result.is_ok(), "{extra}");
            let s = observed.lock().unwrap();
            assert_eq!(s.configs.len(), 1, "{extra}");
            assert!(
                s.configs[0].routes.contains(&Route {
                    network: network.parse().unwrap(),
                    prefix,
                }),
                "{extra}"
            );
        }
    }
}

/// A UP network carrying (or not carrying) the `dev` identity the server
/// pushed; everything else stays as the plain `network()` fixture.
fn device_network(device: Option<&str>) -> NetworkConfig {
    NetworkConfig {
        device: device.map(str::to_owned),
        ..network()
    }
}

/// VPT-31 E4: a `dev` equal to this attempt's tun is accepted and the
/// helper receives the configuration.
#[test]
fn up_device_matching_the_attempt_tun_is_configured() {
    let (mut a, observed) = attempt(
        profile(),
        vec![Progress::Up(device_network(Some("vpnt0")))],
        None,
    );
    assert!(a.ready().unwrap());
    let s = observed.lock().unwrap();
    assert_eq!(s.configs.len(), 1);
    assert_eq!(s.configs[0].name.as_str(), "vpnt0");
}

/// VPT-31 E4: a `dev` naming another interface refuses at Step::Routes,
/// records the local rejection and never reaches the helper.
#[test]
fn up_device_of_another_interface_refuses_before_configure() {
    let (mut a, observed) = attempt(
        profile(),
        vec![Progress::Up(device_network(Some("tun9")))],
        None,
    );
    let failure = a.ready().unwrap_err();
    assert_eq!(failure.step, Step::Routes);
    assert_eq!(
        observed_route_evidence(&a).configuration,
        Configuration::LocalRejected
    );
    let s = observed.lock().unwrap();
    assert!(
        s.configs.is_empty(),
        "the helper never receives the configure"
    );
    assert!(s.applied.is_none());
}

/// VPT-31 E3: a missing `dev` stays accepted, exactly as before.
#[test]
fn up_without_device_stays_accepted() {
    let (mut a, observed) = attempt(profile(), vec![Progress::Up(device_network(None))], None);
    assert!(a.ready().unwrap());
    let s = observed.lock().unwrap();
    assert_eq!(s.configs.len(), 1);
    assert_eq!(
        observed_route_evidence(&a).configuration,
        Configuration::Applied
    );
}

/// VPT-31 E3 and the identity marker: the comparison is exact — a
/// different case or a different, still-valid name refuses — and it is
/// against this attempt's own tun name, never another tun's.
#[test]
fn up_device_comparison_is_exact_and_per_attempt() {
    for device in ["VPNT0", "vpnt00", "tun9"] {
        let (mut a, observed) = attempt(
            profile(),
            vec![Progress::Up(device_network(Some(device)))],
            None,
        );
        let failure = a.ready().unwrap_err();
        assert_eq!(failure.step, Step::Routes, "{device}");
        assert_eq!(
            observed_route_evidence(&a).configuration,
            Configuration::LocalRejected,
            "{device}"
        );
        assert!(observed.lock().unwrap().configs.is_empty(), "{device}");
    }
    // The attempt renamed to vpnt1 accepts its own name and refuses the
    // fixture's default name: the comparison uses this attempt's `name`.
    let (mut a, observed) = attempt(
        profile(),
        vec![Progress::Up(device_network(Some("vpnt1")))],
        None,
    );
    a.name = Some("vpnt1".into());
    assert!(a.ready().unwrap());
    assert_eq!(observed.lock().unwrap().configs.len(), 1);
    let (mut a, observed) = attempt(
        profile(),
        vec![Progress::Up(device_network(Some("vpnt0")))],
        None,
    );
    a.name = Some("vpnt1".into());
    assert_eq!(a.ready().unwrap_err().step, Step::Routes);
    assert!(observed.lock().unwrap().configs.is_empty());
}

#[test]
fn routes_refusal_reasons_name_each_precheck() {
    assert_eq!(
        routes_precheck_reason(RoutesPrecheck::TunNameMissing),
        "tun_name_missing"
    );
    assert_eq!(
        routes_precheck_reason(RoutesPrecheck::TunNameInvalid),
        "tun_name_invalid"
    );
    assert_eq!(
        routes_precheck_reason(RoutesPrecheck::NetworkMissing),
        "network_missing"
    );
    assert_eq!(
        routes_precheck_reason(RoutesPrecheck::DeviceMismatch),
        "device_mismatch"
    );
}

#[test]
fn routes_refusal_reasons_name_each_extra_routes_check() {
    assert_eq!(ExtraRoutesRefusal::PeerMissing.reason(), "peer_missing");
    assert_eq!(
        ExtraRoutesRefusal::PeerNotUnicast("127.0.0.1".parse().unwrap()).reason(),
        "peer_not_unicast peer=127.0.0.1"
    );
    assert_eq!(
        ExtraRoutesRefusal::ExtraInvalid("203.0.113.0/99".into()).reason(),
        "extra_invalid 203.0.113.0/99"
    );
    assert_eq!(
        ExtraRoutesRefusal::ExtraCoversPeer {
            cidr: "203.0.113.0/24".into(),
            peer: "203.0.113.7".parse().unwrap(),
        }
        .reason(),
        "extra_covers_peer 203.0.113.0/24 peer 203.0.113.7"
    );
    assert_eq!(
        ExtraRoutesRefusal::RouteLimit(256).reason(),
        "route_limit 256"
    );
}

#[test]
fn routes_refusal_reasons_name_net_failures_and_bad_network() {
    assert_eq!(net_failure_reason(&NetFailure::Backend), "backend");
    assert_eq!(
        net_failure_reason(&NetFailure::RouteConflict),
        "route_conflict"
    );
    assert_eq!(net_failure_reason(&NetFailure::Dns), "dns");
    assert_eq!(net_failure_reason(&NetFailure::Transport), "transport");
    assert_eq!(net_failure_reason(&NetFailure::Other), "other");
    assert_eq!(
        net_failure_reason(&NetFailure::Validation(NetCode::InvalidDns)),
        "validation code=invalid_dns"
    );
    assert_eq!(
        net_failure_reason(&NetFailure::Validation(NetCode::RouteConflict)),
        "validation code=route_conflict"
    );
    assert_eq!(
        bad_network_reason(NetworkError::RouteCoversServer),
        "bad_network variant=RouteCoversServer"
    );
    assert_eq!(
        bad_network_reason(NetworkError::Malformed),
        "bad_network variant=Malformed"
    );
}

#[test]
fn routes_refusal_reasons_name_connected_reapply_peer() {
    let peer: Ipv4Addr = "203.0.113.7".parse().unwrap();
    assert_eq!(
        connected_reapply_reason(None, Some(peer)),
        "connected_peer_missing"
    );
    assert_eq!(
        connected_reapply_reason(Some("127.0.0.1".parse().unwrap()), Some(peer)),
        "connected_peer_not_unicast remote=127.0.0.1"
    );
    assert_eq!(
        connected_reapply_reason(Some(peer), None),
        "connected_transport_missing"
    );
    assert_eq!(
        connected_reapply_reason(Some(peer), Some("198.51.100.9".parse().unwrap())),
        "connected_peer_mismatch remote=203.0.113.7 transport=198.51.100.9"
    );
    assert_eq!(
        connected_reapply_reason(Some(peer), Some(peer)),
        "connected_peer_eligible"
    );
}

#[test]
fn restart_restores_extras_only_on_a_new_up() {
    let (mut a, observed) = attempt(
        extras_profile(),
        vec![Progress::Up(server_network("203.0.113.7"))],
        None,
    );
    assert!(a.ready().unwrap());
    // The restart withdrawal pulls the whole list, extras included, and
    // keeps the observed endpoint.
    process_health(&mut a, [state_event(Phase::Reconnecting)]).unwrap();
    {
        let s = observed.lock().unwrap();
        assert_eq!(s.configs.len(), 2);
        assert!(s.configs[1].routes.is_empty());
        assert_eq!(s.configs[1].transport, Some("203.0.113.7".parse().unwrap()));
    }
    // A new UP re-applies the pushed routes plus the extras, guarded
    // against the newly observed peer.
    let second = NetworkConfig {
        server: Some("203.0.113.200".parse().unwrap()),
        routes: vec![crate::connection::ovpn::network::Route {
            network: "192.0.2.128".parse().unwrap(),
            prefix: 25,
        }],
        ..pushed_network()
    };
    process_health(&mut a, [Progress::Up(second)]).unwrap();
    {
        let s = observed.lock().unwrap();
        assert_eq!(s.configs.len(), 3);
        assert_eq!(
            s.configs[2].routes,
            vec![
                Route {
                    network: "192.0.2.128".parse().unwrap(),
                    prefix: 25,
                },
                Route {
                    network: "198.51.100.128".parse().unwrap(),
                    prefix: 25,
                },
            ]
        );
        assert_eq!(
            s.configs[2].transport,
            Some("203.0.113.200".parse().unwrap())
        );
    }
    // Connected after the new UP is quiet: the configuration stands.
    process_health(&mut a, [state_event(Phase::Connected)]).unwrap();
    assert_eq!(observed.lock().unwrap().configs.len(), 3);
}

#[test]
fn connected_without_a_new_up_refuses_stale_extras() {
    let (mut a, observed) = attempt(
        extras_profile(),
        vec![Progress::Up(server_network("203.0.113.7"))],
        None,
    );
    assert!(a.ready().unwrap());
    process_health(&mut a, [state_event(Phase::Reconnecting)]).unwrap();
    assert_eq!(observed.lock().unwrap().configs.len(), 2);
    // Connected without a new UP carries no current peer observation: the
    // extras must not ride a stale last_config back in.
    let failure = process_health(&mut a, [state_event(Phase::Connected)]).unwrap_err();
    assert_eq!(failure.step, Step::Routes);
    {
        let s = observed.lock().unwrap();
        assert_eq!(
            s.configs.len(),
            2,
            "the stale config must not be re-applied"
        );
        assert!(s.configs[1].routes.is_empty(), "the withdrawal stands");
    }
    // Normal cleanup acts on the failed attempt.
    assert!(a.cleanup());
    assert_clean(&observed);
}

#[test]
fn extras_configure_failure_ends_the_attempt_with_the_mapped_step() {
    for (error, step) in [
        (NetFailure::Backend, Step::Routes),
        (NetFailure::RouteConflict, Step::Routes),
        (NetFailure::Dns, Step::Dns),
    ] {
        let (mut a, observed) = attempt(
            extras_profile(),
            vec![Progress::Up(server_network("203.0.113.7"))],
            None,
        );
        observed.lock().unwrap().configure_error = Some(error);
        let failure = a.ready().unwrap_err();
        assert_eq!(failure.step, step, "{error:?}");
        assert!(a.cleanup());
        assert_clean(&observed);
    }
}

#[test]
fn the_union_keeps_the_256_distinct_route_limit() {
    let pushed = |count: usize| {
        (0..count)
            .map(|i| crate::connection::ovpn::network::Route {
                network: format!("192.0.2.{i}").parse().unwrap(),
                prefix: 32,
            })
            .collect::<Vec<_>>()
    };
    // 255 pushed routes plus one extra reach exactly the 256 limit.
    let at_limit = NetworkConfig {
        routes: pushed(255),
        server: Some("203.0.113.7".parse().unwrap()),
        ..pushed_network()
    };
    let (mut a, observed) = attempt(extras_profile(), vec![Progress::Up(at_limit)], None);
    assert!(a.ready().unwrap());
    assert_eq!(observed.lock().unwrap().configs[0].routes.len(), 256);

    // The 257th distinct route is refused before the helper is called.
    let over_limit = NetworkConfig {
        routes: pushed(256),
        server: Some("203.0.113.7".parse().unwrap()),
        ..pushed_network()
    };
    let (mut a, observed) = attempt(extras_profile(), vec![Progress::Up(over_limit)], None);
    assert_eq!(a.ready().unwrap_err().step, Step::Routes);
    assert!(observed.lock().unwrap().configs.is_empty());

    // A duplicate extra does not count against the limit.
    let mut p = extras_profile();
    p.networks = vec!["192.0.2.7/32".into()];
    let duplicate = NetworkConfig {
        routes: pushed(256),
        server: Some("203.0.113.7".parse().unwrap()),
        ..pushed_network()
    };
    let (mut a, observed) = attempt(p, vec![Progress::Up(duplicate)], None);
    assert!(a.ready().unwrap());
    assert_eq!(observed.lock().unwrap().configs[0].routes.len(), 256);
}

#[test]
fn connected_restores_extras_when_the_peer_is_confirmed() {
    let (mut a, observed) = attempt(
        extras_profile(),
        vec![Progress::Up(server_network("203.0.113.7"))],
        None,
    );
    assert!(a.ready().unwrap());
    process_health(&mut a, [state_event(Phase::Reconnecting)]).unwrap();
    assert_eq!(observed.lock().unwrap().configs.len(), 2);
    // persist-tun can reconnect without a new UP. The withdrawn config
    // returns only when this CONNECTED confirms the same usable peer the
    // transport was validated against in the UP.
    process_health(
        &mut a,
        [connected_with_remote(Some("203.0.113.7".parse().unwrap()))],
    )
    .unwrap();
    let evidence = observed_route_evidence(&a);
    assert_eq!(evidence.configuration, Configuration::Applied);
    assert!(
        evidence.routes.is_none(),
        "fallback must not invent a new UP"
    );
    {
        let s = observed.lock().unwrap();
        let [original, _, restored] = s.configs.as_slice() else {
            panic!(
                "expected a restored configuration, saw {} configure calls",
                s.configs.len()
            );
        };
        assert_eq!(wire(restored), wire(original));
        assert_eq!(wire(s.applied.as_ref().unwrap()), wire(original));
        assert!(!restored.routes.is_empty());
    }
    assert_eq!(a.phase(), None);
}

#[test]
fn connected_with_a_different_or_unusable_peer_refuses_stale_extras() {
    // A different peer, an unusable peer and a missing peer are each not
    // evidence of the peer the extras were guarded against: none of them
    // may re-apply the withdrawn config.
    for remote in [
        Some("203.0.113.200".parse().unwrap()),
        Some("224.0.0.1".parse().unwrap()),
        None,
    ] {
        let (mut a, observed) = attempt(
            extras_profile(),
            vec![Progress::Up(server_network("203.0.113.7"))],
            None,
        );
        assert!(a.ready().unwrap());
        process_health(&mut a, [state_event(Phase::Reconnecting)]).unwrap();
        let failure = process_health(&mut a, [connected_with_remote(remote)]).unwrap_err();
        assert_eq!(failure.step, Step::Routes, "{remote:?}");
        let evidence = observed_route_evidence(&a);
        assert_eq!(
            evidence.configuration,
            Configuration::LocalRejected,
            "{remote:?}"
        );
        assert!(evidence.routes.is_none(), "{remote:?}");
        {
            let s = observed.lock().unwrap();
            assert_eq!(s.configs.len(), 2, "{remote:?}");
            assert!(s.applied.as_ref().unwrap().routes.is_empty(), "{remote:?}");
        }
        assert!(a.cleanup(), "{remote:?}");
        assert_clean(&observed);
    }
}

#[test]
fn empty_profile_fallback_ignores_the_connected_remote() {
    // Empty profiles keep the existing fallback: any CONNECTED restores the
    // last config, whatever remote observation it carries.
    for remote in [Some("203.0.113.200".parse().unwrap()), None] {
        let (mut a, observed) = attempt(profile(), vec![Progress::Up(pushed_network())], None);
        assert!(a.ready().unwrap());
        process_health(&mut a, [state_event(Phase::Reconnecting)]).unwrap();
        process_health(&mut a, [connected_with_remote(remote)]).unwrap();
        let s = observed.lock().unwrap();
        let [original, _, restored] = s.configs.as_slice() else {
            panic!(
                "expected a restored configuration, saw {} configure calls",
                s.configs.len()
            );
        };
        assert_eq!(wire(restored), wire(original), "{remote:?}");
    }
}

#[test]
fn persist_tun_withdraws_before_releasing_the_hold() {
    let (mut a, observed) = attempt(
        extras_profile(),
        vec![Progress::Up(server_network("203.0.113.7"))],
        None,
    );
    assert!(a.ready().unwrap());
    process_health(&mut a, [state_event(Phase::Reconnecting)]).unwrap();
    let s = observed.lock().unwrap();
    assert_eq!(s.configs.len(), 2);
    assert!(
        s.configs[1].routes.is_empty(),
        "the withdrawal pulls the whole list"
    );
    assert_eq!(
        s.holds,
        vec![(1, 2)],
        "the withdrawal is applied before the hold is released"
    );
}

fn assert_clean(observed: &Mutex<Observed>) {
    let s = observed.lock().unwrap();
    assert_eq!(s.stops, 1);
    assert_eq!(s.closes, 1);
    assert!(s.opened.is_empty());
    assert!(s.applied.is_none());
}

#[test]
fn interrupted_reconnect_cleans_the_withdrawn_network() {
    for child_exited in [false, true] {
        let (mut a, observed) = configured_attempt();
        process_health(&mut a, [state_event(Phase::Reconnecting)]).unwrap();
        assert!(
            observed
                .lock()
                .unwrap()
                .applied
                .as_ref()
                .unwrap()
                .routes
                .is_empty()
        );
        if child_exited {
            a.tunnel.as_mut().unwrap().exit = Some(None);
            assert_eq!(a.healthy().unwrap_err().step, Step::Health);
        }
        assert!(a.cleanup());
        assert_clean(&observed);
        assert_eq!(observed.lock().unwrap().configs.len(), 2);

        let (mut next, next_observed) = attempt(
            profile(),
            vec![
                state_event(Phase::Reconnecting),
                state_event(Phase::Connected),
            ],
            None,
        );
        next.healthy().unwrap();
        assert!(next_observed.lock().unwrap().configs.is_empty());
    }
}

enum RecoveryEvent {
    Progress(Progress),
    ApprovalPending(bool),
    CompleteRestart(mpsc::Sender<()>),
    Expire,
    /// Expires the window and queues a phase for the same health check, so no
    /// worker poll can fall between the two.
    ExpireThen(Phase),
    ProbeSucceeds,
    SetProbeBusy(bool),
    BlockProbe {
        armed: mpsc::Sender<()>,
        entered: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
    },
    ObserveNextHealth(mpsc::Sender<Option<worker::Progress>>),
}

struct RecoveryAttempt {
    attempt: OvpnAttempt<FakeNetwork, FakeTunnel, NoStart>,
    events: mpsc::Receiver<RecoveryEvent>,
    probes_pass: bool,
    real_probe: bool,
    busy: bool,
    last_probe_busy: bool,
    probes: Arc<AtomicUsize>,
    status: Arc<Mutex<Option<worker::Progress>>>,
    blocked_probe: Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>,
    observe_next_health: Option<mpsc::Sender<Option<worker::Progress>>>,
}

impl Attempt for RecoveryAttempt {
    fn start(&mut self, _: &AtomicBool, _: Instant) -> Result<(), Failure> {
        Ok(())
    }
    fn ready(&mut self) -> Result<bool, Failure> {
        self.attempt.ready()
    }
    fn phase(&self) -> Option<ConnectionState> {
        self.attempt.phase()
    }
    fn restart_epoch(&self) -> u64 {
        self.attempt.restart_epoch()
    }
    fn healthy(&mut self) -> Result<(), Failure> {
        if let Some(observe) = self.observe_next_health.take() {
            let _ = observe.send(self.status.lock().unwrap().clone());
        }
        while let Ok(event) = self.events.try_recv() {
            match event {
                RecoveryEvent::Progress(progress) => {
                    self.attempt
                        .tunnel
                        .as_mut()
                        .unwrap()
                        .events
                        .push_back(progress);
                }
                RecoveryEvent::CompleteRestart(processed) => {
                    for phase in [Phase::Reconnecting, Phase::Connected] {
                        self.attempt
                            .tunnel
                            .as_mut()
                            .unwrap()
                            .events
                            .push_back(state_event(phase));
                    }
                    self.attempt.healthy()?;
                    processed.send(()).unwrap();
                }
                RecoveryEvent::ApprovalPending(pending) => {
                    self.attempt.tunnel.as_mut().unwrap().approval_pending = Some(pending);
                }
                RecoveryEvent::Expire => {
                    self.attempt.reconnect_started =
                        Some(Instant::now() - Duration::from_secs(120));
                }
                RecoveryEvent::ExpireThen(phase) => {
                    self.attempt.reconnect_started =
                        Some(Instant::now() - Duration::from_secs(120));
                    self.attempt
                        .tunnel
                        .as_mut()
                        .unwrap()
                        .events
                        .push_back(state_event(phase));
                }
                RecoveryEvent::ProbeSucceeds => self.probes_pass = true,
                RecoveryEvent::SetProbeBusy(busy) => self.busy = busy,
                RecoveryEvent::BlockProbe {
                    armed,
                    entered,
                    release,
                } => {
                    self.blocked_probe = Some((entered, release));
                    let _ = armed.send(());
                }
                RecoveryEvent::ObserveNextHealth(observe) => {
                    self.observe_next_health = Some(observe);
                }
            }
        }
        self.attempt.healthy()
    }
    fn probe(&mut self, canceled: &AtomicBool, timeout: Duration) -> Result<bool, Failure> {
        self.probes.fetch_add(1, Ordering::Relaxed);
        if self.real_probe {
            let result = self.attempt.probe(canceled, timeout);
            self.last_probe_busy = self.attempt.probe_busy();
            return result;
        }
        if let Some((entered, release)) = self.blocked_probe.take() {
            let _ = entered.send(());
            let _ = release.recv_timeout(SYNC_GUARD);
        }
        self.last_probe_busy = self.busy;
        if self.last_probe_busy {
            return Ok(false);
        }
        Ok(std::mem::take(&mut self.probes_pass))
    }
    fn probe_busy(&self) -> bool {
        self.last_probe_busy
    }
    fn cleanup(&mut self) -> bool {
        self.attempt.cleanup()
    }
}

struct RecoveryWorker {
    canceled: Arc<AtomicBool>,
    probe: Arc<AtomicBool>,
    status: Arc<Mutex<Option<worker::Progress>>>,
    probes: Arc<AtomicUsize>,
    events: mpsc::Sender<RecoveryEvent>,
    interval: ProbeClock,
    worker: Option<thread::JoinHandle<worker::Finished>>,
}

impl RecoveryWorker {
    fn start() -> Self {
        let (attempt, _) = attempt(profile(), vec![Progress::Up(network())], None);
        Self::with_attempt(attempt, false)
    }

    fn with_attempt(attempt: FixtureAttempt, real_probe: bool) -> Self {
        let (send, events) = mpsc::channel();
        let probes = Arc::new(AtomicUsize::new(0));
        let canceled = Arc::new(AtomicBool::new(false));
        let probe = Arc::new(AtomicBool::new(false));
        let status = Arc::new(Mutex::new(None));
        let attempt = RecoveryAttempt {
            attempt,
            events,
            probes_pass: true,
            real_probe,
            busy: false,
            last_probe_busy: false,
            probes: probes.clone(),
            status: status.clone(),
            blocked_probe: None,
            observe_next_health: None,
        };
        let signals = worker::Signals {
            canceled: canceled.clone(),
            probe: probe.clone(),
            state: status.clone(),
            exit: Arc::new(worker::ExitRequested::new(Duration::from_secs(1))),
        };
        let timing = Timing {
            health: Duration::ZERO,
            poll: Duration::from_millis(1),
            ..Timing::default()
        };
        let interval = ProbeClock::new(Duration::from_secs(60));
        let worker_interval = interval.clone();
        let worker = thread::spawn(move || worker::run(attempt, signals, timing, worker_interval));
        let fixture = Self {
            canceled,
            probe,
            status,
            probes,
            events: send,
            interval,
            worker: Some(worker),
        };
        fixture.expect(ConnectionState::Connected, 0);
        fixture
    }

    fn phase(&self, phase: Phase) {
        self.events
            .send(RecoveryEvent::Progress(state_event(phase)))
            .unwrap();
    }

    fn probe(&self) {
        self.probe.store(true, Ordering::Release);
        self.wait(|| (!self.probe.load(Ordering::Acquire)).then_some(()));
    }

    fn arm_busy_probe(&self) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (armed, ready) = mpsc::channel();
        let (entered, blocked) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        self.events.send(RecoveryEvent::SetProbeBusy(true)).unwrap();
        self.events
            .send(RecoveryEvent::BlockProbe {
                armed,
                entered,
                release: gate,
            })
            .unwrap();
        ready.recv_timeout(SYNC_GUARD).unwrap();
        (blocked, release)
    }

    fn after_probe(&self, release: mpsc::Sender<()>) -> Option<worker::Progress> {
        let (report, observed) = mpsc::channel();
        self.events
            .send(RecoveryEvent::ObserveNextHealth(report))
            .unwrap();
        release.send(()).unwrap();
        observed.recv_timeout(SYNC_GUARD).unwrap()
    }

    fn expect(&self, state: ConnectionState, failures: u32) {
        self.wait(|| {
            let status = self.status.lock().unwrap().clone();
            status.filter(|p| p.state == state && p.failures == failures)
        });
    }

    fn wait<T>(&self, predicate: impl Fn() -> Option<T>) -> T {
        let until = Instant::now() + SYNC_GUARD;
        loop {
            if let Some(result) = predicate() {
                return result;
            }
            assert!(
                Instant::now() < until,
                "last worker status: {:?}",
                self.status.lock().unwrap()
            );
            thread::sleep(Duration::from_millis(1));
        }
    }
}

impl Drop for RecoveryWorker {
    fn drop(&mut self) {
        self.canceled.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker.join().unwrap();
        }
    }
}

#[test]
fn soft_restart_suppresses_failed_probes_until_connected_again() {
    let worker = RecoveryWorker::start();
    worker.phase(Phase::Reconnecting);
    worker.expect(ConnectionState::Reconnecting, 0);
    worker
        .events
        .send(RecoveryEvent::ApprovalPending(true))
        .unwrap();
    worker.expect(ConnectionState::AwaitingApproval, 0);
    worker
        .events
        .send(RecoveryEvent::Progress(Progress::AwaitingApproval))
        .unwrap();
    for _ in 0..3 {
        worker.probe();
        worker.expect(ConnectionState::AwaitingApproval, 0);
    }
    worker
        .events
        .send(RecoveryEvent::ApprovalPending(false))
        .unwrap();
    worker.expect(ConnectionState::Reconnecting, 0);
    worker.events.send(RecoveryEvent::ProbeSucceeds).unwrap();
    worker.phase(Phase::Connected);
    worker.expect(ConnectionState::Connected, 0);
    assert_eq!(worker.probes.load(Ordering::Relaxed), 2);
    let _ = worker.status.lock().unwrap().take();
    worker.probe();
    worker.expect(ConnectionState::Connected, 0);
    for failures in 2..=3 {
        worker.probe();
        worker.expect(ConnectionState::Unresponsive, failures);
    }
}

#[test]
fn soft_restart_discards_a_failed_probe_already_in_flight() {
    let worker = RecoveryWorker::start();
    let (armed, ready) = mpsc::channel();
    let (entered, blocked) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    worker
        .events
        .send(RecoveryEvent::BlockProbe {
            armed,
            entered,
            release: gate,
        })
        .unwrap();
    ready.recv_timeout(SYNC_GUARD).unwrap();
    worker.probe();
    blocked.recv_timeout(SYNC_GUARD).unwrap();

    worker.phase(Phase::Reconnecting);
    let (report, observed) = mpsc::channel();
    worker
        .events
        .send(RecoveryEvent::ObserveNextHealth(report))
        .unwrap();
    release.send(()).unwrap();
    let status = observed.recv_timeout(SYNC_GUARD).unwrap().unwrap();
    assert_eq!(
        (status.state, status.failures),
        (ConnectionState::Reconnecting, 0)
    );
}

#[test]
fn completed_restarts_discard_an_in_flight_probe_and_reset_the_failure_streak() {
    let worker = RecoveryWorker::start();
    let _ = worker.status.lock().unwrap().take();
    worker.probe();
    worker.expect(ConnectionState::Connected, 0);
    worker.probe();
    worker.expect(ConnectionState::Unresponsive, 2);

    let (armed, ready) = mpsc::channel();
    let (entered, blocked) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    worker
        .events
        .send(RecoveryEvent::BlockProbe {
            armed,
            entered,
            release: gate,
        })
        .unwrap();
    ready.recv_timeout(SYNC_GUARD).unwrap();
    worker.probe();
    blocked.recv_timeout(SYNC_GUARD).unwrap();

    for _ in 0..2 {
        worker.phase(Phase::Reconnecting);
        worker.phase(Phase::Connected);
    }
    // The old probe is still in flight when the restart events are applied.
    // Its completion is stale and the forced retry cannot start yet.
    let (armed, ready) = mpsc::channel();
    let (entered, blocked) = mpsc::channel();
    let (resume, gate) = mpsc::channel();
    worker
        .events
        .send(RecoveryEvent::SetProbeBusy(true))
        .unwrap();
    worker
        .events
        .send(RecoveryEvent::BlockProbe {
            armed,
            entered,
            release: gate,
        })
        .unwrap();
    let (report, observed) = mpsc::channel();
    worker
        .events
        .send(RecoveryEvent::ObserveNextHealth(report))
        .unwrap();
    release.send(()).unwrap();
    let status = observed.recv_timeout(SYNC_GUARD).unwrap().unwrap();
    // The failed pre-restart probe never publishes. The automatic retry is
    // the first failure of the restored tunnel, even with a 60 s cadence.
    assert_eq!(
        (status.state, status.failures),
        (ConnectionState::Unresponsive, 2)
    );
    ready.recv_timeout(SYNC_GUARD).unwrap();
    blocked.recv_timeout(SYNC_GUARD).unwrap();
    worker
        .events
        .send(RecoveryEvent::SetProbeBusy(false))
        .unwrap();
    assert_eq!(worker.after_probe(resume), Some(status));
    worker.expect(ConnectionState::Unresponsive, 1);
    assert_eq!(worker.probes.load(Ordering::Relaxed), 6);
}

#[test]
fn probe_deferral_keeps_manual_request_and_failure_streak() {
    let worker = RecoveryWorker::start();
    let _ = worker.status.lock().unwrap().take();
    worker.probe();
    worker.expect(ConnectionState::Connected, 0);

    let (entered, release) = worker.arm_busy_probe();
    worker.probe();
    entered.recv_timeout(SYNC_GUARD).unwrap();
    let before = worker.status.lock().unwrap().take();
    assert_eq!(
        before.as_ref().map(|p| (p.state, p.failures)).unwrap(),
        (ConnectionState::Connected, 0)
    );
    worker
        .events
        .send(RecoveryEvent::SetProbeBusy(false))
        .unwrap();
    assert_eq!(worker.after_probe(release), None);

    // The next real probe publishes the second failure with no new request.
    worker.expect(ConnectionState::Unresponsive, 2);
    assert_eq!(worker.probes.load(Ordering::Relaxed), 4);
}

#[test]
fn probe_deferral_counts_a_failure_after_one_cadence() {
    let worker = RecoveryWorker::start();
    let (entered, release) = worker.arm_busy_probe();
    worker.probe();
    entered.recv_timeout(SYNC_GUARD).unwrap();
    // Keep the slot busy at every poll while the clock is shortened.
    let before = worker.status.lock().unwrap().clone();
    assert_eq!(worker.after_probe(release), before);
    // The status slot keeps only the latest value. A 250 ms cadence between
    // failure samples gives the reader more time before a later sample
    // overwrites the first failure; a count per poll is already caught above.
    let _ = worker.status.lock().unwrap().take();
    worker.interval.set(Duration::from_millis(250));
    worker.expect(ConnectionState::Connected, 0);
    worker.expect(ConnectionState::Unresponsive, 2);
}

#[test]
fn probe_deferral_allows_cancellation_while_the_slot_is_busy() {
    let mut worker = RecoveryWorker::start();
    let (entered, release) = worker.arm_busy_probe();
    worker.probe();
    entered.recv_timeout(SYNC_GUARD).unwrap();
    let before = worker.status.lock().unwrap().clone();
    assert_eq!(worker.after_probe(release), before);
    worker.canceled.store(true, Ordering::Release);
    let finished = worker.worker.take().unwrap().join().unwrap();
    assert_eq!(finished.state, ConnectionState::Off);
    assert_eq!(finished.error, None);
}

#[test]
fn soft_restart_deadline_is_not_extended_by_repeated_reconnects() {
    let worker = RecoveryWorker::start();
    worker.phase(Phase::Reconnecting);
    worker.expect(ConnectionState::Reconnecting, 0);
    // One health check sees the expired window and the repeated phase. Only an
    // extended deadline keeps the worker in recovery; otherwise the end of the
    // window probes once by itself, so a manual request would race with it.
    worker
        .events
        .send(RecoveryEvent::ExpireThen(Phase::Reconnecting))
        .unwrap();
    worker.expect(ConnectionState::Unresponsive, 1);
    assert_eq!(worker.probes.load(Ordering::Relaxed), 2);
}

#[test]
fn soft_restart_approval_can_be_disconnected_or_refused() {
    for refuse in [false, true] {
        let worker = RecoveryWorker::start();
        worker.phase(Phase::Reconnecting);
        worker
            .events
            .send(RecoveryEvent::Progress(Progress::AwaitingApproval))
            .unwrap();
        worker.expect(ConnectionState::AwaitingApproval, 0);
        if refuse {
            worker
                .events
                .send(RecoveryEvent::Progress(Progress::Refused(
                    SignError::Canceled,
                )))
                .unwrap();
            worker.expect(ConnectionState::CredentialsRejected, 0);
        } else {
            worker.canceled.store(true, Ordering::Release);
            worker.expect(ConnectionState::Disconnecting, 0);
        }
        drop(worker);
    }
}

#[test]
fn duplicate_down_keeps_the_tun_until_the_next_network() {
    let initial = network();
    let (mut a, observed) = attempt(profile(), vec![Progress::Up(initial.clone())], None);
    assert!(a.ready().unwrap());
    a.tunnel
        .as_mut()
        .unwrap()
        .events
        .extend([Progress::Down, Progress::Down]);
    a.healthy().unwrap();
    {
        let s = observed.lock().unwrap();
        assert_eq!(s.configs.len(), 1);
        assert_eq!(s.configs[0].address, initial.address);
        assert!(s.opened.contains("vpnt0"));
        assert_eq!(s.closes, 0);
        assert_eq!(s.stops, 0);
    }

    let mut changed = initial;
    changed.address = "10.2.3.4".parse().unwrap();
    changed.dns_servers = vec!["10.2.3.1".parse().unwrap()];
    changed.dns_domains = vec!["new.test".into()];
    changed.routes = vec![crate::connection::ovpn::network::Route {
        network: "10.2.4.0".parse().unwrap(),
        prefix: 24,
    }];
    a.tunnel
        .as_mut()
        .unwrap()
        .events
        .extend([Progress::Up(changed.clone()), Progress::Up(changed.clone())]);
    a.healthy().unwrap();
    let s = observed.lock().unwrap();
    let [old, new] = s.configs.as_slice() else {
        panic!("expected an initial configuration and one replacement");
    };
    assert_eq!(old.name, new.name);
    assert_eq!(new.name.as_str(), "vpnt0");
    assert_eq!(new.address, changed.address);
    assert_eq!(new.dns.servers, changed.dns_servers);
    assert_eq!(new.dns.domains, changed.dns_domains);
    assert_eq!(new.routes.len(), 1);
    assert_eq!(new.routes[0].network, changed.routes[0].network);
    assert_eq!(new.routes[0].prefix, changed.routes[0].prefix);
    assert_eq!(s.closes, 0);
    assert_eq!(s.stops, 0);
}
#[test]
fn pushed_domains_and_transport_loss() {
    let (mut a, state) = attempt(profile(), vec![Progress::Up(network())], None);
    assert!(a.ready().unwrap());
    assert_eq!(
        state.lock().unwrap().configs[0].dns.domains,
        ["pushed.test"]
    );
    state.lock().unwrap().close_error = Some(NetFailure::Transport);
    assert!(a.cleanup());
    assert_eq!(state.lock().unwrap().closes, 1);
}
#[test]
fn refusal_and_early_exit_are_classified() {
    let (mut a, _) = attempt(
        profile(),
        vec![Progress::Refused(SignError::Canceled)],
        None,
    );
    assert_eq!(
        a.ready().unwrap_err().state,
        ConnectionState::CredentialsRejected
    );
    let (mut a, _) = attempt(profile(), vec![], Some(None));
    assert_eq!(a.ready().unwrap_err().step, Step::Tunnel);
    let (mut a, _) = attempt(profile(), vec![], Some(Some(Reason::AuthFailure)));
    assert_eq!(
        a.ready().unwrap_err().state,
        ConnectionState::CredentialsRejected
    );
}
#[test]
fn cancelled_signature_before_any_up_is_approval_not_received() {
    // A cancelled signature before the tunnel ever came up is the approval
    // that never arrived, not a credential refusal: same end state and step,
    // own code.
    let (mut a, _) = attempt(
        profile(),
        vec![Progress::Refused(SignError::Canceled)],
        None,
    );
    let failure = a.ready().unwrap_err();
    assert_eq!(
        (failure.state, failure.error, failure.step),
        (
            ConnectionState::CredentialsRejected,
            ErrorCode::ApprovalNotReceived,
            Step::Tunnel
        )
    );
}
#[test]
fn cancelled_signature_after_authentication_keeps_the_credential_refusal() {
    let (mut a, _) = configured_attempt();
    a.tunnel
        .as_mut()
        .unwrap()
        .events
        .push_back(Progress::Refused(SignError::Canceled));
    let failure = a.ready().unwrap_err();
    assert_eq!(
        (failure.state, failure.error, failure.step),
        (
            ConnectionState::CredentialsRejected,
            ErrorCode::InvalidSecret,
            Step::Tunnel
        )
    );
}
#[test]
fn ping_restart_after_authentication_reconnects_without_approval_not_received() {
    // The restart releases its hold and a new UP reconnects the session.
    let (mut a, observed) = configured_attempt();
    process_health(&mut a, [state_event(Phase::Reconnecting)]).unwrap();
    assert!(observed.lock().unwrap().holds.contains(&(1, 2)));
    process_health(&mut a, [Progress::Up(network())]).unwrap();
    assert_eq!(observed.lock().unwrap().configs.len(), 3);
    // A cancellation in that same attempt's restart, before a new UP,
    // keeps the credential refusal: the ping restart did not re-arm the
    // approval-not-received code.
    let (mut a, _) = configured_attempt();
    process_health(&mut a, [state_event(Phase::Reconnecting)]).unwrap();
    let failure = process_health(&mut a, [Progress::Refused(SignError::Canceled)]).unwrap_err();
    assert_eq!(
        (failure.state, failure.error, failure.step),
        (
            ConnectionState::CredentialsRejected,
            ErrorCode::InvalidSecret,
            Step::Tunnel
        )
    );
}
#[test]
fn new_attempt_resets_authentication_so_cancellation_is_approval_not_received() {
    // A fresh attempt starts unauthenticated.
    let (mut a, _) = attempt(
        profile(),
        vec![Progress::Refused(SignError::Canceled)],
        None,
    );
    let failure = a.ready().unwrap_err();
    assert_eq!(failure.error, ErrorCode::ApprovalNotReceived);
    // Starting again on an already-authenticated attempt clears the flag:
    // NoStart cannot open a real session, so start fails, but the reset at
    // its entry has already happened and the fixture tunnel survives.
    let (mut a, _) = configured_attempt();
    assert!(
        a.start(
            &AtomicBool::new(false),
            Instant::now() + Duration::from_secs(2)
        )
        .is_err()
    );
    a.tunnel
        .as_mut()
        .unwrap()
        .events
        .push_back(Progress::Refused(SignError::Canceled));
    let failure = a.ready().unwrap_err();
    assert_eq!(
        (failure.state, failure.error, failure.step),
        (
            ConnectionState::CredentialsRejected,
            ErrorCode::ApprovalNotReceived,
            Step::Tunnel
        )
    );
}
#[test]
fn route_conflict_is_reported_at_routes() {
    let (mut a, state) = attempt(profile(), vec![Progress::Up(network())], None);
    state.lock().unwrap().configure_error = Some(NetFailure::RouteConflict);
    assert_eq!(a.ready().unwrap_err().step, Step::Routes);
    assert!(a.cleanup());
}
#[test]
fn profile_mode_and_probe() {
    struct Fixture(std::path::PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let directory = std::env::temp_dir().join(format!("vpnt-ovpn-mode-{}", std::process::id()));
    fs::create_dir(&directory).unwrap();
    let _guard = Fixture(directory.clone());
    let path = directory.join("profile.ovpn");
    fs::write(&path, valid_profile()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(read_profile(&path, unsafe { libc::geteuid() }).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(read_profile(&path, unsafe { libc::geteuid() }).is_ok());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut p = profile();
    p.probe_port = listener.local_addr().unwrap().port();
    let (mut a, _) = attempt(p, vec![], None);
    for (canceled, timeout) in [(true, Duration::from_secs(1)), (false, Duration::ZERO)] {
        assert!(!a.probe(&AtomicBool::new(canceled), timeout).unwrap());
        assert!(a.probe_busy());
    }
    assert!(
        a.probe(&AtomicBool::new(false), Duration::from_secs(1))
            .unwrap()
    );
    assert!(!a.probe_busy());
}

#[test]
fn real_session_exit_waits_for_auth_failure_on_fifty_attempts() {
    use crate::connection::ovpn::{session::Signer, signing::Padding};
    use base64::{Engine, engine::general_purpose::STANDARD};
    struct DelayedSigner;
    impl Signer for DelayedSigner {
        fn certificate(&mut self) -> Result<Vec<u8>, SignError> {
            Ok(vec![1])
        }
        fn sign(&mut self, _: Padding, _: &[u8]) -> Result<Vec<u8>, SignError> {
            thread::sleep(Duration::from_millis(40));
            Ok(vec![1])
        }
    }
    struct Fixture(std::path::PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let dir = std::env::temp_dir().join(format!("vpnt-ovpn-auth-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let _fixture = Fixture(dir.clone());
    let program = dir.join("fake-openvpn");
    let lines = format!(
        ">PK_SIGN:{},RSA_PKCS1_PSS_PADDING,hashalg=SHA256,saltlen=digest\n>STATE:2,EXITING,auth-failure,,,,,\n",
        STANDARD.encode([5u8; 32])
    );
    let script = format!(
        "#!/usr/bin/python3\nimport socket,sys\nif '--version' in sys.argv: print('OpenVPN 2.6.19'); sys.exit(0)\ns=socket.socket(socket.AF_UNIX)\ns.connect(sys.argv[sys.argv.index('--management')+1])\ns.sendall({lines:?}.encode())\n"
    );
    crate::test_support::write_script_with_mode(&program, &script, 0o755);
    for round in 0..50 {
        let launch = Launch {
            openvpn: program.clone(),
            config: ConfigSource::from("/dev/null"),
            dev: None,
            signatures: Signatures::Any,
            extra: vec![],
            env: vec![],
            log: None,
        };
        let session = Session::start(launch, DelayedSigner).unwrap();
        let state = Arc::new(Mutex::new(Observed::default()));
        let mut attempt = OvpnAttempt::fixture(
            profile(),
            FakeNetwork(state),
            RealTunnel {
                session: Some(session),
                waiting: None,
                wait_failed: false,
            },
            NoStart,
        );
        let deadline = Instant::now() + SYNC_GUARD;
        let failure = loop {
            match attempt.ready() {
                Err(e) => break Some(e),
                Ok(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(2)),
                _ => break None,
            }
        };
        let cleaned = attempt.cleanup();
        assert!(cleaned, "cleanup failed in round {round}");
        assert_eq!(
            failure.expect("no exit").state,
            ConnectionState::CredentialsRejected,
            "round {round}"
        );
    }
}

#[test]
fn probe_deadline_cancellation_and_single_inflight_job() {
    use std::sync::{Condvar, atomic::AtomicUsize};
    struct Guard {
        gate: Arc<(Mutex<bool>, Condvar)>,
        worker: Option<thread::JoinHandle<()>>,
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            let (lock, cv) = &*self.gate;
            *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
            cv.notify_all();
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }
    for cancel_while_waiting in [false, true] {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let calls = Arc::new(AtomicUsize::new(0));
        let (started_tx, started_rx) = mpsc::channel();
        let (finished_tx, finished_rx) = mpsc::channel();
        let (mut attempt, _) = attempt(profile(), vec![], None);
        let inner_gate = gate.clone();
        let inner_calls = calls.clone();
        attempt.probe_job = Arc::new(move |_, _, _| {
            inner_calls.fetch_add(1, Ordering::SeqCst);
            let _ = started_tx.send(());
            let (lock, cv) = &*inner_gate;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = cv.wait(released).unwrap();
            }
            let _ = finished_tx.send(());
            true
        });
        let canceled = Arc::new(AtomicBool::new(false));
        let worker_canceled = canceled.clone();
        let (answer_tx, answer_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let deadline = if cancel_while_waiting {
                Duration::from_secs(2)
            } else {
                Duration::from_millis(100)
            };
            let first = attempt.probe(&worker_canceled, deadline).unwrap();
            let first_busy = attempt.probe_busy();
            worker_canceled.store(false, Ordering::Release);
            let second = attempt
                .probe(&worker_canceled, Duration::from_millis(100))
                .unwrap();
            let _ = answer_tx.send((first, first_busy, second, attempt.probe_busy()));
        });
        let mut guard = Guard {
            gate: gate.clone(),
            worker: Some(worker),
        };
        started_rx.recv_timeout(SYNC_GUARD).unwrap();
        if cancel_while_waiting {
            canceled.store(true, Ordering::Release);
        }
        let answer = answer_rx.recv_timeout(Duration::from_millis(600));
        {
            let (lock, cv) = &*gate;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }
        guard.worker.take().unwrap().join().unwrap();
        finished_rx.recv_timeout(SYNC_GUARD).unwrap();
        assert_eq!(
            answer.expect("probe failed to respect deadline or cancellation"),
            (false, false, false, true)
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "only one job may be in flight"
        );
    }
}

#[test]
fn probe_slot_survives_three_retired_generations() {
    use std::sync::{Condvar, atomic::AtomicUsize};
    struct Guard {
        gate: Arc<(Mutex<bool>, Condvar)>,
        workers: Vec<thread::JoinHandle<()>>,
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            let (lock, cv) = &*self.gate;
            *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
            cv.notify_all();
            for worker in self.workers.drain(..) {
                worker.join().unwrap();
            }
        }
    }
    let p = profile();
    let calls = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let mut guard = Guard {
        gate: gate.clone(),
        workers: vec![],
    };
    for generation in 0..3 {
        let (mut a, _) = attempt(p.clone(), vec![], None);
        let gate = gate.clone();
        let calls = calls.clone();
        a.probe_job = Arc::new(move |_, _, _| {
            calls.fetch_add(1, Ordering::SeqCst);
            let (lock, cv) = &*gate;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = cv.wait(released).unwrap();
            }
            true
        });
        assert!(
            !a.probe(&AtomicBool::new(false), Duration::from_millis(50))
                .unwrap()
        );
        assert!(a.cleanup());
        if let Some((_, worker)) = a.probe_inflight.take() {
            guard.workers.push(worker);
        }
        assert_eq!(a.probe_busy(), generation != 0);
        drop(a);
    }
    let observed = calls.load(Ordering::SeqCst);
    drop(guard);
    assert_eq!(
        observed, 1,
        "retired attempts must not release a live probe slot"
    );
    let (mut next, _) = attempt(p, vec![], None);
    next.probe_job = Arc::new(|_, _, _| true);
    assert!(
        next.probe(&AtomicBool::new(false), Duration::from_secs(1))
            .unwrap()
    );
    if let Some((_, worker)) = next.probe_inflight.take() {
        worker.join().unwrap();
    }
}

struct Scratch(std::path::PathBuf);
impl Scratch {
    fn new() -> Self {
        Self::in_directory(&std::env::temp_dir())
    }

    fn in_directory(directory: &Path) -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let path = directory.join(format!(
            "vpnt-start-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
    fn profile(&self, text: &[u8]) -> std::path::PathBuf {
        let path = self.0.join("profile.ovpn");
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[derive(Clone, Copy)]
enum FailStart {
    Connect,
    Open,
    Token,
    Session,
}
struct FakeStart {
    state: Arc<Mutex<Observed>>,
    fail: FailStart,
}
impl Starter<FakeNetwork, FakeTunnel> for FakeStart {
    type Key = ();
    fn connect(&mut self) -> Result<FakeNetwork, Failure> {
        let mut s = self.state.lock().unwrap();
        s.events.push("connect");
        if matches!(self.fail, FailStart::Connect) {
            return Err(state_failure(
                ConnectionState::HelperMissing,
                ErrorCode::Unavailable,
                Step::Runtime,
            ));
        }
        if matches!(self.fail, FailStart::Open) {
            s.open_error = Some(NetFailure::Backend);
        }
        Ok(FakeNetwork(self.state.clone()))
    }
    fn token(
        &mut self,
        _: &OvpnSettings,
        _: &[u8],
        _: &AtomicBool,
        _: Instant,
    ) -> Result<(), Failure> {
        self.state.lock().unwrap().events.push("token");
        if matches!(self.fail, FailStart::Token) {
            return Err(Failure::at(Step::Profile));
        }
        Ok(())
    }
    fn session(
        &mut self,
        _: ConfigSource,
        _: &OvpnSettings,
        _: String,
        _: (),
    ) -> Result<FakeTunnel, Failure> {
        self.state.lock().unwrap().events.push("session");
        Err(Failure::at(Step::Spawn))
    }
}

#[test]
fn replacement_waits_for_a_pending_signature_before_opening_the_token() {
    // Use a harmless file with a trusted ancestry so native admission runs.
    // The file cannot load as a PKCS#11 provider, even after the gate opens.
    let program = std::env::current_exe().unwrap();
    let scratch = Scratch::in_directory(program.parent().unwrap());
    let module = scratch.0.join("fixture.so");
    fs::write(&module, b"not a library").unwrap();
    let canonical = module.canonicalize().unwrap();
    let mut settings = profile().ovpn.unwrap();
    settings.module = module.to_str().unwrap().to_owned();
    let gate = TokenKey::module_gate(&canonical);
    thread::scope(|scope| {
        // The signing entry point requires this same production guard for the
        // entire provider call and any login retry.
        let signing = TokenKey::signing_guard(&gate);

        let expires = Instant::now() + Duration::from_millis(40);
        let failure = RealStart
            .token(&settings, &[1], &AtomicBool::new(false), expires)
            .err()
            .unwrap();
        assert_eq!(failure.step, Step::Tunnel);
        assert_eq!(failure.state, ConnectionState::GatewayTimeout);
        assert!(Instant::now() >= expires);

        let expires = Instant::now() + Duration::from_secs(2);
        let failure = RealStart
            .token(&settings, &[1], &AtomicBool::new(true), expires)
            .err()
            .unwrap();
        assert_eq!(failure.step, Step::Tunnel);
        assert!(Instant::now() < expires);
        let (started, starting) = mpsc::channel();
        let (opened, opening) = mpsc::channel();
        let settings = &settings;
        let replacement = scope.spawn(move || {
            started.send(()).unwrap();
            let failure = RealStart
                .token(
                    settings,
                    &[1],
                    &AtomicBool::new(false),
                    Instant::now() + Duration::from_secs(3),
                )
                .err()
                .expect("the fixture is not a loadable module");
            opened.send(failure).unwrap();
        });
        starting.recv_timeout(SYNC_GUARD).unwrap();
        let while_signing = opening.recv_timeout(Duration::from_millis(100));
        drop(signing);
        assert!(matches!(
            while_signing,
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        let failure = opening.recv_timeout(SYNC_GUARD).unwrap();
        replacement.join().unwrap();
        // A text file is a module the system did not load: the same
        // dropped/tunnel failure, only the code names it.
        assert_eq!(failure.step, Step::Tunnel);
        assert_eq!(failure.state, ConnectionState::Dropped);
        assert_eq!(failure.error, ErrorCode::TokenModuleRefused);
    });
}
#[test]
fn partial_start_failure_releases_every_acquired_tun() {
    let scratch = Scratch::new();
    let path = scratch.profile(valid_profile().as_bytes());
    for fail in [
        FailStart::Connect,
        FailStart::Open,
        FailStart::Token,
        FailStart::Session,
    ] {
        let state = Arc::new(Mutex::new(Observed::default()));
        let mut a = OvpnAttempt::with_start(
            profile(),
            unsafe { libc::geteuid() },
            Some(path.clone()),
            FakeStart {
                state: state.clone(),
                fail,
            },
        );
        let failure = a
            .start(
                &AtomicBool::new(false),
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap_err();
        let (step, expected) = match fail {
            FailStart::Connect => {
                assert_eq!(failure.state, ConnectionState::HelperMissing);
                (Step::Runtime, vec!["connect"])
            }
            FailStart::Open => (Step::Tunnel, vec!["connect", "open"]),
            FailStart::Token => (Step::Profile, vec!["connect", "open", "token", "close"]),
            FailStart::Session => (
                Step::Spawn,
                vec!["connect", "open", "token", "session", "close"],
            ),
        };
        assert_eq!(failure.step, step);
        assert!(a.cleanup());
        assert!(a.cleanup());
        let state = state.lock().unwrap();
        assert!(state.opened.is_empty());
        assert_eq!(state.stops, 0);
        assert_eq!(state.events, expected);
    }
}
#[test]
fn start_revalidates_the_profile_before_any_external_effect() {
    let scratch = Scratch::new();
    for text in [
        b"script-security 2\nup /bad\n".to_vec(),
        vec![b'x'; 256 * 1024 + 1],
        b"remote vpn.example.test\0\n".to_vec(),
    ] {
        let path = scratch.profile(&text);
        let state = Arc::new(Mutex::new(Observed::default()));
        let mut a = OvpnAttempt::with_start(
            profile(),
            unsafe { libc::geteuid() },
            Some(path),
            FakeStart {
                state: state.clone(),
                fail: FailStart::Connect,
            },
        );
        assert_eq!(
            a.start(
                &AtomicBool::new(false),
                Instant::now() + Duration::from_secs(2)
            )
            .unwrap_err()
            .step,
            Step::Profile
        );
        assert!(a.cleanup());
        assert!(state.lock().unwrap().events.is_empty());
    }
    let path = scratch.profile(valid_profile().as_bytes());
    assert!(read_profile(&path, unsafe { libc::geteuid() } + 1).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(read_profile(&path, unsafe { libc::geteuid() }).is_err());
    let link = scratch.0.join("link");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(read_profile(&link, unsafe { libc::geteuid() }).is_err());
    assert!(read_profile(&scratch.0, unsafe { libc::geteuid() }).is_err());
    let fifo = scratch.0.join("fifo");
    let cpath = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);
    assert!(read_profile(&fifo, unsafe { libc::geteuid() }).is_err());
}
#[test]
fn sealed_profile_survives_rename_and_link_after_session_start() {
    use crate::connection::ovpn::session::Signer;
    use crate::connection::ovpn::signing::Padding;
    struct NoSigner;
    impl Signer for NoSigner {
        fn certificate(&mut self) -> Result<Vec<u8>, SignError> {
            Err(SignError::Unavailable)
        }
        fn sign(&mut self, _: Padding, _: &[u8]) -> Result<Vec<u8>, SignError> {
            Err(SignError::Unavailable)
        }
    }
    let scratch = Scratch::new();
    // Provider profiles carry the control-channel timers; the child must get them.
    let profile = format!("{}tls-timeout 2\ntran-window 3600\n", valid_profile());
    let original = profile.replace('\n', "\r\n");
    let path = scratch.profile(original.as_bytes());
    let config = read_profile(&path, unsafe { libc::geteuid() }).unwrap();
    let program = scratch.0.join("openvpn");
    let release = scratch.0.join("release");
    let observed = scratch.0.join("observed");
    let script = format!(
        "#!/usr/bin/python3\nimport socket,sys,time,pathlib\nif '--version' in sys.argv: print('OpenVPN 2.6.19');sys.exit(0)\ns=socket.socket(socket.AF_UNIX);s.connect(sys.argv[sys.argv.index('--management')+1])\nend=time.monotonic()+5\nwhile not pathlib.Path({release:?}).exists() and time.monotonic()<end: time.sleep(.005)\nc=sys.argv[sys.argv.index('--config')+1]\npathlib.Path({observed:?}).write_text(c+'\\n'+pathlib.Path(c).read_text())\n"
    );
    crate::test_support::write_script(&program, &script);
    let session = Session::start(
        Launch {
            openvpn: program,
            config,
            dev: None,
            signatures: Signatures::Any,
            extra: vec![],
            env: vec![],
            log: None,
        },
        NoSigner,
    )
    .unwrap();
    fs::rename(&path, scratch.0.join("original")).unwrap();
    let alternate = scratch.0.join("alternate");
    fs::write(&alternate, b"replacement").unwrap();
    std::os::unix::fs::symlink(&alternate, &path).unwrap();
    fs::write(release, b"go").unwrap();
    session.wait().unwrap();
    assert_eq!(
        fs::read_to_string(observed).unwrap(),
        format!("/dev/fd/3\n{profile}")
    );
}

#[test]
fn dead_session_is_not_healthy_while_the_signer_is_blocked() {
    use crate::connection::ovpn::{session::Signer, session::drain_timeout, signing::Padding};
    struct Blocking {
        entered: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
    }
    impl Signer for Blocking {
        fn certificate(&mut self) -> Result<Vec<u8>, SignError> {
            Ok(vec![1])
        }
        fn sign(&mut self, _: Padding, _: &[u8]) -> Result<Vec<u8>, SignError> {
            let _ = self.entered.send(());
            let _ = self.release.recv_timeout(Duration::from_secs(5));
            Ok(vec![1])
        }
    }
    let scratch = Scratch::new();
    let program = scratch.0.join("openvpn");
    crate::test_support::write_script(
        &program,
        "#!/usr/bin/python3\nimport socket,sys\nif '--version' in sys.argv: print('OpenVPN 2.6.19');sys.exit(0)\ns=socket.socket(socket.AF_UNIX);s.connect(sys.argv[sys.argv.index('--management')+1])\ns.sendall(b'>PK_SIGN:BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU=,RSA_PKCS1_PSS_PADDING,hashalg=SHA256,saltlen=digest\\n')\n",
    );
    let (entered, started) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    let session = Session::start(
        Launch {
            openvpn: program,
            config: ConfigSource::from("/dev/null"),
            dev: None,
            signatures: Signatures::Any,
            extra: vec![],
            env: vec![],
            log: None,
        },
        Blocking {
            entered,
            release: gate,
        },
    )
    .unwrap();
    let drain_record = session.drain_record();
    let state = Arc::new(Mutex::new(Observed::default()));
    let mut a = OvpnAttempt::fixture(
        profile(),
        FakeNetwork(state),
        RealTunnel {
            session: Some(session),
            waiting: None,
            wait_failed: false,
        },
        NoStart,
    );
    started.recv_timeout(SYNC_GUARD).unwrap();
    let began = Instant::now();
    let mut result = Ok(false);
    while began.elapsed() < Duration::from_millis(1500) {
        result = a.ready();
        if result.is_err() {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    let elapsed = began.elapsed();
    let health_began = Instant::now();
    let health = a.healthy();
    let health_elapsed = health_began.elapsed();
    // The signer is still blocked: cleanup must not spend a second drain
    // budget on the exit that ready already waited for.
    let cleanup_began = Instant::now();
    assert!(a.cleanup());
    let cleanup_elapsed = cleanup_began.elapsed();
    let _ = release.send(());
    // The proof is what `wait` recorded, not how long cleanup took: the drain
    // ends by `first + drain_timeout()`, or at the decision itself when the
    // budget was already spent (the drain ends at once and spends nothing);
    // and `first` must precede cleanup, because `ready` saw the exit first.
    let decision = drain_record
        .lock()
        .unwrap()
        .expect("wait recorded its drain decision");
    assert!(
        decision.drain_end <= decision.first + drain_timeout()
            || decision.drain_end <= decision.decided_at,
        "wait must not spend a second drain on the observed exit: {decision:?} (cleanup {cleanup_elapsed:?})"
    );
    assert!(
        decision.first < cleanup_began,
        "ready must observe the exit before cleanup starts: {decision:?}"
    );
    assert_eq!(result.unwrap_err().step, Step::Tunnel);
    assert!(elapsed < Duration::from_millis(1500), "{elapsed:?}");
    assert_eq!(health.unwrap_err().step, Step::Health);
    assert!(
        health_elapsed < Duration::from_millis(100),
        "{health_elapsed:?}"
    );
}

#[test]
fn sealed_profile_rejects_writes_and_resizing() {
    let scratch = Scratch::new();
    let path = scratch.profile(valid_profile().as_bytes());
    let config = read_profile(&path, unsafe { libc::geteuid() }).unwrap();
    let ConfigSource::Sealed(fd) = &config else {
        panic!("profile is not sealed");
    };
    use std::io::Write;
    let mut attempt_write = std::fs::File::from(fd.try_clone().unwrap());
    assert!(attempt_write.write_all(b"change").is_err());
    assert!(attempt_write.set_len(1).is_err());
    assert!(attempt_write.set_len(1024 * 1024).is_err());
}

#[test]
fn complete_restart_between_probes_resets_failure_streak() {
    // A periodic health check drains Reconnecting and Connected together while
    // no probe is running. The next probe starts a new streak.
    let worker = RecoveryWorker::start();
    let _ = worker.status.lock().unwrap().take();
    worker.probe();
    worker.expect(ConnectionState::Connected, 0);
    worker.probe();
    worker.expect(ConnectionState::Unresponsive, 2);
    let (armed, ready) = mpsc::channel();
    let (entered, blocked) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    worker
        .events
        .send(RecoveryEvent::BlockProbe {
            armed,
            entered,
            release: gate,
        })
        .unwrap();
    ready.recv_timeout(SYNC_GUARD).unwrap();
    let (processed, done) = mpsc::channel();
    worker
        .events
        .send(RecoveryEvent::CompleteRestart(processed))
        .unwrap();
    done.recv_timeout(SYNC_GUARD).unwrap();

    // No manual request: the restart itself must schedule the next probe.
    blocked
        .recv_timeout(SYNC_GUARD)
        .expect("restart should schedule a probe without a manual request");
    let _ = worker.status.lock().unwrap().take();
    let status = worker
        .after_probe(release)
        .expect("fresh failed probe must publish");
    assert_eq!(
        (status.state, status.failures),
        (ConnectionState::Unresponsive, 1)
    );
}

#[test]
fn restart_hold_withdrawn_network_cannot_publish_loopback_success() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut profile = profile();
    profile.probe_port = listener.local_addr().unwrap().port();
    let mut stream_count = 0;
    let mut accept_probe = || {
        listener.set_nonblocking(true).unwrap();
        while listener.accept().is_ok() {
            stream_count += 1;
        }
        stream_count
    };
    let (attempt, observed) = attempt(profile, vec![Progress::Up(pushed_network())], None);
    let worker = RecoveryWorker::with_attempt(attempt, true);
    assert_eq!(accept_probe(), 1);
    worker.phase(Phase::Reconnecting);
    worker.expect(ConnectionState::Reconnecting, 0);
    assert!(
        observed
            .lock()
            .unwrap()
            .applied
            .as_ref()
            .unwrap()
            .routes
            .is_empty()
    );

    // Shorten only the fixture's failure cadence and expire the real grace window.
    worker.interval.set(Duration::from_millis(40));
    worker.events.send(RecoveryEvent::Expire).unwrap();
    let published = worker.wait(|| {
        let status = worker.status.lock().unwrap().clone();
        status.filter(|value| value.state != ConnectionState::Reconnecting)
    });
    assert_eq!(
        published.state,
        ConnectionState::Unresponsive,
        "loopback succeeded before route restoration"
    );
    assert_eq!(
        accept_probe(),
        1,
        "a probe opened a socket with the network withdrawn"
    );
    assert_eq!(observed.lock().unwrap().configs.len(), 2);

    worker.phase(Phase::Connected);
    worker.expect(ConnectionState::Connected, 0);
    assert!(accept_probe() > 1);
    let observed = observed.lock().unwrap();
    assert_eq!(observed.configs.len(), 3);
    assert_eq!(
        wire(observed.applied.as_ref().unwrap()),
        wire(&observed.configs[0])
    );
}

fn restart_hold_signature_after_network(configured: bool, fails: bool) {
    restart_signature_after_network(configured, fails, false);
}

fn restart_signature_after_network(configured: bool, fails: bool, hold_first: bool) {
    use crate::connection::ovpn::{session::Signer, signing::Padding};

    struct RecordingSigner {
        observed: Arc<Mutex<Observed>>,
        entered: mpsc::Sender<Option<(usize, usize)>>,
    }
    impl Signer for RecordingSigner {
        fn certificate(&mut self) -> Result<Vec<u8>, SignError> {
            Ok(vec![1])
        }
        fn sign(&mut self, _: Padding, _: &[u8]) -> Result<Vec<u8>, SignError> {
            let observed = self.observed.lock().unwrap();
            let _ = self.entered.send(
                observed
                    .applied
                    .as_ref()
                    .map(|c| (c.routes.len(), c.dns.servers.len())),
            );
            Ok(vec![1])
        }
    }

    let scratch = Scratch::new();
    let program = scratch.0.join("openvpn");
    crate::test_support::write_script(
        &program,
        &format!(
            "#!/usr/bin/python3\nHOLD_FIRST = {}\n{}",
            if hold_first { "True" } else { "False" },
            r#"import pathlib, socket, sys
if "--version" in sys.argv:
    print("OpenVPN 2.6.19")
    sys.exit(0)
with socket.socket(socket.AF_UNIX) as sock:
    sock.settimeout(4)
    sock.connect(sys.argv[sys.argv.index("--management") + 1])
    with sock.makefile("rb") as wire:
        assert wire.readline() == b"version 3\n"
        assert wire.readline() == b"state on\n"
        sock.sendall(b">HOLD:startup\n")
        assert wire.readline() == b"hold release\n"
        if HOLD_FIRST:
            # Out of order: the restart HOLD precedes the restart state, and the
            # signature request follows the state without another HOLD.
            sock.sendall(b">HOLD:restart-before-state\n")
            assert wire.readline() == b"hold release\n"
            sock.sendall(b">STATE:1,RECONNECTING,ping-restart,,,,,\n")
            sock.sendall(b">PK_SIGN:BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU=,RSA_PKCS1_PSS_PADDING,hashalg=SHA256,saltlen=digest\n")
            command = b"hold release\n"
        else:
            sock.sendall(b">STATE:1,RECONNECTING,ping-restart,,,,,\n>HOLD:restart\n")
            command = wire.readline()
            if command == b"hold release\n":
                sock.sendall(b">PK_SIGN:BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU=,RSA_PKCS1_PSS_PADDING,hashalg=SHA256,saltlen=digest\n")
        if command == b"hold release\n":
            command = wire.readline()
        if command == b"pk-sig\n":
            assert wire.readline() == b"AQ==\n"
            assert wire.readline() == b"END\n"
            pathlib.Path(__file__).with_name("signed").touch()
            command = wire.readline()
        assert command == b"signal SIGTERM\n"
        pathlib.Path(__file__).with_name("terminated").touch()
"#
        ),
    );
    let observed = Arc::new(Mutex::new(Observed::default()));
    let mut attempt = OvpnAttempt::fixture(
        profile(),
        FakeNetwork(observed.clone()),
        RealTunnel {
            session: None,
            waiting: None,
            wait_failed: false,
        },
        NoStart,
    );
    if configured {
        attempt.configure(pushed_network()).unwrap();
    }
    if fails {
        observed.lock().unwrap().configure_error = Some(NetFailure::Dns);
    }
    let (entered, signing) = mpsc::channel();
    let signing = Arc::new(Mutex::new(signing));
    if configured {
        let signing = signing.clone();
        observed.lock().unwrap().before_configure = Some(Box::new(move || {
            let during_withdrawal = signing
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_millis(150));
            assert_eq!(
                during_withdrawal,
                Err(mpsc::RecvTimeoutError::Timeout),
                "signer entered before configure completed"
            );
        }));
    }
    let session = Session::start(
        Launch {
            openvpn: program,
            config: PathBuf::from("/dev/null"),
            dev: None,
            signatures: Signatures::Any,
            extra: vec![],
            env: vec![],
            log: None,
        },
        RecordingSigner {
            observed: observed.clone(),
            entered,
        },
    )
    .unwrap();
    attempt.tunnel.as_mut().unwrap().session = Some(session);
    // The controller is deliberately parked while management receives the HOLD.
    // The signature itself samples the routes and DNS seen by the token.
    let early_signature = signing
        .lock()
        .unwrap()
        .recv_timeout(Duration::from_millis(200));
    assert_eq!(
        early_signature,
        Err(mpsc::RecvTimeoutError::Timeout),
        "signer entered before the controller withdrew the routes"
    );
    let deadline = Instant::now() + SYNC_GUARD;
    let result = loop {
        let result = attempt.healthy();
        if attempt.reconnect_started.is_some() || result.is_err() {
            break result;
        }
        assert!(Instant::now() < deadline, "restart was not processed");
        thread::sleep(Duration::from_millis(5));
    };
    if fails {
        assert_eq!(result.unwrap_err().step, Step::Routes);
    } else {
        result.unwrap();
        assert_eq!(
            signing.lock().unwrap().recv_timeout(SYNC_GUARD).unwrap(),
            configured.then_some((0, 0))
        );
        // Wait until the peer has read the whole signature before terminating.
        let deadline = Instant::now() + SYNC_GUARD;
        while !scratch.0.join("signed").exists() {
            assert!(
                Instant::now() < deadline,
                "peer did not receive the signature"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    assert!(attempt.cleanup());
    assert!(
        scratch.0.join("terminated").is_file(),
        "management transcript failed"
    );
    assert_eq!(
        observed.lock().unwrap().configs.len(),
        if configured { 2 } else { 0 }
    );
    if fails {
        assert_eq!(
            signing.lock().unwrap().try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        );
    }
}

#[test]
fn restart_hold_configures_withdrawal_before_the_signer_enters() {
    restart_hold_signature_after_network(true, false);
}

#[test]
fn restart_hold_before_first_up_signals_without_configuring() {
    restart_hold_signature_after_network(false, false);
}

#[test]
fn restart_hold_failed_withdrawal_stops_without_releasing() {
    restart_hold_signature_after_network(true, true);
}

#[test]
fn restart_signature_after_an_early_hold_waits_for_the_withdrawal() {
    restart_signature_after_network(true, false, true);
}

#[test]
fn restart_signature_after_an_early_hold_stops_when_the_withdrawal_fails() {
    restart_signature_after_network(true, true, true);
}

// The route-evidence observation of the attempt: what the UP proves, where
// the network configuration stands, and what dies with the worker. Every
// name carries the ovpn_route_evidence prefix so the module's gate runs it.

/// The attempt's own observation, read through the same accessor the engine
/// installs into the worker's cell.
fn observed_route_evidence(a: &FixtureAttempt) -> Observation {
    a.route_evidence()
        .expect("the attempt keeps its observation")
        .lock()
        .unwrap()
        .clone()
}

#[test]
fn ovpn_route_evidence_the_up_observation_drives_coverage() {
    let (mut a, _observed) = attempt(profile(), vec![Progress::Up(pushed_network())], None);
    assert!(a.ready().unwrap());
    let observed = observed_route_evidence(&a);
    // The interface is the attempt's own, never a name from the profile.
    assert_eq!(observed.interface.as_deref(), Some("vpnt0"));
    assert_eq!(observed.configuration, Configuration::Applied);
    // Coverage is exactly the pushed route: inside covers, outside does not.
    assert_eq!(
        observed.covers("192.0.2.5".parse().unwrap()),
        Some(true),
        "the destination inside the pushed route"
    );
    assert_eq!(
        observed.covers("10.9.0.1".parse().unwrap()),
        Some(false),
        "a destination outside the pushed routes is not coverage"
    );
}

#[test]
fn ovpn_route_evidence_without_up_stays_unobserved() {
    let (mut a, _observed) = attempt(profile(), vec![Progress::AwaitingApproval], None);
    assert!(!a.ready().unwrap());
    let observed = observed_route_evidence(&a);
    assert_eq!(observed.interface, None);
    assert_eq!(observed.routes, None);
    assert_eq!(observed.configuration, Configuration::NotAttempted);
    assert_eq!(
        observed.covers("192.0.2.5".parse().unwrap()),
        None,
        "no UP yet proves nothing"
    );
}

#[test]
fn ovpn_route_evidence_parser_rejection_is_distinct_from_helper_rejection() {
    // The session parser refuses the UP's network block and eliminates the
    // old coverage with it.
    let (mut a, _observed) = attempt(profile(), vec![Progress::Up(pushed_network())], None);
    assert!(a.ready().unwrap());
    assert!(
        observed_route_evidence(&a)
            .covers("192.0.2.5".parse().unwrap())
            .is_some()
    );
    a.tunnel
        .as_mut()
        .unwrap()
        .events
        .push_back(Progress::BadNetwork(
            crate::connection::ovpn::network::NetworkError::Malformed,
        ));
    assert!(a.healthy().is_err());
    let observed = observed_route_evidence(&a);
    assert_eq!(observed.configuration, Configuration::ParserRejected);
    assert_eq!(
        observed.routes, None,
        "the parser rejection dropped the coverage"
    );

    // The network daemon refuses the configuration.
    let (mut a, state) = attempt(profile(), vec![Progress::Up(network())], None);
    state.lock().unwrap().configure_error = Some(NetFailure::RouteConflict);
    assert!(a.ready().is_err());
    assert_eq!(
        observed_route_evidence(&a).configuration,
        Configuration::HelperRejected
    );

    // The attempt itself cannot prepare the configuration.
    let (mut a, _observed) = attempt(profile(), vec![Progress::Up(network())], None);
    a.name = Some("not-a-tun".into());
    assert!(a.ready().is_err());
    assert_eq!(
        observed_route_evidence(&a).configuration,
        Configuration::LocalRejected
    );

    // A transport failure carries no distinct wire classification and never
    // a helper rejection: it leaves the application unknown.
    let (mut a, state) = attempt(profile(), vec![Progress::Up(network())], None);
    state.lock().unwrap().configure_error = Some(NetFailure::Transport);
    assert!(a.ready().is_err());
    assert_eq!(
        observed_route_evidence(&a).configuration,
        Configuration::Unknown
    );
}

#[test]
fn ovpn_route_evidence_restart_withdraws_and_discards_coverage() {
    let (mut a, _observed) = attempt(profile(), vec![Progress::Up(pushed_network())], None);
    assert!(a.ready().unwrap());
    assert_eq!(
        observed_route_evidence(&a).configuration,
        Configuration::Applied
    );
    assert_eq!(
        observed_route_evidence(&a).covers("192.0.2.5".parse().unwrap()),
        Some(true)
    );
    // The epoch change withdraws the network and discards the coverage.
    a.tunnel
        .as_mut()
        .unwrap()
        .events
        .push_back(state_event(Phase::Reconnecting));
    a.healthy().unwrap();
    let observed = observed_route_evidence(&a);
    assert_eq!(observed.configuration, Configuration::Withdrawn);
    assert_eq!(
        observed.covers("192.0.2.5".parse().unwrap()),
        None,
        "the withdrawn coverage is not proof"
    );
    // Re-applying the withdrawn configuration is not a fresh UP.
    a.tunnel
        .as_mut()
        .unwrap()
        .events
        .push_back(state_event(Phase::Connected));
    a.healthy().unwrap();
    let observed = observed_route_evidence(&a);
    assert_eq!(observed.configuration, Configuration::Applied);
    assert_eq!(
        observed.covers("192.0.2.5".parse().unwrap()),
        None,
        "applied does not imply a fresh UP"
    );
    // A new UP re-observes the coverage.
    a.tunnel
        .as_mut()
        .unwrap()
        .events
        .push_back(Progress::Up(pushed_network()));
    a.healthy().unwrap();
    assert_eq!(
        observed_route_evidence(&a).covers("192.0.2.5".parse().unwrap()),
        Some(true)
    );
}

#[test]
fn ovpn_route_evidence_a_replaced_offer_invalidates_the_applied_state() {
    let (mut a, state) = attempt(profile(), vec![Progress::Up(pushed_network())], None);
    assert!(a.ready().unwrap());
    assert_eq!(
        observed_route_evidence(&a).configuration,
        Configuration::Applied
    );
    // A second offer replaces the coverage. While the network is being
    // configured the Applied state must not survive from the first offer;
    // Applied follows only the acceptance of configure.
    let evidence = a.route_evidence().unwrap();
    state.lock().unwrap().before_configure = Some(Box::new(move || {
        let observed = evidence.lock().unwrap();
        assert_eq!(
            observed.configuration,
            Configuration::Unknown,
            "the replaced offer invalidated the Applied state before configure"
        );
        assert_eq!(
            observed.covers("10.20.0.5".parse().unwrap()),
            Some(true),
            "the new offer is observed before it is applied"
        );
    }));
    let offer = NetworkConfig {
        routes: vec![crate::connection::ovpn::network::Route {
            network: "10.20.0.0".parse().unwrap(),
            prefix: 16,
        }],
        ..network()
    };
    a.tunnel.as_mut().unwrap().events.push_back(Progress::Down);
    a.tunnel
        .as_mut()
        .unwrap()
        .events
        .push_back(Progress::Up(offer));
    a.healthy().unwrap();
    let observed = observed_route_evidence(&a);
    assert_eq!(observed.configuration, Configuration::Applied);
    assert_eq!(
        observed.covers("10.20.0.5".parse().unwrap()),
        Some(true),
        "the accepted offer is the observed coverage"
    );
    assert_eq!(
        observed.covers("192.0.2.5".parse().unwrap()),
        Some(false),
        "the replaced offer is no longer coverage"
    );
}

#[test]
fn ovpn_route_evidence_withdrawal_invalidates_coverage_before_the_helper() {
    let (mut a, state) = attempt(profile(), vec![Progress::Up(pushed_network())], None);
    assert!(a.ready().unwrap());
    assert!(
        observed_route_evidence(&a)
            .covers("192.0.2.5".parse().unwrap())
            .is_some()
    );
    // The coverage is discarded before the helper is waited on, and
    // Withdrawn follows only a proven withdrawal.
    let evidence = a.route_evidence().unwrap();
    state.lock().unwrap().before_configure = Some(Box::new(move || {
        let observed = evidence.lock().unwrap();
        assert_eq!(
            observed.routes, None,
            "the coverage is discarded before waiting for the helper"
        );
        assert_eq!(
            observed.configuration,
            Configuration::Unknown,
            "the withdrawal in flight is not a certainty"
        );
    }));
    a.tunnel
        .as_mut()
        .unwrap()
        .events
        .push_back(state_event(Phase::Reconnecting));
    a.healthy().unwrap();
    let observed = observed_route_evidence(&a);
    assert_eq!(observed.configuration, Configuration::Withdrawn);
    assert_eq!(observed.routes, None);
}

#[test]
fn ovpn_route_evidence_observation_keeps_the_network_limit() {
    let routes: Vec<_> = (0..300_u16)
        .map(|i| crate::connection::ovpn::network::Route {
            network: Ipv4Addr::new(10, (i / 256) as u8, (i % 256) as u8, 0),
            prefix: 24,
        })
        .collect();
    let (mut a, _observed) = attempt(
        profile(),
        vec![Progress::Up(NetworkConfig {
            routes,
            ..network()
        })],
        None,
    );
    assert!(a.ready().unwrap());
    let observed = observed_route_evidence(&a);
    assert_eq!(
        observed.routes.as_ref().map(Vec::len),
        Some(MAX_OBSERVED_PREFIXES),
        "the observation keeps the same limit as the network"
    );
}

#[test]
fn ovpn_route_evidence_lost_ack_after_the_effect_is_unknown() {
    let (mut a, state) = attempt(profile(), vec![Progress::Up(network())], None);
    state.lock().unwrap().applied_error = Some(NetFailure::Transport);
    assert!(a.ready().is_err());
    assert!(
        state.lock().unwrap().applied.is_some(),
        "the helper applied the configuration before the reply was lost"
    );
    assert_eq!(
        observed_route_evidence(&a).configuration,
        Configuration::Unknown,
        "a sent and applied request is not unattempted, and the lost reply proves nothing"
    );
}

#[test]
fn ovpn_route_evidence_same_routes_with_a_new_address_invalidate_applied() {
    let (mut a, state) = attempt(profile(), vec![Progress::Up(pushed_network())], None);
    assert!(a.ready().unwrap());
    assert_eq!(
        observed_route_evidence(&a).configuration,
        Configuration::Applied
    );
    // The second offer pushes the same routes but a new address and MTU: the
    // previous application result is not combined with this observation.
    let mut offer = pushed_network();
    offer.address = "10.42.0.7".parse().unwrap();
    offer.mtu = Some(1400);
    let evidence = a.route_evidence().unwrap();
    state.lock().unwrap().before_configure = Some(Box::new(move || {
        assert_eq!(
            evidence.lock().unwrap().configuration,
            Configuration::Unknown,
            "observation and the previous result are not combined during application"
        );
    }));
    state.lock().unwrap().configure_error = Some(NetFailure::Transport);
    a.tunnel
        .as_mut()
        .unwrap()
        .events
        .extend([Progress::Down, Progress::Up(offer)]);
    assert!(a.healthy().is_err());
    assert_eq!(
        observed_route_evidence(&a).configuration,
        Configuration::Unknown,
        "the failed application of the new offer leaves no certainty"
    );

    // Control: the same reoffer with a working helper returns to Applied.
    let (mut a, _state) = attempt(profile(), vec![Progress::Up(pushed_network())], None);
    assert!(a.ready().unwrap());
    let mut offer = pushed_network();
    offer.address = "10.42.0.7".parse().unwrap();
    a.tunnel
        .as_mut()
        .unwrap()
        .events
        .extend([Progress::Down, Progress::Up(offer)]);
    a.healthy().unwrap();
    assert_eq!(
        observed_route_evidence(&a).configuration,
        Configuration::Applied
    );
}

#[test]
fn ovpn_route_evidence_an_observed_offer_the_flow_does_not_apply_is_not_applied() {
    let (mut a, _state) = configured_attempt();
    assert_eq!(
        observed_route_evidence(&a).configuration,
        Configuration::Applied
    );
    // A new offer with identical routes arrives while the tunnel is healthy:
    // the flow reconfigures nothing, so the previous application result is
    // not kept as if it described this observation.
    let mut offer = pushed_network();
    offer.address = "10.42.0.7".parse().unwrap();
    a.tunnel
        .as_mut()
        .unwrap()
        .events
        .push_back(Progress::Up(offer));
    a.healthy().unwrap();
    assert_eq!(
        observed_route_evidence(&a).configuration,
        Configuration::Unknown,
        "an observed offer the flow does not apply does not keep `Applied`"
    );
}

#[test]
fn ovpn_route_evidence_connected_reapply_is_unknown_until_acknowledged() {
    let (mut a, state) = configured_attempt();
    process_health(&mut a, [state_event(Phase::Reconnecting)]).unwrap();
    assert_eq!(
        observed_route_evidence(&a).configuration,
        Configuration::Withdrawn
    );
    // The fallback re-application without a fresh UP is unknown until the
    // helper acknowledges it.
    let evidence = a.route_evidence().unwrap();
    state.lock().unwrap().before_configure = Some(Box::new(move || {
        assert_eq!(
            evidence.lock().unwrap().configuration,
            Configuration::Unknown,
            "the re-application is not yet applied"
        );
    }));
    process_health(&mut a, [state_event(Phase::Connected)]).unwrap();
    let observed = observed_route_evidence(&a);
    assert_eq!(observed.configuration, Configuration::Applied);
    assert_eq!(
        observed.covers("192.0.2.5".parse().unwrap()),
        None,
        "applied does not imply a fresh UP"
    );
}

#[test]
fn ovpn_route_evidence_failed_connected_reapply_is_unknown() {
    let (mut a, state) = configured_attempt();
    process_health(&mut a, [state_event(Phase::Reconnecting)]).unwrap();
    state.lock().unwrap().configure_error = Some(NetFailure::Transport);
    let failure = process_health(&mut a, [state_event(Phase::Connected)]).unwrap_err();
    assert_eq!(failure.step, Step::Routes);
    assert_eq!(
        observed_route_evidence(&a).configuration,
        Configuration::Unknown,
        "a lost reply on the re-application proves nothing"
    );
}

#[test]
fn ovpn_route_evidence_failed_withdrawal_and_cleanup_leave_no_certainty() {
    let (mut a, state) = configured_attempt();
    state.lock().unwrap().configure_error = Some(NetFailure::Transport);
    let failure = process_health(&mut a, [state_event(Phase::Reconnecting)]).unwrap_err();
    assert_eq!(failure.step, Step::Routes);
    assert_eq!(
        observed_route_evidence(&a).configuration,
        Configuration::Unknown
    );
    assert!(a.cleanup());
    let observed = observed_route_evidence(&a);
    assert_eq!(observed.interface, None);
    assert_eq!(observed.routes, None);
    assert_eq!(
        observed.configuration,
        Configuration::Unknown,
        "cleanup is no proof of application or withdrawal"
    );
}

#[test]
fn ovpn_route_evidence_local_validation_is_distinct_from_helper_refusal() {
    // The client refuses the configuration before the wire: the attempt's own
    // rejection, not the helper's. The DNS step keeps its classification.
    for (code, step) in [
        (NetCode::InvalidDns, Step::Dns),
        (NetCode::InvalidRoute, Step::Routes),
    ] {
        let (mut a, state) = attempt(profile(), vec![Progress::Up(network())], None);
        state.lock().unwrap().configure_error = Some(NetFailure::Validation(code));
        let failure = a.ready().unwrap_err();
        assert_eq!(failure.step, step, "{code:?}");
        assert_eq!(
            observed_route_evidence(&a).configuration,
            Configuration::LocalRejected,
            "{code:?}"
        );
    }
    // A refusal answered by the helper keeps its own classification.
    for (error, step) in [
        (NetFailure::RouteConflict, Step::Routes),
        (NetFailure::Dns, Step::Dns),
    ] {
        let (mut a, state) = attempt(profile(), vec![Progress::Up(network())], None);
        state.lock().unwrap().configure_error = Some(error);
        let failure = a.ready().unwrap_err();
        assert_eq!(failure.step, step, "{error:?}");
        assert_eq!(
            observed_route_evidence(&a).configuration,
            Configuration::HelperRejected,
            "{error:?}"
        );
    }
    // The adapter preserves the origin of the client error.
    assert!(matches!(
        net_error(ClientError::Validation(NetCode::InvalidDns)),
        NetFailure::Validation(NetCode::InvalidDns)
    ));
    assert!(matches!(
        net_error(ClientError::Refused(NetCode::InvalidDns)),
        NetFailure::Dns
    ));
}

#[test]
fn ovpn_route_evidence_connected_reapply_classifies_local_validation() {
    let (mut a, state) = configured_attempt();
    process_health(&mut a, [state_event(Phase::Reconnecting)]).unwrap();
    state.lock().unwrap().configure_error = Some(NetFailure::Validation(NetCode::InvalidDns));
    let failure = process_health(&mut a, [state_event(Phase::Connected)]).unwrap_err();
    assert_eq!(failure.step, Step::Dns);
    assert_eq!(
        observed_route_evidence(&a).configuration,
        Configuration::LocalRejected
    );
}

fn launch_settings() -> OvpnSettings {
    OvpnSettings {
        certificate_id: "00".into(),
        module: "/usr/lib/softhsm/libsofthsm2.so".into(),
        tls: OvpnTls::Any,
    }
}

/// `$HOME/.cache` scratch: `linux_app_dir_for_env` refuses ancestors
/// writable by others, so a `/tmp` fixture (1777) would never resolve.
struct XdgScratch(PathBuf);
impl XdgScratch {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let path = PathBuf::from(std::env::var_os("HOME").expect("HOME"))
            .join(".cache")
            .join(format!(
                "vpnt-ovpn-launch-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        fs::DirBuilder::new().recursive(true).create(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
}
impl Drop for XdgScratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn linux_launch_logs_openvpn_output_to_the_app_dir_file() {
    // Mutation captured (M1): handing `launch_for` a `None` log discards
    // the openvpn lines again instead of writing `<app_dir>/logs/openvpn.log`.
    let euid = unsafe { libc::geteuid() };
    assert_ne!(euid, 0, "fixture requires an unprivileged euid");
    let scratch = XdgScratch::new();
    let xdg = scratch.0.join("xdg");
    fs::create_dir(&xdg).unwrap();
    fs::set_permissions(&xdg, fs::Permissions::from_mode(0o700)).unwrap();
    let launch = launch_for(
        PathBuf::from("/usr/bin/openvpn"),
        ConfigSource::from("/dev/null"),
        &launch_settings(),
        "tun0".into(),
        Some(xdg.clone().into_os_string()),
        None,
        euid,
    );
    assert_eq!(
        launch.log,
        Some(LogTarget::File {
            state: xdg.join("vpnt"),
            owner: euid,
        })
    );
    assert_eq!(launch.dev.as_deref(), Some("tun0"));
    assert!(launch.extra.is_empty() && launch.env.is_empty());
}

#[test]
fn linux_launch_without_a_resolvable_app_dir_proceeds_without_log() {
    // Mutation captured (M2): propagating the resolution failure as a
    // connection failure (or panicking on it) instead of launching with
    // `log: None` fails here: uid 0 is refused by `linux_app_dir_for_env`
    // and the launch still comes back whole, output discarded.
    let launch = launch_for(
        PathBuf::from("/usr/bin/openvpn"),
        ConfigSource::from("/dev/null"),
        &launch_settings(),
        "tun0".into(),
        Some(PathBuf::from("/nonexistent-xdg").into_os_string()),
        None,
        0,
    );
    assert_eq!(launch.log, None);
    assert_eq!(launch.openvpn, PathBuf::from("/usr/bin/openvpn"));
    assert_eq!(launch.dev.as_deref(), Some("tun0"));
    assert!(launch.extra.is_empty() && launch.env.is_empty());
}

#[test]
fn linux_session_launch_reads_xdg_data_home_home_and_the_euid_in_order() {
    // VPT-110: `RealStart::session` builds its launch through
    // `launch_from_environment`, so this pins the production call into
    // `launch_for`: `XDG_DATA_HOME` in the xdg slot, `HOME` in the home slot
    // and the euid as the log owner. Both directories resolve, so swapping
    // the two variables lands the log under the home-derived directory and
    // fails here, as do a `None` for `XDG_DATA_HOME` and another euid.
    // The reader is fake: the process environment is never read or set
    // (tests run in parallel; `std::env::set_var` is forbidden).
    let euid = unsafe { libc::geteuid() };
    assert_ne!(euid, 0, "fixture requires an unprivileged euid");
    let scratch = XdgScratch::new();
    let xdg = scratch.0.join("xdg");
    let home = scratch.0.join("home");
    for dir in [&xdg, &home] {
        fs::create_dir(dir).unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let launch = launch_from_environment(
        |name| match name {
            "XDG_DATA_HOME" => Some(xdg.clone().into_os_string()),
            "HOME" => Some(home.clone().into_os_string()),
            _ => None,
        },
        euid,
        PathBuf::from("/usr/bin/openvpn"),
        ConfigSource::from("/dev/null"),
        &launch_settings(),
        "tun0".into(),
    );
    assert_eq!(
        launch.log,
        Some(LogTarget::File {
            state: xdg.join("vpnt"),
            owner: euid,
        })
    );
    assert_eq!(launch.dev.as_deref(), Some("tun0"));
}

static LOG_NEXT: AtomicUsize = AtomicUsize::new(0);

/// A temporary app directory for the VPT-114 round-trip tests: `<root>/vpnt`
/// is the sink state, exactly as the helper resolves it, and `Drop` removes
/// the root even when the test panics.
struct HelperLogFixture {
    root: std::path::PathBuf,
    app_dir: std::path::PathBuf,
}
impl HelperLogFixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "vpnt-ovpn-helper-log-{}-{}",
            std::process::id(),
            LOG_NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let app_dir = root.join("vpnt");
        fs::create_dir_all(&app_dir).unwrap();
        fs::set_permissions(&app_dir, fs::Permissions::from_mode(0o700)).unwrap();
        Self { root, app_dir }
    }
    fn log(&self) -> std::path::PathBuf {
        self.app_dir.join("logs").join("helper.log")
    }
}
impl Drop for HelperLogFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// The sink drain is asynchronous: poll the file with a short deadline
/// instead of a fixed long sleep, as `engine/linux_log_tests.rs` does.
fn poll_helper_log(path: &std::path::Path, needle: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let text = fs::read_to_string(path).unwrap_or_default();
        if text.contains(needle) || Instant::now() >= deadline {
            return text;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

/// VPT-114 E4: the routes-refused line must reach the sink through the same
/// path the helper uses — `open_helper_sink_writer`, the writer
/// `prepare_engine_sink` wraps (private to the engine module) — and land
/// byte-identical in `<app_dir>/logs/helper.log`. The sink is prepared
/// before the refusal fires: a line recorded before `prepare` is dropped.
#[test]
fn routes_refused_line_reaches_helper_log() {
    let fixture = HelperLogFixture::new();
    let sink = crate::diagnostic_sink::StderrSink::new("fixture-ovpn");
    let owner = unsafe { libc::geteuid() };
    let writer =
        crate::connection::ssl_output::open_helper_sink_writer(&fixture.app_dir, owner).unwrap();
    sink.prepare(move || writer);
    let (mut a, _state) = attempt(profile(), vec![], None);
    // No interface yet: the precheck refuses with `tun_name_missing`.
    a.name = None;
    let mut a = a.with_diagnostics(Diagnostics::Injected(Mutex::new(sink)));
    a.tunnel
        .as_mut()
        .unwrap()
        .events
        .push_back(Progress::Up(network()));
    assert!(a.ready().is_err(), "the refusal must fail the ready step");
    let expected = "vpnt: ovpn routes refused: tun_name_missing";
    let text = poll_helper_log(&fixture.log(), expected);
    // The helper writer frames every sink line with an `HH:MM:SS ` prefix,
    // as it does for the engine's own lines; the recorded diagnostic text
    // itself must be byte-identical to what `eprintln!` used to write.
    let line = text
        .lines()
        .find(|line| line.ends_with(expected))
        .unwrap_or_else(|| panic!("the exact line must reach helper.log: {text:?}"));
    let bytes = line.as_bytes();
    assert_eq!(bytes.len(), expected.len() + 9, "{line:?}");
    assert_eq!(&bytes[2..3], b":", "{line:?}");
    assert_eq!(&bytes[5..6], b":", "{line:?}");
    assert_eq!(&bytes[8..9], b" ", "{line:?}");
    assert_eq!(&line[9..], expected);
}

/// VPT-31 E2: the device-mismatch refusal must log the exact
/// `device_mismatch` line — without the received name — through the same
/// helper-sink round trip as the other routes refusals.
#[test]
fn device_mismatch_line_reaches_helper_log() {
    let fixture = HelperLogFixture::new();
    let sink = crate::diagnostic_sink::StderrSink::new("fixture-ovpn");
    let owner = unsafe { libc::geteuid() };
    let writer =
        crate::connection::ssl_output::open_helper_sink_writer(&fixture.app_dir, owner).unwrap();
    sink.prepare(move || writer);
    let (a, _state) = attempt(profile(), vec![], None);
    let mut a = a.with_diagnostics(Diagnostics::Injected(Mutex::new(sink)));
    a.tunnel
        .as_mut()
        .unwrap()
        .events
        .push_back(Progress::Up(device_network(Some("tun9"))));
    assert!(a.ready().is_err(), "the refusal must fail the ready step");
    let expected = "vpnt: ovpn routes refused: device_mismatch";
    let text = poll_helper_log(&fixture.log(), expected);
    let line = text
        .lines()
        .find(|line| line.ends_with(expected))
        .unwrap_or_else(|| panic!("the exact line must reach helper.log: {text:?}"));
    let bytes = line.as_bytes();
    assert_eq!(bytes.len(), expected.len() + 9, "{line:?}");
    assert_eq!(&bytes[2..3], b":", "{line:?}");
    assert_eq!(&bytes[5..6], b":", "{line:?}");
    assert_eq!(&bytes[8..9], b" ", "{line:?}");
    assert_eq!(&line[9..], expected);
    // The hostile marker: the received interface name never reaches the log.
    assert!(
        !text.contains("tun9"),
        "the received name must not be logged: {text:?}"
    );
}

/// VPT-114 E4, second point: a helper refusal on `configure` must land the
/// configuration-failure line byte-identical in helper.log, same round trip.
#[test]
fn net_configure_failure_line_reaches_helper_log() {
    let fixture = HelperLogFixture::new();
    let sink = crate::diagnostic_sink::StderrSink::new("fixture-ovpn");
    let owner = unsafe { libc::geteuid() };
    let writer =
        crate::connection::ssl_output::open_helper_sink_writer(&fixture.app_dir, owner).unwrap();
    sink.prepare(move || writer);
    let (a, state) = attempt(profile(), vec![], None);
    state.lock().unwrap().configure_error = Some(NetFailure::Backend);
    let mut a = a.with_diagnostics(Diagnostics::Injected(Mutex::new(sink)));
    a.tunnel
        .as_mut()
        .unwrap()
        .events
        .push_back(Progress::Up(network()));
    assert!(
        a.ready().is_err(),
        "the failed configure must fail the ready step"
    );
    let expected = "vpnt: ovpn net configure failed: backend";
    let text = poll_helper_log(&fixture.log(), expected);
    let line = text
        .lines()
        .find(|line| line.ends_with(expected))
        .unwrap_or_else(|| panic!("the exact line must reach helper.log: {text:?}"));
    let bytes = line.as_bytes();
    assert_eq!(bytes.len(), expected.len() + 9, "{line:?}");
    assert_eq!(&bytes[2..3], b":", "{line:?}");
    assert_eq!(&bytes[5..6], b":", "{line:?}");
    assert_eq!(&bytes[8..9], b" ", "{line:?}");
    assert_eq!(&line[9..], expected);
}
