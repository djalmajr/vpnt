//! Scope/queue tests use the same private lifecycle core as the native
//! adapter. No configured UTUN is fabricated and no RTM_ADD is attempted.
use super::*;
use crate::connection::{
    macos::ipsec_egress::ipsec_transport_default,
    macos::routing::backend::{
        registry::{Registry, Scope, Table},
        utun_retirement::{Guard, Lifecycle, Pin, Retire, Sink},
    },
    routes::{Backend, Key, Network, ppp_networks},
};
use std::sync::{
    Weak,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

fn owner(uid: u32) -> Owner {
    Owner {
        uid,
        profile: "fixture".into(),
        generation: 1,
    }
}
fn route(index: u16) -> Route {
    Route {
        key: Key {
            network: Network::host("10.20.0.2".parse().unwrap()),
            scope: 0,
        },
        interface: index,
        next_hop: NextHop::Interface,
    }
}

#[test]
fn ipsec_full_plan_refuses_an_on_link_ipv4_pin_without_prefix_proof() {
    let gateway_pin = route(7);
    let full = ppp_networks(&[], 3, true, true, None).unwrap();
    let mut plan = full.clone();
    assert_eq!(
        TransportDefault::add_to_plan(&mut plan, || ipsec_transport_default(gateway_pin)),
        Err(Error::Conflict)
    );
    assert_eq!(plan, full);

    let mut split = ppp_networks(&["10.0.0.0/8".into()], 3, true, true, None).unwrap();
    assert_eq!(
        TransportDefault::add_to_plan(&mut split, || ipsec_transport_default(gateway_pin)),
        Ok(None)
    );
}

#[derive(Clone)]
struct TestPin {
    index: u16,
    absent: Arc<AtomicBool>,
    alive: Option<Arc<()>>,
}
impl TestPin {
    fn new(index: u16) -> (Self, Weak<()>) {
        let alive = Arc::new(());
        (
            Self {
                index,
                absent: Arc::new(AtomicBool::new(true)),
                alive: Some(alive.clone()),
            },
            Arc::downgrade(&alive),
        )
    }
}
impl Pin for TestPin {
    fn name(&self) -> &str {
        "utun7"
    }
    fn index(&self) -> u16 {
        self.index
    }
    fn absent(&self) -> Result<bool, Error> {
        Ok(self.absent.load(Ordering::Acquire))
    }
    fn release(&mut self) {
        self.alive = None;
    }
}

#[derive(Clone)]
struct TestPeer {
    owner: Owner,
    calls: Arc<AtomicUsize>,
}
impl TestPeer {
    fn new(owner: Owner) -> Self {
        Self {
            owner,
            calls: Arc::new(AtomicUsize::new(0)),
        }
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::Acquire)
    }
}
impl Retire for TestPeer {
    fn retire_peer(&self, owner: &Owner) -> Result<bool, Error> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        if owner != &self.owner {
            return Err(Error::Changed);
        }
        Ok(true)
    }
}

#[derive(Clone)]
struct NoSink;
impl Sink for NoSink {
    fn gone(&self) -> Result<bool, Error> {
        Ok(true)
    }
}

struct TestScope {
    index: u16,
    guard: Guard<TestPin, TestPeer, NoSink>,
    confirmation: Result<(), Error>,
}
impl Scope for TestScope {
    fn index(&self) -> u16 {
        self.index
    }
    fn active(&self) -> Result<(), Error> {
        Ok(())
    }
    fn add(&mut self, _route: Route) -> Result<super::super::registry::Attempt, Error> {
        Ok(super::super::registry::Attempt {
            confirmation: self.confirmation,
        })
    }
    fn detach_if_stopped(&mut self) -> Result<bool, Error> {
        self.guard.detach()
    }
    fn cleanup_complete(&mut self) -> Result<bool, Error> {
        self.guard.complete()
    }
}

struct TestTable(Option<Route>);
impl Table for TestTable {
    fn exact(&mut self, _key: Key) -> Result<Option<Route>, Error> {
        Ok(self.0)
    }
    fn snapshot(&mut self) -> Result<std::collections::BTreeMap<Key, Result<Route, Error>>, Error> {
        Ok(self
            .0
            .map(|route| (route.key, Ok(route)))
            .into_iter()
            .collect())
    }
    fn add_default(
        &mut self,
        _: TransportDefault,
        _: &AtomicBool,
    ) -> Result<crate::connection::macos::routing::backend::Attempt, Error> {
        panic!("fixture has no transport default")
    }
    fn get_default(
        &mut self,
        _: TransportDefault,
    ) -> Result<Option<crate::connection::macos::routing::Record>, Error> {
        panic!("fixture has no transport default")
    }
    fn delete_default(
        &mut self,
        _: TransportDefault,
    ) -> Result<crate::connection::macos::routing::backend::Attempt, Error> {
        panic!("fixture has no transport default")
    }
}

fn scope(
    queue: &Arc<Lifecycle<TestPin, TestPeer, NoSink>>,
    index: u16,
    uid: u32,
    confirmation: Result<(), Error>,
) -> (TestScope, TestPeer, Weak<()>) {
    let (pin, alive) = TestPin::new(index);
    let peer = TestPeer::new(owner(uid));
    let guard = queue
        .open_guard(false, owner(uid), pin, peer.clone())
        .unwrap();
    (
        TestScope {
            index,
            guard,
            confirmation,
        },
        peer,
        alive,
    )
}

#[test]
fn duplicate_owner_or_index_is_rejected_before_a_guard_or_stop() {
    let mut registry = Registry::new(TestTable(None)).unwrap();
    let queue = Lifecycle::new();
    let (first, _, active) = scope(&queue, 7, 501, Ok(()));
    registry
        .register(first, owner(501), vec![route(7)])
        .unwrap();
    assert!(registry.has_owner_or_index(&owner(501), 7));
    assert!(registry.has_owner_or_index(&owner(501), 9));
    assert!(registry.has_owner_or_index(&owner(502), 7));
    assert!(!registry.has_owner_or_index(&owner(502), 9));
    let (pin, _alive) = TestPin::new(7);
    let peer = TestPeer::new(owner(501));
    // `allow-foreign-scope`: the production preconflict feeds open_guard
    // before any writer/sink allocation and before a queue entry exists.
    let error = match queue.open_guard(
        registry.has_owner_or_index(&owner(501), 7),
        owner(501),
        pin,
        peer.clone(),
    ) {
        Ok(_) => panic!("duplicate registration must not create a guard"),
        Err(error) => error,
    };
    assert_eq!(error, Error::Busy);
    assert_eq!(peer.calls(), 0, "an active producer is never stopped");
    assert!(active.upgrade().is_some(), "the active scope keeps its pin");
    assert!(!queue.has_entries().unwrap());
}

#[test]
fn draining_scope_denies_writes_before_absence() {
    let mut registry = Registry::new(TestTable(None)).unwrap();
    let queue = Lifecycle::new();
    let (first, _, _) = scope(&queue, 7, 501, Ok(()));
    let token = registry
        .register(first, owner(501), vec![route(7)])
        .unwrap();
    assert_eq!(registry.begin_cleanup(&token), Ok(true));
    assert!(matches!(registry.create(route(7)), Err(Error::Busy)));
    assert_eq!(registry.authorize(&owner(501), route(7)), Err(Error::Busy));
    assert_eq!(registry.finish_cleanup(&token), Ok(()));
    assert!(registry.is_empty());
}

#[test]
fn an_uncertain_attempt_remains_an_owned_receipt() {
    let target = route(7);
    let mut registry = Registry::new(TestTable(Some(target))).unwrap();
    let queue = Lifecycle::new();
    // `lose-attempted-receipt`: the registry must return a receipt even when
    // the typed ADD could not confirm it.
    let (first, _, _) = scope(&queue, 7, 501, Err(Error::Changed));
    registry.register(first, owner(501), vec![target]).unwrap();
    let receipt = registry.create(target).unwrap();
    assert_eq!(registry.receipt_state(&receipt), Err(Error::Busy));
    assert_eq!(registry.remove(&receipt), Err(Error::Busy));
}

#[test]
fn foreign_owner_cannot_authorize_the_scope() {
    let mut registry = Registry::new(TestTable(None)).unwrap();
    let queue = Lifecycle::new();
    let (first, _, _) = scope(&queue, 7, 501, Ok(()));
    registry
        .register(first, owner(501), vec![route(7)])
        .unwrap();
    assert_eq!(
        registry.authorize(&owner(502), route(7)),
        Err(Error::Invalid)
    );
}

struct RetainedRoot(std::path::PathBuf);
impl RetainedRoot {
    fn new() -> Self {
        use std::{os::unix::fs::DirBuilderExt, sync::atomic::AtomicUsize};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::current_dir().unwrap().join(format!(
            "vpnt-retained-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }
}
impl Drop for RetainedRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ovpn_backend(root: &RetainedRoot) -> crate::helper::controller_lock::ControllerLock {
    use std::os::unix::fs::OpenOptionsExt;
    let uid = unsafe { libc::geteuid() };
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.0.join(".controller.lock"))
        .unwrap();
    crate::helper::controller_lock::ControllerLock::fixture(&root.0, uid).unwrap()
}

fn ovpn_link(index: u32) -> OvpnUtun {
    use crate::connection::macos::{
        Interfaces,
        vip::ovpn_link::{OvpnUtun, fixture_interfaces},
    };
    let name = format!("utun{index}");
    OvpnUtun::prove(
        &name,
        &Interfaces::default(),
        &fixture_interfaces(&[(name.as_str(), index)]),
    )
    .unwrap()
}

fn ovpn_work(owner: Owner) -> crate::connection::macos::routing::RouteWork {
    let (_fence, work) = crate::connection::macos::routing::ResourceFence::begin(&owner).unwrap();
    work
}

#[test]
fn register_ovpn_utun_refuses_default_short_prefix_and_duplicate_owner_or_index() {
    let root = RetainedRoot::new();
    let controller = ovpn_backend(&root);
    let mut backend = NativeBackend::fixture(&controller).unwrap();
    backend.fixture_route_io();
    let link = ovpn_link(40);
    let canceled = Arc::new(AtomicBool::new(false));
    let address: std::net::Ipv4Addr = "10.90.0.8".parse().unwrap();
    let first = owner(501);
    assert_eq!(
        backend
            .register_ovpn_utun(
                &link,
                address,
                first.clone(),
                &["0.0.0.0/0".to_owned()],
                &canceled,
                ovpn_work(first.clone()),
            )
            .err()
            .unwrap(),
        Error::Invalid,
        "a default route must never be admitted as an OVPN scope"
    );
    assert_eq!(
        backend
            .register_ovpn_utun(
                &link,
                address,
                first.clone(),
                &["10.0.0.0/7".to_owned()],
                &canceled,
                ovpn_work(first.clone()),
            )
            .err()
            .unwrap(),
        Error::Invalid,
        "a prefix below 8 must be refused"
    );
    assert_eq!(
        backend
            .register_ovpn_utun(
                &link,
                address,
                first.clone(),
                &["0.0.0.0/1".to_owned(), "128.0.0.0/1".to_owned()],
                &canceled,
                ovpn_work(first.clone()),
            )
            .err()
            .unwrap(),
        Error::Invalid,
        "a full tunnel (both /1 halves) must be refused before any scope exists"
    );
    assert!(
        backend
            .register_ovpn_utun(
                &link,
                address,
                first.clone(),
                &["10.0.0.0/8".to_owned()],
                &canceled,
                ovpn_work(first.clone()),
            )
            .is_ok(),
        "prefix 8 is the smallest admitted"
    );
    assert_eq!(
        backend
            .register_ovpn_utun(
                &link,
                address,
                first.clone(),
                &["10.80.0.0/16".to_owned()],
                &canceled,
                ovpn_work(first.clone()),
            )
            .err()
            .unwrap(),
        Error::Busy,
        "the same owner and index must not register twice"
    );
    assert_eq!(
        backend
            .register_ovpn_utun(
                &link,
                address,
                owner(502),
                &["10.80.0.0/16".to_owned()],
                &canceled,
                ovpn_work(owner(502)),
            )
            .err()
            .unwrap(),
        Error::Busy,
        "another owner on the same index must be refused"
    );
    let other = ovpn_link(41);
    assert_eq!(
        backend
            .register_ovpn_utun(
                &other,
                address,
                first,
                &["10.80.0.0/16".to_owned()],
                &canceled,
                ovpn_work(owner(501)),
            )
            .err()
            .unwrap(),
        Error::Busy,
        "the same owner on another index must be refused"
    );
}

#[test]
fn ovpn_scope_active_denies_new_routes_without_an_address_and_allows_with_one() {
    use crate::connection::macos::vip::ovpn_link::{
        fixture_interfaces_with_addresses, set_fixture_interfaces,
    };

    let root = RetainedRoot::new();
    let controller = ovpn_backend(&root);
    let mut backend = NativeBackend::fixture(&controller).unwrap();
    backend.fixture_route_io();
    let link = ovpn_link(40);
    let canceled = Arc::new(AtomicBool::new(false));
    let owner = owner(501);
    backend
        .register_ovpn_utun(
            &link,
            "10.90.0.8".parse().unwrap(),
            owner.clone(),
            &["10.80.0.0/16".to_owned()],
            &canceled,
            ovpn_work(owner),
        )
        .unwrap();
    let route = Route {
        key: Key {
            network: Network::new("10.80.0.0".parse().unwrap(), 16).unwrap(),
            scope: 0,
        },
        interface: 40,
        next_hop: NextHop::Interface,
    };
    let tunnel = libc::IFF_UP as u32 | libc::IFF_POINTOPOINT as u32;
    set_fixture_interfaces(Some(fixture_interfaces_with_addresses(&[(
        "utun40",
        40,
        tunnel,
        &[],
    )])));
    assert_eq!(
        backend.create(route).err().unwrap(),
        Error::Changed,
        "a route must be denied once the utun lost its address"
    );
    set_fixture_interfaces(Some(fixture_interfaces_with_addresses(&[(
        "utun40",
        40,
        tunnel,
        &["10.90.0.8"],
    )])));
    assert!(
        backend.create(route).is_ok(),
        "the same route is admitted while the address is current"
    );
}
