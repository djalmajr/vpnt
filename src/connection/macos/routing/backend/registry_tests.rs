use super::*;
use crate::connection::routes::{ClaimCheck, Coordinator, ppp_networks};
use std::{cell::RefCell, rc::Rc, sync::atomic::AtomicBool};

#[derive(Default)]
struct Kernel {
    routes: BTreeMap<Key, Route>,
    live: BTreeMap<u16, bool>,
    closes: BTreeMap<u16, usize>,
    writes: usize,
    lose_ack: bool,
    ignore_add: bool,
    fail_after_add: bool,
    read_error: Option<Error>,
    auto_purge: bool,
    implicit_pending: bool,
    default_get: Option<Record>,
    route_actions: Vec<(&'static str, Key)>,
    reads: Vec<Key>,
    /// Keys that the kernel lists twice.
    conflicts: BTreeSet<Key>,
    snapshot_reads: usize,
    active_calls: BTreeMap<u16, usize>,
    /// Every scope answers after its time.
    late: bool,
    replace_on_read: Option<(usize, Route)>,
    replace_during_delete: bool,
}
type Shared = Rc<RefCell<Kernel>>;
struct FixtureTable(Shared);
impl Table for FixtureTable {
    fn exact(&mut self, key: Key) -> Result<Option<Route>, Error> {
        let mut kernel = self.0.borrow_mut();
        if let Some(error) = kernel.read_error {
            return Err(error);
        }
        kernel.reads.push(key);
        if kernel.conflicts.contains(&key) {
            return Err(Error::Conflict);
        }
        if let Some((read, replacement)) = kernel.replace_on_read
            && kernel.reads.iter().filter(|&&seen| seen == key).count() == read
            && replacement.key == key
        {
            kernel.routes.insert(key, replacement);
        }
        Ok(kernel.routes.get(&key).copied())
    }
    fn snapshot(&mut self) -> Result<BTreeMap<Key, Result<Route, Error>>, Error> {
        let mut kernel = self.0.borrow_mut();
        if let Some(error) = kernel.read_error {
            return Err(error);
        }
        kernel.snapshot_reads += 1;
        Ok(kernel
            .routes
            .iter()
            .map(|(&key, &route)| {
                let conflict = kernel.conflicts.contains(&key);
                (
                    key,
                    if conflict {
                        Err(Error::Conflict)
                    } else {
                        Ok(route)
                    },
                )
            })
            .collect())
    }
    fn add_default(&mut self, route: TransportDefault, _: &AtomicBool) -> Result<Attempt, Error> {
        let route = route.route();
        let mut kernel = self.0.borrow_mut();
        kernel.route_actions.push(("add", route.key));
        if let std::collections::btree_map::Entry::Vacant(entry) = kernel.routes.entry(route.key) {
            entry.insert(route);
            Ok(Attempt {
                confirmation: Ok(()),
            })
        } else {
            Err(Error::Conflict)
        }
    }
    fn get_default(&mut self, route: TransportDefault) -> Result<Option<Record>, Error> {
        let key = route.route().key;
        let mut kernel = self.0.borrow_mut();
        kernel.route_actions.push(("get", key));
        Ok(kernel
            .default_get
            .clone()
            .or_else(|| kernel.routes.get(&key).map(|route| default_record(*route))))
    }
    fn delete_default(&mut self, route: TransportDefault) -> Result<Attempt, Error> {
        let key = route.route().key;
        let mut kernel = self.0.borrow_mut();
        kernel.route_actions.push(("delete", key));
        if let Some(old) = kernel.routes.remove(&key)
            && kernel.replace_during_delete
        {
            kernel.replace_during_delete = false;
            kernel.routes.insert(key, old);
            return Ok(Attempt {
                confirmation: Err(Error::TimedOut),
            });
        }
        Ok(Attempt {
            confirmation: Ok(()),
        })
    }
}
struct FixtureScope {
    kernel: Shared,
    primary: u16,
    targets: BTreeSet<u16>,
    default: Option<TransportDefault>,
    canceled: AtomicBool,
}
impl Scope for FixtureScope {
    fn index(&self) -> u16 {
        self.primary
    }
    fn owns(&self, index: u16) -> bool {
        self.targets.contains(&index)
    }
    fn transport_default(&self) -> Option<(TransportDefault, &AtomicBool)> {
        self.default.map(|default| (default, &self.canceled))
    }
    fn active(&self) -> Result<(), Error> {
        let mut kernel = self.kernel.borrow_mut();
        *kernel.active_calls.entry(self.primary).or_default() += 1;
        if kernel.late {
            Err(Error::TimedOut)
        } else if kernel.live[&self.primary] {
            Ok(())
        } else {
            Err(Error::Changed)
        }
    }
    fn add(&mut self, route: Route) -> Result<Attempt, Error> {
        assert!(self.owns(route.interface));
        let mut kernel = self.kernel.borrow_mut();
        kernel.writes += 1;
        kernel.route_actions.push(("add", route.key));
        if kernel.routes.contains_key(&route.key) {
            return Ok(Attempt {
                confirmation: Err(Error::Conflict),
            });
        }
        if !kernel.ignore_add {
            kernel.routes.insert(route.key, route);
        }
        if kernel.fail_after_add {
            kernel.read_error = Some(Error::Changed);
        }
        Ok(Attempt {
            confirmation: if kernel.lose_ack {
                Err(Error::TimedOut)
            } else {
                Ok(())
            },
        })
    }
    fn detach_if_stopped(&mut self) -> Result<bool, Error> {
        let mut kernel = self.kernel.borrow_mut();
        if kernel.live[&self.primary] {
            return Ok(false);
        }
        for &target in &self.targets {
            *kernel.closes.entry(target).or_default() += 1;
        }
        // Fixture models eventual interface lifecycle, not per-key deletion.
        if kernel.auto_purge {
            kernel
                .routes
                .retain(|_, route| !self.targets.contains(&route.interface));
        }
        Ok(true)
    }
    fn cleanup_complete(&mut self) -> Result<bool, Error> {
        Ok(!self.kernel.borrow().implicit_pending)
    }
}
type TestRegistry = Registry<FixtureScope, FixtureTable>;
fn backend() -> (TestRegistry, Shared) {
    let kernel = Rc::new(RefCell::new(Kernel::default()));
    (Registry::new(FixtureTable(kernel.clone())).unwrap(), kernel)
}
fn owner(profile: &str, generation: u64) -> Owner {
    Owner {
        uid: 501,
        profile: profile.into(),
        generation,
    }
}
fn route(network: &str, index: u16) -> Route {
    Route {
        key: Key {
            network: network.parse().unwrap(),
            scope: 0,
        },
        interface: index,
        next_hop: NextHop::Interface,
    }
}
fn register(
    registry: &mut TestRegistry,
    kernel: &Shared,
    profile: &str,
    index: u16,
    plan: Vec<Route>,
) -> InterfaceToken {
    let targets = plan
        .iter()
        .filter(|route| TransportDefault::try_from(**route).is_err())
        .map(|route| route.interface)
        .chain([index])
        .collect();
    kernel.borrow_mut().live.insert(index, true);
    registry
        .register(
            FixtureScope {
                kernel: kernel.clone(),
                primary: index,
                targets,
                default: plan
                    .iter()
                    .find_map(|route| TransportDefault::try_from(*route).ok()),
                canceled: AtomicBool::new(false),
            },
            owner(profile, 1),
            plan,
        )
        .unwrap()
}

#[test]
fn confirmed_routes_stay_pending_until_both_reference_release_and_absence() {
    let (mut registry, kernel) = backend();
    let plan = vec![route("10.20.0.0/16", 3)];
    let foreign = route("198.51.100.0/24", 9);
    kernel.borrow_mut().routes.insert(foreign.key, foreign);
    let token = register(&mut registry, &kernel, "one", 3, plan.clone());
    let mut coordinator = Coordinator::new(registry).unwrap();
    let lease = coordinator.acquire(owner("one", 1), &plan).unwrap();
    coordinator.validate(&lease).unwrap();
    assert_eq!(coordinator.release(lease).unwrap().pending, 1);
    assert!(!coordinator.backend_mut().begin_cleanup(&token).unwrap());
    assert!(matches!(
        coordinator.backend_mut().create(plan[0]),
        Err(Error::Busy)
    ));
    assert!(kernel.borrow_mut().closes.is_empty());
    kernel.borrow_mut().live.insert(3, false);
    assert!(coordinator.backend_mut().begin_cleanup(&token).unwrap());
    assert!(coordinator.backend_mut().begin_cleanup(&token).unwrap());
    assert_eq!(kernel.borrow_mut().closes[&3], 1);
    assert_eq!(coordinator.retry_cleanup().pending, 1);
    assert_eq!(
        coordinator.backend_mut().finish_cleanup(&token),
        Err(Error::Busy)
    );
    kernel.borrow_mut().routes.remove(&plan[0].key);
    assert_eq!(coordinator.retry_cleanup().absent, 1);
    coordinator.backend_mut().finish_cleanup(&token).unwrap();
    assert!(coordinator.backend_mut().is_empty());
    assert_eq!(kernel.borrow_mut().routes.get(&foreign.key), Some(&foreign));
}
#[test]
fn implicit_cleanup_keeps_full_tunnel_generation_reserved_after_all_leases_are_absent() {
    let (mut registry, kernel) = backend();
    let plan = ppp_networks(&[], 3, true, false, Some(4)).unwrap();
    let token = register(&mut registry, &kernel, "one", 3, plan.clone());
    let mut coordinator = Coordinator::new(registry).unwrap();
    let lease = coordinator.acquire(owner("one", 1), &plan).unwrap();
    coordinator.validate(&lease).unwrap();
    assert_eq!(kernel.borrow().writes, 4);
    assert_eq!(coordinator.release(lease).unwrap().pending, 4);
    {
        let mut state = kernel.borrow_mut();
        state.live.insert(3, false);
        state.auto_purge = true;
        state.implicit_pending = true;
    }
    assert!(coordinator.backend_mut().begin_cleanup(&token).unwrap());
    assert_eq!(coordinator.retry_cleanup().absent, 4);
    assert_eq!(
        coordinator.backend_mut().finish_cleanup(&token),
        Err(Error::Busy)
    );
    assert!(!coordinator.backend_mut().is_empty());
    kernel.borrow_mut().implicit_pending = false;
    coordinator.backend_mut().finish_cleanup(&token).unwrap();
    assert!(coordinator.backend_mut().is_empty());
    assert_eq!(kernel.borrow().closes, BTreeMap::from([(3, 1), (4, 1)]));
}
#[test]
fn lost_ack_or_postflight_read_failure_never_discards_a_possible_add() {
    for lost_ack in [true, false] {
        let (mut registry, kernel) = backend();
        let plan = vec![route("10.20.0.0/16", 3)];
        {
            let mut state = kernel.borrow_mut();
            state.lose_ack = lost_ack;
            state.fail_after_add = !lost_ack;
        }
        let token = register(&mut registry, &kernel, "one", 3, plan.clone());
        let mut coordinator = Coordinator::new(registry).unwrap();
        let error = coordinator.acquire(owner("one", 1), &plan).unwrap_err();
        assert_eq!(error.cleanup.pending, 1);
        assert!(kernel.borrow_mut().routes.contains_key(&plan[0].key));
        {
            let mut state = kernel.borrow_mut();
            state.read_error = None;
            state.lose_ack = false;
            state.fail_after_add = false;
        }
        // A later matching table entry cannot repair an unconfirmed attempt.
        assert_eq!(coordinator.retry_cleanup().pending, 1);
        assert_eq!(
            coordinator
                .acquire(owner("one", 2), &plan)
                .unwrap_err()
                .reason,
            Error::Busy
        );
        {
            let mut state = kernel.borrow_mut();
            state.live.insert(3, false);
            state.auto_purge = true;
        }
        coordinator.backend_mut().begin_cleanup(&token).unwrap();
        assert_eq!(coordinator.retry_cleanup().absent, 1);
        coordinator.backend_mut().finish_cleanup(&token).unwrap();
    }
}
#[test]
fn an_ack_without_an_observed_exact_route_cannot_authorize_a_lease() {
    let (mut registry, kernel) = backend();
    let plan = vec![route("10.20.0.0/16", 3)];
    let broader = route("10.0.0.0/8", 9);
    {
        let mut state = kernel.borrow_mut();
        state.ignore_add = true;
        state.routes.insert(broader.key, broader);
    }
    let token = register(&mut registry, &kernel, "one", 3, plan.clone());
    let receipt = registry.create(plan[0]).unwrap();
    assert_eq!(receipt.confirmation, Err(Error::Changed));
    assert_eq!(registry.receipt_state(&receipt).unwrap(), Presence::Absent);
    assert_eq!(registry.finish_cleanup(&token), Err(Error::Busy));
    kernel.borrow_mut().live.insert(3, false);
    registry.begin_cleanup(&token).unwrap();
    registry.finish_cleanup(&token).unwrap();
    assert_eq!(kernel.borrow_mut().routes.get(&broader.key), Some(&broader));
}
#[test]
fn borrowed_routes_are_still_checked_when_finishing_the_interface_scope() {
    let (mut registry, kernel) = backend();
    let plan = vec![route("10.20.0.0/16", 3)];
    kernel.borrow_mut().routes.insert(plan[0].key, plan[0]);
    let token = register(&mut registry, &kernel, "one", 3, plan.clone());
    let mut coordinator = Coordinator::new(registry).unwrap();
    let lease = coordinator.acquire(owner("one", 1), &plan).unwrap();
    assert_eq!(kernel.borrow_mut().writes, 0);
    assert_eq!(coordinator.release(lease).unwrap().borrowed, 1);
    kernel.borrow_mut().live.insert(3, false);
    coordinator.backend_mut().begin_cleanup(&token).unwrap();
    assert_eq!(
        coordinator.backend_mut().finish_cleanup(&token),
        Err(Error::Busy)
    );
    kernel.borrow_mut().routes.clear();
    coordinator.backend_mut().finish_cleanup(&token).unwrap();
}
#[test]
fn replacements_are_preserved_and_same_index_changes_remain_uncertain() {
    for different_index in [true, false] {
        let (mut registry, kernel) = backend();
        let plan = vec![route("10.20.0.0/16", 3)];
        let token = register(&mut registry, &kernel, "one", 3, plan.clone());
        let mut coordinator = Coordinator::new(registry).unwrap();
        let lease = coordinator.acquire(owner("one", 1), &plan).unwrap();
        let mut replacement = plan[0];
        if different_index {
            replacement.interface = 9;
        } else {
            replacement.next_hop = NextHop::Gateway(crate::connection::routes::Address::unscoped(
                "192.0.2.1".parse().unwrap(),
            ));
        }
        kernel
            .borrow_mut()
            .routes
            .insert(replacement.key, replacement);
        let cleanup = coordinator.release(lease).unwrap();
        assert_eq!(
            (cleanup.changed, cleanup.pending),
            if different_index { (1, 0) } else { (0, 1) }
        );
        kernel.borrow_mut().live.insert(3, false);
        coordinator.backend_mut().begin_cleanup(&token).unwrap();
        if different_index {
            coordinator.backend_mut().finish_cleanup(&token).unwrap();
        } else {
            assert_eq!(
                coordinator.backend_mut().finish_cleanup(&token),
                Err(Error::Busy)
            );
            kernel.borrow_mut().read_error = Some(Error::Changed);
            assert_eq!(coordinator.retry_cleanup().pending, 1);
            assert_eq!(
                coordinator.backend_mut().finish_cleanup(&token),
                Err(Error::Unavailable)
            );
            {
                let mut state = kernel.borrow_mut();
                state.read_error = None;
                state.routes.clear();
            }
            assert_eq!(coordinator.retry_cleanup().absent, 1);
            coordinator.backend_mut().finish_cleanup(&token).unwrap();
        }
        if different_index {
            assert_eq!(
                kernel.borrow_mut().routes.get(&replacement.key),
                Some(&replacement)
            );
        }
    }
}
#[test]
fn backend_and_generation_tokens_do_not_cross_even_when_an_index_is_reused() {
    let (mut a, kernel) = backend();
    let plan = vec![route("10.20.0.0/16", 3)];
    let old = register(&mut a, &kernel, "one", 3, plan.clone());
    let receipt = a.create(plan[0]).unwrap();
    let (mut b, other) = backend();
    let foreign = register(&mut b, &other, "two", 3, vec![route("10.30.0.0/16", 3)]);
    assert_eq!(b.begin_cleanup(&old), Err(Error::Invalid));
    assert_eq!(a.begin_cleanup(&foreign), Err(Error::Invalid));
    assert_eq!(b.receipt_state(&receipt), Err(Error::Invalid));
    {
        let mut state = kernel.borrow_mut();
        state.live.insert(3, false);
        state.auto_purge = true;
    }
    a.begin_cleanup(&old).unwrap();
    a.finish_cleanup(&old).unwrap();
    let _new = register(&mut a, &kernel, "one", 3, plan.clone());
    kernel.borrow_mut().routes.insert(plan[0].key, plan[0]);
    assert_eq!(a.begin_cleanup(&old), Err(Error::Invalid));
    assert_eq!(a.receipt_state(&receipt), Err(Error::Unavailable));
}
#[test]
fn mixed_owned_targets_all_have_to_disappear_before_full_tunnel_cleanup_finishes() {
    let (mut registry, kernel) = backend();
    let plan = ppp_networks(&[], 3, true, false, Some(4)).unwrap();
    let token = register(&mut registry, &kernel, "one", 3, plan.clone());
    let mut coordinator = Coordinator::new(registry).unwrap();
    let lease = coordinator.acquire(owner("one", 1), &plan).unwrap();
    coordinator.validate(&lease).unwrap();
    assert_eq!(coordinator.release(lease).unwrap().pending, 4);
    kernel.borrow_mut().live.insert(3, false);
    coordinator.backend_mut().begin_cleanup(&token).unwrap();
    kernel
        .borrow_mut()
        .routes
        .retain(|_, route| route.interface == 4);
    assert_eq!(
        coordinator.backend_mut().finish_cleanup(&token),
        Err(Error::Busy)
    );
    assert!(coordinator.retry_cleanup().pending > 0);
    kernel.borrow_mut().routes.clear();
    assert_eq!(coordinator.retry_cleanup().pending, 0);
    coordinator.backend_mut().finish_cleanup(&token).unwrap();
    assert_eq!(kernel.borrow_mut().closes, BTreeMap::from([(3, 1), (4, 1)]));
}

#[test]
fn only_registered_networks_and_owned_targets_can_reach_the_writer() {
    let (mut registry, kernel) = backend();
    let plan = vec![route("10.20.0.0/16", 3)];
    let _token = register(&mut registry, &kernel, "one", 3, plan);
    for attempted in [route("10.30.0.0/16", 3), route("10.20.0.0/16", 9)] {
        assert!(matches!(registry.create(attempted), Err(Error::Invalid)));
    }
    assert_eq!(kernel.borrow().writes, 0);
    kernel.borrow_mut().live.insert(4, true);
    let candidate = || FixtureScope {
        kernel: kernel.clone(),
        primary: 4,
        targets: BTreeSet::from([4]),
        default: None,
        canceled: AtomicBool::new(false),
    };
    assert!(matches!(
        registry.register(candidate(), owner("one", 2), vec![route("10.30.0.0/16", 4)]),
        Err(Error::Busy)
    ));
    let mut other_user = owner("one", 1);
    other_user.uid = 502;
    registry
        .register(candidate(), other_user, vec![route("10.30.0.0/16", 4)])
        .unwrap();
    let (mut separate, _) = backend();
    let unowned = FixtureScope {
        kernel: kernel.clone(),
        primary: 5,
        targets: BTreeSet::from([4]),
        default: None,
        canceled: AtomicBool::new(false),
    };
    assert!(matches!(
        separate.register(unowned, owner("three", 1), vec![route("10.40.0.0/16", 4)]),
        Err(Error::Invalid)
    ));
}

#[test]
fn coordinator_admission_checks_the_registered_uid_profile_and_generation() {
    let (mut registry, kernel) = backend();
    let plan = vec![route("10.20.0.0/16", 3)];
    let _token = register(&mut registry, &kernel, "one", 3, plan.clone());
    let mut coordinator = Coordinator::new(registry).unwrap();
    let mut different_uid = owner("one", 1);
    different_uid.uid = 502;
    for caller in [different_uid, owner("two", 1), owner("one", 2)] {
        assert_eq!(
            coordinator.acquire(caller, &plan).unwrap_err().reason,
            Error::Invalid
        );
    }
    assert_eq!(kernel.borrow().writes, 0);
    let lease = coordinator.acquire(owner("one", 1), &plan).unwrap();
    coordinator.validate(&lease).unwrap();
    assert_eq!(kernel.borrow().writes, 1);
}

#[test]
fn a_route_moved_to_another_owned_target_is_not_treated_as_foreign_cleanup() {
    let (mut registry, kernel) = backend();
    let plan = ppp_networks(&[], 3, true, false, Some(4)).unwrap();
    let token = register(&mut registry, &kernel, "one", 3, plan.clone());
    let original = plan
        .iter()
        .find(|route| route.interface == 3)
        .copied()
        .unwrap();
    let receipt = registry.create(original).unwrap();
    let mut moved = original;
    moved.interface = 4;
    kernel.borrow_mut().routes.insert(moved.key, moved);
    assert_eq!(registry.receipt_state(&receipt), Err(Error::Busy));
    assert_eq!(registry.remove(&receipt), Err(Error::Busy));
    kernel.borrow_mut().live.insert(3, false);
    registry.begin_cleanup(&token).unwrap();
    assert_eq!(registry.finish_cleanup(&token), Err(Error::Busy));
    kernel.borrow_mut().routes.clear();
    registry.finish_cleanup(&token).unwrap();
    assert_eq!(registry.receipt_state(&receipt).unwrap(), Presence::Absent);
}

fn scoped_route(gateway: &str) -> Route {
    Route {
        key: Key {
            network: "0.0.0.0/0".parse().unwrap(),
            scope: 7,
        },
        interface: 7,
        next_hop: NextHop::Gateway(crate::connection::routes::Address::unscoped(
            gateway.parse().unwrap(),
        )),
    }
}

fn default_record(route: Route) -> Record {
    let default = TransportDefault::try_from(route).unwrap();
    Record {
        key: route.key,
        interface: route.interface,
        flags: libc::RTF_UP | libc::RTF_GATEWAY | libc::RTF_STATIC | libc::RTF_IFSCOPE,
        gateway: Some(crate::connection::macos::routing::Gateway::Address(
            default.gateway(),
        )),
        source: None,
    }
}

fn transport_plan(networks: &[String]) -> (Vec<Route>, Route) {
    let expected = scoped_route("192.0.2.1");
    let default = TransportDefault::try_from(expected).unwrap();
    let mut plan = ppp_networks(networks, 3, true, true, None).unwrap();
    TransportDefault::add_to_plan(&mut plan, || Ok(Some(default))).unwrap();
    (plan, expected)
}

fn stop_and_release(
    coordinator: &mut Coordinator<TestRegistry>,
    kernel: &Shared,
    token: &InterfaceToken,
    lease: crate::connection::routes::Lease,
) -> crate::connection::routes::Cleanup {
    kernel.borrow_mut().live.insert(3, false);
    kernel.borrow_mut().auto_purge = true;
    assert!(coordinator.backend_mut().begin_cleanup(token).unwrap());
    let cleanup = coordinator.release(lease).unwrap();
    coordinator.backend_mut().finish_cleanup(token).unwrap();
    assert!(!coordinator.has_resources());
    cleanup
}

#[test]
fn transport_default_full_adds_on_egress_before_halves_and_deletes_after_get() {
    let (mut registry, kernel) = backend();
    let (plan, expected) = transport_plan(&[]);
    let token = register(&mut registry, &kernel, "one", 3, plan.clone());
    let mut coordinator = Coordinator::new(registry).unwrap();
    let lease = coordinator.acquire(owner("one", 1), &plan).unwrap();
    assert_eq!(kernel.borrow().routes[&expected.key], expected);
    assert_eq!(kernel.borrow().route_actions[0], ("add", expected.key));
    let cleanup = stop_and_release(&mut coordinator, &kernel, &token, lease);
    assert_eq!(cleanup.removed, 1);
    assert_eq!(cleanup.absent, 4);
    let kernel = kernel.borrow();
    assert_eq!(
        kernel.route_actions[5..],
        [("get", expected.key), ("delete", expected.key)]
    );
    assert!(kernel.routes.is_empty());
}

#[test]
fn transport_default_split_never_reads_or_writes_scoped_key() {
    let (mut registry, kernel) = backend();
    let (plan, expected) = transport_plan(&["10.0.0.0/8".into()]);
    let token = register(&mut registry, &kernel, "one", 3, plan.clone());
    let mut coordinator = Coordinator::new(registry).unwrap();
    let lease = coordinator.acquire(owner("one", 1), &plan).unwrap();
    stop_and_release(&mut coordinator, &kernel, &token, lease);
    assert_eq!(kernel.borrow().route_actions, [("add", plan[0].key)]);
    assert!(!kernel.borrow().routes.contains_key(&expected.key));
    assert!(!kernel.borrow().reads.contains(&expected.key));
}

#[test]
fn transport_default_existing_equal_is_borrowed() {
    let (mut registry, kernel) = backend();
    let (plan, expected) = transport_plan(&["0.0.0.0/0".into()]);
    kernel.borrow_mut().routes.insert(expected.key, expected);
    let token = register(&mut registry, &kernel, "one", 3, plan.clone());
    let mut coordinator = Coordinator::new(registry).unwrap();
    let lease = coordinator.acquire(owner("one", 1), &plan).unwrap();
    let cleanup = stop_and_release(&mut coordinator, &kernel, &token, lease);
    assert_eq!(cleanup.borrowed, 1);
    assert_eq!(cleanup.removed, 0);
    assert_eq!(kernel.borrow().routes[&expected.key], expected);
    assert_eq!(kernel.borrow().route_actions.len(), 2);
}

#[test]
fn transport_default_existing_different_refuses_before_any_write() {
    let (mut registry, kernel) = backend();
    let (plan, expected) = transport_plan(&[]);
    let different = scoped_route("192.0.2.2");
    kernel.borrow_mut().routes.insert(different.key, different);
    register(&mut registry, &kernel, "one", 3, plan.clone());
    let mut coordinator = Coordinator::new(registry).unwrap();
    let err = coordinator.acquire(owner("one", 1), &plan).unwrap_err();
    assert_eq!(err.reason, Error::Conflict);
    assert_eq!(kernel.borrow().routes[&expected.key], different);
    assert!(kernel.borrow().route_actions.is_empty());
}

#[test]
fn transport_default_divergent_exact_get_never_deletes() {
    for record in [
        default_record(scoped_route("192.0.2.2")),
        Record {
            flags: libc::RTF_UP | libc::RTF_GATEWAY | libc::RTF_IFSCOPE,
            ..default_record(scoped_route("192.0.2.1"))
        },
        Record {
            key: Key {
                scope: 0,
                ..scoped_route("192.0.2.1").key
            },
            flags: libc::RTF_UP | libc::RTF_GATEWAY | libc::RTF_STATIC,
            ..default_record(scoped_route("192.0.2.1"))
        },
    ] {
        let (mut registry, kernel) = backend();
        let (plan, expected) = transport_plan(&[]);
        let token = register(&mut registry, &kernel, "one", 3, plan.clone());
        let mut coordinator = Coordinator::new(registry).unwrap();
        let lease = coordinator.acquire(owner("one", 1), &plan).unwrap();
        kernel.borrow_mut().default_get = Some(record);
        let cleanup = stop_and_release(&mut coordinator, &kernel, &token, lease);
        assert_eq!(cleanup.changed, 1);
        assert_eq!(kernel.borrow().route_actions[5..], [("get", expected.key)]);
        assert_eq!(kernel.borrow().routes[&expected.key], expected);
    }
}

#[test]
fn transport_default_abandonment_records_route_without_deleting_it() {
    let (mut registry, kernel) = backend();
    let (plan, expected) = transport_plan(&[]);
    register(&mut registry, &kernel, "one", 3, plan.clone());
    let mut coordinator = Coordinator::new(registry).unwrap();
    let _lease = coordinator.acquire(owner("one", 1), &plan).unwrap();
    let inventory = coordinator
        .try_abandon(&owner("one", 1), |items| {
            assert!(
                items
                    .iter()
                    .any(|item| item.route == expected && item.created)
            );
            Ok::<_, ()>(())
        })
        .unwrap();
    assert_eq!(inventory.len(), plan.len());
    assert_eq!(kernel.borrow().routes[&expected.key], expected);
    assert!(
        kernel
            .borrow()
            .route_actions
            .iter()
            .all(|(action, _)| *action == "add")
    );
}

#[test]
fn transport_default_preflight_race_refuses_a_foreign_gateway_before_any_write() {
    let (mut registry, kernel) = backend();
    let (plan, expected) = transport_plan(&[]);
    let different = scoped_route("192.0.2.2");
    kernel.borrow_mut().replace_on_read = Some((2, different));
    register(&mut registry, &kernel, "one", 3, plan.clone());
    let mut coordinator = Coordinator::new(registry).unwrap();
    let error = coordinator.acquire(owner("one", 1), &plan).unwrap_err();
    assert_eq!(error.reason, Error::Conflict);
    let kernel = kernel.borrow();
    assert_eq!(
        kernel
            .reads
            .iter()
            .filter(|&&key| key == expected.key)
            .count(),
        2
    );
    assert_eq!(kernel.routes[&expected.key], different);
    assert!(kernel.route_actions.is_empty());
}

#[test]
fn transport_default_ambiguous_delete_does_not_retry_against_an_identical_replacement() {
    let (mut registry, kernel) = backend();
    let (plan, expected) = transport_plan(&[]);
    let token = register(&mut registry, &kernel, "one", 3, plan.clone());
    let mut coordinator = Coordinator::new(registry).unwrap();
    let lease = coordinator.acquire(owner("one", 1), &plan).unwrap();
    {
        let mut state = kernel.borrow_mut();
        state.live.insert(3, false);
        state.auto_purge = true;
        state.replace_during_delete = true;
    }
    assert!(coordinator.backend_mut().begin_cleanup(&token).unwrap());
    assert_eq!(coordinator.release(lease).unwrap().pending, 1);
    assert_eq!(coordinator.retry_cleanup().pending, 1);
    assert_eq!(
        kernel.borrow().route_actions[5..],
        [("get", expected.key), ("delete", expected.key)]
    );
    assert_eq!(kernel.borrow().routes[&expected.key], expected);
    kernel.borrow_mut().routes.remove(&expected.key);
    assert_eq!(coordinator.retry_cleanup().absent, 1);
    coordinator.backend_mut().finish_cleanup(&token).unwrap();
    assert!(!coordinator.has_resources());
}

fn reset_counts(kernel: &Shared) {
    let mut state = kernel.borrow_mut();
    state.snapshot_reads = 0;
    state.reads.clear();
    state.active_calls.clear();
}

fn loop_result(
    registry: &mut TestRegistry,
    checks: &[ClaimCheck<'_, NativeReceipt>],
) -> Result<(), Error> {
    for check in checks {
        match check {
            ClaimCheck::Receipt(receipt) => {
                if registry.receipt_state(receipt)? != Presence::Owned {
                    return Err(Error::Changed);
                }
            }
            ClaimCheck::Borrowed { key, expected } => {
                if registry.existing(*key)? != Some(*expected) {
                    return Err(Error::Changed);
                }
            }
        }
    }
    Ok(())
}

/// Both paths share the rules of a receipt, so the value is pinned too.
#[track_caller]
fn assert_parity(
    registry: &mut TestRegistry,
    checks: &[ClaimCheck<'_, NativeReceipt>],
    expected: Result<(), Error>,
) {
    assert_eq!(loop_result(registry, checks), expected, "one by one");
    assert_eq!(registry.validate_claim(checks), expected, "in one pass");
}

fn two_receipts() -> (TestRegistry, Shared, Vec<NativeReceipt>) {
    let (mut registry, kernel) = backend();
    let plan = vec![route("10.20.0.0/16", 3), route("10.21.0.0/16", 3)];
    register(&mut registry, &kernel, "one", 3, plan.clone());
    let receipts = plan
        .iter()
        .map(|route| registry.create(*route).unwrap())
        .collect();
    (registry, kernel, receipts)
}

#[test]
fn validate_claim_reads_table_once_and_scope_once_for_32_routes() {
    let (mut registry, kernel) = backend();
    let plan: Vec<Route> = (0..32)
        .map(|index| route(&format!("10.{index}.0.0/16"), 3))
        .collect();
    register(&mut registry, &kernel, "one", 3, plan.clone());
    let mut coordinator = Coordinator::new(registry).unwrap();
    let lease = coordinator.acquire(owner("one", 1), &plan).unwrap();
    reset_counts(&kernel);
    coordinator.validate(&lease).unwrap();
    let state = kernel.borrow();
    assert_eq!(state.snapshot_reads, 1);
    assert!(state.reads.is_empty());
    assert_eq!(state.active_calls, BTreeMap::from([(3, 1)]));
}

#[test]
fn validate_claim_checks_each_distinct_scope_once() {
    let (mut registry, kernel) = backend();
    let first = vec![route("10.20.0.0/16", 3), route("10.21.0.0/16", 3)];
    let second = vec![route("10.30.0.0/16", 4)];
    register(&mut registry, &kernel, "one", 3, first.clone());
    register(&mut registry, &kernel, "two", 4, second.clone());
    let mut receipts = first
        .iter()
        .map(|route| registry.create(*route).unwrap())
        .collect::<Vec<_>>();
    receipts.push(registry.create(second[0]).unwrap());
    reset_counts(&kernel);
    let checks: Vec<ClaimCheck<'_, NativeReceipt>> =
        receipts.iter().map(ClaimCheck::Receipt).collect();
    registry.validate_claim(&checks).unwrap();
    let state = kernel.borrow();
    assert_eq!(state.snapshot_reads, 1);
    assert!(state.reads.is_empty());
    assert_eq!(state.active_calls, BTreeMap::from([(3, 1), (4, 1)]));
}

#[test]
fn batch_matches_loop_for_all_owned() {
    let (mut registry, _kernel, receipts) = two_receipts();
    let checks: Vec<ClaimCheck<'_, NativeReceipt>> =
        receipts.iter().map(ClaimCheck::Receipt).collect();
    assert_parity(&mut registry, &checks, Ok(()));
}

#[test]
fn batch_matches_loop_first_bad_key_wins() {
    // First key is Busy (same interface, different next hop), second
    // is absent: the Busy of the first must win.
    let (mut registry, kernel, receipts) = two_receipts();
    let mut changed = receipts[0].route;
    changed.next_hop = NextHop::Gateway(crate::connection::routes::Address::unscoped(
        "192.0.2.1".parse().unwrap(),
    ));
    kernel.borrow_mut().routes.insert(changed.key, changed);
    kernel.borrow_mut().routes.remove(&receipts[1].route.key);
    let checks: Vec<ClaimCheck<'_, NativeReceipt>> =
        receipts.iter().map(ClaimCheck::Receipt).collect();
    assert_parity(&mut registry, &checks, Err(Error::Busy));
    // Reversed: the absent first key wins as Changed.
    let (mut registry, kernel, receipts) = two_receipts();
    kernel.borrow_mut().routes.remove(&receipts[0].route.key);
    let mut changed = receipts[1].route;
    changed.next_hop = NextHop::Gateway(crate::connection::routes::Address::unscoped(
        "192.0.2.1".parse().unwrap(),
    ));
    kernel.borrow_mut().routes.insert(changed.key, changed);
    let checks: Vec<ClaimCheck<'_, NativeReceipt>> =
        receipts.iter().map(ClaimCheck::Receipt).collect();
    assert_parity(&mut registry, &checks, Err(Error::Changed));
}

#[test]
fn batch_matches_loop_for_absent_replaced_and_owned_target() {
    for case in ["absent", "replaced", "owned"] {
        let (mut registry, kernel, receipts) = two_receipts();
        match case {
            "absent" => {
                kernel.borrow_mut().routes.remove(&receipts[0].route.key);
            }
            "replaced" => {
                let mut moved = receipts[0].route;
                moved.interface = 9;
                kernel.borrow_mut().routes.insert(moved.key, moved);
            }
            _ => {
                // Alias target 4 is not owned by this scope in
                // two_receipts, so register a plan owning both
                // targets and move the route to the alias instead.
                let (mut registry, kernel) = backend();
                let plan = ppp_networks(&[], 3, true, false, Some(4)).unwrap();
                register(&mut registry, &kernel, "one", 3, plan.clone());
                let original = plan
                    .iter()
                    .find(|route| route.interface == 3)
                    .copied()
                    .unwrap();
                let receipt = registry.create(original).unwrap();
                let mut moved = original;
                moved.interface = 4;
                kernel.borrow_mut().routes.insert(moved.key, moved);
                let checks = [ClaimCheck::Receipt(&receipt)];
                assert_eq!(registry.receipt_state(&receipt), Err(Error::Busy));
                assert_parity(&mut registry, &checks, Err(Error::Busy));
                continue;
            }
        }
        let checks: Vec<ClaimCheck<'_, NativeReceipt>> =
            receipts.iter().map(ClaimCheck::Receipt).collect();
        assert_parity(&mut registry, &checks, Err(Error::Changed));
    }
}

#[test]
fn batch_compares_every_key_not_only_the_first() {
    let (mut registry, kernel, receipts) = two_receipts();
    kernel.borrow_mut().routes.remove(&receipts[1].route.key);
    let checks: Vec<ClaimCheck<'_, NativeReceipt>> =
        receipts.iter().map(ClaimCheck::Receipt).collect();
    assert_eq!(registry.validate_claim(&checks), Err(Error::Changed));
}

#[test]
fn batch_matches_loop_for_borrowed_changed_and_absent() {
    let (mut registry, kernel) = backend();
    let plan = vec![route("10.20.0.0/16", 3)];
    kernel.borrow_mut().routes.insert(plan[0].key, plan[0]);
    register(&mut registry, &kernel, "one", 3, plan.clone());
    let mut changed = plan[0];
    changed.interface = 9;
    kernel.borrow_mut().routes.insert(changed.key, changed);
    let checks = [ClaimCheck::Borrowed {
        key: plan[0].key,
        expected: plan[0],
    }];
    assert_parity(&mut registry, &checks, Err(Error::Changed));
    kernel.borrow_mut().routes.remove(&plan[0].key);
    assert_parity(&mut registry, &checks, Err(Error::Changed));
}

#[test]
fn coordinator_validate_sees_a_borrowed_route_change() {
    let (mut registry, kernel) = backend();
    let plan = vec![route("10.20.0.0/16", 3)];
    kernel.borrow_mut().routes.insert(plan[0].key, plan[0]);
    register(&mut registry, &kernel, "one", 3, plan.clone());
    let mut coordinator = Coordinator::new(registry).unwrap();
    let lease = coordinator.acquire(owner("one", 1), &plan).unwrap();
    coordinator.validate(&lease).unwrap();
    let mut changed = plan[0];
    changed.interface = 9;
    kernel.borrow_mut().routes.insert(changed.key, changed);
    assert_eq!(coordinator.validate(&lease), Err(Error::Changed));
}

#[test]
fn batch_matches_loop_for_a_receipt_of_another_backend() {
    let (mut first, kernel) = backend();
    let plan = vec![route("10.20.0.0/16", 3)];
    register(&mut first, &kernel, "one", 3, plan.clone());
    let receipt = first.create(plan[0]).unwrap();
    let (mut second, _other) = backend();
    let checks = [ClaimCheck::Receipt(&receipt)];
    assert_eq!(second.receipt_state(&receipt), Err(Error::Invalid));
    assert_eq!(second.validate_claim(&checks), Err(Error::Invalid));
}

#[test]
fn batch_matches_loop_for_an_unconfirmed_add() {
    let (mut registry, kernel) = backend();
    kernel.borrow_mut().lose_ack = true;
    let plan = vec![route("10.20.0.0/16", 3)];
    register(&mut registry, &kernel, "one", 3, plan.clone());
    let receipt = registry.create(plan[0]).unwrap();
    assert!(receipt.confirmation.is_err());
    let checks = [ClaimCheck::Receipt(&receipt)];
    assert_parity(&mut registry, &checks, Err(Error::Busy));
}

#[test]
fn batch_matches_loop_for_a_scope_that_is_no_longer_active() {
    let (mut registry, kernel, receipts) = two_receipts();
    kernel.borrow_mut().live.insert(3, false);
    let checks: Vec<ClaimCheck<'_, NativeReceipt>> =
        receipts.iter().map(ClaimCheck::Receipt).collect();
    assert_parity(&mut registry, &checks, Err(Error::Unavailable));
}

/// The end of the time is not a scope that was lost, and a later pass is good.
#[test]
fn a_scope_that_answers_late_is_told_apart_in_both_paths() {
    let (mut registry, kernel, receipts) = two_receipts();
    let checks: Vec<ClaimCheck<'_, NativeReceipt>> =
        receipts.iter().map(ClaimCheck::Receipt).collect();
    kernel.borrow_mut().late = true;
    assert_parity(&mut registry, &checks, Err(Error::TimedOut));
    kernel.borrow_mut().late = false;
    assert_parity(&mut registry, &checks, Ok(()));
}

#[test]
fn batch_checks_the_scope_after_the_table() {
    let (mut registry, kernel, receipts) = two_receipts();
    kernel.borrow_mut().live.insert(3, false);
    kernel.borrow_mut().routes.remove(&receipts[0].route.key);
    reset_counts(&kernel);
    let checks = [ClaimCheck::Receipt(&receipts[0])];
    // Absent wins without any scope check, as in receipt_state.
    assert_eq!(registry.validate_claim(&checks), Err(Error::Changed));
    let state = kernel.borrow();
    assert_eq!(state.snapshot_reads, 1);
    assert!(state.active_calls.is_empty());
}

#[test]
fn batch_matches_loop_for_a_transport_default_that_changed() {
    let (mut registry, kernel) = backend();
    let (plan, expected) = transport_plan(&[]);
    register(&mut registry, &kernel, "one", 3, plan.clone());
    let receipt = registry.create(expected).unwrap();
    let mut changed = expected;
    changed.next_hop = NextHop::Gateway(crate::connection::routes::Address::unscoped(
        "192.0.2.2".parse().unwrap(),
    ));
    kernel.borrow_mut().routes.insert(changed.key, changed);
    let checks = [ClaimCheck::Receipt(&receipt)];
    assert_parity(&mut registry, &checks, Err(Error::Changed));
}

#[test]
fn batch_matches_loop_for_a_transport_default_without_proof() {
    type Spoil = fn(&mut NativeReceipt);
    let cases: [(&str, Spoil); 3] = [
        ("unconfirmed ADD", |receipt| receipt.confirmed_add = false),
        ("uncertain DELETE", |receipt| {
            receipt.delete_uncertain.set(true)
        }),
        ("failed postflight", |receipt| {
            receipt.confirmation = Err(Error::Unavailable);
        }),
    ];
    for (case, spoil) in cases {
        let (mut registry, kernel) = backend();
        let (plan, expected) = transport_plan(&[]);
        register(&mut registry, &kernel, "one", 3, plan);
        let mut receipt = registry.create(expected).unwrap();
        assert_parity(&mut registry, &[ClaimCheck::Receipt(&receipt)], Ok(()));
        spoil(&mut receipt);
        println!("{case}");
        assert_parity(
            &mut registry,
            &[ClaimCheck::Receipt(&receipt)],
            Err(Error::Busy),
        );
    }
}

#[test]
fn batch_matches_loop_for_a_key_that_the_table_lists_twice() {
    // Unavailable keeps the receipts. Changed would throw them away.
    let (mut registry, kernel, receipts) = two_receipts();
    let key = receipts[1].route.key;
    kernel.borrow_mut().conflicts.insert(key);
    let checks: Vec<ClaimCheck<'_, NativeReceipt>> =
        receipts.iter().map(ClaimCheck::Receipt).collect();
    assert_parity(&mut registry, &checks, Err(Error::Unavailable));
    let borrowed = [ClaimCheck::Borrowed {
        key,
        expected: receipts[1].route,
    }];
    assert_parity(&mut registry, &borrowed, Err(Error::Unavailable));
}

#[test]
fn batch_matches_loop_when_the_table_cannot_be_read() {
    let (mut registry, kernel, receipts) = two_receipts();
    kernel.borrow_mut().read_error = Some(Error::Changed);
    let checks: Vec<ClaimCheck<'_, NativeReceipt>> =
        receipts.iter().map(ClaimCheck::Receipt).collect();
    assert_parity(&mut registry, &checks, Err(Error::Unavailable));
}

#[test]
fn batch_second_pass_reads_the_table_again() {
    let (mut registry, kernel, receipts) = two_receipts();
    let checks: Vec<ClaimCheck<'_, NativeReceipt>> =
        receipts.iter().map(ClaimCheck::Receipt).collect();
    reset_counts(&kernel);
    registry.validate_claim(&checks).unwrap();
    kernel.borrow_mut().routes.remove(&receipts[1].route.key);
    assert_eq!(registry.validate_claim(&checks), Err(Error::Changed));
    assert_eq!(kernel.borrow().snapshot_reads, 2);
}

#[test]
fn receipt_state_and_remove_read_fresh_state_after_a_pass() {
    let (mut registry, kernel) = backend();
    let plan = vec![route("10.20.0.0/16", 3)];
    register(&mut registry, &kernel, "one", 3, plan.clone());
    let receipt = registry.create(plan[0]).unwrap();
    let checks = [ClaimCheck::Receipt(&receipt)];
    registry.validate_claim(&checks).unwrap();
    let mut foreign = plan[0];
    foreign.interface = 9;
    kernel.borrow_mut().routes.insert(foreign.key, foreign);
    assert_eq!(
        registry.receipt_state(&receipt).unwrap(),
        Presence::Replaced
    );
    assert_eq!(registry.remove(&receipt), Ok(()));
}

#[test]
fn rows_that_the_app_cannot_use_never_hide_the_current_path() {
    let (mut registry, kernel) = backend();
    let server = "203.0.113.10".parse().unwrap();
    {
        let mut kernel = kernel.borrow_mut();
        for network in ["0.0.0.0/0", "224.0.0.0/4", "127.0.0.0/8"] {
            let route = route(network, 7);
            kernel.routes.insert(route.key, route);
        }
        // Local, multicast and rejected rows are errors as routes of ours.
        for network in ["224.0.0.0/4", "127.0.0.0/8"] {
            kernel.conflicts.insert(route(network, 7).key);
        }
    }
    assert_eq!(registry.current_prefix(server), Ok(Some(0)));
    // Such a row still carries the server when it contains it.
    let near = route("203.0.113.0/24", 7);
    kernel.borrow_mut().routes.insert(near.key, near);
    kernel.borrow_mut().conflicts.insert(near.key);
    assert_eq!(registry.current_prefix(server), Ok(Some(24)));
}

#[test]
fn the_table_of_this_mac_answers_the_current_path_like_the_kernel() {
    use crate::connection::macos::routing::{Address, Snapshot, read::Reader};
    let table = super::super::rows(Snapshot::read().unwrap());
    // Without such rows this test would not cover what a real table has.
    assert!(table.values().any(Result::is_err));
    let server: std::net::Ipv4Addr = "203.0.113.10".parse().unwrap();
    let answer = Reader::open().unwrap().lookup(
        Address::unscoped(server.into()),
        0,
        std::time::Duration::from_secs(2),
        &AtomicBool::new(false),
    );
    let kernel = match answer {
        Ok(route) => Some(route.key.network.prefix()),
        // The kernel has no route to that address.
        Err(Error::Changed) => None,
        Err(error) => panic!("the kernel did not answer: {error:?}"),
    };
    assert_eq!(longest_unscoped_prefix(&table, server), kernel);
}
