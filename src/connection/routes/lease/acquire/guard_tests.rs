use super::*;
use crate::connection::routes::{Key, Network, NextHop, Presence};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

#[derive(Default)]
struct Fake {
    rows: BTreeMap<Key, Route>,
    creates: Arc<AtomicUsize>,
    calls: Arc<AtomicUsize>,
    fail_remove: bool,
}

impl Backend for Fake {
    type Receipt = Key;
    fn authorize(&mut self, _: &Owner, _: Route) -> Result<(), Error> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
    fn existing(&mut self, key: Key) -> Result<Option<Route>, Error> {
        Ok(self.rows.get(&key).copied())
    }
    fn current_prefix(&mut self, server: std::net::Ipv4Addr) -> Result<Option<u8>, Error> {
        let mut best: Option<u8> = None;
        for key in self.rows.keys() {
            if key.scope != 0 || !matches!(key.network.address(), std::net::IpAddr::V4(_)) {
                continue;
            }
            if key.network.contains(std::net::IpAddr::V4(server)) {
                best = Some(best.map_or(key.network.prefix(), |b: u8| b.max(key.network.prefix())));
            }
        }
        Ok(best)
    }
    fn create(&mut self, route: Route) -> Result<Key, Error> {
        self.creates.fetch_add(1, Ordering::AcqRel);
        self.rows.insert(route.key, route);
        Ok(route.key)
    }
    fn receipt_state(&mut self, receipt: &Key) -> Result<Presence, Error> {
        Ok(if self.rows.contains_key(receipt) {
            Presence::Owned
        } else {
            Presence::Absent
        })
    }
    fn remove(&mut self, receipt: &Key) -> Result<(), Error> {
        if self.fail_remove {
            return Err(Error::Unavailable);
        }
        self.rows.remove(receipt);
        Ok(())
    }
}

fn route(network: &str, interface: u16) -> Route {
    Route {
        key: Key {
            network: network.parse::<Network>().unwrap(),
            scope: 0,
        },
        interface,
        next_hop: NextHop::Interface,
    }
}

fn route_scoped(network: &str, interface: u16, scope: u16) -> Route {
    let mut route = route(network, interface);
    route.key.scope = scope;
    route
}

fn system_route(manager: &mut Coordinator<Fake>, network: &str, scope: u16) {
    let route = route_scoped(network, 7, scope);
    manager.backend_mut().rows.insert(route.key, route);
}

fn connected_ovpn(manager: &mut Coordinator<Fake>) -> Owner {
    let ovpn = owner("ovpn-a", 1);
    let lease = manager
        .acquire(ovpn.clone(), &[route("10.99.0.0/16", 40)])
        .unwrap();
    manager.publish_server(ovpn.clone(), Some("203.0.113.10".parse().unwrap()));
    let _ = lease;
    ovpn
}

fn owner(id: &str, generation: u64) -> Owner {
    Owner {
        uid: 502,
        profile: id.into(),
        generation,
    }
}

fn manager() -> (Coordinator<Fake>, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let fake = Fake::default();
    let creates = fake.creates.clone();
    let calls = fake.calls.clone();
    (Coordinator::new(fake).unwrap(), creates, calls)
}

#[test]
fn abandon_preserves_shared_route_and_never_removes_backend_rows() {
    let (mut manager, _, _) = manager();
    let shared = route("10.20.0.0/16", 3);
    let unique = route("10.21.0.0/16", 3);
    let first = owner("first", 1);
    let second = owner("second", 2);
    let _first_lease = manager.acquire(first.clone(), &[shared, unique]).unwrap();
    let second_lease = manager.acquire(second.clone(), &[shared]).unwrap();
    assert!(manager.abandon(&owner("first", 2)).is_empty());
    let abandoned = manager.abandon(&first);
    assert_eq!(abandoned.len(), 2);
    assert!(abandoned.iter().any(|item| item.route == shared));
    assert!(abandoned.iter().any(|item| item.route == unique));
    assert!(!manager.has_owner(&first));
    assert!(manager.has_owner(&second));
    assert_eq!(manager.backend.rows.len(), 2);
    assert_eq!(manager.validate(&second_lease), Ok(()));
    let serialized = serde_json::to_value(&abandoned).unwrap();
    assert_eq!(serialized.as_array().unwrap().len(), 2);
    manager.abandon(&second);
    assert!(!manager.has_resources());
    assert_eq!(manager.backend.rows.len(), 2);
}

#[test]
fn failed_inventory_write_keeps_claims_and_success_detaches_only_after_write() {
    let (mut manager, _, _) = manager();
    let first = owner("first", 1);
    let second = owner("second", 2);
    let shared = route("10.20.0.0/16", 3);
    let unique = route("10.21.0.0/16", 3);
    let first_lease = manager.acquire(first.clone(), &[shared, unique]).unwrap();
    let second_lease = manager.acquire(second.clone(), &[shared]).unwrap();
    let failure = manager.try_abandon(&first, |inventory| {
        assert_eq!(inventory.len(), 2);
        assert!(inventory.iter().any(|item| item.route == shared));
        assert!(inventory.iter().any(|item| item.route == unique));
        Err::<(), _>("write failed")
    });
    assert_eq!(failure, Err("write failed"));
    assert!(manager.has_owner(&first));
    assert_eq!(manager.validate(&first_lease), Ok(()));
    assert_eq!(manager.validate(&second_lease), Ok(()));
    assert_eq!(manager.backend.rows.len(), 2);

    let mut recorded = Vec::new();
    manager
        .try_abandon(&first, |inventory| {
            recorded = inventory.to_vec();
            Ok::<(), &str>(())
        })
        .unwrap();
    assert_eq!(recorded.len(), 2);
    assert!(!manager.has_owner(&first));
    assert_eq!(manager.validate(&second_lease), Ok(()));
    assert_eq!(manager.backend.rows.len(), 2);
}

#[test]
fn initial_guard_failure_creates_no_claim_or_call() {
    let (mut manager, creates, calls) = manager();
    let first = Arc::new(AtomicUsize::new(0));
    let error = manager
        .acquire_guarded(owner("guard", 1), &[route("10.20.0.0/16", 3)], {
            let first = first.clone();
            move || {
                if first.fetch_add(1, Ordering::AcqRel) == 0 {
                    Err(Error::TimedOut)
                } else {
                    Ok(())
                }
            }
        })
        .unwrap_err();
    assert_eq!(error.reason, Error::TimedOut);
    assert_eq!(creates.load(Ordering::Acquire), 0);
    assert_eq!(calls.load(Ordering::Acquire), 0);
    assert!(!manager.has_resources());
}

#[test]
fn guard_after_first_confirmed_attach_rolls_back_without_success() {
    let (mut manager, creates, calls) = manager();
    let creates_seen = creates.clone();
    let error = manager
        .acquire_guarded(
            owner("guard", 1),
            &[route("10.20.0.0/16", 3), route("10.21.0.0/16", 3)],
            move || {
                if creates_seen.load(Ordering::Acquire) > 0 {
                    Err(Error::Canceled)
                } else {
                    Ok(())
                }
            },
        )
        .unwrap_err();
    assert_eq!(error.reason, Error::Canceled);
    assert_eq!(creates.load(Ordering::Acquire), 1);
    assert_eq!(error.cleanup.pending, 0);
    assert!(!manager.has_resources());
    manager.backend_mut().rows.clear();
    assert!(calls.load(Ordering::Acquire) >= 1);
}

#[test]
fn guarded_extension_failure_preserves_old_keys() {
    let (mut manager, creates, _) = manager();
    let old = route("10.20.0.0/16", 3);
    let lease = manager.acquire(owner("guard", 1), &[old]).unwrap();
    let creates_seen = creates.clone();
    let failed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let error = manager
        .extend_guarded(
            &lease,
            &[route("10.21.0.0/16", 3), route("10.22.0.0/16", 3)],
            {
                let failed = failed.clone();
                move || {
                    if creates_seen.load(Ordering::Acquire) > 1
                        && !failed.swap(true, Ordering::AcqRel)
                    {
                        Err(Error::TimedOut)
                    } else {
                        Ok(())
                    }
                }
            },
        )
        .unwrap_err();
    assert_eq!(error.reason, Error::TimedOut);
    manager.validate(&lease).unwrap();
    assert_eq!(manager.backend_mut().rows.len(), 1);
    assert!(manager.backend_mut().rows.contains_key(&old.key));
    assert_eq!(error.cleanup.pending, 0);
}

#[test]
fn guard_after_final_validation_rolls_back_extension() {
    let (mut manager, _, _) = manager();
    let old = route("10.20.0.0/16", 3);
    let lease = manager.acquire(owner("guard", 1), &[old]).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let error = manager
        .extend_guarded(&lease, &[route("10.21.0.0/16", 3)], {
            let calls = calls.clone();
            move || {
                if calls.fetch_add(1, Ordering::AcqRel) + 1 >= 6 {
                    Err(Error::TimedOut)
                } else {
                    Ok(())
                }
            }
        })
        .unwrap_err();
    assert_eq!(error.reason, Error::TimedOut);
    manager.validate(&lease).unwrap();
    assert_eq!(manager.backend_mut().rows.len(), 1);
    assert!(manager.backend_mut().rows.contains_key(&old.key));
}

#[test]
fn pre_next_attach_guard_failure_rolls_back_tail_and_keeps_old_keys() {
    let (mut manager, creates, _) = manager();
    let old = route("10.20.0.0/16", 3);
    let lease = manager.acquire(owner("guard", 1), &[old]).unwrap();
    let creates_seen = creates.clone();
    let mut passed_post = false;
    let error = manager
        .extend_guarded(
            &lease,
            &[route("10.21.0.0/16", 3), route("10.22.0.0/16", 3)],
            move || {
                if creates_seen.load(Ordering::Acquire) > 1 {
                    if !passed_post {
                        passed_post = true;
                        Ok(())
                    } else {
                        Err(Error::Canceled)
                    }
                } else {
                    Ok(())
                }
            },
        )
        .unwrap_err();
    assert_eq!(error.reason, Error::Canceled);
    assert_eq!(creates.load(Ordering::Acquire), 2);
    assert_eq!(error.cleanup.removed, 1);
    assert_eq!(manager.backend_mut().rows.len(), 1);
    assert!(manager.backend_mut().rows.contains_key(&old.key));
    manager.validate(&lease).unwrap();
}

#[test]
fn pending_guard_rollback_keeps_uncertain_tail_and_blocks_old_lease() {
    let (mut manager, creates, _) = manager();
    let old = route("10.20.0.0/16", 3);
    let lease = manager.acquire(owner("guard", 1), &[old]).unwrap();
    manager.backend_mut().fail_remove = true;
    let creates_seen = creates.clone();
    let mut passed_post = false;
    let error = manager
        .extend_guarded(
            &lease,
            &[route("10.21.0.0/16", 3), route("10.22.0.0/16", 3)],
            move || {
                if creates_seen.load(Ordering::Acquire) > 1 {
                    if !passed_post {
                        passed_post = true;
                        Ok(())
                    } else {
                        Err(Error::TimedOut)
                    }
                } else {
                    Ok(())
                }
            },
        )
        .unwrap_err();
    assert_eq!(error.reason, Error::TimedOut);
    assert!(error.cleanup.pending > 0);
    assert_eq!(creates.load(Ordering::Acquire), 2);
    assert_eq!(manager.backend_mut().rows.len(), 2);
    assert_eq!(manager.validate(&lease), Err(Error::Changed));
    manager.backend_mut().fail_remove = false;
    let cleanup = manager.release(lease).unwrap();
    assert!(cleanup.pending == 0 && cleanup.removed == 2);
    assert!(!manager.has_resources());
}

#[test]
fn acquire_guarded_pending_failure_does_not_return_or_leak_claim() {
    let (mut manager, creates, _) = manager();
    manager.backend_mut().fail_remove = true;
    let creates_seen = creates.clone();
    let mut passed_post = false;
    let error = manager
        .acquire_guarded(
            owner("guard", 1),
            &[route("10.20.0.0/16", 3), route("10.21.0.0/16", 3)],
            move || {
                if creates_seen.load(Ordering::Acquire) > 0 {
                    if !passed_post {
                        passed_post = true;
                        Ok(())
                    } else {
                        Err(Error::Unavailable)
                    }
                } else {
                    Ok(())
                }
            },
        )
        .unwrap_err();
    assert_eq!(error.reason, Error::Unavailable);
    assert!(error.cleanup.pending > 0);
    assert_eq!(creates.load(Ordering::Acquire), 1);
    assert_eq!(manager.backend_mut().rows.len(), 1);
    manager.backend_mut().fail_remove = false;
    assert_eq!(manager.retry_cleanup().removed, 1);
    assert!(!manager.has_resources());
}

#[test]
fn path_conflict_refuses_before_any_add_when_candidate_wins() {
    // A=OpenVPN published; B is an IPsec-style utun plan. The system
    // default (/0) carries the server, so a /1 candidate wins.
    let (mut manager, creates, _) = manager();
    system_route(&mut manager, "0.0.0.0/0", 0);
    let _ovpn = connected_ovpn(&mut manager);
    let before = creates.load(Ordering::Acquire);
    let error = manager
        .acquire(owner("ipsec-b", 1), &[route("128.0.0.0/1", 41)])
        .unwrap_err();
    assert_eq!(error.reason, Error::PathConflict);
    assert_eq!(
        creates.load(Ordering::Acquire),
        before,
        "ADD before refusal"
    );
    assert!(!manager.has_owner(&owner("ipsec-b", 1)));
    // A split plan that does not contain the server still acquires.
    let lease = manager
        .acquire(owner("fortinet-b", 1), &[route("10.20.0.0/16", 3)])
        .unwrap();
    assert_eq!(creates.load(Ordering::Acquire), before + 1);
    manager.release(lease).unwrap();
}

#[test]
fn path_conflict_expands_default_candidate_to_half_ranges() {
    let (mut manager, creates, _) = manager();
    system_route(&mut manager, "0.0.0.0/0", 0);
    let _ovpn = connected_ovpn(&mut manager);
    let before = creates.load(Ordering::Acquire);
    let error = manager
        .acquire(owner("ovpn-b", 1), &[route("0.0.0.0/0", 42)])
        .unwrap_err();
    assert_eq!(error.reason, Error::PathConflict);
    assert_eq!(creates.load(Ordering::Acquire), before);
}

#[test]
fn more_specific_current_route_keeps_the_server() {
    // The server sits on the local network: a /24 carries it, so a /16
    // candidate loses and acquires. A /25 candidate wins and refuses.
    let (mut manager, creates, _) = manager();
    system_route(&mut manager, "192.0.2.0/24", 0);
    manager.publish_server(owner("ovpn-a", 1), Some("192.0.2.10".parse().unwrap()));
    let lease = manager
        .acquire(owner("ipsec-b", 1), &[route("192.0.2.0/16", 41)])
        .unwrap();
    manager.release(lease).unwrap();
    let before = creates.load(Ordering::Acquire);
    let error = manager
        .acquire(owner("ipsec-b", 2), &[route("192.0.2.0/25", 41)])
        .unwrap_err();
    assert_eq!(error.reason, Error::PathConflict);
    assert_eq!(creates.load(Ordering::Acquire), before);
}

#[test]
fn equal_prefix_keeps_the_identical_key_conflict() {
    let (mut manager, creates, _) = manager();
    system_route(&mut manager, "192.0.2.0/24", 0);
    manager.publish_server(owner("ovpn-a", 1), Some("192.0.2.10".parse().unwrap()));
    let before = creates.load(Ordering::Acquire);
    let error = manager
        .acquire(owner("ipsec-b", 1), &[route("192.0.2.0/24", 41)])
        .unwrap_err();
    assert_eq!(error.reason, Error::Conflict);
    assert_eq!(creates.load(Ordering::Acquire), before);
}

#[test]
fn scoped_candidate_and_scoped_current_route_do_not_count() {
    let (mut manager, _, _) = manager();
    // The only current route for the server is scoped to an interface.
    system_route(&mut manager, "203.0.113.0/24", 7);
    let _ovpn = connected_ovpn(&mut manager);
    // A scoped candidate does not apply to an unbound socket.
    let lease = manager
        .acquire(
            owner("ipsec-b", 1),
            &[route_scoped("203.0.113.0/16", 41, 7)],
        )
        .unwrap();
    manager.release(lease).unwrap();
    // An unscoped candidate wins over the scoped current route.
    let error = manager
        .acquire(owner("ipsec-b", 2), &[route("203.0.113.0/16", 41)])
        .unwrap_err();
    assert_eq!(error.reason, Error::PathConflict);
}

#[test]
fn extend_refuses_a_new_route_that_wins_the_server_path() {
    let (mut manager, creates, _) = manager();
    system_route(&mut manager, "0.0.0.0/0", 0);
    let _ovpn = connected_ovpn(&mut manager);
    let lease = manager
        .acquire(owner("ipsec-b", 1), &[route("10.20.0.0/16", 41)])
        .unwrap();
    let before = creates.load(Ordering::Acquire);
    let error = manager
        .extend(&lease, &[route("128.0.0.0/1", 41)])
        .unwrap_err();
    assert_eq!(error.reason, Error::PathConflict);
    assert_eq!(creates.load(Ordering::Acquire), before);
    manager.validate(&lease).unwrap();
    assert_eq!(manager.release(lease).unwrap().removed, 1);
}

#[test]
fn unpublished_connected_vpn_refuses_nobody() {
    // Fortinet and IPsec publish no server: their leases alone never
    // refuse a full-tunnel plan.
    let (mut manager, _, _) = manager();
    system_route(&mut manager, "0.0.0.0/0", 0);
    let _fortinet = manager
        .acquire(owner("fortinet-a", 1), &[route("10.99.0.0/16", 3)])
        .unwrap();
    let lease = manager
        .acquire(
            owner("ipsec-b", 1),
            &[route("0.0.0.0/1", 41), route("128.0.0.0/1", 41)],
        )
        .unwrap();
    manager.release(lease).unwrap();
}

#[test]
fn release_and_abandon_remove_the_published_server() {
    let (mut manager, _, _) = manager();
    system_route(&mut manager, "0.0.0.0/0", 0);
    let ovpn = owner("ovpn-a", 1);
    let lease = manager
        .acquire(ovpn.clone(), &[route("10.99.0.0/16", 40)])
        .unwrap();
    manager.publish_server(ovpn.clone(), Some("203.0.113.10".parse().unwrap()));
    assert_eq!(
        manager
            .acquire(owner("ipsec-b", 1), &[route("128.0.0.0/1", 41)])
            .unwrap_err()
            .reason,
        Error::PathConflict
    );
    manager.release(lease).unwrap();
    assert_eq!(manager.published_server(&ovpn), None);
    let lease = manager
        .acquire(owner("ipsec-b", 1), &[route("128.0.0.0/1", 41)])
        .unwrap();
    manager.release(lease).unwrap();
    let lease = manager
        .acquire(ovpn.clone(), &[route("10.99.0.0/16", 40)])
        .unwrap();
    manager.publish_server(ovpn.clone(), Some("203.0.113.10".parse().unwrap()));
    manager.abandon(&ovpn);
    assert_eq!(manager.published_server(&ovpn), None);
    let _ = lease;
    let lease = manager
        .acquire(owner("ipsec-b", 2), &[route("128.0.0.0/1", 41)])
        .unwrap();
    manager.release(lease).unwrap();
}

#[test]
fn renewing_the_published_server_moves_the_refusal() {
    let (mut manager, _, _) = manager();
    system_route(&mut manager, "0.0.0.0/0", 0);
    let ovpn = owner("ovpn-a", 1);
    let _lease = manager
        .acquire(ovpn.clone(), &[route("10.99.0.0/16", 40)])
        .unwrap();
    manager.publish_server(ovpn.clone(), Some("203.0.113.10".parse().unwrap()));
    manager.publish_server(ovpn.clone(), Some("198.51.100.10".parse().unwrap()));
    assert_eq!(
        manager.published_server(&ovpn),
        Some("198.51.100.10".parse().unwrap())
    );
    // The old server no longer refuses; the new one does.
    let lease = manager
        .acquire(owner("ipsec-b", 1), &[route("203.0.113.0/24", 41)])
        .unwrap();
    manager.release(lease).unwrap();
    assert_eq!(
        manager
            .acquire(owner("ipsec-b", 2), &[route("198.51.100.0/24", 41)])
            .unwrap_err()
            .reason,
        Error::PathConflict
    );
}

#[test]
fn unknown_server_publishes_nothing() {
    let (mut manager, _, _) = manager();
    system_route(&mut manager, "0.0.0.0/0", 0);
    let ovpn = owner("ovpn-a", 1);
    let _lease = manager
        .acquire(ovpn.clone(), &[route("10.99.0.0/16", 40)])
        .unwrap();
    manager.publish_server(ovpn.clone(), None);
    assert_eq!(manager.published_server(&ovpn), None);
    let lease = manager
        .acquire(owner("ipsec-b", 1), &[route("0.0.0.0/1", 41)])
        .unwrap();
    manager.release(lease).unwrap();
}
