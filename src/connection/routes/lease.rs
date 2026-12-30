use super::{Error, Key, Route};
use crate::model::valid_profile_id;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT_MANAGER: AtomicU64 = AtomicU64::new(1);
mod acquire;
mod cleanup;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Presence {
    Owned,
    Absent,
    Replaced,
}
fn manager_id() -> Result<u64, Error> {
    let mut id = NEXT_MANAGER.load(Ordering::Relaxed);
    loop {
        let next = id.checked_add(1).ok_or(Error::Limit)?;
        match NEXT_MANAGER.compare_exchange_weak(id, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return Ok(id),
            Err(current) => id = current,
        }
    }
}

/// One key of a whole-claim check: a created receipt, or a borrowed route
/// with the exact route it must still match.
#[derive(Clone, Copy)]
pub enum ClaimCheck<'a, R> {
    Receipt(&'a R),
    Borrowed { key: Key, expected: Route },
}

/// The native implementation must retain evidence from its own create attempt
/// and refuse removal on uncertainty/change. A matching destination alone is
/// not ownership. create may return an unconfirmed receipt: receipt_state must
/// then refuse promotion until it has sufficient evidence.
pub trait Backend {
    type Receipt;
    /// Platform resources may be reserved to one UID/profile/generation.
    /// The coordinator calls this before borrowing or creating any route.
    fn authorize(&mut self, _owner: &Owner, _route: Route) -> Result<(), Error> {
        Ok(())
    }
    fn existing(&mut self, key: Key) -> Result<Option<Route>, Error>;
    /// Longest prefix of a scope-0 (unscoped) IPv4 route that today carries
    /// `server`, or `None` when no unscoped route covers it. Scoped routes
    /// never serve a socket that is not bound to an interface, so they do
    /// not count. Backends without a system-table reading report `None`.
    fn current_prefix(&mut self, server: Ipv4Addr) -> Result<Option<u8>, Error> {
        let _ = server;
        Ok(None)
    }
    fn create(&mut self, route: Route) -> Result<Self::Receipt, Error>;
    fn receipt_state(&mut self, receipt: &Self::Receipt) -> Result<Presence, Error>;
    fn remove(&mut self, receipt: &Self::Receipt) -> Result<(), Error>;
    /// Check every key of a claim, in claim order, returning the same
    /// `Error` the per-key loop would return for the first failing key.
    /// The default checks each key fresh through `receipt_state` /
    /// `existing`; a backend that can read its table once may override it
    /// with the same result from a single reading.
    fn validate_claim(&mut self, checks: &[ClaimCheck<'_, Self::Receipt>]) -> Result<(), Error> {
        for check in checks {
            match check {
                ClaimCheck::Receipt(receipt) => {
                    if self.receipt_state(receipt)? != Presence::Owned {
                        return Err(Error::Changed);
                    }
                }
                ClaimCheck::Borrowed { key, expected } => {
                    if self.existing(*key)? != Some(*expected) {
                        return Err(Error::Changed);
                    }
                }
            }
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Owner {
    pub uid: u32,
    pub profile: String,
    pub generation: u64,
}
/// Observation data only; this record does not grant authority to delete a route.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbandonedRoute {
    pub route: Route,
    pub created: bool,
}
impl Owner {
    fn valid(&self) -> bool {
        self.uid != 0 && self.generation != 0 && valid_profile_id(&self.profile)
    }
}
/// Opaque, single-owner handle. There is no deserialize/clone path from IPC.
#[derive(Debug)]
pub struct Lease {
    manager: u64,
    token: u64,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Cleanup {
    pub removed: usize,
    pub borrowed: usize,
    pub absent: usize,
    pub changed: usize,
    pub pending: usize,
}
impl Cleanup {
    fn merge(&mut self, other: Self) {
        self.removed += other.removed;
        self.borrowed += other.borrowed;
        self.absent += other.absent;
        self.changed += other.changed;
        self.pending += other.pending;
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AcquireError {
    pub reason: Error,
    pub cleanup: Cleanup,
}
impl From<Error> for AcquireError {
    fn from(reason: Error) -> Self {
        Self {
            reason,
            cleanup: Cleanup::default(),
        }
    }
}
struct Entry<R> {
    route: Route,
    receipt: Option<R>,
    users: BTreeSet<u64>,
}
struct Claim {
    owner: Owner,
    keys: Vec<Key>,
    releasing: bool,
    failed: bool,
}
pub struct Coordinator<B: Backend> {
    backend: B,
    manager: u64,
    next: u64,
    entries: BTreeMap<Key, Entry<B::Receipt>>,
    claims: BTreeMap<u64, Claim>,
    /// OpenVPN servers published by the writers, keyed by owner. Only a
    /// published server can refuse a later acquisition; the entry lives
    /// outside any claim so an OpenVPN with no pushed routes still
    /// publishes, and it is removed with the claim or on abandonment.
    servers: Vec<(Owner, Ipv4Addr)>,
}
impl<B: Backend> Coordinator<B> {
    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn fixture_borrowed_claim(&mut self, owner: Owner, route: Route) {
        assert!(self.entries.is_empty() && self.claims.is_empty());
        self.next += 1;
        let token = self.next;
        self.entries.insert(
            route.key,
            Entry {
                route,
                receipt: None,
                users: BTreeSet::from([token]),
            },
        );
        self.claims.insert(
            token,
            Claim {
                owner,
                keys: vec![route.key],
                releasing: false,
                failed: false,
            },
        );
    }
    pub fn new(backend: B) -> Result<Self, Error> {
        let manager = manager_id()?;
        Ok(Self {
            backend,
            manager,
            next: 0,
            entries: BTreeMap::new(),
            claims: BTreeMap::new(),
            servers: Vec::new(),
        })
    }
    /// Platform lifecycle operations (such as closing an owned interface) can
    /// precede retry_cleanup. This never discards outstanding lease receipts.
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }
    pub fn has_resources(&self) -> bool {
        !self.claims.is_empty() || !self.entries.is_empty()
    }
    pub fn has_owner(&self, owner: &Owner) -> bool {
        self.claims.values().any(|claim| claim.owner == *owner)
    }
    /// Publish, renew or withdraw the OpenVPN server of one owner. A new
    /// server replaces the published one; `None` withdraws it. Callers
    /// publish only after a successful route acquisition, so a failed
    /// acquisition never leaves a server behind.
    pub fn publish_server(&mut self, owner: Owner, server: Option<Ipv4Addr>) {
        self.servers.retain(|(known, _)| known != &owner);
        if let Some(server) = server {
            self.servers.push((owner, server));
        }
    }
    pub fn clear_server(&mut self, owner: &Owner) {
        self.servers.retain(|(known, _)| known != owner);
    }
    pub fn published_server(&self, owner: &Owner) -> Option<Ipv4Addr> {
        self.servers
            .iter()
            .find(|(known, _)| known == owner)
            .map(|(_, server)| *server)
    }
    /// Persist an inventory while the claims are still held, then detach them.
    /// An error leaves the coordinator and the backend untouched. The callback
    /// must return success only after its record is durable.
    pub fn try_abandon<E>(
        &mut self,
        owner: &Owner,
        persist: impl FnOnce(&[AbandonedRoute]) -> Result<(), E>,
    ) -> Result<Vec<AbandonedRoute>, E> {
        persist(&self.inventory(owner))?;
        Ok(self.abandon(owner))
    }
    /// The inventory `try_abandon` persists, read without detaching anything:
    /// the claims, entries and backend stay exactly as they were.
    pub fn inventory(&self, owner: &Owner) -> Vec<AbandonedRoute> {
        let mut inventory = BTreeMap::new();
        for claim in self.claims.values().filter(|claim| claim.owner == *owner) {
            for key in &claim.keys {
                if let Some(entry) = self.entries.get(key) {
                    inventory.insert(
                        *key,
                        AbandonedRoute {
                            route: entry.route,
                            created: entry.receipt.is_some(),
                        },
                    );
                }
            }
        }
        inventory.into_values().collect()
    }
    /// Detach only this exact owner, without consulting or modifying the backend.
    /// The caller must durably record a conservative inventory before using this.
    pub fn abandon(&mut self, owner: &Owner) -> Vec<AbandonedRoute> {
        self.clear_server(owner);
        let tokens: Vec<_> = self
            .claims
            .iter()
            .filter_map(|(&token, claim)| (claim.owner == *owner).then_some(token))
            .collect();
        let mut abandoned = BTreeMap::new();
        for token in tokens {
            if let Some(claim) = self.claims.remove(&token) {
                for key in claim.keys {
                    if let Some(entry) = self.entries.get_mut(&key) {
                        abandoned.insert(
                            key,
                            AbandonedRoute {
                                route: entry.route,
                                created: entry.receipt.is_some(),
                            },
                        );
                        entry.users.remove(&token);
                        if entry.users.is_empty() {
                            self.entries.remove(&key);
                        }
                    }
                }
            }
        }
        abandoned.into_values().collect()
    }
    pub fn validate(&mut self, lease: &Lease) -> Result<(), Error> {
        if lease.manager != self.manager {
            return Err(Error::Invalid);
        }
        let claim = self.claims.get(&lease.token).ok_or(Error::Invalid)?;
        if claim.releasing || claim.failed {
            return Err(Error::Changed);
        }
        let mut checks = Vec::with_capacity(claim.keys.len());
        for key in &claim.keys {
            let Some(entry) = self.entries.get(key) else {
                break;
            };
            checks.push(match &entry.receipt {
                Some(receipt) => ClaimCheck::Receipt(receipt),
                None => ClaimCheck::Borrowed {
                    key: *key,
                    expected: entry.route,
                },
            });
        }
        self.backend.validate_claim(&checks)?;
        // A key without an entry fails only after the ones before it.
        if checks.len() != claim.keys.len() {
            return Err(Error::Changed);
        }
        Ok(())
    }
    pub(super) fn admit(&mut self, owner: &Owner, route: Route) -> Result<Option<Route>, Error> {
        self.backend.authorize(owner, route)?;
        if let Some(entry) = self.entries.get(&route.key) {
            if entry.route != route || entry.users.is_empty() {
                return Err(Error::Conflict);
            }
            if let Some(receipt) = &entry.receipt
                && self.backend.receipt_state(receipt)? != Presence::Owned
            {
                return Err(Error::Changed);
            }
        }
        match self.backend.existing(route.key)? {
            Some(old) if old != route => Err(Error::Conflict),
            None if self.entries.contains_key(&route.key) => Err(Error::Changed),
            existing => Ok(existing),
        }
    }
    pub(super) fn attach(&mut self, token: u64, route: Route) -> Result<(), Error> {
        // State may have changed since preflight; never replace on create.
        let owner = self.claims.get(&token).ok_or(Error::Invalid)?.owner.clone();
        let existing = self.admit(&owner, route)?;
        if !self.entries.contains_key(&route.key) {
            let receipt = if existing.is_some() {
                None
            } else {
                Some(self.backend.create(route)?)
            };
            self.entries.insert(
                route.key,
                Entry {
                    route,
                    receipt,
                    users: BTreeSet::new(),
                },
            );
        }
        self.entries
            .get_mut(&route.key)
            .ok_or(Error::Unavailable)?
            .users
            .insert(token);
        self.claims
            .get_mut(&token)
            .ok_or(Error::Unavailable)?
            .keys
            .push(route.key);
        Ok(())
    }
}
