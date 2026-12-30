use super::{Error, Key, Route, TransportDefault};
use crate::connection::macos::routing::Record;
use crate::{
    connection::routes::{Backend, ClaimCheck, NextHop, Owner, Presence},
    model::valid_profile_id,
};
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT_BACKEND: AtomicU64 = AtomicU64::new(1);

pub(super) trait Table {
    fn exact(&mut self, key: Key) -> Result<Option<Route>, Error>;
    /// One reading of the whole table. A key has what `exact` would answer.
    fn snapshot(&mut self) -> Result<BTreeMap<Key, Result<Route, Error>>, Error>;
    fn add_default(
        &mut self,
        route: TransportDefault,
        canceled: &std::sync::atomic::AtomicBool,
    ) -> Result<Attempt, Error>;
    fn get_default(&mut self, route: TransportDefault) -> Result<Option<Record>, Error>;
    fn delete_default(&mut self, route: TransportDefault) -> Result<Attempt, Error>;
}
pub(super) struct Attempt {
    pub confirmation: Result<(), Error>,
}
pub(super) trait Scope {
    fn bind_work(&mut self, _owner: &Owner) -> Result<(), Error> {
        Ok(())
    }

    fn index(&self) -> u16;
    fn owns(&self, index: u16) -> bool {
        self.index() == index
    }
    fn transport_default(&self) -> Option<(TransportDefault, &std::sync::atomic::AtomicBool)> {
        None
    }
    fn active(&self) -> Result<(), Error>;
    fn add(&mut self, route: Route) -> Result<Attempt, Error>;
    fn detach_if_stopped(&mut self) -> Result<bool, Error>;
    /// Includes implicit alias/local routes outside the explicit plan.
    fn cleanup_complete(&mut self) -> Result<bool, Error>;
}
/// Opaque machine/backend-bound generation. Not accepted from IPC.
pub struct InterfaceToken {
    backend: u64,
    scope: u64,
    index: u16,
}
/// Evidence is a retained interface and confirmed ADD, not a kernel route ID.
/// Only a confirmed transport-default ADD can authorize a guarded DELETE.
pub struct NativeReceipt {
    backend: u64,
    scope: u64,
    primary: u16,
    route: Route,
    confirmation: Result<(), Error>,
    confirmed_add: bool,
    delete_uncertain: Cell<bool>,
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Active,
    Draining,
    Detached,
}
struct Entry<S> {
    scope: S,
    serial: u64,
    owner: Owner,
    plan: Vec<Route>,
    phase: Phase,
}
impl<S: Scope> Entry<S> {
    fn accepts_target(&self, route: Route) -> bool {
        if let Ok(default) = TransportDefault::try_from(route) {
            self.scope
                .transport_default()
                .is_some_and(|(allowed, _)| allowed == default)
        } else {
            self.scope.owns(route.interface)
        }
    }
}

pub(super) struct Registry<S, K> {
    id: u64,
    next: u64,
    entries: BTreeMap<u16, Entry<S>>,
    table: K,
}
impl<S: Scope, K: Table> Registry<S, K> {
    pub fn new(table: K) -> Result<Self, Error> {
        let mut id = NEXT_BACKEND.load(Ordering::Relaxed);
        loop {
            let next = id.checked_add(1).ok_or(Error::Limit)?;
            match NEXT_BACKEND.compare_exchange_weak(id, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => break,
                Err(now) => id = now,
            }
        }
        Ok(Self {
            id,
            next: 0,
            entries: BTreeMap::new(),
            table,
        })
    }
    pub(super) fn table_mut(&mut self) -> &mut K {
        &mut self.table
    }

    pub(super) fn has_owner_or_index(&self, owner: &Owner, index: u16) -> bool {
        self.entries.contains_key(&index)
            || self
                .entries
                .values()
                .any(|entry| entry.owner.uid == owner.uid && entry.owner.profile == owner.profile)
    }
    pub fn register(
        &mut self,
        mut scope: S,
        owner: Owner,
        plan: Vec<Route>,
    ) -> Result<InterfaceToken, Error> {
        let index = scope.index();
        if index == 0
            || !scope.owns(index)
            || owner.uid == 0
            || owner.generation == 0
            || !valid_profile_id(&owner.profile)
            || plan.is_empty()
            || plan.len() > 128
        {
            return Err(Error::Invalid);
        }
        if self.entries.len() >= 64 {
            return Err(Error::Limit);
        }
        if self.entries.contains_key(&index)
            || self
                .entries
                .values()
                .any(|entry| entry.owner.uid == owner.uid && entry.owner.profile == owner.profile)
        {
            return Err(Error::Busy);
        }
        let mut keys = BTreeSet::new();
        for route in &plan {
            route.validate()?;
            if !keys.insert(route.key) {
                return Err(Error::Invalid);
            }
            if let Ok(default) = TransportDefault::try_from(*route) {
                if !scope
                    .transport_default()
                    .is_some_and(|(allowed, _)| allowed == default)
                    || scope.owns(route.interface)
                {
                    return Err(Error::Invalid);
                }
                if self
                    .entries
                    .values()
                    .any(|old| old.plan.iter().any(|other| other.key == route.key))
                {
                    return Err(Error::Busy);
                }
                continue;
            }
            if !scope.owns(route.interface)
                || route.key.scope != 0
                || matches!(route.next_hop, NextHop::Gateway(_))
            {
                return Err(Error::Invalid);
            }
            if self
                .entries
                .values()
                .any(|old| old.scope.owns(route.interface) || scope.owns(old.scope.index()))
            {
                return Err(Error::Busy);
            }
        }
        scope.active()?;
        self.next = self.next.checked_add(1).ok_or(Error::Limit)?;
        let serial = self.next;
        scope.bind_work(&owner)?;
        self.entries.insert(
            index,
            Entry {
                scope,
                serial,
                owner,
                plan,
                phase: Phase::Active,
            },
        );
        Ok(InterfaceToken {
            backend: self.id,
            scope: serial,
            index,
        })
    }
    fn entry(&mut self, token: &InterfaceToken) -> Result<&mut Entry<S>, Error> {
        if token.backend != self.id {
            return Err(Error::Invalid);
        }
        self.entries
            .get_mut(&token.index)
            .filter(|entry| entry.serial == token.scope)
            .ok_or(Error::Invalid)
    }
    pub fn begin_cleanup(&mut self, token: &InterfaceToken) -> Result<bool, Error> {
        let entry = self.entry(token)?;
        if entry.phase == Phase::Detached {
            return Ok(true);
        }
        entry.phase = Phase::Draining;
        if !entry.scope.detach_if_stopped()? {
            return Ok(false);
        }
        entry.phase = Phase::Detached;
        Ok(true)
    }
    pub fn finish_cleanup(&mut self, token: &InterfaceToken) -> Result<(), Error> {
        let entry = self.entry(token)?;
        if entry.phase != Phase::Detached {
            return Err(Error::Busy);
        }
        let plan = entry.plan.clone();
        for route in plan {
            // Scoped defaults were accounted for by lease cleanup. The same
            // key may still belong to an external provider (borrow/replace).
            if TransportDefault::try_from(route).is_ok() {
                continue;
            }
            // Same numeric index after close is still uncertain, including
            // possible reuse; do not declare it foreign based on attributes.
            if let Some(now) = self.observed(route.key)?
                && self.entry(token)?.scope.owns(now.interface)
            {
                return Err(Error::Busy);
            }
        }
        if !self
            .entry(token)?
            .scope
            .cleanup_complete()
            .map_err(|_| Error::Unavailable)?
        {
            return Err(Error::Busy);
        }
        self.entries.remove(&token.index);
        Ok(())
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub(super) fn owner_scope(&self, owner: &Owner) -> Option<&S> {
        self.entries
            .values()
            .find(|entry| entry.owner == *owner)
            .map(|entry| &entry.scope)
    }
    pub(super) fn take_owner(&mut self, owner: &Owner) -> Option<S> {
        let key = *self
            .entries
            .iter()
            .find(|(_, entry)| entry.owner == *owner)?
            .0;
        self.entries.remove(&key).map(|entry| entry.scope)
    }
    fn observed(&mut self, key: Key) -> Result<Option<Route>, Error> {
        // Coordinator treats Error::Changed as disposable. Read failures must
        // instead retain receipts even if the platform adapter used that code.
        self.table.exact(key).map_err(|_| Error::Unavailable)
    }

    fn transport_entry(&self, receipt: &NativeReceipt) -> Result<&Entry<S>, Error> {
        if receipt.backend != self.id {
            return Err(Error::Invalid);
        }
        self.entries
            .get(&receipt.primary)
            .filter(|entry| entry.serial == receipt.scope && entry.accepts_target(receipt.route))
            .ok_or(Error::Unavailable)
    }
    /// The rules of one receipt, without reading the table and without
    /// calling `scope.active()`. `receipt_state` and `validate_claim`
    /// both decide from this, so the two paths cannot drift.
    /// `OwnedIfActive` carries the primary whose scope still has to be
    /// checked; the caller maps a failed check with `unproved`.
    fn receipt_verdict(&self, receipt: &NativeReceipt, now: Option<Route>) -> ReceiptVerdict {
        let Some(now) = now else {
            return ReceiptVerdict::Presence(Presence::Absent);
        };
        if TransportDefault::try_from(receipt.route).is_ok() {
            if now != receipt.route {
                note_default_changed();
                return ReceiptVerdict::Presence(Presence::Replaced);
            }
            let entry = match self.transport_entry(receipt) {
                Ok(entry) => entry,
                Err(error) => return ReceiptVerdict::Fail(error),
            };
            if !receipt.confirmed_add || receipt.delete_uncertain.get() {
                return ReceiptVerdict::Fail(Error::Busy);
            }
            if entry.phase == Phase::Active && receipt.confirmation.is_ok() {
                return ReceiptVerdict::OwnedIfActive(receipt.primary);
            }
            if entry.phase == Phase::Active {
                // Rollback can still remove a confirmed ADD even if later
                // postflight failed. Validation must not promote the receipt.
                return ReceiptVerdict::Fail(Error::Busy);
            }
            return ReceiptVerdict::Owned;
        }
        if now.interface != receipt.route.interface {
            let still_ours = self
                .entries
                .get(&receipt.primary)
                .filter(|entry| entry.serial == receipt.scope)
                .is_some_and(|entry| entry.scope.owns(now.interface));
            return if still_ours {
                ReceiptVerdict::Fail(Error::Busy)
            } else {
                ReceiptVerdict::Presence(Presence::Replaced)
            };
        }
        // Even a different route on the same ifnet cannot be deleted safely.
        if now != receipt.route {
            return ReceiptVerdict::Fail(Error::Busy);
        }
        let Some(entry) = self
            .entries
            .get(&receipt.primary)
            .filter(|entry| entry.serial == receipt.scope)
        else {
            return ReceiptVerdict::Fail(Error::Unavailable);
        };
        if entry.phase != Phase::Active || receipt.confirmation.is_err() {
            return ReceiptVerdict::Fail(Error::Busy);
        }
        ReceiptVerdict::OwnedIfActive(receipt.primary)
    }
}

enum ReceiptVerdict {
    Owned,
    OwnedIfActive(u16),
    Presence(Presence),
    Fail(Error),
}

/// A scope that did not prove itself. The end of the time stays apart: nobody
/// saw anything wrong.
fn unproved(error: Error) -> Error {
    match error {
        Error::TimedOut => error,
        _ => Error::Unavailable,
    }
}

fn snapshot_lookup(
    table: &BTreeMap<Key, Result<Route, Error>>,
    key: Key,
) -> Result<Option<Route>, Error> {
    match table.get(&key) {
        None => Ok(None),
        Some(Ok(route)) => Ok(Some(*route)),
        Some(Err(_)) => Err(Error::Unavailable),
    }
}
impl<S: Scope, K: Table> Registry<S, K> {
    pub(crate) fn best_prefix_for(
        &mut self,
        server: std::net::Ipv4Addr,
    ) -> Result<Option<u8>, Error> {
        let mut best: Option<u8> = None;
        for (key, route) in self.table.snapshot()? {
            if route.is_err() {
                return Err(Error::Unavailable);
            }
            if key.scope != 0 {
                continue;
            }
            if !matches!(key.network.address(), std::net::IpAddr::V4(_)) {
                continue;
            }
            if key.network.contains(std::net::IpAddr::V4(server)) {
                best = Some(best.map_or(key.network.prefix(), |best: u8| {
                    best.max(key.network.prefix())
                }));
            }
        }
        Ok(best)
    }
}
impl<S: Scope, K: Table> Backend for Registry<S, K> {
    type Receipt = NativeReceipt;
    fn current_prefix(&mut self, server: std::net::Ipv4Addr) -> Result<Option<u8>, Error> {
        self.best_prefix_for(server)
    }
    fn authorize(&mut self, owner: &Owner, route: Route) -> Result<(), Error> {
        let entry = self
            .entries
            .values()
            .find(|entry| entry.accepts_target(route))
            .ok_or(Error::Invalid)?;
        if entry.owner != *owner || !entry.plan.contains(&route) {
            return Err(Error::Invalid);
        }
        if entry.phase != Phase::Active {
            return Err(Error::Busy);
        }
        Ok(())
    }
    fn existing(&mut self, key: Key) -> Result<Option<Route>, Error> {
        self.observed(key)
    }
    fn create(&mut self, route: Route) -> Result<Self::Receipt, Error> {
        let (&primary, entry) = self
            .entries
            .iter_mut()
            .find(|(_, entry)| entry.accepts_target(route))
            .ok_or(Error::Invalid)?;
        if entry.phase != Phase::Active {
            return Err(Error::Busy);
        }
        if !entry.plan.contains(&route) {
            return Err(Error::Invalid);
        }
        entry.scope.active()?;
        let mut attempt = match entry.scope.transport_default() {
            Some((default, canceled)) if default.route() == route => {
                self.table.add_default(default, canceled)?
            }
            _ => entry.scope.add(route)?,
        };
        let confirmed_add = attempt.confirmation.is_ok();
        let scope = entry.serial;
        // Once dispatch was attempted, postflight errors belong in a receipt.
        // Returning Err here would let the coordinator forget a possible ADD.
        if attempt.confirmation.is_ok() {
            attempt.confirmation =
                entry
                    .scope
                    .active()
                    .and_then(|()| match self.observed(route.key) {
                        Ok(Some(actual)) if actual == route => Ok(()),
                        Ok(_) => Err(Error::Changed),
                        Err(error) => Err(error),
                    });
        }
        Ok(NativeReceipt {
            backend: self.id,
            scope,
            primary,
            route,
            confirmation: attempt.confirmation,
            confirmed_add,
            delete_uncertain: Cell::new(false),
        })
    }
    fn receipt_state(&mut self, receipt: &Self::Receipt) -> Result<Presence, Error> {
        if receipt.backend != self.id {
            return Err(Error::Invalid);
        }
        let now = self.observed(receipt.route.key)?;
        match self.receipt_verdict(receipt, now) {
            ReceiptVerdict::Owned => Ok(Presence::Owned),
            ReceiptVerdict::Presence(presence) => Ok(presence),
            ReceiptVerdict::Fail(error) => Err(error),
            ReceiptVerdict::OwnedIfActive(primary) => {
                let entry = self
                    .entries
                    .get(&primary)
                    .filter(|entry| entry.serial == receipt.scope)
                    .ok_or(Error::Unavailable)?;
                entry.scope.active().map_err(unproved)?;
                // Owned here means a usable, retained target following a
                // confirmed ADD. It is deliberately insufficient to remove
                // an individual route.
                Ok(Presence::Owned)
            }
        }
    }
    fn validate_claim(&mut self, checks: &[ClaimCheck<'_, Self::Receipt>]) -> Result<(), Error> {
        if checks.is_empty() {
            return Ok(());
        }
        // One reading for the whole pass, loaded lazily so a first key
        // that fails without the table (a foreign receipt) keeps its
        // error. Nothing is kept between passes.
        let mut table: Option<BTreeMap<Key, Result<Route, Error>>> = None;
        let mut active: BTreeMap<u16, Result<(), Error>> = BTreeMap::new();
        for check in checks {
            match check {
                ClaimCheck::Receipt(receipt) => {
                    if receipt.backend != self.id {
                        return Err(Error::Invalid);
                    }
                    if table.is_none() {
                        table = Some(self.table.snapshot().map_err(|_| Error::Unavailable)?);
                    }
                    let now =
                        snapshot_lookup(table.as_ref().expect("just loaded"), receipt.route.key)?;
                    match self.receipt_verdict(receipt, now) {
                        ReceiptVerdict::Owned => {}
                        ReceiptVerdict::Presence(_) => return Err(Error::Changed),
                        ReceiptVerdict::Fail(error) => return Err(error),
                        ReceiptVerdict::OwnedIfActive(primary) => match active.get(&primary) {
                            Some(Ok(())) => {}
                            Some(Err(error)) => return Err(*error),
                            None => {
                                let entry = self
                                    .entries
                                    .get(&primary)
                                    .filter(|entry| entry.serial == receipt.scope)
                                    .ok_or(Error::Unavailable)?;
                                let result = entry.scope.active().map_err(unproved);
                                active.insert(primary, result);
                                result?;
                            }
                        },
                    }
                }
                ClaimCheck::Borrowed { key, expected } => {
                    if table.is_none() {
                        table = Some(self.table.snapshot().map_err(|_| Error::Unavailable)?);
                    }
                    let now = snapshot_lookup(table.as_ref().expect("just loaded"), *key)?;
                    if now != Some(*expected) {
                        return Err(Error::Changed);
                    }
                }
            }
        }
        Ok(())
    }
    fn remove(&mut self, receipt: &Self::Receipt) -> Result<(), Error> {
        if let Ok(default) = TransportDefault::try_from(receipt.route) {
            self.transport_entry(receipt)?;
            if !receipt.confirmed_add || receipt.delete_uncertain.get() {
                return Err(Error::Busy);
            }
            if !self
                .table
                .get_default(default)?
                .is_some_and(|record| default.matches_static(&record))
            {
                note_default_changed();
                return Err(Error::Changed);
            }
            // Darwin does not offer an attribute CAS. The kernel can replace
            // this exact key after GET and before DELETE.
            let attempt = self.table.delete_default(default)?;
            if attempt
                .confirmation
                .is_err_and(|error| error != Error::Changed)
            {
                // A lost acknowledgement can hide a successful DELETE. A
                // later identical row could belong to a different owner.
                receipt.delete_uncertain.set(true);
            }
            return attempt.confirmation;
        }
        match self.receipt_state(receipt)? {
            Presence::Absent | Presence::Replaced => Ok(()),
            Presence::Owned => Err(Error::Busy),
        }
    }
}

fn note_default_changed() {
    // SAFETY: static, NUL-terminated format string with no placeholders.
    unsafe {
        libc::syslog(
            libc::LOG_NOTICE,
            c"vpnt: scoped transport default changed before cleanup; leaving it in place".as_ptr(),
        )
    };
}

#[cfg(test)]
#[path = "registry_tests.rs"]
mod tests;
