use super::{AcquireError, BTreeMap, Backend, Claim, Coordinator, Error, Lease, Owner, Route};
use crate::coexistence::RouteRange;
use std::net::{IpAddr, Ipv4Addr};
impl<B: Backend> Coordinator<B> {
    pub fn acquire(&mut self, owner: Owner, routes: &[Route]) -> Result<Lease, AcquireError> {
        self.acquire_guarded(owner, routes, || Ok(()))
    }

    /// Same acquire with a caller-budget precondition before claim creation and
    /// between every admitted/attached operation. The guard is a pure
    /// precondition; it never grants route authority.
    pub fn acquire_guarded<F: FnMut() -> Result<(), Error>>(
        &mut self,
        owner: Owner,
        routes: &[Route],
        mut check: F,
    ) -> Result<Lease, AcquireError> {
        check()?;
        if !owner.valid() || routes.is_empty() {
            return Err(Error::Invalid.into());
        }
        if self.claims.len() >= 64 {
            return Err(Error::Limit.into());
        }
        if self
            .claims
            .values()
            .any(|claim| claim.owner.uid == owner.uid && claim.owner.profile == owner.profile)
        {
            return Err(Error::Busy.into());
        }
        check()?;
        self.check_server_paths(&owner, routes)?;
        self.next = self.next.checked_add(1).ok_or(Error::Limit)?;
        let token = self.next;
        self.claims.insert(
            token,
            Claim {
                owner,
                keys: Vec::new(),
                releasing: false,
                failed: false,
            },
        );
        let lease = Lease {
            manager: self.manager,
            token,
        };
        match self.extend_guarded(&lease, routes, check) {
            Ok(()) => Ok(lease),
            Err(error) => {
                let mut cleanup = error.cleanup;
                cleanup.merge(self.release_token(token));
                // Count resources still pending, not repeated attempts.
                cleanup.pending = self.claims.get(&token).map_or(0, |claim| claim.keys.len());
                Err(AcquireError {
                    reason: error.reason,
                    cleanup,
                })
            }
        }
    }
    /// Append post-PPP routes to the generation that already holds gateway
    /// pins. An incomplete extension never authorizes Connected. On pending
    /// rollback the caller must stop the client, then release the retained lease.
    pub fn extend(&mut self, lease: &Lease, routes: &[Route]) -> Result<(), AcquireError> {
        self.extend_guarded(lease, routes, || Ok(()))
    }

    /// Append routes under the same caller budget. Guard failures before the
    /// first attach leave old keys untouched; failures after any attempt use
    /// the same extension failure/release-tail rollback as an operation error.
    pub fn extend_guarded<F: FnMut() -> Result<(), Error>>(
        &mut self,
        lease: &Lease,
        routes: &[Route],
        mut check: F,
    ) -> Result<(), AcquireError> {
        check()?;
        self.validate(lease)?;
        if routes.is_empty() || routes.len() > 128 {
            return Err(Error::Invalid.into());
        }
        let mut desired = BTreeMap::new();
        let mut keys = Vec::new();
        let existing = &self.claims.get(&lease.token).ok_or(Error::Invalid)?.keys;
        let keep = existing.len();
        for &route in routes {
            route.validate()?;
            if let Some(old) = desired.insert(route.key, route) {
                if old != route {
                    return Err(Error::Conflict.into());
                }
            } else if !existing.contains(&route.key) {
                keys.push(route.key);
            }
        }
        if keep + keys.len() > 128 || self.entries.len() + keys.len() > 8192 {
            return Err(Error::Limit.into());
        }
        let owner = self
            .claims
            .get(&lease.token)
            .ok_or(Error::Invalid)?
            .owner
            .clone();
        let new_routes: Vec<Route> = desired
            .iter()
            .filter(|(key, _)| keys.contains(key))
            .map(|(_, route)| *route)
            .collect();
        self.check_server_paths(&owner, &new_routes)?;
        for route in desired.values() {
            check()?;
            let _ = self.admit(&owner, *route)?;
            check()?;
        }
        for key in keys {
            if let Err(reason) = check() {
                return Err(self.extension_failure(lease.token, keep, reason));
            }
            if let Err(reason) = self.attach(lease.token, desired[&key]) {
                return Err(self.extension_failure(lease.token, keep, reason));
            }
            if let Err(reason) = check() {
                return Err(self.extension_failure(lease.token, keep, reason));
            }
        }
        if let Err(reason) = self.validate(lease) {
            return Err(self.extension_failure(lease.token, keep, reason));
        }
        if let Err(reason) = check() {
            return Err(self.extension_failure(lease.token, keep, reason));
        }
        Ok(())
    }
    /// Refuse a plan whose unscoped IPv4 route would win the path to a
    /// published OpenVPN server over the route that today carries it. The
    /// extending claim's own published server never refuses itself. A
    /// candidate with the same prefix as the current route keeps today's
    /// identical-key conflict; a scoped candidate does not apply to an
    /// unbound socket and is ignored, as is a scoped current route.
    fn check_server_paths(&mut self, exclude: &Owner, routes: &[Route]) -> Result<(), Error> {
        if self.servers.is_empty() {
            return Ok(());
        }
        for (owner, server) in self.servers.clone() {
            if owner.uid == exclude.uid && owner.profile == exclude.profile {
                continue;
            }
            let current = self.backend.current_prefix(server)?;
            for route in routes {
                if route.key.scope != 0 {
                    continue;
                }
                let IpAddr::V4(address) = route.key.network.address() else {
                    continue;
                };
                let prefix = route.key.network.prefix();
                let ranges: Vec<RouteRange> = if prefix == 0 {
                    vec![
                        RouteRange::new(address, 1).map_err(|_| Error::Invalid)?,
                        RouteRange::new(Ipv4Addr::from([128, 0, 0, 0]), 1)
                            .map_err(|_| Error::Invalid)?,
                    ]
                } else {
                    vec![RouteRange::new(address, prefix).map_err(|_| Error::Invalid)?]
                };
                for range in ranges {
                    if range.contains(server) && range.prefix() > current.unwrap_or(0) {
                        return Err(Error::PathConflict);
                    }
                }
            }
        }
        Ok(())
    }
    fn extension_failure(&mut self, token: u64, keep: usize, reason: Error) -> AcquireError {
        let cleanup = self.release_tail(token, keep);
        if cleanup.pending != 0
            && let Some(claim) = self.claims.get_mut(&token)
        {
            claim.failed = true;
        }
        AcquireError { reason, cleanup }
    }
}

#[cfg(test)]
mod guard_tests;
