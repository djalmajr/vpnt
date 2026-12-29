//! Pure coexistence rules: whether two VPN installations may live together.
//!
//! Only types and functions over the two scopes. No file, network, process,
//! clock or platform `cfg`: the same decision on Linux and macOS. The wire
//! format that stores a scope (`WireClaim`, `encode`, `decode`) stays in
//! `netlease::scope`.
use std::{io, net::Ipv4Addr};

/// One effective IPv4 route range in normalized form: the network address
/// of the prefix, whatever connected address produced it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RouteRange {
    network: Ipv4Addr,
    prefix: u8,
}

impl RouteRange {
    /// Normalizes an address (connected, pushed or technical) into its
    /// network range. Valid prefixes are 1..=32.
    pub fn new(address: Ipv4Addr, prefix: u8) -> io::Result<Self> {
        if !(1..=32).contains(&prefix) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let trimmed = 32 - u32::from(prefix);
        Ok(Self {
            network: Ipv4Addr::from((u32::from(address) >> trimmed) << trimmed),
            prefix,
        })
    }

    pub fn network(&self) -> Ipv4Addr {
        self.network
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn contains(&self, address: Ipv4Addr) -> bool {
        let trimmed = 32 - u32::from(self.prefix);
        (u32::from(address) >> trimmed) == (u32::from(self.network) >> trimmed)
    }

    /// Two aligned ranges overlap exactly when one contains the other's
    /// network address.
    pub fn overlaps(&self, other: &Self) -> bool {
        self.contains(other.network) || other.contains(self.network)
    }

    /// Whether `other` lies inside this range and is narrower, so the kernel's
    /// longest-prefix choice keeps sending `other` its own way. Two equal
    /// ranges dispute the same destination: neither nests the other.
    pub fn nests(&self, other: &Self) -> bool {
        self.prefix < other.prefix && self.contains(other.network)
    }
}

/// The effective route and DNS scope of one tunnel installation, as
/// published under its claim key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeaseScope {
    /// Effective IPv4 ranges, including connected and technical routes.
    pub routes: Vec<RouteRange>,
    /// Physical IPv4 gateway endpoints known to admission. At least one;
    /// never compared against each other across claims: a shared physical
    /// egress is the common case, not a conflict.
    pub gateways: Vec<Ipv4Addr>,
    /// DNS routing domains, lowercase canonical labels.
    pub dns_domains: Vec<String>,
    /// The installation takes global DNS (a default search/serve).
    pub default_dns: bool,
    /// Kernel ifindex of the helper-owned tun. Mandatory and nonzero for
    /// a published OpenVPN claim, forbidden for the other kinds.
    pub tun_ifindex: Option<u32>,
}

impl LeaseScope {
    /// Whether two scopes would interfere: an overlapping route range, a
    /// range of either side capturing the other side's physical gateway,
    /// or DNS claims that collide (equal or dotted-suffix domains, or one
    /// side taking global DNS while the other claims DNS at all).
    pub fn conflicts(&self, other: &Self) -> bool {
        self.conflicts_except_routes(other, |_, _| false)
    }

    /// Apply a writer's exception only to destination overlap. Physical
    /// egress and DNS reservations retain the same rules for all writers.
    pub(crate) fn conflicts_except_routes(
        &self,
        other: &Self,
        mut permitted: impl FnMut(&RouteRange, &RouteRange) -> bool,
    ) -> bool {
        self.routes.iter().any(|a| {
            other
                .routes
                .iter()
                .any(|b| a.overlaps(b) && !permitted(a, b))
        }) || self.captures_gateways(other)
            || other.captures_gateways(self)
            || self.dns_conflicts(other)
    }

    fn captures_gateways(&self, scope: &Self) -> bool {
        scope
            .gateways
            .iter()
            .any(|gateway| self.routes.iter().any(|route| route.contains(*gateway)))
    }

    fn dns_conflicts(&self, other: &Self) -> bool {
        let mine = self.default_dns || !self.dns_domains.is_empty();
        let theirs = other.default_dns || !other.dns_domains.is_empty();
        if (self.default_dns && theirs) || (other.default_dns && mine) {
            return true;
        }
        self.dns_domains.iter().any(|a| {
            other
                .dns_domains
                .iter()
                .any(|b| a == b || b.ends_with(&format!(".{a}")) || a.ends_with(&format!(".{b}")))
        })
    }
}
