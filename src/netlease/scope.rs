//! Route and DNS scope carried by a typed lease claim, with the strict
//! private wire schema shared by `vpnt-helper` (netd) and `vpnt-tunneld`.
//!
//! The scope is persisted metadata that lets a later writer compare a
//! planned installation against a sibling before touching the FIB: route
//! overlap either way, a route capturing the sibling's physical gateway,
//! and DNS claims (label-suffix domains or global DNS). It never
//! establishes liveness and never authorizes anything by itself.
use super::LeaseKind;
use crate::netd::protocol::TunName;
use serde::{Deserialize, Serialize};
use std::{io, net::Ipv4Addr};

/// Maximum stored payload: the strict schema below cannot produce more.
pub(crate) const PAYLOAD_LIMIT: usize = 16 * 1024;
/// netd accepts 256 pushed routes; the remainder covers connected and
/// technical ranges (VIP, escape and server /32s) of one installation.
pub(crate) const MAX_ROUTES: usize = 288;
// A Fortinet policy can contribute 16 approved transports and 4 DNS servers,
// in addition to the observed transport, physical source, and next hop.
pub(crate) const MAX_GATEWAYS: usize = 16 + 4 + 3;
/// netd accepts 16 DNS routing domains.
pub(crate) const MAX_DNS_DOMAINS: usize = 16;
const SCHEMA_VERSION: u8 = 1;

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

    fn parse(text: &str) -> Option<Self> {
        let (address, prefix) = text.split_once('/')?;
        let digits = prefix.as_bytes();
        if !(1..=2).contains(&digits.len()) || !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        if digits.len() > 1 && digits[0] == b'0' {
            return None;
        }
        Self::new(address.parse().ok()?, prefix.parse().ok()?).ok()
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

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WireClaim {
    v: u8,
    kind: String,
    routes: Vec<String>,
    gateways: Vec<Ipv4Addr>,
    dns_domains: Vec<String>,
    default_dns: bool,
    tun_ifindex: Option<u32>,
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidInput.into()
}

/// A gateway endpoint must be usable unicast IPv4, matching the helper's
/// own admission validator (`netd::protocol`): unspecified, loopback,
/// multicast and broadcast cannot name a physical egress.
fn unicast(address: &Ipv4Addr) -> bool {
    address.octets()[0] != 0
        && !address.is_broadcast()
        && !address.is_multicast()
        && !address.is_loopback()
}

/// Safe ASCII DNS routing-domain labels, matching the helper's wire
/// validator (`netd::protocol`).
fn valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

fn ifindex_matches_kind(kind: LeaseKind, tun_ifindex: Option<u32>) -> bool {
    match (kind, tun_ifindex) {
        (LeaseKind::Openvpn, Some(index)) => index != 0,
        (LeaseKind::Openvpn, None) => false,
        (_, None) => true,
        (_, Some(_)) => false,
    }
}

/// Serializes the canonical stored payload: every list ascending and
/// deduplicated, the private schema, no whitespace.
pub(super) fn encode(kind: LeaseKind, scope: &LeaseScope) -> io::Result<Vec<u8>> {
    if scope.gateways.is_empty()
        || scope.gateways.len() > MAX_GATEWAYS
        || !scope.gateways.iter().all(unicast)
        || scope.routes.len() > MAX_ROUTES
        || scope.dns_domains.len() > MAX_DNS_DOMAINS
        || !scope.dns_domains.iter().all(|domain| valid_domain(domain))
        || !ifindex_matches_kind(kind, scope.tun_ifindex)
    {
        return Err(invalid());
    }
    let mut routes = scope.routes.clone();
    routes.sort_unstable();
    routes.dedup();
    let mut gateways = scope.gateways.clone();
    gateways.sort_unstable();
    gateways.dedup();
    let mut dns_domains = scope.dns_domains.clone();
    dns_domains.sort();
    dns_domains.dedup();
    let payload = serde_json::to_vec(&WireClaim {
        v: SCHEMA_VERSION,
        kind: kind.as_str().to_owned(),
        routes: routes
            .iter()
            .map(|range| format!("{}/{}", range.network(), range.prefix()))
            .collect(),
        gateways,
        dns_domains,
        default_dns: scope.default_dns,
        tun_ifindex: scope.tun_ifindex,
    })
    .map_err(|_| invalid())?;
    if payload.len() > PAYLOAD_LIMIT {
        return Err(invalid());
    }
    Ok(payload)
}

/// Strictly accepts exactly the canonical payload `encode` produces for a
/// schema-valid claim under `name`. Anything else — malformed, truncated,
/// unknown, oversized, noncanonical, or carrying a kind the key cannot back
/// (an OpenVPN claim outside a validated `TunName` key) — is refused, so it
/// can only remain blocking state.
pub(super) fn decode(payload: &[u8], name: &str) -> Option<(LeaseKind, LeaseScope)> {
    let wire: WireClaim = serde_json::from_slice(payload).ok()?;
    if wire.v != SCHEMA_VERSION {
        return None;
    }
    let kind = LeaseKind::parse(&wire.kind)?;
    let routes = wire
        .routes
        .iter()
        .map(|text| RouteRange::parse(text))
        .collect::<Option<Vec<_>>>()?;
    if routes.len() > MAX_ROUTES
        || wire.gateways.is_empty()
        || wire.gateways.len() > MAX_GATEWAYS
        || !wire.gateways.iter().all(unicast)
        || wire.dns_domains.len() > MAX_DNS_DOMAINS
        || !wire.dns_domains.iter().all(|domain| valid_domain(domain))
        || !ifindex_matches_kind(kind, wire.tun_ifindex)
    {
        return None;
    }
    if kind == LeaseKind::Openvpn && TunName::parse(name).is_err() {
        return None;
    }
    let scope = LeaseScope {
        routes,
        gateways: wire.gateways,
        dns_domains: wire.dns_domains,
        default_dns: wire.default_dns,
        tun_ifindex: wire.tun_ifindex,
    };
    // Re-encoding to the canonical shape is the final strict check: only
    // bytes our own encoder emits for this data are compatible.
    encode(kind, &scope)
        .ok()
        .filter(|canonical| canonical == payload)
        .map(|_| (kind, scope))
}
