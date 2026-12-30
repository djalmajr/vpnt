//! The strict private wire schema shared by `vpnt-helper` (netd) and
//! `vpnt-tunneld` for a typed lease claim. The route and DNS scope types
//! it stores live in `crate::coexistence`.
//!
//! The scope is persisted metadata that lets a later writer compare a
//! planned installation against a sibling before touching the FIB: route
//! overlap either way, a route capturing the sibling's physical gateway,
//! and DNS claims (label-suffix domains or global DNS). It never
//! establishes liveness and never authorizes anything by itself.
use super::LeaseKind;
use crate::coexistence::{LeaseScope, RouteRange};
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

impl RouteRange {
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
