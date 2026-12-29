//! Contract table for the pure coexistence rules in `vpnt::coexistence`.
//!
//! Runs on every platform and uses only the public interface. Each pair is
//! asserted in both orders: the decision must be the same either way.
use std::net::Ipv4Addr;

use vpnt::coexistence::{LeaseScope, RouteRange};

fn rr(text: &str) -> RouteRange {
    let (address, prefix) = text.split_once('/').unwrap();
    RouteRange::new(address.parse().unwrap(), prefix.parse().unwrap()).unwrap()
}

fn scope<const R: usize, const G: usize, const D: usize>(
    routes: [&str; R],
    gateways: [&str; G],
    dns_domains: [&str; D],
    default_dns: bool,
) -> LeaseScope {
    LeaseScope {
        routes: routes.iter().map(|route| rr(route)).collect(),
        gateways: gateways
            .iter()
            .map(|gateway| gateway.parse().unwrap())
            .collect(),
        dns_domains: dns_domains
            .iter()
            .map(|domain| (*domain).to_owned())
            .collect(),
        default_dns,
        tun_ifindex: None,
    }
}

fn assert_pair(a: &LeaseScope, b: &LeaseScope, expected: bool) {
    assert_eq!(a.conflicts(b), expected, "forward order");
    assert_eq!(b.conflicts(a), expected, "reverse order");
}

#[test]
fn equal_destinations_conflict() {
    let a = scope(["10.0.0.0/8"], ["198.51.100.1"], [], false);
    let b = scope(["10.0.0.0/8"], ["198.51.100.2"], [], false);
    assert_pair(&a, &b, true);
}

#[test]
fn nested_prefix_conflicts() {
    // A /24 inside a /8 overlaps even though the ranges are not equal.
    let a = scope(["10.0.0.0/8"], ["198.51.100.1"], [], false);
    let b = scope(["10.1.2.0/24"], ["198.51.100.2"], [], false);
    assert_pair(&a, &b, true);
}

#[test]
fn adjacent_ranges_touching_without_overlap_coexist() {
    let a = scope(["10.0.0.0/24"], ["198.51.100.1"], [], false);
    let b = scope(["10.0.1.0/24"], ["198.51.100.2"], [], false);
    assert_pair(&a, &b, false);
    // The /1 halves of the full space are adjacent, not overlapping.
    // With no gateways, gateway capture cannot mask the route decision.
    assert!(!rr("0.0.0.0/1").overlaps(&rr("128.0.0.0/1")));
    assert!(!rr("128.0.0.0/1").overlaps(&rr("0.0.0.0/1")));
    assert_pair(
        &scope(["0.0.0.0/1"], [], [], false),
        &scope(["128.0.0.0/1"], [], [], false),
        false,
    );
}

#[test]
fn root_projection_captures_other_gateway() {
    // 0/1 + 128/1 together capture every gateway: a route-less sibling
    // conflicts through gateway capture alone, in both orders.
    let root = scope(["0.0.0.0/1", "128.0.0.0/1"], ["203.0.113.1"], [], false);
    let routeless = scope([], ["198.51.100.2"], [], false);
    assert_pair(&root, &routeless, true);
    // Control: nothing capturing nothing does not conflict.
    let empty = scope([], [], [], false);
    assert_pair(&root, &empty, false);
}

#[test]
fn shared_physical_egress_coexists() {
    // The same gateway on both sides is the common case, not a conflict.
    let a = scope(["10.1.0.0/16"], ["203.0.113.1"], [], false);
    let b = scope(["10.2.0.0/16"], ["203.0.113.1"], [], false);
    assert_pair(&a, &b, false);
}

#[test]
fn equal_domains_conflict() {
    let a = scope([], [], ["corp.example"], false);
    let b = scope([], [], ["corp.example"], false);
    assert_pair(&a, &b, true);
}

#[test]
fn dotted_suffix_domain_conflicts() {
    let parent = scope([], [], ["corp.example"], false);
    let child = scope([], [], ["vpn.corp.example"], false);
    assert_pair(&parent, &child, true);
}

#[test]
fn false_suffix_domain_coexists() {
    // `notcorp.example` ends with `corp.example` as text, but not as a
    // dotted label suffix.
    let a = scope([], [], ["corp.example"], false);
    let b = scope([], [], ["notcorp.example"], false);
    assert_pair(&a, &b, false);
    let c = scope([], [], ["other.org"], false);
    assert_pair(&a, &c, false);
}

#[test]
fn global_dns_conflicts_with_domain() {
    let global = scope([], [], [], true);
    let domain = scope([], [], ["corp.example"], false);
    assert_pair(&global, &domain, true);
    let global2 = scope([], [], [], true);
    assert_pair(&global, &global2, true);
}

#[test]
fn global_dns_coexists_with_no_dns() {
    let global = scope([], [], [], true);
    let plain = scope(["10.9.0.0/16"], ["203.0.113.2"], [], false);
    assert_pair(&global, &plain, false);
}

#[test]
fn route_range_normalizes_and_bounds_prefixes() {
    let wide = rr("10.1.2.3/8");
    assert_eq!(wide.network(), Ipv4Addr::new(10, 0, 0, 0));
    assert_eq!(wide.prefix(), 8);
    assert!(wide.contains(Ipv4Addr::new(10, 255, 255, 255)));
    assert!(!wide.contains(Ipv4Addr::new(11, 0, 0, 0)));
    let host = rr("203.0.113.7/32");
    assert!(host.contains(Ipv4Addr::new(203, 0, 113, 7)));
    assert!(!host.contains(Ipv4Addr::new(203, 0, 113, 8)));
    for prefix in [0, 33, 64, 255] {
        assert_eq!(
            RouteRange::new(Ipv4Addr::new(10, 0, 0, 0), prefix)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
    }
}

// Deterministic xorshift64* generator: no external seed, same pairs every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn pick<T>(&mut self, items: &[T]) -> usize {
        (self.next() % items.len() as u64) as usize
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
}

fn generated_scope(rng: &mut Rng) -> LeaseScope {
    const ADDRESSES: [&str; 6] = [
        "10.0.0.0",
        "10.1.2.3",
        "192.168.0.0",
        "172.16.5.4",
        "0.0.0.0",
        "128.0.0.0",
    ];
    const PREFIXES: [u8; 5] = [1, 8, 16, 24, 32];
    let mut routes = Vec::new();
    if rng.chance(85) {
        let address = ADDRESSES[rng.pick(&ADDRESSES)];
        let prefix = PREFIXES[rng.pick(&PREFIXES)];
        routes.push(RouteRange::new(address.parse().unwrap(), prefix).unwrap());
    }
    if rng.chance(30) {
        let address = ADDRESSES[rng.pick(&ADDRESSES)];
        let prefix = PREFIXES[rng.pick(&PREFIXES)];
        routes.push(RouteRange::new(address.parse().unwrap(), prefix).unwrap());
    }
    const GATEWAYS: [&str; 3] = ["198.51.100.2", "203.0.113.1", "192.0.2.9"];
    let gateways = if rng.chance(90) {
        vec![GATEWAYS[rng.pick(&GATEWAYS)].parse().unwrap()]
    } else {
        Vec::new()
    };
    const DOMAINS: [&str; 5] = [
        "corp.example",
        "vpn.corp.example",
        "notcorp.example",
        "lab.example",
        "example.com",
    ];
    let dns_domains = if rng.chance(55) {
        vec![DOMAINS[rng.pick(&DOMAINS)].to_owned()]
    } else {
        Vec::new()
    };
    LeaseScope {
        routes,
        gateways,
        dns_domains,
        default_dns: rng.chance(15),
        tun_ifindex: None,
    }
}

#[test]
fn generated_scopes_conflict_symmetrically() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut overlapping_pairs = 0;
    let mut conflicting_pairs = 0;
    let mut coexisting_pairs = 0;
    // First 40 pairs share a route by construction, so overlap is guaranteed
    // and the test cannot pass vacuously on disjoint inputs.
    for index in 0..200 {
        let mut a = generated_scope(&mut rng);
        let mut b = generated_scope(&mut rng);
        if index < 40 {
            a.routes.push(rr("10.0.0.0/8"));
            b.routes.push(rr("10.1.0.0/16"));
        }
        assert_eq!(
            a.conflicts(&b),
            b.conflicts(&a),
            "pair {index} not symmetric"
        );
        let overlap = a
            .routes
            .iter()
            .any(|x| b.routes.iter().any(|y| x.overlaps(y)));
        if overlap {
            overlapping_pairs += 1;
        }
        if a.conflicts(&b) {
            conflicting_pairs += 1;
        } else {
            coexisting_pairs += 1;
        }
    }
    assert!(
        overlapping_pairs >= 40,
        "expected at least 40 overlapping pairs, got {overlapping_pairs}"
    );
    assert!(
        conflicting_pairs > 0,
        "expected some conflicting pairs, got {conflicting_pairs}"
    );
    assert!(
        coexisting_pairs > 0,
        "expected some coexisting pairs, got {coexisting_pairs}"
    );
}

/// The longest prefix wins: only a strictly narrower range inside a broader
/// one nests, and never the other way round.
#[test]
fn only_a_narrower_range_inside_nests() {
    let range = |a: u8, b: u8, c: u8, prefix: u8| {
        RouteRange::new(std::net::Ipv4Addr::new(a, b, c, 0), prefix).unwrap()
    };
    for (broad, narrow, nests) in [
        (range(10, 0, 0, 8), range(10, 20, 30, 24), true),
        (range(10, 0, 0, 8), range(10, 0, 0, 9), true),
        (range(0, 0, 0, 1), range(10, 0, 0, 32), true),
        // The same destination is a dispute, not a nested route.
        (range(10, 0, 0, 8), range(10, 0, 0, 8), false),
        // Narrower, but somewhere else.
        (range(10, 0, 0, 8), range(11, 0, 0, 24), false),
        (range(10, 0, 0, 24), range(10, 0, 1, 32), false),
    ] {
        assert_eq!(broad.nests(&narrow), nests, "{broad:?} {narrow:?}");
        assert!(!narrow.nests(&broad), "{narrow:?} {broad:?}");
    }
}
