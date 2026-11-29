//! Private, finite partition of the destinations for the C2 route proof.
//!
//! This module is not wired into production yet: its only caller is a later
//! slice (C2) that composes the partition with the mark partition for route
//! verification. Nothing here queries, interprets or changes the kernel; the
//! inputs are canonical IPv4 prefixes (first address and prefix length) and
//! the outputs are synthetic addresses, never host routes.

use std::collections::BTreeSet;
use std::io;
use std::net::Ipv4Addr;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Bounds of a canonical prefix as an `[start, end)` interval in u64, so that
/// 0.0.0.0/0 (end = 2^32) and the last /32 (start = 2^32 - 1) cannot overflow.
fn bounds(network: u32, prefix: u8) -> (u64, u64) {
    let size = 1u64 << (32 - prefix);
    let start = u64::from(network) & !(size - 1);
    (start, start + size)
}

/// Lengths must be 0..=32 and networks must be aligned to the prefix, checked
/// for the protected and the inventory entries alike, before any probe is
/// computed.
fn validate(protected: &[(u32, u8)], inventory: &[(u32, u8)]) -> io::Result<()> {
    for &(network, prefix) in protected.iter().chain(inventory.iter()) {
        if prefix > 32 {
            return Err(invalid(
                "route probe destinations: prefix length out of range",
            ));
        }
        let size = 1u64 << (32 - prefix);
        if u64::from(network) & (size - 1) != 0 {
            return Err(invalid("route probe destinations: unaligned network"));
        }
    }
    Ok(())
}

/// Whether `boundary` lies within the protected union: inside at least one
/// protected interval.
fn inside_domain(boundary: u64, protected: &[(u32, u8)]) -> bool {
    protected.iter().any(|&(network, prefix)| {
        let (p_start, p_end) = bounds(network, prefix);
        p_start <= boundary && boundary < p_end
    })
}

/// Returns the least address of each elementary interval inside the protected
/// union, in ascending order. Boundaries from protected and inventory prefixes
/// both split intervals. Invalid input or an exceeded ceiling returns no witnesses.
///
/// The witnesses are the boundaries (starts and ends, of protected and of
/// inventory prefixes) that lie within the protected union: each such
/// boundary opens an elementary interval and the union membership is constant
/// inside it, so every elementary interval is exactly the candidate set. The
/// ceiling `max_probes` is inclusive: a duplicate boundary is discarded before
/// the ceiling is checked, and an extra boundary past the ceiling fails before
/// it is inserted, so both the outputs and the candidate storage stay bounded
/// by `max_probes`. Disjoint inventory boundaries and the exclusive end of the
/// IPv4 space are never witnesses.
#[allow(dead_code)]
pub(crate) fn route_probe_destinations(
    protected: &[(u32, u8)],
    inventory: &[(u32, u8)],
    max_probes: usize,
) -> io::Result<Vec<Ipv4Addr>> {
    validate(protected, inventory)?;

    let mut witnesses: BTreeSet<u64> = BTreeSet::new();
    let mut candidates = |boundary: u64| -> io::Result<()> {
        if !inside_domain(boundary, protected) || witnesses.contains(&boundary) {
            return Ok(());
        }
        if witnesses.len() == max_probes {
            return Err(invalid("route probe destinations: too many probes"));
        }
        witnesses.insert(boundary);
        Ok(())
    };

    for &(network, prefix) in protected.iter().chain(inventory.iter()) {
        let (start, end) = bounds(network, prefix);
        candidates(start)?;
        candidates(end)?;
    }

    Ok(witnesses
        .into_iter()
        .map(|boundary| Ipv4Addr::from(boundary as u32))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn as_routes_start_and_end() {
        // A canonical subprefix in the middle of the scope cuts at both its
        // start and its end.
        let protected = [(0x0A000000u32, 16)]; // 10.0.0.0/16
        let inventory = [(0x0A004000u32, 24)]; // 10.0.64.0/24
        let result = route_probe_destinations(&protected, &inventory, 8).unwrap();
        assert_eq!(
            result,
            vec![
                Ipv4Addr::new(10, 0, 0, 0),
                Ipv4Addr::new(10, 0, 64, 0),
                Ipv4Addr::new(10, 0, 65, 0),
            ]
        );
    }

    #[test]
    fn overlapping_protected_ranges_remain_disjoint() {
        // The boundary of the smaller prefix splits the union even though
        // the two ranges overlap.
        let protected = [(0x0A000000u32, 16), (0x0A008000u32, 17)]; // 10.0.0.0/16, 10.0.128.0/17
        let result = route_probe_destinations(&protected, &[], 8).unwrap();
        assert_eq!(
            result,
            vec![Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 128, 0)]
        );
    }

    #[test]
    fn adjacent_protected_ranges_are_split() {
        let protected = [(0x0A000000u32, 24), (0x0A000100u32, 24)]; // 10.0.0.0/24, 10.0.1.0/24
        let result = route_probe_destinations(&protected, &[], 8).unwrap();
        assert_eq!(
            result,
            vec![Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 1, 0)]
        );
    }

    #[test]
    fn disjoint_inventory_keeps_probe_count() {
        // Inventory that shares no address with the domain is not used as a
        // boundary and creates no probes.
        let protected = [(0x0A000000u32, 16), (0x0A010000u32, 24)]; // 10.0.0.0/16, 10.1.0.0/24
        let inventory = [(0xC0000200u32, 24), (0xC6336400u32, 24)]; // 192.0.2.0/24, 198.51.100.0/24
        let result = route_probe_destinations(&protected, &inventory, 8).unwrap();
        assert_eq!(
            result,
            vec![Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 1, 0, 0)]
        );
    }

    #[test]
    fn covers_the_ipv4_endpoints() {
        // /0 alone: one interval over the whole space.
        let result = route_probe_destinations(&[(0, 0)], &[(0, 0)], 2).unwrap();
        assert_eq!(result, vec![Ipv4Addr::new(0, 0, 0, 0)]);

        // The last /32 alone.
        let result = route_probe_destinations(&[(u32::MAX, 32)], &[(u32::MAX, 32)], 2).unwrap();
        assert_eq!(result, vec![Ipv4Addr::new(255, 255, 255, 255)]);

        // Both together: the two endpoints are distinct intervals.
        let result =
            route_probe_destinations(&[(0, 0), (u32::MAX, 32)], &[(u32::MAX, 32)], 2).unwrap();
        assert_eq!(
            result,
            vec![Ipv4Addr::new(0, 0, 0, 0), Ipv4Addr::new(255, 255, 255, 255)]
        );
    }

    #[test]
    fn budget_is_inclusive() {
        let protected = [(0x0A000000u32, 24), (0x0A000100u32, 24)]; // 10.0.0.0/24, 10.0.1.0/24
        let expected = vec![Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 1, 0)];
        assert_eq!(
            route_probe_destinations(&protected, &[], 2).unwrap(),
            expected
        );
        let err = route_probe_destinations(&protected, &[], 1).unwrap_err();
        assert_eq!(err.to_string(), "route probe destinations: too many probes");
        let err = route_probe_destinations(&protected, &[], 0).unwrap_err();
        assert_eq!(err.to_string(), "route probe destinations: too many probes");
    }

    #[test]
    fn invalid_prefix_never_yields_partial_probes() {
        // Length beyond 32, in protected and in inventory alike.
        let err = route_probe_destinations(&[(0, 33)], &[], 8).unwrap_err();
        assert_eq!(
            err.to_string(),
            "route probe destinations: prefix length out of range"
        );
        let err = route_probe_destinations(&[(0x0A000000u32, 24)], &[(0, 33)], 8).unwrap_err();
        assert_eq!(
            err.to_string(),
            "route probe destinations: prefix length out of range"
        );
        // An unaligned network, even on an otherwise valid call.
        let err = route_probe_destinations(&[(1, 0)], &[], 8).unwrap_err();
        assert_eq!(
            err.to_string(),
            "route probe destinations: unaligned network"
        );
        let err = route_probe_destinations(&[(0x0A000001u32, 24)], &[], 8).unwrap_err();
        assert_eq!(
            err.to_string(),
            "route probe destinations: unaligned network"
        );
        let err = route_probe_destinations(&[(0x0A000000u32, 24)], &[(0xC0000201u32, 24)], 8)
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "route probe destinations: unaligned network"
        );
        // Validation is reported before any budget refusal.
        let err = route_probe_destinations(&[(0, 33)], &[], 0).unwrap_err();
        assert_eq!(
            err.to_string(),
            "route probe destinations: prefix length out of range"
        );
    }

    #[test]
    fn empty_sets_are_accepted() {
        assert!(route_probe_destinations(&[], &[], 0).unwrap().is_empty());
        let result = route_probe_destinations(&[(0x0A000000u32, 16)], &[], 4).unwrap();
        assert_eq!(result, vec![Ipv4Addr::new(10, 0, 0, 0)]);
        let result = route_probe_destinations(&[], &[(0xC0000200u32, 24)], 4).unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn inventory_end_boundary_opens_a_new_interval() {
        // The end of the inventory prefix opens an interval that needs its
        // own probe.
        let result = route_probe_destinations(
            &[(0x0A000000u32, 16)],
            &[(0x0A000000u32, 24)], // 10.0.0.0/24
            8,
        )
        .unwrap();
        assert_eq!(
            result,
            vec![Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 1, 0)]
        );
    }

    #[test]
    fn repeated_and_overlapping_inventory_do_not_duplicate_probes() {
        // Repeated identical prefixes collapse to one set of boundaries.
        let repeated = route_probe_destinations(
            &[(0x0A000000u32, 16)],
            &[(0x0A000000, 17), (0x0A000000, 17)],
            8,
        )
        .unwrap();
        assert_eq!(
            repeated,
            vec![Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 0, 128, 0)]
        );
        // Overlapping prefixes contribute their own boundaries without
        // duplicates.
        let overlapping = route_probe_destinations(
            &[(0x0A000000u32, 16)],
            &[(0x0A000000, 17), (0x0A000000, 25)],
            8,
        )
        .unwrap();
        assert_eq!(
            overlapping,
            vec![
                Ipv4Addr::new(10, 0, 0, 0),
                Ipv4Addr::new(10, 0, 0, 128),
                Ipv4Addr::new(10, 0, 128, 0),
            ]
        );
    }

    #[test]
    fn low_bits_enumerate_expected_witnesses() {
        // A synthetic 4-bit domain: 0.0.0.0/28 (addresses 0..16), with two
        // overlapping inventory prefixes [4, 8) and [8, 10).
        let protected = [(0u32, 28)];
        let inventory = [(4u32, 30), (8u32, 31)];
        let applied = route_probe_destinations(&protected, &inventory, 8).unwrap();
        let actual: Vec<u32> = applied.iter().map(|address| u32::from(*address)).collect();

        // Brute force: for each address, the vector of inventory prefixes
        // containing it; a maximal contiguous same-vector run contributes
        // its least address.
        let mut expected = Vec::new();
        let mut last_vector: Option<u32> = None;
        for address in 0u32..16 {
            let mut vector = 0u32;
            for (index, &(network, prefix)) in inventory.iter().enumerate() {
                let (start, end) = bounds(network, prefix);
                if u64::from(address) >= start && u64::from(address) < end {
                    vector |= 1u32 << index as u32;
                }
            }
            if last_vector != Some(vector) {
                expected.push(address);
                last_vector = Some(vector);
            }
        }
        assert_eq!(actual, expected);
        assert_eq!(actual, vec![0, 4, 8, 10]);
    }

    #[test]
    fn bounded_cut_points_ignore_duplicate_or_disjoint_boundaries() {
        // Identical protected entries, listed twice: one representative,
        // and a zero ceiling refuses it before any candidate is stored.
        let protected = [(0x0A000000u32, 17), (0x0A000000u32, 17)]; // 10.0.0.0/17 twice
        let inventory = [(0xC0000200u32, 24), (0xC0000200u32, 24)]; // disjoint, listed twice
        let result = route_probe_destinations(&protected, &inventory, 1).unwrap();
        assert_eq!(result, vec![Ipv4Addr::new(10, 0, 0, 0)]);
        let err = route_probe_destinations(&protected, &inventory, 0).unwrap_err();
        assert_eq!(err.to_string(), "route probe destinations: too many probes");

        // Identical inventory prefixes inside the scope yield one witness
        // per distinct boundary, never one per entry: one representative
        // path with ceiling 1.
        let protected = [(0x0A000000u32, 17)]; // 10.0.0.0/17
        let inventory = [
            (0x0A000000u32, 17),
            (0x0A000000u32, 17),
            (0x0A000000u32, 17),
        ];
        let result = route_probe_destinations(&protected, &inventory, 1).unwrap();
        assert_eq!(result, vec![Ipv4Addr::new(10, 0, 0, 0)]);
    }
}
