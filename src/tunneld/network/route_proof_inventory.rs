//! Private projections of the decoded IPv4 dump for the C2 route proof.
//!
//! This module is not wired into production yet: its only caller is a later
//! slice (C2) that composes the projections with the mark partition for route
//! verification. Nothing here queries, interprets or changes the kernel; the
//! inputs are an already-decoded dump and pure fixture data.

use super::{Route, fib_destination};
use std::io;

/// Accepted table forms of the routes this projection carries: absent is the
/// main table (the default when the table field is missing); main, local and
/// default are also named by their kernel aliases 254, 255 and 253
/// respectively. Auxiliary tables are excluded silently: the original reader
/// proves them disjoint before accepting the inventory, and this projection
/// adds no new validity handling for them.
fn carried(route: &Route) -> bool {
    matches!(
        route.table.as_deref(),
        None | Some("main" | "254" | "local" | "255" | "default" | "253")
    )
}

/// The canonical IPv4 prefixes of the standard tables in a decoded dump, in
/// the dump's order: every route of the main, local and default tables,
/// including connected subprefixes and host routes, each carried as a
/// (network, length) pair for the route proof's inventory. The default route
/// forms and 0.0.0.0/0 are the same border prefix; auxiliary tables are
/// excluded. Non-canonical destinations refuse the projection unchanged.
#[allow(dead_code)]
pub(super) fn route_proof_inventory(routes: &[Route]) -> io::Result<Vec<(u32, u8)>> {
    let mut prefixes = Vec::new();
    for route in routes {
        if !carried(route) {
            continue;
        }
        let dst = route.dst.as_str();
        let prefix = if dst == "default" || dst == "0.0.0.0/0" {
            (0, 0)
        } else {
            fib_destination(dst)?
        };
        prefixes.push(prefix);
    }
    Ok(prefixes)
}

#[cfg(test)]
mod tests {
    use super::super::check_ipv4_rules;
    use super::super::route_proof_plan::{PlanItem, RouteProofPlan};
    use super::{Route, route_proof_inventory};
    use serde_json::{Value, json};
    use std::net::Ipv4Addr;

    const PROTECTED: (u32, u8) = (0x0A140000, 16); // 10.20.0.0/16
    const EGRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);

    /// Standard rules plus the marked rules the fixture exercises: an exact
    /// mark without a mask, an exact mark with a mask, and an admitted
    /// terminal action.
    fn marked_fixture_rules() -> Vec<Value> {
        let mut rules = vec![
            json!({"priority":0,"src":"all","table":"local"}),
            json!({"priority":32766,"src":"all","table":"main"}),
            json!({"priority":32767,"src":"all","table":"default"}),
        ];
        rules.insert(
            1,
            json!({"priority":100,"src":"all","fwmark":"0x80000","table":"main"}),
        );
        rules.insert(2, json!({"priority":110,"src":"all","fwmark":"0x80000","fwmask":"0xff0000","table":"default"}));
        rules.insert(3, json!({"priority":120,"src":"all","fwmark":"0x80000","fwmask":"0xf0000","action":"unreachable"}));
        rules
    }

    /// The gate over the marked fixture: the same admission, inert reader.
    fn marked_fixture(rules: Vec<Value>) -> super::super::PolicyInventory {
        check_ipv4_rules(
            |args| match args {
                ["-4", "-j", "rule", "show"] => Ok(serde_json::to_vec(&rules).unwrap()),
                ["-4", "-j", "route", "show", "table", _table] => Ok(b"[]".to_vec()),
                _ => panic!("unexpected command: {args:?}"),
            },
            &[],
        )
        .unwrap()
    }

    /// The inert dump: every standard table form, connected-style host routes,
    /// the default route forms and a disjoint auxiliary table — pure data.
    fn fixture_dump() -> Vec<Value> {
        json!([
            {"dst":"10.20.0.0/16","dev":"eth-fixture","type":"unicast","table":"main"},
            {"dst":"10.20.8.0/24","dev":"eth-fixture","type":"unicast"},
            {"dst":"10.20.16.0/24","dev":"eth-fixture","type":"unicast","table":"254"},
            {"dst":"10.20.32.7/32","dev":"lo","type":"local","table":"local","scope":"host"},
            {"dst":"10.20.33.9/32","dev":"lo","type":"local","table":"255","scope":"host"},
            {"dst":"10.20.48.0/24","dev":"p2p0","type":"unicast","table":"default"},
            {"dst":"10.20.64.0/24","dev":"p2p1","type":"unicast","table":"253"},
            {"dst":"default","dev":"eth-fixture","type":"unicast","table":"main","gateway":"192.0.2.1"},
            {"dst":"0.0.0.0/0","dev":"wlan-fixture","type":"unicast","table":"default","gateway":"198.51.100.1"},
            {"dst":"192.0.2.0/24","dev":"oth","type":"unicast","table":"52"}
        ])
        .as_array()
        .unwrap()
        .to_vec()
    }

    fn fixture_routes() -> Vec<Route> {
        fixture_dump()
            .into_iter()
            .map(|value| serde_json::from_value::<Route>(value).unwrap())
            .collect()
    }

    fn expected_prefixes() -> Vec<(u32, u8)> {
        [
            (Ipv4Addr::new(10, 20, 0, 0), 16),
            (Ipv4Addr::new(10, 20, 8, 0), 24),
            (Ipv4Addr::new(10, 20, 16, 0), 24),
            (Ipv4Addr::new(10, 20, 32, 7), 32),
            (Ipv4Addr::new(10, 20, 33, 9), 32),
            (Ipv4Addr::new(10, 20, 48, 0), 24),
            (Ipv4Addr::new(10, 20, 64, 0), 24),
            (Ipv4Addr::new(0, 0, 0, 0), 0),
            (Ipv4Addr::new(0, 0, 0, 0), 0),
        ]
        .into_iter()
        .map(|(address, length)| (u32::from(address), length))
        .collect()
    }

    #[test]
    fn marked_rules_project_the_exact_mask_and_the_admitted_terminal_action() {
        let inventory = marked_fixture(marked_fixture_rules());
        assert_eq!(
            inventory.marked_rules(),
            &[(u32::MAX, 0x80000), (0xff0000, 0x80000), (0xf0000, 0x80000)]
        );
    }

    #[test]
    fn marked_rules_project_in_admission_order() {
        let mut rules = marked_fixture_rules();
        let first = rules[1].clone();
        let second = rules[2].clone();
        rules[1] = second;
        rules[2] = first;
        let inventory = marked_fixture(rules);
        assert_eq!(
            inventory.marked_rules(),
            &[(0xff0000, 0x80000), (u32::MAX, 0x80000), (0xf0000, 0x80000)]
        );
    }

    #[test]
    fn standard_table_forms_and_default_routes_reach_the_projection_in_dump_order() {
        let routes = fixture_routes();
        assert_eq!(route_proof_inventory(&routes).unwrap(), expected_prefixes());
    }

    #[test]
    fn an_invalid_main_prefix_refuses_the_projection() {
        let routes: Vec<Route> = json!([
            {"dst":"10.20.128.1/24","dev":"eth-fixture","type":"unicast","table":"main"}
        ])
        .as_array()
        .unwrap()
        .to_vec()
        .into_iter()
        .map(|value| serde_json::from_value::<Route>(value).unwrap())
        .collect();
        let error = route_proof_inventory(&routes).expect_err("an unaligned prefix must refuse");
        assert_eq!(error.to_string(), "invalid FIB destination");
    }

    #[test]
    fn an_unparseable_destination_refuses_the_projection() {
        let routes: Vec<Route> = json!([
            {"dst":"not-a-prefix","dev":"eth-fixture","type":"unicast","table":"main"}
        ])
        .as_array()
        .unwrap()
        .to_vec()
        .into_iter()
        .map(|value| serde_json::from_value::<Route>(value).unwrap())
        .collect();
        let error = route_proof_inventory(&routes).expect_err("a garbage destination must refuse");
        assert_eq!(error.to_string(), "invalid FIB address");
    }

    #[test]
    fn the_two_projections_reach_one_plan_with_both_zones() {
        let inventory = marked_fixture(marked_fixture_rules());
        let predicates = inventory.marked_rules().to_vec();

        let routes = fixture_routes();
        let protected = [PROTECTED];
        let projected = route_proof_inventory(&routes).unwrap();
        let plan = RouteProofPlan::new(&protected, &projected, &predicates, Some(EGRESS)).unwrap();

        let mut tunnel: std::collections::BTreeSet<Ipv4Addr> = std::collections::BTreeSet::new();
        let mut egress_zone: std::collections::BTreeSet<Ipv4Addr> =
            std::collections::BTreeSet::new();
        for item in plan.iter() {
            match item {
                PlanItem::Tunnel { address, .. } => {
                    tunnel.insert(address);
                }
                PlanItem::Egress { address, .. } => {
                    egress_zone.insert(address);
                }
            }
        }
        let expected: std::collections::BTreeSet<Ipv4Addr> = [
            "10.20.0.0",
            "10.20.8.0",
            "10.20.9.0",
            "10.20.16.0",
            "10.20.17.0",
            "10.20.32.7",
            "10.20.32.8",
            "10.20.33.9",
            "10.20.33.10",
            "10.20.48.0",
            "10.20.49.0",
            "10.20.64.0",
            "10.20.65.0",
        ]
        .into_iter()
        .map(|text| text.parse().unwrap())
        .collect();
        assert_eq!(tunnel, expected);
        assert_eq!(egress_zone.len(), 1);
        assert!(egress_zone.contains(&EGRESS));
    }
}
