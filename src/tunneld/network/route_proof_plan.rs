use super::mark_partition::{MarkPartition, ResultWitness};
use super::route_probe_destinations::route_probe_destinations;
use std::io;
use std::net::Ipv4Addr;

#[allow(dead_code)]
const MAX_QUERIES: usize = 130;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PlanItem {
    Tunnel { address: Ipv4Addr, mark: u32 },
    Egress { address: Ipv4Addr, mark: u32 },
}

#[allow(dead_code)]
#[derive(Debug)]
pub(crate) struct RouteProofPlan {
    results: Vec<ResultWitness>,
    destinations: Vec<Ipv4Addr>,
    egress: Option<Ipv4Addr>,
}

impl RouteProofPlan {
    #[allow(dead_code)]
    pub(crate) fn new(
        protected: &[(u32, u8)],
        inventory: &[(u32, u8)],
        predicates: &[(u32, u32)],
        egress: Option<Ipv4Addr>,
    ) -> io::Result<Self> {
        Self::with_limit(protected, inventory, predicates, egress, MAX_QUERIES)
    }

    fn with_limit(
        protected: &[(u32, u8)],
        inventory: &[(u32, u8)],
        predicates: &[(u32, u32)],
        egress: Option<Ipv4Addr>,
        max_queries: usize,
    ) -> io::Result<Self> {
        let partition = MarkPartition::partition(predicates)?;
        let classes = partition.results.len();
        let egress_queries = if egress.is_some() { classes } else { 0 };
        if egress_queries > max_queries {
            return Err(invalid("route proof plan: too many queries"));
        }
        // The aggregate ceiling is spent by the egress proof first — one query per
        // class, the zero class included — and the remaining balance is divided
        // evenly across the classes before the tunnel witnesses are generated,
        // so the candidate set fits inside it.
        let per_class = (max_queries - egress_queries) / classes;
        let destinations = route_probe_destinations(protected, inventory, per_class)?;
        Ok(Self {
            results: partition.results,
            destinations,
            egress,
        })
    }

    #[allow(dead_code)]
    pub(crate) fn iter(&self) -> impl Iterator<Item = PlanItem> + '_ {
        self.results.iter().flat_map(|witness| {
            let mark = witness.witness;
            self.destinations
                .iter()
                .map(move |&address| PlanItem::Tunnel { address, mark })
                .chain(
                    self.egress
                        .map(move |address| PlanItem::Egress { address, mark }),
                )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROTECTED: [(u32, u8); 1] = [(0x0A140000, 16)];
    const DEFAULT_TABLE_INVENTORY: [(u32, u8); 1] = [(0x0A148000, 17)];
    const PREDICATES: [(u32, u32); 2] = [(0x10, 0x10), (0x20, 0x20)];
    const FIRST_DESTINATION: Ipv4Addr = Ipv4Addr::new(10, 20, 0, 0);
    const SECOND_DESTINATION: Ipv4Addr = Ipv4Addr::new(10, 20, 128, 0);
    const EGRESS: Ipv4Addr = Ipv4Addr::new(10, 20, 0, 0);
    const WITNESSES: [u32; 4] = [0x0, 0x10, 0x20, 0x30];

    fn plan_at(limit: usize, egress: Option<Ipv4Addr>) -> io::Result<RouteProofPlan> {
        RouteProofPlan::with_limit(
            &PROTECTED,
            &DEFAULT_TABLE_INVENTORY,
            &PREDICATES,
            egress,
            limit,
        )
    }

    fn items(plan: &RouteProofPlan) -> Vec<PlanItem> {
        plan.iter().collect()
    }

    fn expected_items() -> Vec<PlanItem> {
        let mut expected = Vec::new();
        for &mark in &WITNESSES {
            expected.push(PlanItem::Tunnel {
                address: FIRST_DESTINATION,
                mark,
            });
            expected.push(PlanItem::Tunnel {
                address: SECOND_DESTINATION,
                mark,
            });
            expected.push(PlanItem::Egress {
                address: FIRST_DESTINATION,
                mark,
            });
        }
        expected
    }

    #[test]
    fn the_product_covers_every_class_destination_and_egress() {
        let plan = RouteProofPlan::new(
            &PROTECTED,
            &DEFAULT_TABLE_INVENTORY,
            &PREDICATES,
            Some(EGRESS),
        )
        .unwrap();
        let collected = items(&plan);
        assert_eq!(collected, expected_items());
        let zero_tunnel: Vec<_> = collected
            .iter()
            .filter(|item| matches!(item, PlanItem::Tunnel { mark: 0, .. }))
            .collect();
        let zero_egress: Vec<_> = collected
            .iter()
            .filter(|item| matches!(item, PlanItem::Egress { mark: 0, .. }))
            .collect();
        assert_eq!(zero_tunnel.len(), 2);
        assert_eq!(zero_egress.len(), 1);
        let same_address_roles: Vec<_> = collected
            .iter()
            .filter(|item| match item {
                PlanItem::Tunnel { address, .. } => *address == FIRST_DESTINATION,
                PlanItem::Egress { address, .. } => *address == FIRST_DESTINATION,
            })
            .collect();
        assert_eq!(same_address_roles.len(), 8);
    }

    #[test]
    fn the_exact_ceiling_is_accepted_and_one_past_refuses() {
        let exact = plan_at(12, Some(EGRESS)).unwrap();
        assert_eq!(items(&exact).len(), 12);
        let error = plan_at(11, Some(EGRESS)).expect_err("one past must refuse");
        assert_eq!(
            error.to_string(),
            "route probe destinations: too many probes"
        );

        let exact = plan_at(8, None).unwrap();
        assert_eq!(items(&exact).len(), 8);
        let error = plan_at(7, None).expect_err("one past must refuse");
        assert_eq!(
            error.to_string(),
            "route probe destinations: too many probes"
        );
    }

    #[test]
    fn egress_alone_may_exceed_the_aggregate_budget() {
        let error = plan_at(3, Some(EGRESS)).expect_err("egress alone may exceed the ceiling");
        assert_eq!(error.to_string(), "route proof plan: too many queries");
    }

    #[test]
    fn an_empty_domain_is_an_empty_plan() {
        let plan = RouteProofPlan::with_limit(&[], &[], &PREDICATES, None, 130).unwrap();
        assert!(items(&plan).is_empty());
    }

    #[test]
    fn an_egress_only_plan_carries_one_item_per_class() {
        let plan = RouteProofPlan::with_limit(&[], &[], &PREDICATES, Some(EGRESS), 130).unwrap();
        let collected = items(&plan);
        let expected: Vec<PlanItem> = WITNESSES
            .iter()
            .map(|&mark| PlanItem::Egress {
                address: EGRESS,
                mark,
            })
            .collect();
        assert_eq!(collected, expected);
    }

    #[test]
    fn duplicated_predicates_collapse_to_the_same_plan() {
        let duplicated = [0x10, 0x20, 0x10, 0x20];
        let predicates: Vec<(u32, u32)> = duplicated.iter().map(|&value| (value, value)).collect();
        let plan = RouteProofPlan::with_limit(
            &PROTECTED,
            &DEFAULT_TABLE_INVENTORY,
            &predicates,
            Some(EGRESS),
            130,
        )
        .unwrap();
        let reference = RouteProofPlan::with_limit(
            &PROTECTED,
            &DEFAULT_TABLE_INVENTORY,
            &PREDICATES,
            Some(EGRESS),
            130,
        )
        .unwrap();
        assert_eq!(items(&plan), items(&reference));
        assert_eq!(items(&plan).len(), 12);
    }

    #[test]
    fn an_invalid_prefix_is_reported_unchanged() {
        let unaligned =
            RouteProofPlan::with_limit(&[(0x0A140001, 16)], &[], &PREDICATES, None, 130)
                .expect_err("unaligned networks must refuse");
        assert_eq!(
            unaligned.to_string(),
            "route probe destinations: unaligned network"
        );
        let out_of_range =
            RouteProofPlan::with_limit(&[], &[(0x0A140000, 33)], &PREDICATES, None, 130)
                .expect_err("out-of-range prefixes must refuse");
        assert_eq!(
            out_of_range.to_string(),
            "route probe destinations: prefix length out of range"
        );
    }

    #[test]
    fn a_partition_failure_is_reported_unchanged() {
        let error = RouteProofPlan::with_limit(
            &PROTECTED,
            &DEFAULT_TABLE_INVENTORY,
            &[(0x0, 0x0)],
            None,
            130,
        )
        .expect_err("a partition failure must refuse");
        assert_eq!(error.to_string(), "mark partition: zero mask");
    }

    #[test]
    fn one_predicate_with_sixty_four_destinations_fills_the_ceiling() {
        let protected: Vec<(u32, u8)> =
            (0..64u32).map(|k| (0x0A000000 + k * 0x10000, 24)).collect();
        let egress = Ipv4Addr::new(192, 0, 2, 20);
        let plan = RouteProofPlan::new(&protected, &[], &[(0x10, 0x10)], Some(egress)).unwrap();
        assert_eq!(items(&plan).len(), 130);
        let error = RouteProofPlan::with_limit(&protected, &[], &[(0x10, 0x10)], Some(egress), 129)
            .expect_err("one past the ceiling must refuse");
        assert_eq!(
            error.to_string(),
            "route probe destinations: too many probes"
        );
    }
}
