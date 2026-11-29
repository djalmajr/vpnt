//! Private, finite partition of positive IPv4 mark predicates.
//!
//! Predicates have the shape `mark & mask == value & mask` over u32 synthetic
//! values. This module is not wired into production yet: it is consumed by a
//! later slice (C2) that composes the partition for route verification.
//! Nothing here queries, interprets or changes the kernel.

use std::collections::{BTreeMap, BTreeSet};
use std::io;

const MAX_ENTRIES: usize = 32;
const MAX_CUBES: u64 = 512;
const MAX_RESULTS: usize = 64;

/// One output entry: the result vector plus a single witness mark.
// Not wired into production yet: consumed by the C2 composition slice.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ResultWitness {
    /// Bit i set iff canonical predicate i matched at the witness mark.
    pub vector: u32,
    /// A mark that realizes the vector (the least mark in the class).
    pub witness: u32,
}

/// The finite partition of the predicate set.
///
/// `results` holds one entry per distinct result vector, in ascending order of
/// the vector. The zero vector (the class of the zero mark, with witness 0)
/// is always present as long as the input is valid.
// Not wired into production yet: consumed by the C2 composition slice.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MarkPartition {
    pub results: Vec<ResultWitness>,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Number of distinct result vectors across the given cubes.
fn distinct_results(cubes: &[(u32, u32)], canonical: &[(u32, u32)]) -> usize {
    let mut distinct = BTreeSet::new();
    for &(_, value) in cubes {
        let mut vector = 0u32;
        for (index, &(mask, effective)) in canonical.iter().enumerate() {
            if value & mask == effective {
                vector |= 1u32 << index as u32;
            }
        }
        distinct.insert(vector);
    }
    distinct.len()
}

impl MarkPartition {
    /// Build the partition of `predicates` (mask, value pairs over u32).
    ///
    /// Entries are normalized into (mask, value & mask) pairs; identical
    /// normalized entries collapse into a single category. The domain is all
    /// u32, including bit 31. Returns no partial output on failure.
    ///
    /// Fixed-text failures:
    /// - domain: "mark partition: zero mask",
    ///   "mark partition: effective-zero value",
    ///   "mark partition: too many entries"
    /// - budget: "mark partition: too many cubes",
    ///   "mark partition: too many distinct results"
    // Not wired into production yet: consumed by the C2 composition slice.
    #[allow(dead_code)]
    pub(crate) fn partition(predicates: &[(u32, u32)]) -> io::Result<Self> {
        if predicates.len() > MAX_ENTRIES {
            return Err(invalid("mark partition: too many entries"));
        }
        let mut canonical = BTreeSet::<(u32, u32)>::new();
        for &(mask, value) in predicates {
            if mask == 0 {
                return Err(invalid("mark partition: zero mask"));
            }
            let effective = value & mask;
            if effective == 0 {
                return Err(invalid("mark partition: effective-zero value"));
            }
            canonical.insert((mask, effective));
        }
        if canonical.is_empty() {
            return Ok(Self {
                results: vec![ResultWitness {
                    vector: 0,
                    witness: 0,
                }],
            });
        }
        let canonical: Vec<(u32, u32)> = canonical.into_iter().collect();

        // The worklist of cubes: a tuple (fixed, value) where `fixed` is the
        // set of bits pinned in the cube and `value` carries the pinned
        // values. Marks outside the cube are not enumerated; the domain is
        // covered by construction.
        let mut cubes: Vec<(u32, u32)> = vec![(0, 0)];
        for &(mask, effective) in &canonical {
            // Budgets apply before each growth: the working set holds at most
            // MAX_CUBES cubes, and the distinct-result budget is applied to
            // the current state before the entry expands.
            if cubes.len() as u64 > MAX_CUBES {
                return Err(invalid("mark partition: too many cubes"));
            }
            if distinct_results(&cubes, &canonical) > MAX_RESULTS {
                return Err(invalid("mark partition: too many distinct results"));
            }
            let mut total: u64 = 0;
            for &(fixed, value) in &cubes {
                let free = mask & !fixed;
                if free == 0 {
                    total += 1;
                    continue;
                }
                // A fixed mask bit disagreeing with the effective value makes
                // the outcome constant (false): no split.
                if (value ^ effective) & mask & fixed != 0 {
                    total += 1;
                    continue;
                }
                total += 1u64 + u64::from(free.count_ones());
            }
            if total > MAX_CUBES {
                return Err(invalid("mark partition: too many cubes"));
            }
            let mut next: Vec<(u32, u32)> = Vec::with_capacity(total as usize);
            for &(fixed, value) in &cubes {
                let free = mask & !fixed;
                if free == 0 {
                    next.push((fixed, value));
                    continue;
                }
                // A fixed mask bit disagreeing with the effective value makes
                // the outcome constant (false): no split.
                if (value ^ effective) & mask & fixed != 0 {
                    next.push((fixed, value));
                    continue;
                }
                // Intersection: pin every free mask bit to the effective
                // value.
                next.push((fixed | free, value | (effective & free)));
                // Complement chain: one disjoint cube per free bit, delimited
                // by that bit being the first one to diverge from the
                // effective value. k free bits therefore yield k + 1 cubes.
                let mut prefix_fixed = 0u32;
                let mut prefix_value = 0u32;
                for bit in 0..32 {
                    if free & (1u32 << bit) == 0 {
                        continue;
                    }
                    let eff_bit = (effective >> bit) & 1;
                    let complement_fixed = fixed | prefix_fixed | (1u32 << bit);
                    let complement_value =
                        value | prefix_value | if eff_bit == 0 { 1u32 << bit } else { 0 };
                    next.push((complement_fixed, complement_value));
                    prefix_fixed |= 1u32 << bit;
                    if eff_bit == 1 {
                        prefix_value |= 1u32 << bit;
                    }
                }
            }
            // Distinct results (zero class included) after the split.
            if distinct_results(&next, &canonical) > MAX_RESULTS {
                return Err(invalid("mark partition: too many distinct results"));
            }
            cubes = next;
        }

        // One witness per distinct vector: the least mark in the class.
        let mut by_vector = BTreeMap::<u32, u32>::new();
        for &(_, value) in &cubes {
            let mut vector = 0u32;
            for (index, &(mask, effective)) in canonical.iter().enumerate() {
                if value & mask == effective {
                    vector |= 1u32 << index as u32;
                }
            }
            by_vector
                .entry(vector)
                .and_modify(|witness| *witness = (*witness).min(value))
                .or_insert(value);
        }
        let results = by_vector
            .into_iter()
            .map(|(vector, witness)| ResultWitness { vector, witness })
            .collect();
        Ok(Self { results })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn partition(entries: &[(u32, u32)]) -> MarkPartition {
        MarkPartition::partition(entries).expect("valid partition")
    }

    fn canonical(entries: &[(u32, u32)]) -> Vec<(u32, u32)> {
        let mut set = BTreeSet::new();
        for &(mask, value) in entries {
            set.insert((mask, value & mask));
        }
        set.into_iter().collect()
    }

    /// Every vector in the output appears once, is sorted, and its witness
    /// has exactly that vector when applied to the canonical predicates.
    fn check_entries(entries: &[(u32, u32)], partition: &MarkPartition) {
        let canonical = canonical(entries);
        let mut last = None;
        for entry in &partition.results {
            assert!(
                last.is_none_or(|previous| previous < entry.vector),
                "vectors are sorted and unique"
            );
            last = Some(entry.vector);
            let mut vector = 0u32;
            for (index, &(mask, effective)) in canonical.iter().enumerate() {
                if entry.witness & mask == effective {
                    vector |= 1u32 << index as u32;
                }
            }
            assert_eq!(vector, entry.vector, "witness realizes its vector");
        }
    }

    #[test]
    fn equal_mask_different_values_stay_distinguishable() {
        let entries = [(0x30, 0x10), (0x30, 0x20)];
        let partition = partition(&entries);
        check_entries(&entries, &partition);
        // Same mask, different effective values: the two categories stay
        // distinguishable (0b01 vs 0b10), and no mark can satisfy both
        // predicates on the same mask, so 0b11 is unreachable.
        assert_eq!(
            partition.results,
            vec![
                ResultWitness {
                    vector: 0,
                    witness: 0
                },
                ResultWitness {
                    vector: 0b01,
                    witness: 0x10
                },
                ResultWitness {
                    vector: 0b10,
                    witness: 0x20
                },
            ]
        );
    }

    #[test]
    fn overlapping_predicates_partial_partition() {
        // Masks 0x3 and 0x5 overlap in bit 0.
        let entries = [(0x3, 0x1), (0x5, 0x5)];
        let partition = partition(&entries);
        check_entries(&entries, &partition);
        // 0b10 (first predicate no, second yes) is reached by mark 0x7,
        // because bit 1 makes the first predicate false.
        assert_eq!(
            partition.results,
            vec![
                ResultWitness {
                    vector: 0,
                    witness: 0
                },
                ResultWitness {
                    vector: 0b01,
                    witness: 0x1
                },
                ResultWitness {
                    vector: 0b10,
                    witness: 0x7
                },
                ResultWitness {
                    vector: 0b11,
                    witness: 0x5
                },
            ]
        );
    }

    #[test]
    fn normalized_duplicates_collapse() {
        let entries = [(0x10, 0x10), (0x10, 0x30), (0x10, 0x110)];
        let partition = partition(&entries);
        check_entries(&entries, &partition);
        assert_eq!(
            partition.results,
            vec![
                ResultWitness {
                    vector: 0,
                    witness: 0
                },
                ResultWitness {
                    vector: 0b01,
                    witness: 0x10
                },
            ]
        );
    }

    #[test]
    fn empty_list_only_produces_zero() {
        let partition = partition(&[]);
        assert_eq!(
            partition.results,
            vec![ResultWitness {
                vector: 0,
                witness: 0
            }]
        );
    }

    #[test]
    fn zero_represents_its_class() {
        let entries = [(0x10, 0x10), (0x20, 0x20)];
        let partition = partition(&entries);
        assert!(
            partition
                .results
                .iter()
                .any(|entry| entry.vector == 0 && entry.witness == 0)
        );
    }

    #[test]
    fn bit_31_is_in_the_domain() {
        let entries = [(0x80000000, 0x80000000)];
        let partition = partition(&entries);
        assert_eq!(
            partition.results,
            vec![
                ResultWitness {
                    vector: 0,
                    witness: 0
                },
                ResultWitness {
                    vector: 0b01,
                    witness: 0x80000000
                },
            ]
        );
    }

    #[test]
    fn exact_mask_with_multiple_values() {
        // check_ipv4_rules defaults the mask to u32::MAX when fwmask is
        // omitted, so the partition must accept a predicate comparing all
        // 32 bits. Three distinct non-zero values on the exact mask: four
        // vectors (the zero class plus one per matching value).
        let entries = [(0xffff_ffff, 0x1), (0xffff_ffff, 0x2), (0xffff_ffff, 0x4)];
        let partition = partition(&entries);
        check_entries(&entries, &partition);
        assert_eq!(
            partition.results,
            vec![
                ResultWitness {
                    vector: 0,
                    witness: 0
                },
                ResultWitness {
                    vector: 0b001,
                    witness: 0x1
                },
                ResultWitness {
                    vector: 0b010,
                    witness: 0x2
                },
                ResultWitness {
                    vector: 0b100,
                    witness: 0x4
                },
            ]
        );
    }

    #[test]
    fn zero_mask_and_effective_zero_value_are_rejected() {
        let err = MarkPartition::partition(&[(0x0, 0x1)]).unwrap_err();
        assert_eq!(err.to_string(), "mark partition: zero mask");
        let err = MarkPartition::partition(&[(0x10, 0x20)]).unwrap_err();
        assert_eq!(err.to_string(), "mark partition: effective-zero value");
        let err = MarkPartition::partition(&[(0x10, 0x0)]).unwrap_err();
        assert_eq!(err.to_string(), "mark partition: effective-zero value");
    }

    #[test]
    fn entry_cap_is_rejected() {
        let entries = vec![(0x10, 0x10); 33];
        let err = MarkPartition::partition(&entries).unwrap_err();
        assert_eq!(err.to_string(), "mark partition: too many entries");
    }

    #[test]
    fn cube_cap_is_rejected() {
        // Six disjoint two-bit masks, each with a non-zero value: 3^5 = 243
        // cubes after the fifth split, then 3^6 = 729 planned cubes.
        let entries: Vec<(u32, u32)> = (0..6)
            .map(|i| {
                let mask = 0x3u32 << (2 * i);
                (mask, mask)
            })
            .collect();
        let err = MarkPartition::partition(&entries).unwrap_err();
        assert_eq!(err.to_string(), "mark partition: too many cubes");
    }

    #[test]
    fn distinct_results_cap_is_rejected() {
        // Seven single-bit predicates yield 2^7 = 128 distinct vectors.
        let entries: Vec<(u32, u32)> = (0..7).map(|i| (1u32 << i, 1u32 << i)).collect();
        let err = MarkPartition::partition(&entries).unwrap_err();
        assert_eq!(err.to_string(), "mark partition: too many distinct results");
    }

    #[test]
    fn accepts_the_entry_ceiling() {
        let entries: Vec<_> = (1..=32).map(|value| (0x3f, value)).collect();
        let result = partition(&entries);
        check_entries(&entries, &result);
        assert_eq!(result.results.len(), 33);
    }

    #[test]
    fn accepts_the_cube_ceiling() {
        // Three disjoint seven-bit masks produce 8 × 8 × 8 cubes
        // and only eight distinct result vectors.
        let entries: Vec<_> = (0..3)
            .map(|index| {
                let mask = 0x7f_u32 << (7 * index);
                (mask, mask)
            })
            .collect();
        let result = partition(&entries);
        check_entries(&entries, &result);
        assert_eq!(result.results.len(), 8);
    }

    #[test]
    fn accepts_the_class_ceiling() {
        let entries: Vec<_> = (0..6).map(|bit| (1u32 << bit, 1u32 << bit)).collect();
        let result = partition(&entries);
        check_entries(&entries, &result);
        assert_eq!(result.results.len(), 64);
    }

    #[test]
    fn low_bits_masks_enumerate_matching_witnesses() {
        let entries = [(0x1, 0x1), (0x2, 0x2), (0x4, 0x5)];
        let canonical = canonical(&entries);
        let partition = partition(&entries);
        let mut expected = BTreeMap::new();
        for mark in 0u32..=0x7 {
            let mut vector = 0u32;
            for (index, &(mask, effective)) in canonical.iter().enumerate() {
                if mark & mask == effective {
                    vector |= 1u32 << index as u32;
                }
            }
            expected.entry(vector).or_insert(mark);
        }
        let actual: BTreeMap<u32, u32> = partition
            .results
            .iter()
            .map(|entry| (entry.vector, entry.witness))
            .collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn four_low_bits_enumerate_matching_witnesses() {
        let entries = [(0x1, 0x1), (0x2, 0x2), (0x4, 0x4), (0x8, 0x8)];
        let canonical = canonical(&entries);
        let partition = partition(&entries);
        let mut expected = BTreeMap::new();
        for mark in 0u32..=0xf {
            let mut vector = 0u32;
            for (index, &(mask, effective)) in canonical.iter().enumerate() {
                if mark & mask == effective {
                    vector |= 1u32 << index as u32;
                }
            }
            expected.entry(vector).or_insert(mark);
        }
        let actual: BTreeMap<u32, u32> = partition
            .results
            .iter()
            .map(|entry| (entry.vector, entry.witness))
            .collect();
        assert_eq!(actual, expected);
        assert_eq!(partition.results.len(), expected.len());
    }
}
