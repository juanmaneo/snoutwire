// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::collections::BTreeMap;

use crate::error::CoresError;

/// The usable logical CPUs grouped by physical core. The OS adapter supplies
/// the sibling list for each usable CPU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Topology {
    physical: Vec<Vec<usize>>,
}

impl Topology {
    pub fn read() -> Result<Self, CoresError> {
        let usable: Vec<usize> = core_affinity::get_core_ids()
            .unwrap_or_default()
            .into_iter()
            .map(|core| core.id)
            .collect();
        from_sibling_lists(snoutwire_nic_hal::cpu_sibling_lists(&usable))
    }

    /// Groups `(cpu, siblings)` pairs by their sibling lists. The physical
    /// cores come out ordered by their sibling lists, so the lowest CPU of
    /// each comes first.
    pub fn from_siblings(cpus: impl IntoIterator<Item = (usize, Vec<usize>)>) -> Self {
        let mut groups: BTreeMap<Vec<usize>, Vec<usize>> = BTreeMap::new();
        for (cpu, mut siblings) in cpus {
            siblings.sort_unstable();
            siblings.dedup();
            groups.entry(siblings).or_default().push(cpu);
        }
        let physical = groups
            .into_values()
            .map(|mut cpus| {
                cpus.sort_unstable();
                cpus
            })
            .collect();
        Self { physical }
    }

    pub fn physical_cores(&self) -> &[Vec<usize>] {
        &self.physical
    }

    /// The cores to measure for `workers` workers: one logical CPU per
    /// physical core while the workers fit, so that no two of them share a
    /// physical core; every logical CPU otherwise.
    pub fn candidates(&self, workers: usize) -> Vec<usize> {
        if workers <= self.physical.len() {
            self.physical
                .iter()
                .filter_map(|cpus| cpus.first().copied())
                .collect()
        } else {
            let mut all: Vec<usize> = self.physical.iter().flatten().copied().collect();
            all.sort_unstable();
            all
        }
    }
}

fn from_sibling_lists(
    lists: Result<Vec<(usize, String)>, snoutwire_nic_hal::CpuTopologyError>,
) -> Result<Topology, CoresError> {
    let lists = lists.map_err(|error| CoresError::Topology {
        cpu: error.cpu,
        reason: error.reason,
    })?;
    lists
        .into_iter()
        .map(|(cpu, siblings)| parse_list(&siblings).map(|siblings| (cpu, siblings)))
        .collect::<Result<Vec<_>, _>>()
        .map(Topology::from_siblings)
}

/// Parses a kernel CPU list such as `0`, `0,8` or `0-1,8-9`.
pub fn parse_list(text: &str) -> Result<Vec<usize>, CoresError> {
    let trimmed = text.trim();
    let parse = |part: &str| {
        part.trim().parse::<usize>().map_err(|_| CoresError::Parse {
            text: trimmed.to_owned(),
        })
    };
    let mut cpus = Vec::new();
    for part in trimmed.split(',') {
        match part.split_once('-') {
            Some((low, high)) => {
                let (low, high) = (parse(low)?, parse(high)?);
                if low > high {
                    return Err(CoresError::Parse {
                        text: trimmed.to_owned(),
                    });
                }
                cpus.extend(low..=high);
            }
            None => cpus.push(parse(part)?),
        }
    }
    Ok(cpus)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_maps_a_platform_topology_error_to_the_cpu_error() {
        let error = from_sibling_lists(Err(snoutwire_nic_hal::CpuTopologyError {
            cpu: 4,
            reason: "unreadable".into(),
        }))
        .expect_err("failed topology read");
        assert_eq!(
            error,
            CoresError::Topology {
                cpu: 4,
                reason: "unreadable".into(),
            }
        );
    }

    #[test]
    fn read_parses_and_groups_platform_sibling_lists() {
        let topology = from_sibling_lists(Ok(vec![
            (0, "0,4".into()),
            (4, "0,4".into()),
            (1, "1,5".into()),
        ]))
        .expect("sibling lists");
        assert_eq!(topology.physical_cores(), &[vec![0, 4], vec![1]]);
    }

    #[test]
    fn read_rejects_a_platform_sibling_list_that_is_not_a_cpu_list() {
        let error = from_sibling_lists(Ok(vec![(0, "not a list".into())]))
            .expect_err("invalid sibling list");
        assert_eq!(
            error,
            CoresError::Parse {
                text: "not a list".into(),
            }
        );
    }
}
