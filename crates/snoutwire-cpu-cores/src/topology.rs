// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use core_affinity::CoreId;

use crate::error::CoresError;

/// The usable logical CPUs grouped by physical core. Two logical CPUs share a
/// physical core when the kernel lists the same hardware threads for both in
/// `thread_siblings_list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Topology {
    physical: Vec<Vec<usize>>,
}

impl Topology {
    pub fn read() -> Result<Self, CoresError> {
        read_from(Path::new("/sys/devices/system/cpu"))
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

fn read_from(root: &Path) -> Result<Topology, CoresError> {
    let usable = core_affinity::get_core_ids().unwrap_or_default();
    let mut cpus = Vec::with_capacity(usable.len());
    for CoreId { id } in usable {
        let path = root.join(format!("cpu{id}/topology/thread_siblings_list"));
        let text = fs::read_to_string(path).map_err(|error| CoresError::Topology {
            cpu: id,
            reason: error.to_string(),
        })?;
        cpus.push((id, parse_list(&text)?));
    }
    Ok(Topology::from_siblings(cpus))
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

    fn temp_root(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("snoutwire-{name}-{}", std::process::id()))
    }

    fn write_siblings(root: &Path, cpu: usize, text: &str) {
        let dir = root.join(format!("cpu{cpu}/topology"));
        fs::create_dir_all(&dir).expect("temporary sysfs directory");
        fs::write(dir.join("thread_siblings_list"), text).expect("temporary sysfs file");
    }

    #[test]
    fn read_reports_a_missing_sysfs_topology_file() {
        let root = temp_root("missing");
        let error = read_from(&root).expect_err("missing sysfs entry must fail");
        assert!(matches!(error, CoresError::Topology { .. }));
    }

    #[test]
    fn read_groups_the_siblings_of_every_usable_cpu() {
        let usable: Vec<usize> = core_affinity::get_core_ids()
            .unwrap_or_default()
            .into_iter()
            .map(|core| core.id)
            .collect();
        let root = temp_root("siblings");
        for &cpu in &usable {
            write_siblings(&root, cpu, &format!("{cpu}\n"));
        }
        let topology = read_from(&root).expect("every sibling list is readable");
        let mut covered: Vec<usize> = topology.physical_cores().concat();
        covered.sort_unstable();
        assert_eq!(covered, usable);
    }

    #[test]
    fn read_rejects_a_sibling_list_that_is_not_a_cpu_list() {
        let cpu = core_affinity::get_core_ids()
            .unwrap_or_default()
            .first()
            .map(|core| core.id)
            .expect("the test host runs on at least one usable CPU");
        let root = temp_root("garbage");
        write_siblings(&root, cpu, "not a list");
        let error = read_from(&root).expect_err("garbage sibling list must fail");
        assert!(matches!(error, CoresError::Parse { .. }));
    }
}
