// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
mod common;

use snoutwire_cpu_cores::{CoresError, Topology, parse_list};

use common::usable_cores;

/// Eight physical cores with two hardware threads each: cpu `i` and `i + 8`
/// share a core, as `thread_siblings_list` reports them.
fn smt_siblings() -> Vec<(usize, Vec<usize>)> {
    (0..16)
        .map(|cpu| (cpu, vec![cpu % 8, cpu % 8 + 8]))
        .collect()
}

#[test]
fn parse_list_reads_single_cpus_ranges_and_mixes_of_both() {
    assert_eq!(parse_list("0"), Ok(vec![0]));
    assert_eq!(parse_list("0,8\n"), Ok(vec![0, 8]));
    assert_eq!(parse_list("0-1"), Ok(vec![0, 1]));
    assert_eq!(parse_list("0-1,8-9\n"), Ok(vec![0, 1, 8, 9]));
}

#[test]
fn parse_list_rejects_text_that_is_not_a_cpu_list() {
    for text in ["", "x", "3-1", "0,,1", "1-", "x-1"] {
        assert!(
            matches!(parse_list(text), Err(CoresError::Parse { .. })),
            "{text:?} must not parse"
        );
    }
}

#[test]
fn physical_cores_group_hardware_threads_in_lowest_cpu_order() {
    let topology = Topology::from_siblings(smt_siblings());
    let expected: Vec<Vec<usize>> = (0..8).map(|core| vec![core, core + 8]).collect();
    assert_eq!(topology.physical_cores(), expected.as_slice());
}

#[test]
fn candidates_take_one_cpu_per_physical_core_until_workers_outnumber_them() {
    let topology = Topology::from_siblings(smt_siblings());
    assert_eq!(topology.candidates(8), (0..8).collect::<Vec<_>>());
    assert_eq!(topology.candidates(9), (0..16).collect::<Vec<_>>());
}

#[test]
fn a_machine_without_smt_has_one_candidate_per_cpu() {
    let topology = Topology::from_siblings((0..4).map(|cpu| (cpu, vec![cpu])));
    assert_eq!(topology.candidates(4), vec![0, 1, 2, 3]);
}

#[test]
fn a_sibling_outside_the_affinity_mask_stands_for_its_physical_core() {
    let usable = smt_siblings().into_iter().filter(|(cpu, _)| *cpu != 0);
    let topology = Topology::from_siblings(usable);
    assert_eq!(topology.physical_cores()[0], vec![8]);
    assert_eq!(topology.candidates(8), vec![8, 1, 2, 3, 4, 5, 6, 7]);
}

#[test]
fn read_covers_every_usable_cpu_once() {
    if usable_cores().len() < 2 {
        return;
    }
    let topology = Topology::read().expect("the sysfs topology is readable");
    let mut covered: Vec<usize> = topology
        .physical_cores()
        .iter()
        .flatten()
        .copied()
        .collect();
    let mut usable = usable_cores();
    covered.sort_unstable();
    usable.sort_unstable();
    assert_eq!(covered, usable);
}
