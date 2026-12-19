// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
mod common;

use snoutwire_cpu_cores::{CoresError, measure};

use common::usable_cores;

#[test]
fn a_sample_needs_at_least_one_round_trip() {
    assert_eq!(measure(&[0, 1], 0), Err(CoresError::NoRounds));
}

#[test]
fn a_core_outside_the_affinity_mask_is_unknown() {
    assert_eq!(
        measure(&[1_000_000], 1),
        Err(CoresError::UnknownCore { core: 1_000_000 })
    );
}

#[test]
fn a_core_can_be_listed_only_once() {
    let Some(&core) = usable_cores().first() else {
        return;
    };
    assert_eq!(
        measure(&[core, core], 1),
        Err(CoresError::DuplicateCore { core })
    );
}

#[test]
fn a_pair_of_usable_cores_has_a_positive_symmetric_latency() {
    let cores = usable_cores();
    if cores.len() < 2 {
        return;
    }
    let pair = &cores[..2];
    let matrix = measure(pair, 100).expect("the pair is measured");
    assert_eq!(matrix.ids(), pair);
    assert_eq!(matrix.cost(0, 0), 0.0);
    assert_eq!(matrix.cost(1, 1), 0.0);
    assert!(matrix.cost(0, 1).is_finite() && matrix.cost(0, 1) > 0.0);
    assert_eq!(matrix.cost(0, 1), matrix.cost(1, 0));
}
