// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
#[path = "common/output.rs"]
mod output;

use snoutwire::AppError;
use snoutwire::cores_cmd::{cores, measure_cores, report};
use snoutwire_cpu_cores::{CoresError, Matrix, Topology};

use output::FailAfter;

fn matrix() -> Matrix {
    Matrix::from_fn(
        vec![3, 5],
        |row, column| {
            if row == column { 0.0 } else { 100.0 }
        },
    )
}

#[test]
fn the_matrix_is_printed_before_the_placement() {
    let mut out = FailAfter::unlimited();
    assert_eq!(report(&matrix(), 2, true, &mut out), Ok(()));
    let text = out.text();
    assert!(
        text.starts_with("one-way latency in nanoseconds\n"),
        "{text}"
    );
    assert_eq!(text.lines().count(), 5, "{text}");
    let last = text.lines().last().expect("a placement line");
    assert!(
        last.starts_with("cores = [") && last.ends_with(']'),
        "{last}"
    );
}

#[test]
fn without_the_matrix_only_the_placement_is_printed() {
    let mut out = FailAfter::unlimited();
    assert_eq!(report(&matrix(), 2, false, &mut out), Ok(()));
    assert!(out.text().starts_with("cores = ["), "{}", out.text());
    assert_eq!(out.text().lines().count(), 1);
}

#[test]
fn a_closed_output_fails_at_every_write_of_the_report() {
    let mut full = FailAfter::unlimited();
    assert_eq!(report(&matrix(), 2, true, &mut full), Ok(()));
    let len = full.written().len();
    for budget in 0..len {
        let mut out = FailAfter::bytes(budget);
        assert_eq!(
            report(&matrix(), 2, true, &mut out),
            Err(AppError::Io("writer closed".to_owned())),
            "budget {budget}"
        );
    }
}

#[test]
fn more_workers_than_cores_is_an_error() {
    let mut out = FailAfter::unlimited();
    assert!(report(&matrix(), 3, false, &mut out).is_err());
    assert!(out.written().is_empty());
}

#[test]
fn a_topology_that_cannot_be_read_is_reported_before_anything_is_measured() {
    let mut out = FailAfter::unlimited();
    let error = CoresError::Topology {
        cpu: 0,
        reason: "no sysfs".to_owned(),
    };
    assert_eq!(
        measure_cores(Err(error.clone()), 1, 10, false, &mut out),
        Err(AppError::Cores(error))
    );
    assert!(out.written().is_empty());
}

fn single_core_topology() -> (usize, Topology) {
    let topology = Topology::read().expect("read the host CPU topology");
    let candidates = topology.candidates(1);
    let core = *candidates.first().expect("at least one usable CPU");
    (core, Topology::from_siblings([(core, vec![core])]))
}

#[test]
fn measured_core_is_printed_as_a_placement() {
    let (core, single) = single_core_topology();
    let mut out = FailAfter::unlimited();
    measure_cores(Ok(single), 1, 1, false, &mut out).expect("measure and print one core");
    assert_eq!(
        out.text(),
        format!("cores = [{core}]\n"),
        "the measured core must be printed"
    );
}

#[test]
fn measured_core_reports_output_failure() {
    let (_, single) = single_core_topology();
    let mut out = FailAfter::bytes(0);
    assert_eq!(
        measure_cores(Ok(single), 1, 1, false, &mut out),
        Err(AppError::Io("writer closed".to_owned())),
        "a failed placement write must be reported"
    );
}

#[test]
fn zero_rounds_is_an_error_before_anything_is_measured() {
    let mut out = FailAfter::unlimited();
    assert!(cores(1, 0, false, &mut out).is_err());
    assert!(out.written().is_empty());
}
