// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::io::{self, Write};

use snoutwire_cpu_cores::{CoresError, Matrix, Topology, measure, place};

use crate::error::AppError;

/// Measures the candidate cores and prints the cores for `workers` workers, as
/// a `cores` list that can be pasted into the configuration.
pub fn cores(
    workers: usize,
    rounds: u32,
    matrix: bool,
    out: &mut dyn Write,
) -> Result<(), AppError> {
    measure_cores(Topology::read(), workers, rounds, matrix, out)
}

/// Takes the topology as it was read, so that a topology that cannot be read
/// is reported before any core is measured.
pub fn measure_cores(
    topology: Result<Topology, CoresError>,
    workers: usize,
    rounds: u32,
    matrix: bool,
    out: &mut dyn Write,
) -> Result<(), AppError> {
    let topology = topology?;
    let measured = measure(&topology.candidates(workers), rounds)?;
    report(&measured, workers, matrix, out)
}

/// Prints the matrix when asked, then the placement of `workers` workers on
/// the measured cores.
pub fn report(
    measured: &Matrix,
    workers: usize,
    matrix: bool,
    out: &mut dyn Write,
) -> Result<(), AppError> {
    if matrix {
        write_matrix(measured, out)?;
    }
    let placed = place(measured, workers)?;
    writeln!(out, "cores = {placed:?}")?;
    Ok(())
}

fn write_matrix(matrix: &Matrix, out: &mut dyn Write) -> io::Result<()> {
    let ids = matrix.ids();
    writeln!(out, "one-way latency in nanoseconds")?;
    write!(out, "{:>6}", "")?;
    for id in ids {
        write!(out, "{id:>7}")?;
    }
    writeln!(out)?;
    for (row, id) in ids.iter().enumerate() {
        write!(out, "{id:>6}")?;
        for column in 0..ids.len() {
            write!(out, "{:>7.1}", matrix.cost(row, column))?;
        }
        writeln!(out)?;
    }
    Ok(())
}
