// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Instant;

use core_affinity::CoreId;

use crate::error::CoresError;
use crate::pin::pin_current;

/// Samples per pair. The reported latency of a pair is their median.
const SAMPLES: usize = 101;

/// Each word sits on its own 128-byte block, so that a write to one never
/// invalidates the line another thread spins on.
#[repr(align(128))]
#[derive(Default)]
struct Padded<T>(T);

#[derive(Default)]
struct Shared {
    ping: Padded<AtomicU64>,
    pong: Padded<AtomicU64>,
    /// Set by a thread that unwinds, so that its partner stops waiting for it.
    stop: Padded<AtomicBool>,
    /// The median one-way latency, as the bits of an `f64`. Written by the
    /// initiator, read once both threads have finished.
    median: AtomicU64,
}

/// Sets `stop` when the thread holding it unwinds, so the partner never waits
/// forever for a value that will not come.
struct StopOnPanic<'a>(&'a AtomicBool);

impl Drop for StopOnPanic<'_> {
    fn drop(&mut self) {
        self.0.fetch_or(thread::panicking(), Ordering::Release);
    }
}

/// The one-way latency between every pair of candidate cores, in
/// nanoseconds. Costs are addressed by the index of a core in `ids`.
#[derive(Debug, Clone, PartialEq)]
pub struct Matrix {
    ids: Vec<usize>,
    nanos: Vec<f64>,
}

impl Matrix {
    pub fn from_fn(ids: Vec<usize>, cost: impl Fn(usize, usize) -> f64) -> Self {
        let n = ids.len();
        let nanos = (0..n * n).map(|index| cost(index / n, index % n)).collect();
        Self { ids, nanos }
    }

    pub fn ids(&self) -> &[usize] {
        &self.ids
    }

    pub fn cost(&self, from: usize, to: usize) -> f64 {
        self.nanos[from * self.ids.len() + to]
    }
}

/// Measures the one-way latency between every pair of `ids` with a
/// ping-pong on a cache line. Each pair is measured once, with `rounds` round
/// trips per sample, and the result is stored in both directions.
pub fn measure(ids: &[usize], rounds: u32) -> Result<Matrix, CoresError> {
    if rounds == 0 {
        return Err(CoresError::NoRounds);
    }
    let usable = core_affinity::get_core_ids().unwrap_or_default();
    for (index, &core) in ids.iter().enumerate() {
        if !usable.contains(&CoreId { id: core }) {
            return Err(CoresError::UnknownCore { core });
        }
        if ids[..index].contains(&core) {
            return Err(CoresError::DuplicateCore { core });
        }
    }
    let n = ids.len();
    let mut nanos = vec![0.0; n * n];
    for a in 0..n {
        for b in a + 1..n {
            let one_way = measure_pair(ids[a], ids[b], rounds);
            nanos[a * n + b] = one_way;
            nanos[b * n + a] = one_way;
        }
    }
    Ok(Matrix {
        ids: ids.to_vec(),
        nanos,
    })
}

fn measure_pair(a: usize, b: usize, rounds: u32) -> f64 {
    let shared = Shared::default();
    thread::scope(|scope| {
        let _stop = StopOnPanic(&shared.stop.0);
        scope.spawn(|| respond(&shared, b, rounds));
        scope.spawn(|| initiate(&shared, a, rounds));
    });
    f64::from_bits(shared.median.load(Ordering::Acquire))
}

fn initiate(shared: &Shared, core: usize, rounds: u32) {
    let _stop = StopOnPanic(&shared.stop.0);
    pin(core);
    let mut samples = Vec::with_capacity(SAMPLES);
    let mut seq: u64 = 0;
    for _ in 0..SAMPLES {
        let started = Instant::now();
        for _ in 0..rounds {
            seq += 1;
            shared.ping.0.store(seq, Ordering::Release);
            await_value(&shared.pong.0, seq, &shared.stop.0);
        }
        let round_trip_ns = started.elapsed().as_secs_f64() * 1e9 / f64::from(rounds);
        samples.push(round_trip_ns / 2.0);
    }
    let (_, median, _) = samples.select_nth_unstable_by(SAMPLES / 2, f64::total_cmp);
    shared.median.store(median.to_bits(), Ordering::Release);
}

fn respond(shared: &Shared, core: usize, rounds: u32) {
    let _stop = StopOnPanic(&shared.stop.0);
    pin(core);
    for seq in 1..=SAMPLES as u64 * u64::from(rounds) {
        await_value(&shared.ping.0, seq, &shared.stop.0);
        shared.pong.0.store(seq, Ordering::Release);
    }
}

/// The core was listed by `measure` after a check against the affinity mask,
/// so the kernel accepts the pin unless that mask changes in the meantime. A
/// measurement taken on a core the thread is not on would be wrong, so the
/// failure stops the measurement with a panic instead of a silent result.
#[allow(clippy::expect_used)]
fn pin(core: usize) {
    pin_current(core)
        .then_some(())
        .expect("a core listed in the affinity mask accepts the pin");
}

/// Spins until `line` holds `seq`, or until the partner thread has unwound.
/// In the second case the value never comes, and the samples of this pair
/// are discarded by the panic that the scope re-raises.
fn await_value(line: &AtomicU64, seq: u64, stop: &AtomicBool) {
    while line.load(Ordering::Acquire) != seq && !stop.load(Ordering::Acquire) {
        std::hint::spin_loop();
    }
}
