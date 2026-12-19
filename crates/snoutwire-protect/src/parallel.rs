// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use rayon::prelude::*;

// Fewest frames of a burst that are worth handing to several cores. Waking
// the workers and collecting them again costs tens of microseconds, which a
// burst pays back only from some hundreds of frames on; below that, one core
// does the burst faster than any number of them.
pub const PARALLEL_FROM: usize = 512;

// The cores a function may spread a burst over: a thread pool of its own, so
// that the function never competes with the rest of the process for the global
// one, or none, which is one core, the thread of the worker.
pub struct Workers {
    pool: Option<rayon::ThreadPool>,
}

impl Workers {
    // `threads` workers, or none for one thread or fewer. A pool the system
    // fails to start leaves the function on the thread of its worker, slower and
    // otherwise unchanged; `count` says which it got.
    #[must_use]
    pub fn new(threads: usize) -> Self {
        let pool = (threads > 1)
            .then(|| {
                rayon::ThreadPoolBuilder::new()
                    .num_threads(threads)
                    .thread_name(|index| format!("snoutwire-protect-{index}"))
                    .build()
            })
            .and_then(Result::ok);
        Self { pool }
    }

    // The threads that work on a burst, the worker's own when it is one.
    #[must_use]
    pub fn count(&self) -> usize {
        self.pool
            .as_ref()
            .map_or(1, rayon::ThreadPool::current_num_threads)
    }

    // `work` over `items` and the `slots` beside them. A burst of
    // `PARALLEL_FROM` frames or more is cut into pieces for the workers; any
    // other is one piece, on this thread. The slots of a piece are those of
    // its items, so the results are where they would be without the workers.
    pub fn run<T: Sync, U: Send>(
        &self,
        items: &[T],
        slots: &mut [U],
        work: impl Fn(&[T], &mut [U]) + Sync,
    ) {
        let count = items.len().min(slots.len());
        let (items, slots) = (&items[..count], &mut slots[..count]);
        match &self.pool {
            Some(pool) if count >= PARALLEL_FROM => {
                // Two pieces for each worker, so that one that is slowed
                // down by a busy core is made up for by the others.
                let piece = count.div_ceil(2 * pool.current_num_threads());
                pool.install(|| {
                    items
                        .par_chunks(piece)
                        .zip(slots.par_chunks_mut(piece))
                        .for_each(|(items, slots)| work(items, slots));
                });
            }
            _ => work(items, slots),
        }
    }
}

impl Default for Workers {
    fn default() -> Self {
        Self::new(1)
    }
}
