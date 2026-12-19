// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use snoutwire_core::{Clock, Func, FuncExt, HopRx, Named, Source, hop};

use crate::error::WorkerError;
use crate::stats::NodeStats;
use crate::worker::{IdlePolicy, Spawnable, Worker, WorkerOptions};
use crate::workers::Workers;

/// The workers of one lane, built in the order their frames take. Each worker
/// hands its frames to the next through a hop of `capacity` frames.
pub struct Chain<C> {
    name: &'static str,
    input: HopRx,
    capacity: usize,
    idle: IdlePolicy,
    workers: Vec<Box<dyn Spawnable<C>>>,
}

impl<C: Clock + 'static> Chain<C> {
    /// A lane that starts with `source`, one worker of its own.
    #[must_use]
    pub fn start<S: Source + Send + 'static>(
        name: &'static str,
        capacity: usize,
        idle: IdlePolicy,
        source: Named<S>,
    ) -> Self {
        let (output, input) = hop(capacity);
        let first = Worker::new(source.name(), source, output)
            .with_options(WorkerOptions { core: None, idle });
        Self {
            name,
            input,
            capacity,
            idle,
            workers: vec![Box::new(first)],
        }
    }

    /// Adds `func` after the last worker. An absent function adds neither a
    /// worker nor a hop, so the frames pass on as they are.
    #[must_use]
    pub fn then<F: Func + Send + 'static>(mut self, func: Option<Named<F>>) -> Self {
        let Some(func) = func else {
            return self;
        };
        let (output, next) = hop(self.capacity);
        let input = std::mem::replace(&mut self.input, next);
        let worker =
            Worker::new(func.name(), input, func.then(output)).with_options(self.unpinned());
        self.workers.push(Box::new(worker));
        self
    }

    /// Ends the lane with `func`, which takes the frames the chain hands on
    /// and transmits or discards them.
    #[must_use]
    pub fn end<F: Func + Send + 'static>(mut self, func: Named<F>) -> Lane<C> {
        let options = self.unpinned();
        let worker = Worker::new(func.name(), self.input, func).with_options(options);
        self.workers.push(Box::new(worker));
        Lane {
            name: self.name,
            workers: self.workers,
        }
    }

    fn unpinned(&self) -> WorkerOptions {
        WorkerOptions {
            core: None,
            idle: self.idle,
        }
    }
}

/// A finished lane: its workers, ready to be pinned, stepped or spawned.
pub struct Lane<C> {
    name: &'static str,
    workers: Vec<Box<dyn Spawnable<C>>>,
}

impl<C: Clock + 'static> Lane<C> {
    #[must_use]
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// Gives each worker, in order, the next core of `cores`. A worker that
    /// finds no core left stays unpinned.
    pub fn pin(&mut self, cores: &mut impl Iterator<Item = usize>) {
        for worker in &mut self.workers {
            worker.pin(cores.next());
        }
    }

    /// One pass of every worker, in the order they were built. A frame handed
    /// on by one worker is taken by the next in the same pass. Returns the
    /// frames the lane took from its source.
    pub fn step(&mut self, now_ns: u64) -> u64 {
        let mut workers = self.workers.iter_mut();
        let taken = workers.next().map_or(0, |first| first.step(now_ns));
        for worker in workers {
            worker.step(now_ns);
        }
        taken
    }

    #[must_use]
    pub fn stats(&self) -> Vec<NodeStats> {
        self.workers
            .iter()
            .flat_map(|worker| worker.stats())
            .collect()
    }

    pub fn spawn(self, workers: &mut Workers<C>) -> Result<(), WorkerError> {
        for worker in self.workers {
            worker.spawn(workers)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Arc;

    use snoutwire_core::{Discard, Emitter, ManualClock, Named, Source, Unconnected};

    use super::{Chain, IdlePolicy, Lane};
    use crate::{WorkerError, Workers};

    type TestClock = Arc<ManualClock>;

    struct EmptySource;

    impl Source for EmptySource {
        fn poll<E: Emitter>(&mut self, _now_ns: u64, _out: &mut E) -> u64 {
            0
        }
    }

    fn lane(worker_name: &'static str) -> Lane<TestClock> {
        Chain::start(
            "lane",
            1,
            IdlePolicy::Yield,
            Named::new(worker_name, EmptySource),
        )
        .end(Named::new("sink", Discard::default()))
    }

    #[test]
    fn spawn_reports_thread_creation_failure_for_the_same_lane_type_as_success() {
        let mut successful_workers = Workers::new(Arc::new(ManualClock::new(0)));
        let successful: Lane<TestClock> = lane("source");
        successful
            .spawn(&mut successful_workers)
            .expect("valid worker names start");
        assert_eq!(successful_workers.stop(), Ok(()));

        let mut failed_workers = Workers::new(Arc::new(ManualClock::new(0)));
        let invalid: Lane<TestClock> = lane("source\0invalid");
        assert!(matches!(
            invalid.spawn(&mut failed_workers),
            Err(WorkerError::ThreadSpawn { worker, .. }) if worker == "source\0invalid"
        ));
        assert_eq!(failed_workers.stop(), Ok(()));
    }

    #[test]
    fn an_empty_source_emits_no_frames() {
        let mut out = Unconnected::default();
        assert_eq!(EmptySource.poll(0, &mut out), 0);
        assert_eq!(out.dropped(), 0);
    }
}
