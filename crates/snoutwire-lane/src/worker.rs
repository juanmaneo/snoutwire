// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use snoutwire_core::{Clock, Func, NS_PER_MS, Report, Route, Source, Unconnected};
use snoutwire_cpu_cores::pin_current;

use crate::error::WorkerError;
use crate::stats::{Collector, NodeStats};
use crate::workers::Workers;

pub const METRICS_PUBLISH_NS: u64 = 100 * NS_PER_MS;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IdlePolicy {
    Spin,
    #[default]
    Yield,
    Sleep {
        ns: u64,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WorkerOptions {
    pub core: Option<usize>,
    pub idle: IdlePolicy,
}

/// One function on its own thread. Each pass polls the source, applying every
/// frame it yields to the function, then ticks the function. A pass that
/// polled nothing idles.
pub struct Worker<S, F> {
    pub(crate) name: &'static str,
    source: S,
    func: F,
    unconnected: Unconnected,
    polls: u64,
    pinned: bool,
    pub(crate) options: WorkerOptions,
    pub(crate) published: Arc<Mutex<Vec<NodeStats>>>,
}

impl<S: Source, F: Func> Worker<S, F> {
    // The initial publication gives the worker its node before its thread
    // runs, so that a snapshot names it from the start.
    #[must_use]
    pub fn new(name: &'static str, source: S, func: F) -> Self {
        let worker = Self {
            name,
            source,
            func,
            unconnected: Unconnected::default(),
            polls: 0,
            pinned: false,
            options: WorkerOptions::default(),
            published: Arc::new(Mutex::new(Vec::new())),
        };
        worker.publish();
        worker
    }

    #[must_use]
    pub fn with_options(mut self, options: WorkerOptions) -> Self {
        self.options = options;
        self
    }

    /// One pass: polls the source and ticks the function. Returns the number
    /// of frames the source received.
    pub fn step(&mut self, now_ns: u64) -> u64 {
        self.polls += 1;
        let received = {
            let mut route =
                Route::<F, Unconnected, 0>::new(&mut self.func, now_ns, &mut self.unconnected);
            self.source.poll(now_ns, &mut route)
        };
        self.func.tick(now_ns, &mut self.unconnected);
        received
    }

    /// The current counts, read now rather than as last published.
    #[must_use]
    pub fn stats(&self) -> Vec<NodeStats> {
        let mut nodes = Vec::new();
        self.collect(&mut nodes);
        nodes
    }

    // The worker's own metrics follow the node of its function, which is
    // always reported first, so they belong to that node.
    fn collect(&self, nodes: &mut Vec<NodeStats>) {
        let mut collector = Collector::new(nodes);
        self.source.report(&mut collector);
        self.func.report(&mut collector);
        collector.metric("polls", self.polls);
        collector.metric("pinned", u64::from(self.pinned));
        collector.metric("dropped_unconnected", self.unconnected.dropped());
        collector.finish();
    }

    fn publish(&self) {
        let mut published = self
            .published
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.collect(&mut published);
    }

    pub(crate) fn run<C: Clock>(mut self, clock: C, stop: Arc<AtomicBool>) {
        if let Some(core) = self.options.core {
            self.pinned = pin_current(core);
        }
        let mut last_publish = clock.now_ns();
        while !stop.load(Ordering::Relaxed) {
            let now = clock.now_ns();
            if self.step(now) == 0 {
                idle(self.options.idle);
            }
            if now.saturating_sub(last_publish) >= METRICS_PUBLISH_NS {
                self.publish();
                last_publish = now;
            }
        }
        self.publish();
    }
}

/// A worker with its types erased, so that the workers of a lane can be kept
/// in one list. The erasure is paid once per worker, when the lane is built;
/// the path of a frame through a worker stays generic.
pub trait Spawnable<C: Clock + 'static>: Send {
    fn pin(&mut self, core: Option<usize>);
    fn step(&mut self, now_ns: u64) -> u64;
    fn stats(&self) -> Vec<NodeStats>;
    fn spawn(self: Box<Self>, workers: &mut Workers<C>) -> Result<(), WorkerError>;
}

impl<C, S, F> Spawnable<C> for Worker<S, F>
where
    C: Clock + 'static,
    S: Source + Send + 'static,
    F: Func + Send + 'static,
{
    fn pin(&mut self, core: Option<usize>) {
        self.options.core = core;
    }

    fn step(&mut self, now_ns: u64) -> u64 {
        Worker::step(self, now_ns)
    }

    fn stats(&self) -> Vec<NodeStats> {
        Worker::stats(self)
    }

    fn spawn(self: Box<Self>, workers: &mut Workers<C>) -> Result<(), WorkerError> {
        workers.spawn(*self)
    }
}

fn idle(policy: IdlePolicy) {
    match policy {
        IdlePolicy::Spin => std::hint::spin_loop(),
        IdlePolicy::Yield => thread::yield_now(),
        IdlePolicy::Sleep { ns } => thread::sleep(Duration::from_nanos(ns)),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Arc;

    use snoutwire_core::{Discard, Emitter, ManualClock, Named, Source};

    use super::{IdlePolicy, Worker, WorkerOptions};
    use crate::Workers;

    struct EmptySource;

    impl Source for EmptySource {
        fn poll<E: Emitter>(&mut self, _now_ns: u64, _out: &mut E) -> u64 {
            0
        }
    }

    fn run_with_core(core: Option<usize>) -> Vec<crate::stats::NodeStats> {
        let clock = Arc::new(ManualClock::new(0));
        let mut workers = Workers::new(Arc::clone(&clock));
        workers
            .spawn(
                Worker::new(
                    "worker",
                    Named::new("source", EmptySource),
                    Named::new("sink", Discard::default()),
                )
                .with_options(WorkerOptions {
                    core,
                    idle: IdlePolicy::Yield,
                }),
            )
            .expect("worker thread starts");
        workers.stop().expect("worker thread joins");
        workers.snapshot()
    }

    fn pinned_metric(snapshot: &[crate::stats::NodeStats]) -> Option<u64> {
        snapshot
            .iter()
            .find(|node| node.name == "sink")
            .and_then(|node| node.metrics.iter().find(|(name, _)| *name == "pinned"))
            .map(|(_, value)| *value)
    }

    #[test]
    fn empty_source_is_polled_by_a_worker_step() {
        let mut worker = Worker::new(
            "worker",
            Named::new("source", EmptySource),
            Named::new("sink", Discard::default()),
        );

        assert_eq!(worker.step(0), 0);
    }

    #[test]
    fn pinning_and_unpinned_workers_share_one_concrete_instantiation() {
        let unpinned = run_with_core(None);
        assert_eq!(pinned_metric(&unpinned), Some(0));

        let cores = core_affinity::get_core_ids().expect("the host lists its cores");
        let pinned = cores
            .into_iter()
            .map(|core| run_with_core(Some(core.id)))
            .find(|snapshot| pinned_metric(snapshot) == Some(1));
        assert!(pinned.is_some(), "some core accepts pinning");
    }
}
