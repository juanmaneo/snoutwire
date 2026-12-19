// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use snoutwire_core::Report;

/// The counts and metrics of one node: the function of a worker, with the
/// metrics of the worker that runs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeStats {
    pub name: &'static str,
    pub received: u64,
    pub emitted: u64,
    pub metrics: Vec<(&'static str, u64)>,
}

// Entries and their metric buffers are reused from the previous collection, so
// that publishing on the schedule allocates nothing once the lane is running.
pub(crate) struct Collector<'a> {
    nodes: &'a mut Vec<NodeStats>,
    used: usize,
}

impl<'a> Collector<'a> {
    pub(crate) fn new(nodes: &'a mut Vec<NodeStats>) -> Self {
        Self { nodes, used: 0 }
    }

    pub(crate) fn finish(self) {
        self.nodes.truncate(self.used);
    }

    fn open(&mut self, name: &'static str, received: u64, emitted: u64) {
        match self.nodes.get_mut(self.used) {
            Some(slot) => {
                slot.name = name;
                slot.received = received;
                slot.emitted = emitted;
                slot.metrics.clear();
            }
            None => self.nodes.push(NodeStats {
                name,
                received,
                emitted,
                metrics: Vec::new(),
            }),
        }
        self.used += 1;
    }
}

impl Report for Collector<'_> {
    fn node(&mut self, name: &'static str, received: u64, emitted: u64) {
        self.open(name, received, emitted);
    }

    fn metric(&mut self, name: &'static str, value: u64) {
        // A worker reports its function's node before its own metrics, so
        // there is always a current one.
        self.nodes[self.used - 1].metrics.push((name, value));
    }
}
