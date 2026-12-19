// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! The queue between two workers of a lane.
//!
//! A [`HopTx`] ends the worker in front of the hop and a [`HopRx`] starts the
//! worker behind it. Frames cross the hop by value, so no frame is copied and
//! no pool slot changes hands more than once.

use std::sync::Arc;

use crossbeam_queue::ArrayQueue;

use crate::emit::{Counters, Emitter};
use crate::frame::Frame;
use crate::func::{Func, Report, Source};

const DROPPED_HOP_FULL: &str = "dropped_hop_full";

/// The sending end of a hop. A frame that finds the queue full is dropped
/// and counted, as a NIC drops a frame when its ring is full.
pub struct HopTx {
    queue: Arc<ArrayQueue<Frame>>,
    counters: Counters,
}

/// The receiving end of a hop. Each poll takes the frames queued before the
/// poll began, so a producer that keeps pace cannot hold the poll open.
pub struct HopRx {
    queue: Arc<ArrayQueue<Frame>>,
}

/// A hop that holds up to `capacity` frames.
#[must_use]
pub fn hop(capacity: usize) -> (HopTx, HopRx) {
    let queue = Arc::new(ArrayQueue::new(capacity));
    let tx = HopTx {
        queue: Arc::clone(&queue),
        counters: Counters::new(&[DROPPED_HOP_FULL]),
    };
    (tx, HopRx { queue })
}

impl Func for HopTx {
    fn apply<E: Emitter>(&mut self, _now_ns: u64, frame: Frame, _out: &mut E) {
        if self.queue.push(frame).is_err() {
            self.counters.dropped(DROPPED_HOP_FULL);
        }
    }

    fn report<R: Report>(&self, report: &mut R) {
        self.counters.report(report);
    }
}

impl Source for HopRx {
    fn poll<E: Emitter>(&mut self, _now_ns: u64, out: &mut E) -> u64 {
        let mut received = 0;
        for frame in std::iter::from_fn(|| self.queue.pop()).take(self.queue.len()) {
            out.emit(0, frame);
            received += 1;
        }
        received
    }
}
