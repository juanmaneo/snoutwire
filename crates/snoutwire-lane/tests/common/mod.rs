// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! Helpers shared by the lane tests. Each test binary uses a subset of them.
#![allow(dead_code, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Receiver;

use snoutwire_core::{Emitter, Frame, Func, Report, Source};
use snoutwire_lane::NodeStats;

pub fn frame(fill: u8) -> Frame {
    Frame::from_slice(&[fill; 60]).expect("60 bytes fit a frame")
}

pub fn node(
    name: &'static str,
    received: u64,
    emitted: u64,
    metrics: &[(&'static str, u64)],
) -> NodeStats {
    NodeStats {
        name,
        received,
        emitted,
        metrics: metrics.to_vec(),
    }
}

pub fn metric(stats: &[NodeStats], node: &str, name: &str) -> Option<u64> {
    stats
        .iter()
        .find(|entry| entry.name == node)?
        .metrics
        .iter()
        .find(|(metric, _)| *metric == name)
        .map(|(_, value)| *value)
}

pub fn received(stats: &[NodeStats], node: &str) -> Option<u64> {
    stats
        .iter()
        .find(|entry| entry.name == node)
        .map(|entry| entry.received)
}

/// Yields every frame sent to its channel on port 0, in order.
pub struct Inbox(pub Receiver<Frame>);

impl Source for Inbox {
    fn poll<E: Emitter>(&mut self, _now_ns: u64, out: &mut E) -> u64 {
        let mut received = 0;
        while let Ok(frame) = self.0.try_recv() {
            out.emit(0, frame);
            received += 1;
        }
        received
    }
}

/// Forwards every frame on port 0 and counts them in a counter that can be
/// read from outside the worker, even while it runs on another thread.
#[derive(Default)]
pub struct Relay {
    seen: Arc<AtomicU64>,
}

impl Relay {
    pub fn counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.seen)
    }
}

impl Func for Relay {
    fn apply<E: Emitter>(&mut self, _now_ns: u64, frame: Frame, out: &mut E) {
        self.seen.fetch_add(1, Ordering::SeqCst);
        out.emit(0, frame);
    }

    fn report<R: Report>(&self, report: &mut R) {
        report.metric("seen", self.seen.load(Ordering::SeqCst));
    }
}

/// Sets a flag when the worker that owns it is dropped.
pub struct Flagged(pub Arc<AtomicBool>);

impl Func for Flagged {
    fn apply<E: Emitter>(&mut self, _now_ns: u64, _frame: Frame, _out: &mut E) {}
}

impl Drop for Flagged {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// The payload a failing function panics with.
pub enum Payload {
    Text,
    Formatted(usize),
    Opaque,
}

/// Records that it was reached, then panics with its payload.
pub struct Failing {
    pub payload: Payload,
    pub reached: Arc<AtomicBool>,
}

impl Func for Failing {
    fn apply<E: Emitter>(&mut self, _now_ns: u64, _frame: Frame, _out: &mut E) {
        self.reached.store(true, Ordering::SeqCst);
        match self.payload {
            Payload::Text => panic!("only empty frames are accepted"),
            Payload::Formatted(len) => panic!("frame of {len} bytes"),
            Payload::Opaque => std::panic::panic_any(7_u8),
        }
    }
}
