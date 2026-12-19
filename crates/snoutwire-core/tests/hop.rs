// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use snoutwire_core::{Emitter, Frame, Func, Metrics, Port, Source, VecEmitter, hop};

fn frame(fill: u8) -> Frame {
    Frame::from_slice(&[fill; 60]).expect("60 bytes fit a frame")
}

fn fills(frames: &[Frame]) -> Vec<u8> {
    frames.iter().map(|frame| frame.as_slice()[0]).collect()
}

// Queues one more frame into the hop for every frame the poll emits, which
// is how a producer that keeps pace would run ahead of its consumer.
struct Refill<'a> {
    tx: &'a mut snoutwire_core::HopTx,
    out: VecEmitter,
}

impl Emitter for Refill<'_> {
    fn emit(&mut self, port: Port, taken: Frame) {
        self.tx.apply(0, frame(9), &mut VecEmitter::new());
        self.out.emit(port, taken);
    }
}

#[test]
fn frames_leave_in_the_order_they_entered() {
    let (mut tx, mut rx) = hop(8);
    let mut out = VecEmitter::new();
    for fill in 1..=3 {
        tx.apply(0, frame(fill), &mut out);
    }

    assert_eq!(rx.poll(0, &mut out), 3);

    assert_eq!(out.len(), 3);
    assert_eq!(fills(&out.drain()), [1, 2, 3]);
}

#[test]
fn a_poll_of_an_empty_hop_emits_nothing() {
    let (_tx, mut rx) = hop(8);
    let mut out = VecEmitter::new();

    assert_eq!(rx.poll(0, &mut out), 0);
    assert!(out.is_empty());
}

#[test]
fn a_frame_queued_during_a_poll_waits_for_the_next_poll() {
    let (mut tx, mut rx) = hop(8);
    let mut out = VecEmitter::new();
    tx.apply(0, frame(1), &mut out);
    tx.apply(0, frame(2), &mut out);

    let mut refill = Refill {
        tx: &mut tx,
        out: VecEmitter::new(),
    };
    assert_eq!(rx.poll(0, &mut refill), 2);
    assert_eq!(fills(&refill.out.drain()), [1, 2]);

    let mut next = VecEmitter::new();
    assert_eq!(rx.poll(0, &mut next), 2);
    assert_eq!(fills(&next.drain()), [9, 9]);
}

#[test]
fn a_frame_that_finds_the_hop_full_is_dropped_and_counted() {
    let (mut tx, mut rx) = hop(1);
    let mut out = VecEmitter::new();
    tx.apply(0, frame(1), &mut out);
    tx.apply(0, frame(2), &mut out);

    let mut metrics = Metrics::default();
    tx.report(&mut metrics);
    assert_eq!(metrics.get("dropped_hop_full"), Some(1));

    assert_eq!(rx.poll(0, &mut out), 1);
    assert_eq!(fills(&out.drain()), [1]);
}

#[test]
fn a_hop_reports_no_drop_while_it_has_room() {
    let (mut tx, _rx) = hop(2);
    let mut out = VecEmitter::new();
    tx.apply(0, frame(1), &mut out);

    let mut metrics = Metrics::default();
    tx.report(&mut metrics);
    assert_eq!(metrics.get("dropped_hop_full"), Some(0));
    assert!(out.is_empty());
}
