// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use snoutwire_core::{Counters, Emitter, Frame, Report, VecEmitter};

#[derive(Default)]
struct Metrics(Vec<(&'static str, u64)>);

impl Report for Metrics {
    fn node(&mut self, _name: &'static str, _received: u64, _emitted: u64) {}

    fn metric(&mut self, name: &'static str, value: u64) {
        self.0.push((name, value));
    }
}

fn one_byte(byte: u8) -> Frame {
    Frame::from_slice(&[byte]).expect("one byte fits in a frame")
}

#[test]
fn vec_emitter_records_ports_in_order_and_drains_by_port() {
    let mut out = VecEmitter::new();
    assert!(out.is_empty());

    out.emit(1, one_byte(1));
    out.emit(0, one_byte(2));
    out.emit(1, one_byte(3));

    assert_eq!(out.len(), 3);
    let port1: Vec<u8> = out.drain_port(1).iter().map(|f| f.as_slice()[0]).collect();
    assert_eq!(port1, vec![1, 3]);
    let rest = out.drain();
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0].as_slice(), &[2]);
    assert!(out.is_empty());
    assert!(VecEmitter::default().frames.is_empty());
}

#[test]
fn counters_report_registered_drops_in_order() {
    let mut counters = Counters::new(&["dropped_short", "dropped_long"]);
    counters.dropped("dropped_long");
    counters.dropped("dropped_long");
    assert_eq!(counters.frames_dropped(), 2);

    let mut report = Metrics::default();
    counters.report(&mut report);
    assert_eq!(
        report.0,
        vec![
            ("frames_dropped", 2),
            ("dropped_short", 0),
            ("dropped_long", 2),
        ]
    );
    assert_eq!(counters.clone(), counters);
    assert!(format!("{counters:?}").starts_with("Counters"));
}

#[test]
fn an_unregistered_drop_reason_is_counted_under_one_fixed_name() {
    let mut counters = Counters::new(&["dropped_short"]);
    counters.dropped("dropped_surprise");
    counters.dropped("dropped_other_surprise");
    counters.dropped("dropped_short");
    assert_eq!(counters.frames_dropped(), 3);

    let mut report = Metrics::default();
    counters.report(&mut report);
    assert_eq!(
        report.0,
        vec![
            ("frames_dropped", 3),
            ("dropped_short", 1),
            ("dropped_unregistered", 2),
        ]
    );
}
