// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

#[allow(dead_code)]
mod common;

use common::{NOW, count, frame_of, metrics_of, tagged};
use snoutwire_core::{Func, VecEmitter};
use snoutwire_fragmenter::tag::seal;
use snoutwire_fragmenter::{Inspect, Tag};

const INTACT: usize = 0;
const DAMAGED: usize = 1;

fn body() -> Vec<u8> {
    (0..200_u8).collect()
}

#[test]
fn seal_appends_the_fairway_tag_big_endian() {
    let mut frame = frame_of(&body());
    seal(&mut frame);
    assert_eq!(frame.as_slice(), tagged(&body()).as_slice());
}

#[test]
fn intact_frames_leave_on_port_zero_without_their_tag() {
    let mut inspect = Inspect::new();
    let mut out = VecEmitter::new();
    inspect.apply(NOW, frame_of(&tagged(&body())), &mut out);
    let intact = out.drain_port(INTACT);
    assert_eq!(intact.len(), 1);
    assert_eq!(intact[0].as_slice(), body().as_slice());
    assert!(out.drain_port(DAMAGED).is_empty());
    assert_eq!(count(&metrics_of(&inspect), "intact"), 1);
    assert_eq!(count(&metrics_of(&inspect), "damaged"), 0);
}

#[test]
fn damaged_frames_leave_on_port_one_for_repair() {
    let mut damaged = tagged(&body());
    damaged[10] ^= 0x01;
    let mut inspect = Inspect::new();
    let mut out = VecEmitter::new();
    inspect.apply(NOW, frame_of(&damaged), &mut out);
    assert!(out.drain_port(INTACT).is_empty());
    let repair = out.drain_port(DAMAGED);
    assert_eq!(repair.len(), 1);
    assert_eq!(repair[0].as_slice(), &damaged[..damaged.len() - 8]);
    assert_eq!(count(&metrics_of(&inspect), "damaged"), 1);
    assert_eq!(count(&metrics_of(&inspect), "intact"), 0);
}

#[test]
fn a_frame_too_short_to_hold_a_tag_is_dropped() {
    let mut inspect = Inspect::new();
    let mut out = VecEmitter::new();
    inspect.apply(NOW, frame_of(&[1, 2, 3]), &mut out);
    assert!(out.is_empty());
    assert_eq!(count(&metrics_of(&inspect), "dropped_bad_check"), 1);
}

#[test]
fn inspect_has_a_default_and_a_debug_form() {
    assert!(format!("{:?}", Inspect::default()).contains("Inspect"));
    assert!(format!("{:?}", Inspect::new()).contains("Inspect"));
}

#[test]
fn inspect_releases_nothing_on_tick() {
    let mut inspect = Inspect::new();
    let mut out = VecEmitter::new();
    inspect.tick(NOW, &mut out);
    assert!(out.is_empty());
}

#[test]
fn tag_seals_every_frame_on_port_zero() {
    let mut tag = Tag;
    let mut out = VecEmitter::new();
    tag.apply(NOW, frame_of(&body()), &mut out);
    let sealed = out.drain_port(INTACT);
    assert_eq!(sealed.len(), 1);
    assert_eq!(sealed[0].as_slice(), tagged(&body()).as_slice());
}

#[test]
fn tag_has_no_metrics_and_no_tick_output() {
    let mut tag = Tag;
    let mut out = VecEmitter::new();
    tag.tick(NOW, &mut out);
    assert!(out.is_empty());
    assert!(metrics_of(&tag).entries().is_empty());
}

#[test]
fn tag_is_a_plain_value() {
    let tag = Tag;
    let copied = tag;
    assert_eq!(format!("{copied:?}"), "Tag");
}
