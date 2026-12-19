// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use super::{Either, Func};
use crate::{Emitter, Frame, VecEmitter};

struct TickFrame(u8);

impl Func for TickFrame {
    fn apply<E: Emitter>(&mut self, _now_ns: u64, frame: Frame, out: &mut E) {
        out.emit(0, frame);
    }

    fn tick<E: Emitter>(&mut self, _now_ns: u64, out: &mut E) {
        out.emit(0, Frame::from_slice(&[self.0]).expect("test frame fits"));
    }
}

#[test]
fn tick_frame_apply_forwards_input_on_port_zero() {
    let mut func = TickFrame(0);
    let mut out = VecEmitter::new();

    func.apply(
        42,
        Frame::from_slice(&[0x12, 0x34, 0x56]).expect("test frame fits"),
        &mut out,
    );

    assert_eq!(out.frames.len(), 1);
    assert_eq!(out.frames[0].0, 0);
    assert_eq!(out.frames[0].1.as_slice(), &[0x12, 0x34, 0x56]);
}

// Both branches share one `Option<TickFrame>` instantiation, so the present and
// absent ticks are covered by the same monomorphized function.
#[test]
fn option_tick_runs_the_inner_tick_only_when_present() {
    let mut out = VecEmitter::new();

    let mut absent: Option<TickFrame> = None;
    absent.tick(0, &mut out);
    assert!(out.is_empty());

    let mut present = Some(TickFrame(0x3C));
    present.tick(0, &mut out);
    assert_eq!(out.frames.len(), 1);
    assert_eq!(out.frames[0].1.as_slice(), &[0x3C]);
}

// Left and Right share one `Either<TickFrame, TickFrame>` instantiation, so
// both arms are exercised by the same monomorphized function.
#[test]
fn either_tick_runs_the_selected_arm() {
    let mut out = VecEmitter::new();

    let mut left: Either<TickFrame, TickFrame> = Either::Left(TickFrame(0x5A));
    left.tick(0, &mut out);
    let mut right: Either<TickFrame, TickFrame> = Either::Right(TickFrame(0xA5));
    right.tick(0, &mut out);

    assert_eq!(out.frames.len(), 2);
    assert_eq!(out.frames[0].1.as_slice(), &[0x5A]);
    assert_eq!(out.frames[1].1.as_slice(), &[0xA5]);
}
