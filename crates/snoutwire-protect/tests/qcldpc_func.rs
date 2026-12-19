// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
// The helpers below are not `#[test]` functions, which is all that
// `allow-expect-in-tests` covers.
#![allow(clippy::expect_used)]

use snoutwire_core::{CoreError, Frame, Func, Metrics, VecEmitter};
use snoutwire_protect::qcldpc::{MAX_DATA_LEN, TRAILER_LEN};
use snoutwire_protect::{
    PARALLEL_FROM, ProtectError, Qcldpc, QcldpcCheck, QcldpcProtect, QcldpcUnprotect,
};

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

fn frame(len: usize, seed: u64) -> Result<Frame, CoreError> {
    Frame::from_slice(&XorShift(seed).bytes(len))
}

fn copy(frame: &Frame) -> Frame {
    Frame::from_slice(frame.as_slice()).expect("fits a frame")
}

fn collect_metrics<F: Func>(func: &F) -> Vec<(&'static str, u64)> {
    let mut metrics = Metrics::default();
    func.report(&mut metrics);
    metrics.entries().to_vec()
}

fn metric<F: Func>(func: &F, name: &str) -> u64 {
    collect_metrics(func)
        .into_iter()
        .find(|(metric, _)| *metric == name)
        .map_or(u64::MAX, |(_, value)| value)
}

// The metrics without the worker count, which depends on the threads a
// function was given and not on what it did with the frames.
fn metrics_of<F: Func>(func: &F) -> Vec<(&'static str, u64)> {
    collect_metrics(func)
        .into_iter()
        .filter(|(name, _)| *name != "workers")
        .collect()
}

// What the function emits for `frame` once it is applied and the lane passes.
fn run<F: Func>(func: &mut F, frame: Frame) -> Vec<Frame> {
    let mut out = VecEmitter::new();
    func.apply(0, frame, &mut out);
    func.tick(0, &mut out);
    let frames = out.drain_port(0);
    assert!(out.is_empty());
    frames
}

fn run_one<F: Func>(func: &mut F, frame: Frame) -> Option<Frame> {
    let mut frames = run(func, frame);
    assert_eq!(frames.len(), 1);
    frames.pop()
}

fn invert(bytes: &mut [u8]) {
    for byte in bytes {
        *byte ^= 0xFF;
    }
}

fn wire_parity(data: &[u8]) -> Result<[u8; TRAILER_LEN], ProtectError> {
    let mut parity = Qcldpc::new().parity(data)?;
    invert(&mut parity);
    Ok(parity)
}

// A copy of `frame` with the bits `bits` flipped.
fn with_flipped(frame: &Frame, bits: &[usize]) -> Frame {
    let mut damaged = copy(frame);
    for bit in bits {
        damaged[bit / 8] ^= 1 << (bit % 8);
    }
    damaged
}

#[test]
fn protect_func_reports_every_metric() {
    let mut func = QcldpcProtect::new();
    assert_eq!(
        collect_metrics(&func),
        vec![
            ("frames_dropped", 0),
            ("dropped_too_long", 0),
            ("protected", 0),
            ("workers", 1),
        ]
    );
    let mut out = VecEmitter::new();
    func.tick(1, &mut out);
    assert!(out.is_empty());
    assert_eq!(
        collect_metrics(&QcldpcProtect::default()),
        collect_metrics(&func)
    );
}

#[test]
fn check_func_reports_every_metric() {
    let mut func = QcldpcCheck::new();
    assert_eq!(
        collect_metrics(&func),
        vec![
            ("frames_dropped", 0),
            ("dropped_too_long", 0),
            ("dropped_too_short", 0),
            ("dropped_uncorrectable", 0),
            ("verified", 0),
            ("corrected", 0),
            ("workers", 1),
        ]
    );
    let mut out = VecEmitter::new();
    func.tick(1, &mut out);
    assert!(out.is_empty());
    assert_eq!(
        collect_metrics(&QcldpcCheck::default()),
        collect_metrics(&func)
    );
}

#[test]
fn protect_appends_the_inverted_trailer_and_check_strips_it() {
    let mut protect = QcldpcProtect::new();
    let mut check = QcldpcCheck::new();
    for len in [0, 1, 15, 16, 64, 249, 1500, MAX_DATA_LEN] {
        let original = frame(len, len as u64).expect("fits a frame");
        let protected = run_one(&mut protect, copy(&original)).expect("one frame");
        assert_eq!(protected.len(), len + TRAILER_LEN);
        assert_eq!(&protected[..len], original.as_slice());
        assert_eq!(
            Ok(protected[len..].try_into().expect("a trailer")),
            wire_parity(original.as_slice()),
            "length {len}"
        );
        let checked = run_one(&mut check, protected).expect("one frame");
        assert_eq!(checked.as_slice(), original.as_slice(), "length {len}");
    }
    assert_eq!(metric(&protect, "protected"), 8);
    assert_eq!(metric(&check, "verified"), 8);
    assert_eq!(metric(&check, "corrected"), 0);
}

#[test]
fn an_all_zero_frame_does_not_travel_as_an_all_zero_codeword() {
    let mut protect = QcldpcProtect::new();
    let zeros = Frame::from_slice(&[0; 100]).expect("fits a frame");
    let protected = run_one(&mut protect, zeros).expect("one frame");
    assert_eq!(&protected[100..], &[0xFF; TRAILER_LEN]);
}

#[test]
fn check_corrects_one_or_two_flipped_bits_anywhere_in_the_frame() {
    let mut protect = QcldpcProtect::new();
    let original = frame(300, 77).expect("fits a frame");
    let protected = run_one(&mut protect, copy(&original)).expect("one frame");
    let bits = 8 * protected.len();
    let mut check = QcldpcCheck::new();
    let mut corrected = 0;
    let mut verified = 0;
    for bit in (0..bits).step_by(13) {
        let damaged = with_flipped(&protected, &[bit]);
        let fixed = run_one(&mut check, damaged).expect("one frame");
        assert_eq!(fixed.as_slice(), original.as_slice(), "bit {bit}");
        corrected += 1;
        verified += 1;
    }
    for (first, second) in [(3, 2000), (0, bits - 1), (bits - 9, bits - 1)] {
        let damaged = with_flipped(&protected, &[first, second]);
        let fixed = run_one(&mut check, damaged).expect("one frame");
        assert_eq!(fixed.as_slice(), original.as_slice(), "{first} {second}");
        corrected += 2;
        verified += 1;
    }
    assert_eq!(metric(&check, "corrected"), corrected);
    assert_eq!(metric(&check, "verified"), verified);
}

#[test]
fn protect_drops_frames_that_do_not_fit_the_data_block() {
    let mut protect = QcldpcProtect::new();
    for len in [MAX_DATA_LEN + 1, MAX_DATA_LEN + 100] {
        assert!(run(&mut protect, frame(len, 2).expect("fits")).is_empty());
    }
    assert_eq!(metric(&protect, "dropped_too_long"), 2);
    assert_eq!(metric(&protect, "frames_dropped"), 2);
    assert_eq!(metric(&protect, "protected"), 0);
}

#[test]
fn check_drops_frames_that_cannot_hold_a_block() {
    let mut check = QcldpcCheck::new();
    for len in [0, 5, TRAILER_LEN - 1] {
        assert!(run(&mut check, frame(len, 3).expect("fits")).is_empty());
    }
    assert_eq!(metric(&check, "dropped_too_short"), 3);
    for len in [
        MAX_DATA_LEN + TRAILER_LEN + 1,
        MAX_DATA_LEN + TRAILER_LEN + 50,
    ] {
        assert!(run(&mut check, frame(len, 4).expect("fits")).is_empty());
    }
    assert_eq!(metric(&check, "dropped_too_long"), 2);
    assert_eq!(metric(&check, "frames_dropped"), 5);
    assert_eq!(metric(&check, "verified"), 0);
}

// What a function emits for `frames` when each is applied and the lane passes
// before the next arrives.
fn one_by_one<F: Func>(func: &mut F, frames: &[Frame]) -> Vec<Vec<u8>> {
    let mut out = VecEmitter::new();
    for frame in frames {
        func.apply(0, copy(frame), &mut out);
        func.tick(0, &mut out);
    }
    out.drain().iter().map(|f| f.as_slice().to_vec()).collect()
}

// The same frames, all applied in one pass of the lane and released by one
// tick.
fn as_a_burst<F: Func>(func: &mut F, frames: &[Frame]) -> Vec<Vec<u8>> {
    let mut out = VecEmitter::new();
    for frame in frames {
        func.apply(0, copy(frame), &mut out);
    }
    assert!(
        out.is_empty(),
        "a burst is released by the tick, not by apply"
    );
    func.tick(0, &mut out);
    out.drain().iter().map(|f| f.as_slice().to_vec()).collect()
}

// Frames of every kind a function meets: runs of one length, odd lengths,
// frames too short to be protected, and frames too long for a block.
fn assorted(count: usize, seed: u64) -> Vec<Frame> {
    (0..count)
        .map(|i| {
            let len = match i % 53 {
                5 => TRAILER_LEN - 1,
                9 => MAX_DATA_LEN + 1,
                11 => 3,
                k if k < 30 => 64,
                k => 100 + k,
            };
            frame(len, seed + i as u64).expect("fits a frame")
        })
        .collect()
}

fn frames_of(bytes: &[Vec<u8>]) -> Vec<Frame> {
    bytes
        .iter()
        .map(|bytes| Frame::from_slice(bytes).expect("fits a frame"))
        .collect()
}

#[test]
fn a_burst_is_protected_as_frame_by_frame_processing_protects_it() {
    for count in [1, 15, 16, 17, 100, 200] {
        let frames = assorted(count, 1000);
        let mut single = QcldpcProtect::new();
        let mut burst = QcldpcProtect::new();
        assert_eq!(
            as_a_burst(&mut burst, &frames),
            one_by_one(&mut single, &frames),
            "{count} frames"
        );
        assert_eq!(metrics_of(&burst), metrics_of(&single));
    }
    let mut func = QcldpcProtect::new();
    as_a_burst(&mut func, &assorted(53, 7));
    assert_eq!(metric(&func, "dropped_too_long"), 1);
    assert_eq!(metric(&func, "protected"), 52);
}

#[test]
fn a_burst_is_checked_as_frame_by_frame_processing_checks_it() {
    let mut protect = QcldpcProtect::new();
    let protected = frames_of(&one_by_one(&mut protect, &assorted(200, 3000)));
    // Damage some: one bit (corrected), two (corrected), nine (dropped), a
    // bit of the trailer, and leave the rest intact.
    let mut damaged = Vec::new();
    for (i, frame) in protected.iter().enumerate() {
        let last = 8 * frame.len() - 1;
        let bits: &[usize] = match i % 7 {
            1 => &[20],
            2 => &[1, 90],
            3 => &[3, 9, 17, 33, 40, 51, 60, 71, 83],
            4 => &[last],
            _ => &[],
        };
        damaged.push(with_flipped(frame, bits));
    }
    // Frames too short to carry a trailer.
    damaged.push(frame(TRAILER_LEN - 1, 9).expect("fits a frame"));
    damaged.push(frame(2, 10).expect("fits a frame"));
    // And too long for a block.
    damaged.push(frame(MAX_DATA_LEN + TRAILER_LEN + 1, 11).expect("fits a frame"));

    let mut single = QcldpcCheck::new();
    let mut burst = QcldpcCheck::new();
    assert_eq!(
        as_a_burst(&mut burst, &damaged),
        one_by_one(&mut single, &damaged)
    );
    assert_eq!(metrics_of(&burst), metrics_of(&single));
    assert!(metric(&burst, "corrected") > 0);
    assert!(metric(&burst, "dropped_uncorrectable") > 0);
    assert!(metric(&burst, "dropped_too_short") >= 2);
    assert_eq!(metric(&burst, "dropped_too_long"), 1);
}

#[test]
fn large_bursts_spread_over_threads_leave_in_order_and_unchanged() {
    let frames = assorted(PARALLEL_FROM * 3 + 5, 5000);
    let mut single = QcldpcProtect::new();
    let expected = one_by_one(&mut single, &frames);
    let protected = frames_of(&expected);
    let mut checker = QcldpcCheck::new();
    let checked = one_by_one(&mut checker, &protected);

    for threads in [0, 1, 2, 3, 8] {
        let mut func = QcldpcProtect::new().with_threads(threads);
        assert_eq!(
            metric(&func, "workers"),
            if threads > 1 { threads as u64 } else { 1 }
        );
        assert_eq!(as_a_burst(&mut func, &frames), expected, "{threads}");
        assert_eq!(metrics_of(&func), metrics_of(&single));

        let mut func = QcldpcCheck::new().with_threads(threads);
        assert_eq!(as_a_burst(&mut func, &protected), checked, "{threads}");
        assert_eq!(metrics_of(&func), metrics_of(&checker));
    }
}

#[test]
fn an_empty_burst_changes_nothing() {
    let mut protect = QcldpcProtect::new().with_threads(2);
    let mut check = QcldpcCheck::new();
    assert!(as_a_burst(&mut protect, &[]).is_empty());
    assert!(as_a_burst(&mut check, &[]).is_empty());
    assert_eq!(metric(&protect, "frames_dropped"), 0);
    assert_eq!(metric(&protect, "protected"), 0);
    assert_eq!(metric(&check, "frames_dropped"), 0);
    assert_eq!(metric(&check, "verified"), 0);
}

#[test]
fn frames_applied_without_a_tick_wait_for_it() {
    let mut protect = QcldpcProtect::new();
    let mut out = VecEmitter::new();
    protect.apply(0, copy(&frame(64, 1).expect("fits")), &mut out);
    assert!(out.is_empty());
    protect.tick(0, &mut out);
    assert_eq!(out.len(), 1);
}

#[test]
fn unprotect_func_reports_every_metric() {
    assert_eq!(
        collect_metrics(&QcldpcUnprotect::default()),
        vec![
            ("frames_dropped", 0),
            ("dropped_too_short", 0),
            ("unprotected", 0),
        ]
    );
}

#[test]
fn unprotect_strips_the_trailer_of_a_verified_frame() {
    let mut protect = QcldpcProtect::new();
    let mut unprotect = QcldpcUnprotect::new();
    for len in [0, 1, 16, 300, MAX_DATA_LEN] {
        let original = frame(len, 40 + len as u64).expect("fits a frame");
        let protected = run_one(&mut protect, copy(&original)).expect("one frame");
        let stripped = run_one(&mut unprotect, protected).expect("one frame");
        assert_eq!(stripped.as_slice(), original.as_slice(), "length {len}");
    }
    assert_eq!(metric(&unprotect, "unprotected"), 5);
}

#[test]
fn unprotect_drops_frames_too_short_to_carry_a_trailer() {
    let mut unprotect = QcldpcUnprotect::new();
    for len in [0, 5, TRAILER_LEN - 1] {
        assert!(run(&mut unprotect, frame(len, 6).expect("fits")).is_empty());
    }
    assert_eq!(metric(&unprotect, "dropped_too_short"), 3);
    assert_eq!(metric(&unprotect, "unprotected"), 0);
}
