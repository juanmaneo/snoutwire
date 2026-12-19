// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

#[allow(dead_code)]
mod common;

use common::{
    NOW, SESSION, Spec, client_bytes, count, exhausted_clock, fragment_bytes, frame_of, metrics_of,
    restamp, split,
};
use snoutwire_core::{Frame, FramePool, Func, Hlc, MAX_REMOTE_SKEW_NS, SharedClock, VecEmitter};
use snoutwire_fragmenter::layout::frame_identity;
use snoutwire_fragmenter::{Fragment, FragmentConfig, FragmenterError, Reassemble, fragment_pair};

fn feed<F: Func>(func: &mut F, frames: impl IntoIterator<Item = Frame>) -> VecEmitter {
    let mut out = VecEmitter::new();
    for frame in frames {
        func.apply(NOW, frame, &mut out);
    }
    out
}

fn fragment_func(config: FragmentConfig, clock: SharedClock) -> Fragment {
    Fragment::new(config, clock).expect("the config is valid")
}

fn reassemble_func() -> Reassemble {
    Reassemble::new(FragmentConfig::default(), SharedClock::default())
        .expect("the default config is valid")
}

// A single-fragment frame carrying the stamp given.
fn stamped(stamp: Hlc) -> Frame {
    let mut bytes = fragment_bytes(Spec::new(frame_identity(SESSION, 0), 0, true, 4), &[1; 4]);
    restamp(&mut bytes, stamp);
    frame_of(&bytes)
}

#[test]
fn fragment_emits_every_fragment_and_counts_them() {
    let mut fragment = fragment_func(FragmentConfig::default(), SharedClock::default());
    let mut out = feed(&mut fragment, [frame_of(&client_bytes(300, 1))]);
    let fragments = out.drain();
    assert!(fragments.len() >= 2);
    assert_eq!(
        count(&metrics_of(&fragment), "fragments_out"),
        fragments.len() as u64
    );
}

#[test]
fn fragment_drops_a_frame_longer_than_max_datagram() {
    let config = FragmentConfig {
        max_datagram: 64,
        ..FragmentConfig::default()
    };
    let mut fragment = fragment_func(config, SharedClock::default());
    let out = feed(&mut fragment, [frame_of(&client_bytes(65, 2))]);
    assert!(out.is_empty());
    assert_eq!(count(&metrics_of(&fragment), "dropped_too_large"), 1);
}

#[test]
fn fragment_drops_an_empty_frame_as_too_small() {
    let mut fragment = fragment_func(FragmentConfig::default(), SharedClock::default());
    let out = feed(&mut fragment, [Frame::empty()]);
    assert!(out.is_empty());
    assert_eq!(count(&metrics_of(&fragment), "dropped_too_small"), 1);
}

#[test]
fn fragment_drops_a_frame_when_the_clock_is_exhausted() {
    let mut fragment = fragment_func(FragmentConfig::default(), exhausted_clock());
    let out = feed(&mut fragment, [frame_of(&client_bytes(100, 3))]);
    assert!(out.is_empty());
    assert_eq!(count(&metrics_of(&fragment), "dropped_clock_exhausted"), 1);
}

#[test]
fn fragment_drops_a_frame_when_the_pool_has_no_slot_for_its_fragments() {
    let pool = FramePool::allocate(1).expect("one slot");
    let template = pool
        .take_from_slice(&client_bytes(100, 4))
        .expect("the only slot holds the frame");
    let mut fragment = fragment_func(FragmentConfig::default(), SharedClock::default());
    let out = feed(&mut fragment, [template]);
    assert!(out.is_empty());
    assert_eq!(count(&metrics_of(&fragment), "dropped_pool_exhausted"), 1);
}

#[test]
fn fragment_refuses_an_invalid_config() {
    let config = FragmentConfig {
        max_datagram: 63,
        ..FragmentConfig::default()
    };
    let error = Fragment::new(config, SharedClock::default())
        .err()
        .expect("63 is below the minimum");
    assert_eq!(error, FragmenterError::InvalidMaxDatagram(63));
}

#[test]
fn fragment_has_no_buffered_work_to_release_on_tick() {
    let mut fragment = fragment_func(FragmentConfig::default(), SharedClock::default());
    let mut out = VecEmitter::new();
    fragment.tick(NOW, &mut out);
    assert!(out.is_empty());
}

#[test]
fn a_datagram_fragmented_by_fragment_is_rebuilt_by_reassemble() {
    let datagram = client_bytes(700, 5);
    let mut fragment = fragment_func(FragmentConfig::default(), SharedClock::default());
    let mut sent = feed(&mut fragment, [frame_of(&datagram)]);
    let mut reassemble = reassemble_func();
    let mut out = feed(&mut reassemble, sent.drain());
    let rebuilt = out.drain();
    assert_eq!(rebuilt.len(), 1);
    assert_eq!(rebuilt[0].as_slice(), datagram.as_slice());
    assert_eq!(count(&metrics_of(&reassemble), "frames_reassembled"), 1);
}

#[test]
fn reassemble_emits_a_split_datagram_once_when_its_last_fragment_arrives() {
    let datagram = client_bytes(200, 6);
    let mut reassemble = reassemble_func();
    let mut out = feed(
        &mut reassemble,
        split(frame_identity(SESSION, 0), &datagram, 85),
    );
    let rebuilt = out.drain();
    assert_eq!(rebuilt.len(), 1);
    assert_eq!(rebuilt[0].as_slice(), datagram.as_slice());
}

#[test]
fn reassemble_counts_both_datagrams_when_two_share_a_group_with_different_lengths() {
    let id = frame_identity(SESSION, 0);
    let first = frame_of(&fragment_bytes(Spec::new(id, 0, false, 10), &[1; 4]));
    let second = frame_of(&fragment_bytes(Spec::new(id, 1, false, 20), &[2; 4]));
    let mut reassemble = reassemble_func();
    let out = feed(&mut reassemble, [first, second]);
    assert!(out.is_empty());
    assert_eq!(count(&metrics_of(&reassemble), "dropped_contradiction"), 2);
}

#[test]
fn reassemble_counts_an_evicted_group_as_missing() {
    let mut reassemble = reassemble_func();
    let groups = (0..=256_u64).map(|group| {
        frame_of(&fragment_bytes(
            Spec::new(frame_identity(SESSION, group), 0, false, 300),
            &[group as u8; 4],
        ))
    });
    let out = feed(&mut reassemble, groups);
    assert!(out.is_empty());
    assert_eq!(count(&metrics_of(&reassemble), "dropped_missing"), 1);
}

#[test]
fn reassemble_drops_a_fragment_stamped_too_far_in_the_future() {
    let mut reassemble = reassemble_func();
    let future = Hlc::new(NOW + MAX_REMOTE_SKEW_NS + 1, 0);
    let out = feed(&mut reassemble, [stamped(future)]);
    assert!(out.is_empty());
    assert_eq!(count(&metrics_of(&reassemble), "dropped_remote_clock"), 1);
}

#[test]
fn reassemble_drops_a_fragment_carrying_the_terminal_stamp() {
    let mut reassemble = reassemble_func();
    let out = feed(&mut reassemble, [stamped(Hlc::new(0, u64::MAX))]);
    assert!(out.is_empty());
    assert_eq!(count(&metrics_of(&reassemble), "dropped_remote_clock"), 1);
}

#[test]
fn reassemble_drops_a_fragment_when_the_local_clock_is_exhausted() {
    let mut reassemble = Reassemble::new(FragmentConfig::default(), exhausted_clock())
        .expect("the default config is valid");
    let out = feed(&mut reassemble, [stamped(Hlc::new(NOW, 0))]);
    assert!(out.is_empty());
    assert_eq!(
        count(&metrics_of(&reassemble), "dropped_clock_exhausted"),
        1
    );
}

#[test]
fn reassemble_drops_a_frame_shorter_than_its_head() {
    let mut reassemble = reassemble_func();
    let out = feed(&mut reassemble, [frame_of(&[0; 2])]);
    assert!(out.is_empty());
    assert_eq!(count(&metrics_of(&reassemble), "dropped_too_small"), 1);
}

#[test]
fn reassemble_drops_a_frame_without_the_protocol_marker() {
    let mut bytes = fragment_bytes(Spec::new(frame_identity(SESSION, 0), 0, true, 4), &[1; 4]);
    bytes[0] = b'X';
    let mut reassemble = reassemble_func();
    let out = feed(&mut reassemble, [frame_of(&bytes)]);
    assert!(out.is_empty());
    assert_eq!(count(&metrics_of(&reassemble), "dropped_bad_marker"), 1);
}

#[test]
fn reassemble_refuses_an_invalid_config() {
    let config = FragmentConfig {
        max_datagram: 9601,
        ..FragmentConfig::default()
    };
    let error = Reassemble::new(config, SharedClock::default())
        .err()
        .expect("9601 is above the maximum");
    assert_eq!(error, FragmenterError::InvalidMaxDatagram(9601));
}

#[test]
fn reassemble_has_no_buffered_work_to_release_on_tick() {
    let mut reassemble = reassemble_func();
    let mut out = VecEmitter::new();
    reassemble.tick(NOW, &mut out);
    assert!(out.is_empty());
}

#[test]
fn fragment_pair_refuses_an_invalid_config() {
    let config = FragmentConfig {
        max_datagram: 63,
        ..FragmentConfig::default()
    };
    let error = fragment_pair(config, SharedClock::default())
        .err()
        .expect("63 is below the minimum");
    assert_eq!(error, FragmenterError::InvalidMaxDatagram(63));
}

#[test]
fn fragment_pair_halves_rebuild_a_datagram_together() {
    let datagram = client_bytes(700, 9);
    let (mut fragment, mut reassemble) =
        fragment_pair(FragmentConfig::default(), SharedClock::default())
            .expect("the default config is valid");
    let mut sent = feed(&mut fragment, [frame_of(&datagram)]);
    let mut out = feed(&mut reassemble, sent.drain());
    let rebuilt = out.drain();
    assert_eq!(rebuilt.len(), 1);
    assert_eq!(rebuilt[0].as_slice(), datagram.as_slice());
}
