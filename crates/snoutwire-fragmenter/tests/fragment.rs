// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

#[allow(dead_code)]
mod common;

use common::{
    NOW, SESSION, client_bytes, cut, cut_at, default_fragmenter, exhausted_clock, expected_plan,
    frame_of, payload_of, stamp_of, tail_of,
};
use snoutwire_core::{Frame, FramePool, Hlc, SharedClock};
use snoutwire_fragmenter::config::{
    HEAD_LEN, MAGIC, MAX_DATAGRAM_SIZE, PROTOCOL_VERSION, TAIL_LEN, VERSION_AT,
};
use snoutwire_fragmenter::layout::frame_identity;
use snoutwire_fragmenter::{
    FragmentConfig, Fragmenter, FragmenterError, MAX_FRAGMENT_SIZE, MIN_FRAGMENT_SIZE,
};

const SEED: u64 = 13;

fn wide(seed: u64) -> Fragmenter {
    let config = FragmentConfig {
        max_datagram: MAX_DATAGRAM_SIZE,
        ..FragmentConfig::default()
    };
    Fragmenter::with_identity(config, seed, SharedClock::default(), SESSION, 0)
        .expect("the config is valid")
}

#[test]
fn every_fragment_carries_the_marker_and_the_version_in_its_head() {
    let mut sender = default_fragmenter(SEED);
    let fragments = cut(&mut sender, &frame_of(&client_bytes(300, 1)));
    assert!(fragments.len() >= 2);
    for fragment in &fragments {
        let bytes = fragment.as_slice();
        assert!((MIN_FRAGMENT_SIZE..=MAX_FRAGMENT_SIZE).contains(&bytes.len()));
        assert_eq!(&bytes[..2], &MAGIC);
        assert_eq!(bytes[VERSION_AT], PROTOCOL_VERSION);

        assert_eq!(
            payload_of(bytes).len(),
            usize::from(tail_of(bytes).payload_len)
        );
    }
}

#[test]
fn padding_fills_the_gap_between_the_payload_and_the_tail() {
    let config = FragmentConfig {
        max_datagram: MAX_DATAGRAM_SIZE,
        padding: 0xAB,
    };
    let mut sender = Fragmenter::with_identity(config, 5, SharedClock::default(), SESSION, 0)
        .expect("the config is valid");
    let datagram = client_bytes(20, 2);
    let fragments = cut(&mut sender, &frame_of(&datagram));
    assert_eq!(fragments.len(), 1);
    let bytes = fragments[0].as_slice();
    assert_eq!(payload_of(bytes), datagram.as_slice());
    let gap = &bytes[HEAD_LEN + datagram.len()..bytes.len() - TAIL_LEN];
    assert!(!gap.is_empty());
    assert!(gap.iter().all(|&byte| byte == 0xAB));
}

#[test]
fn payloads_rebuild_the_datagram_in_the_planned_sizes() {
    let mut sender = default_fragmenter(SEED);
    let datagram = client_bytes(1000, 3);
    let fragments = cut(&mut sender, &frame_of(&datagram));
    let shape: Vec<(usize, usize)> = fragments
        .iter()
        .map(|fragment| (fragment.len(), payload_of(fragment).len()))
        .collect();
    assert_eq!(shape, expected_plan(SEED, datagram.len()));
    let rebuilt: Vec<u8> = fragments
        .iter()
        .flat_map(|fragment| payload_of(fragment).iter().copied())
        .collect();
    assert_eq!(rebuilt, datagram);
}

#[test]
fn the_sizes_of_a_full_frame_lie_between_the_bounds_and_vary() {
    let mut sender = wide(21);
    let fragments = cut(&mut sender, &frame_of(&client_bytes(2000, 4)));
    let sizes: Vec<usize> = fragments.iter().map(Frame::len).collect();
    assert!(
        sizes
            .iter()
            .all(|size| (MIN_FRAGMENT_SIZE..=MAX_FRAGMENT_SIZE).contains(size))
    );
    assert!(sizes.iter().any(|&size| size != sizes[0]));
}

#[test]
fn tail_fields_number_the_fragments_and_name_the_datagram() {
    let mut sender = default_fragmenter(SEED);
    let fragments = cut(&mut sender, &frame_of(&client_bytes(500, 5)));
    let count = fragments.len();
    assert!(count >= 2);
    for (index, fragment) in fragments.iter().enumerate() {
        let tail = tail_of(fragment);
        assert_eq!(tail.frame_id, frame_identity(SESSION, 0));
        assert_eq!(tail.index, index);
        assert_eq!(tail.last, index + 1 == count);
        assert_eq!(tail.datagram_len, 500);
        assert_eq!(usize::from(tail.payload_len), payload_of(fragment).len());
    }
}

#[test]
fn each_datagram_takes_the_next_sequence_of_its_session() {
    let mut sender = default_fragmenter(SEED);
    let first = cut(&mut sender, &frame_of(&client_bytes(40, 6)));
    let second = cut(&mut sender, &frame_of(&client_bytes(40, 7)));
    assert_eq!(tail_of(&first[0]).frame_id, frame_identity(SESSION, 0));
    assert_eq!(tail_of(&second[0]).frame_id, frame_identity(SESSION, 1));
}

#[test]
fn stamps_start_at_the_physical_time_given_and_strictly_increase() {
    let mut sender = default_fragmenter(SEED);
    let fragments = cut_at(&mut sender, &frame_of(&client_bytes(1000, 8)), 5_000);
    let stamps: Vec<Hlc> = fragments
        .iter()
        .map(|fragment| stamp_of(fragment))
        .collect();
    assert_eq!(stamps[0].physical_ns(), 5_000);
    assert_eq!(stamps[0].logical(), 0);
    assert!(stamps.windows(2).all(|pair| pair[0] < pair[1]));
}

#[test]
fn frames_longer_than_max_datagram_are_refused_and_the_limit_is_inclusive() {
    let config = FragmentConfig {
        max_datagram: 64,
        ..FragmentConfig::default()
    };
    let mut sender = Fragmenter::with_identity(config, 1, SharedClock::default(), SESSION, 0)
        .expect("the config is valid");
    assert_eq!(cut(&mut sender, &frame_of(&client_bytes(64, 9))).len(), 1);
    let error = sender
        .fragment(&frame_of(&client_bytes(65, 9)), NOW, &mut |_| {})
        .expect_err("65 bytes exceed the limit of 64");
    assert_eq!(error, FragmenterError::TooLarge { len: 65, max: 64 });
}

#[test]
fn an_empty_frame_is_too_small_to_fragment() {
    let mut sender = default_fragmenter(SEED);
    let mut sink = |_: Frame| {};
    sender
        .fragment(&frame_of(&[7; 20]), NOW, &mut sink)
        .expect("a frame with a payload is fragmented");
    let error = sender
        .fragment(&Frame::empty(), NOW, &mut sink)
        .expect_err("an empty frame is refused");
    assert_eq!(error, FragmenterError::TooSmall { len: 0, min: 1 });
}

#[test]
fn a_one_byte_datagram_is_one_fragment_with_one_payload_byte() {
    let mut sender = default_fragmenter(SEED);
    let fragments = cut(&mut sender, &frame_of(&[0x7e]));
    assert_eq!(fragments.len(), 1);
    assert_eq!(payload_of(&fragments[0]), &[0x7e]);
}

#[test]
fn a_datagram_the_pool_cannot_hold_takes_no_state_and_no_slot() {
    let pool = FramePool::allocate(3).expect("three slots");
    let mut sender = wide(3);
    let large = pool
        .take_from_slice(&client_bytes(2048, 10))
        .expect("one slot is taken");
    let error = sender
        .fragment(&large, NOW, &mut |_| {})
        .expect_err("two slots cannot hold 2048 bytes of fragments");
    assert_eq!(error, FragmenterError::PoolExhausted);
    assert_eq!(pool.available(), 2);

    let small = pool
        .take_from_slice(&client_bytes(60, 11))
        .expect("a slot is left");
    let fragments = cut(&mut sender, &small);
    assert_eq!(fragments.len(), 1);
    assert_eq!(fragments[0].len(), expected_plan(3, 60)[0].0);
}

#[test]
fn an_exhausted_clock_refuses_the_datagram_and_returns_its_slots() {
    let pool = FramePool::allocate(8).expect("eight slots");
    let mut sender =
        Fragmenter::with_identity(FragmentConfig::default(), 5, exhausted_clock(), SESSION, 0)
            .expect("the config is valid");
    let frame = pool
        .take_from_slice(&client_bytes(100, 12))
        .expect("a slot is taken");
    let error = sender
        .fragment(&frame, NOW, &mut |_| {})
        .expect_err("the clock is exhausted");
    assert_eq!(error, FragmenterError::ClockExhausted);
    assert_eq!(pool.available(), 7);
}

#[test]
fn the_last_sequence_of_a_session_refuses_the_next_datagram() {
    let mut sender = Fragmenter::with_identity(
        FragmentConfig::default(),
        1,
        SharedClock::default(),
        SESSION,
        u64::MAX,
    )
    .expect("the config is valid");
    let error = sender
        .fragment(&frame_of(&client_bytes(10, 13)), NOW, &mut |_| {})
        .expect_err("the sequence is exhausted");
    assert_eq!(error, FragmenterError::IdentityExhausted);
}

#[test]
fn fragments_inherit_the_receive_time_and_ingress_of_the_datagram() {
    let mut sender = default_fragmenter(SEED);
    let frame = frame_of(&client_bytes(1000, 14))
        .with_rx_ns(42)
        .with_ingress(7);
    let fragments = cut(&mut sender, &frame);
    assert!(fragments.len() > 1);
    for fragment in &fragments {
        assert_eq!(fragment.rx_ns, 42);
        assert_eq!(fragment.ingress, 7);
    }
}

#[test]
fn dropping_fragments_returns_their_slots_to_the_pool() {
    let pool = FramePool::allocate(64).expect("slots");
    let mut sender = default_fragmenter(SEED);
    let frame = pool
        .take_from_slice(&client_bytes(60, 15))
        .expect("a slot is taken");
    assert_eq!(pool.available(), 63);
    let fragments = cut(&mut sender, &frame);
    assert_eq!(pool.available(), 62);
    drop(fragments);
    assert_eq!(pool.available(), 63);
}

#[test]
fn new_starts_the_sequence_at_zero_and_formats_its_debug_form() {
    let mut sender =
        Fragmenter::new(FragmentConfig::default(), SharedClock::default()).expect("valid");
    let fragments = cut(&mut sender, &frame_of(&client_bytes(100, 16)));
    assert_eq!(tail_of(&fragments[0]).frame_id as u64, 0);
    assert!(format!("{sender:?}").contains("Fragmenter"));
}

#[test]
fn a_max_datagram_outside_the_supported_range_is_refused_at_construction() {
    let config = FragmentConfig {
        max_datagram: 63,
        ..FragmentConfig::default()
    };
    let error = Fragmenter::with_identity(config, 1, SharedClock::default(), SESSION, 0)
        .expect_err("63 is below the minimum");
    assert_eq!(error, FragmenterError::InvalidMaxDatagram(63));
}
