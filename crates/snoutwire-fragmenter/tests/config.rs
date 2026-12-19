// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use snoutwire_core::{HybridClock, SharedClock};
use snoutwire_fragmenter::config::{
    DEFAULT_DATAGRAM_SIZE, DEFAULT_PADDING, FAIRWAY_KEY, FAIRWAY_TAG_LEN, FRAGMENT_GROUPS,
    HEAD_LEN, MAGIC, MAX_BUFFERED_FRAGMENTS, MAX_DATAGRAM_SIZE, MAX_FRAGMENT_SIZE,
    MIN_DATAGRAM_SIZE, MIN_FRAGMENT_SIZE, MIN_INPUT_LEN, OVERHEAD, PROTOCOL_VERSION, TAIL_LEN,
    VERSION_AT,
};
use snoutwire_fragmenter::{
    Fragment, FragmentConfig, Fragmenter, FragmenterError, Reassemble, Reassembler,
};

fn config(max_datagram: usize) -> FragmentConfig {
    FragmentConfig {
        max_datagram,
        padding: DEFAULT_PADDING,
    }
}

#[test]
fn the_wire_constants_match_the_protocol() {
    assert_eq!(HEAD_LEN, 3);
    assert_eq!(TAIL_LEN, 37);
    assert_eq!(OVERHEAD, HEAD_LEN + TAIL_LEN);
    assert_eq!(MIN_FRAGMENT_SIZE, 128);
    assert_eq!(MAX_FRAGMENT_SIZE, 256);
    assert_eq!(MAX_DATAGRAM_SIZE, 9600);
    assert_eq!(DEFAULT_DATAGRAM_SIZE, 1500);
    assert_eq!(MIN_DATAGRAM_SIZE, 64);
    assert_eq!(MIN_INPUT_LEN, 1);
    assert_eq!(FRAGMENT_GROUPS, 256);
    assert_eq!(MAX_BUFFERED_FRAGMENTS, 4096);
    assert_eq!(FAIRWAY_TAG_LEN, 8);
    assert_eq!(DEFAULT_PADDING, 0xAC);
    assert_eq!(PROTOCOL_VERSION, 1);
    assert_eq!(MAGIC, *b"SF");
    assert_eq!(VERSION_AT, 2);
}

#[test]
fn the_fairway_key_spells_the_public_protocol_text() {
    let mut bytes = Vec::new();
    for word in FAIRWAY_KEY {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    assert_eq!(bytes, b"Snoutwire inner check, fairway.\0");
}

#[test]
fn the_default_config_is_the_classic_mtu_with_the_default_padding() {
    assert_eq!(
        FragmentConfig::default(),
        FragmentConfig {
            max_datagram: 1500,
            padding: 0xAC,
        }
    );
}

#[test]
fn validate_accepts_the_bounds_and_rejects_what_lies_outside() {
    for max in [MIN_DATAGRAM_SIZE, MAX_DATAGRAM_SIZE] {
        assert_eq!(config(max).validate(), Ok(()));
    }
    for max in [MIN_DATAGRAM_SIZE - 1, MAX_DATAGRAM_SIZE + 1] {
        assert_eq!(
            config(max).validate(),
            Err(FragmenterError::InvalidMaxDatagram(max))
        );
    }
}

#[test]
fn the_config_formats_clones_and_compares() {
    let original = config(512);
    let copy = original.clone();
    assert_eq!(copy, original);
    assert_ne!(config(513), original);
    assert_eq!(
        format!("{original:?}"),
        "FragmentConfig { max_datagram: 512, padding: 172 }"
    );
}

#[test]
fn every_constructor_rejects_an_out_of_range_max_datagram() {
    let clock = SharedClock::default();
    for max in [MIN_DATAGRAM_SIZE - 1, MAX_DATAGRAM_SIZE + 1] {
        let error = Fragmenter::new(config(max), clock.clone()).expect_err("invalid");
        assert_eq!(error, FragmenterError::InvalidMaxDatagram(max));
        let error =
            Fragmenter::with_identity(config(max), 1, clock.clone(), 1, 0).expect_err("invalid");
        assert_eq!(error, FragmenterError::InvalidMaxDatagram(max));
        let error = Reassembler::new(config(max), clock.clone()).expect_err("invalid");
        assert_eq!(error, FragmenterError::InvalidMaxDatagram(max));
        let error = Fragment::new(config(max), clock.clone())
            .err()
            .expect("invalid");
        assert_eq!(error, FragmenterError::InvalidMaxDatagram(max));
        let error = Reassemble::new(config(max), clock.clone())
            .err()
            .expect("invalid");
        assert_eq!(error, FragmenterError::InvalidMaxDatagram(max));
    }
}

#[test]
fn a_hybrid_clock_converts_into_a_shared_clock_with_its_state() {
    let shared = SharedClock::from(HybridClock::default());
    assert_eq!(shared.last(), HybridClock::default().last());
}
