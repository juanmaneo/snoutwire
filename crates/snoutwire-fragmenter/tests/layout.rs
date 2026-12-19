// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]

use snoutwire_fragmenter::layout::{
    Fields, HEAD_LEN, HLC_LEN, LAST_FRAGMENT_FLAG, MAX_DATAGRAM_SIZE, MAX_FRAGMENTS, OVERHEAD,
    Regions, SLOT_LEN, TAIL_FIELDS_LEN, TAIL_LEN, capacity, complete, decode, encode,
    frame_identity, next_sequence, regions, size_from_output, slot_of, take,
};

const ID: u128 = 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10;

fn sample() -> Fields {
    Fields {
        frame_id: ID,
        index: 5,
        is_last: true,
        payload_len: 85,
        datagram_len: 2000,
    }
}

#[test]
fn constants_match_the_wire_format() {
    assert_eq!(MAX_FRAGMENTS, 1024);
    assert_eq!(LAST_FRAGMENT_FLAG, 0x8000);
    assert_eq!(TAIL_FIELDS_LEN, 21);
    assert_eq!(SLOT_LEN, 64);
    assert_eq!(MAX_DATAGRAM_SIZE, 9600);
    assert_eq!(OVERHEAD, 40);
    assert_eq!(TAIL_LEN, 37);
    assert_eq!(HLC_LEN, 16);
    assert_eq!(HEAD_LEN, 3);
}

#[test]
fn identity_packs_session_above_sequence() {
    assert_eq!(frame_identity(0, 0), 0);
    assert_eq!(frame_identity(1, 2), (1 << 64) | 2);
    assert_eq!(frame_identity(u64::MAX, u64::MAX), u128::MAX);
}

#[test]
fn sequence_stops_before_it_wraps() {
    assert_eq!(next_sequence(5), Some(6));
    assert_eq!(next_sequence(u64::MAX - 1), Some(u64::MAX));
    assert_eq!(next_sequence(u64::MAX), None);
}

#[test]
fn tail_fields_are_big_endian_and_the_flag_shares_the_index() {
    let bytes = encode(sample());
    assert_eq!(&bytes[..16], &ID.to_be_bytes());
    assert_eq!(&bytes[16..18], &[0x80, 0x05]);
    assert_eq!(bytes[18], 85);
    assert_eq!(&bytes[19..21], &2000_u16.to_be_bytes());
}

#[test]
fn tail_round_trips_every_index_and_flag() {
    for index in [0, 1, 127, 128, 1023] {
        for is_last in [false, true] {
            let fields = Fields {
                frame_id: u128::MAX,
                index,
                is_last,
                payload_len: 1,
                datagram_len: 1,
            };
            assert_eq!(decode(&encode(fields)), fields);
        }
    }
}

#[test]
fn layout_values_clone_and_debug() {
    let fields = sample();
    assert_eq!(fields.clone(), fields);
    assert!(format!("{fields:?}").contains("datagram_len: 2000"));
    let at = regions(128, 85);
    assert_eq!(at.clone(), at);
    assert!(format!("{at:?}").contains("stamp: 112"));
}

#[test]
fn payload_takes_what_is_left_up_to_the_capacity() {
    assert_eq!(take(0, 85), 0);
    assert_eq!(take(10, 85), 10);
    assert_eq!(take(100, 85), 85);
}

#[test]
fn capacity_is_the_size_less_the_overhead() {
    assert_eq!(capacity(128, OVERHEAD), 88);
    assert_eq!(capacity(256, OVERHEAD), 216);
}

#[test]
fn size_from_output_spans_the_whole_range() {
    assert_eq!(size_from_output(0, 128, 129), 128);
    assert_eq!(size_from_output(u32::MAX, 128, 129), 256);
    assert_eq!(size_from_output(1 << 31, 128, 129), 192);
}

#[test]
fn slot_is_the_top_six_bits_of_the_output() {
    assert_eq!(slot_of(0), 0);
    assert_eq!(slot_of(u32::MAX), 63);
    assert_eq!(slot_of(1 << 26), 1);
    assert_eq!(slot_of((1 << 26) - 1), 0);
}

#[test]
fn regions_of_a_full_and_a_short_fragment() {
    assert_eq!(
        regions(128, 88),
        Regions {
            payload_end: 91,
            tail: 91,
            stamp: 112,
        }
    );
    assert_eq!(
        regions(256, 10),
        Regions {
            payload_end: 13,
            tail: 219,
            stamp: 240,
        }
    );
}

#[test]
fn a_group_completes_when_its_last_fragment_and_every_seat_below_it_are_present() {
    assert!(complete(true, 3, 2));
    assert!(!complete(true, 2, 2));
    assert!(!complete(false, 3, 2));
    assert!(complete(true, 1, 0));
    assert!(!complete(true, 2, 0));
}
