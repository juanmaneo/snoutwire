// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use snoutwire_core::hlc::Hlc;
use snoutwire_heartbeat::{HeartbeatError, Kind, MESSAGE_LEN, Message, VERSION};

const SAMPLE_BYTES: [u8; MESSAGE_LEN] = [
    0x01, 0x02, 0x14, 0x13, 0x12, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2A, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x07,
];

fn sample() -> Message {
    Message {
        kind: Kind::Echo,
        sequence: 0x1112_1314,
        hlc: Hlc::new(42, 7),
    }
}

#[test]
fn constants() {
    assert_eq!(VERSION, 1);
    assert_eq!(MESSAGE_LEN, 22);
}

#[test]
fn encodes_the_fixed_layout() {
    assert_eq!(sample().encode(), SAMPLE_BYTES);
}

#[test]
fn decodes_the_fixed_layout() {
    assert_eq!(Message::decode(&SAMPLE_BYTES), Ok(sample()));
}

#[test]
fn both_kinds_round_trip() {
    for kind in [Kind::Probe, Kind::Echo] {
        let message = Message { kind, ..sample() };
        assert_eq!(Message::decode(&message.encode()), Ok(message));
    }
}

#[test]
fn round_trips_extreme_values() {
    let extreme = Message {
        kind: Kind::Probe,
        sequence: u32::MAX,
        hlc: Hlc::new(u64::MAX, u64::MAX),
    };
    assert_eq!(Message::decode(&extreme.encode()), Ok(extreme));
}

#[test]
fn rejects_any_other_length() {
    for len in [0, 1, MESSAGE_LEN - 1, MESSAGE_LEN + 1, 2 * MESSAGE_LEN] {
        let bytes = vec![VERSION; len];
        assert_eq!(
            Message::decode(&bytes),
            Err(HeartbeatError::BadLength {
                expected: MESSAGE_LEN,
                got: len,
            })
        );
    }
}

#[test]
fn rejects_another_version() {
    let mut bytes = SAMPLE_BYTES;
    bytes[0] = VERSION + 1;
    assert_eq!(
        Message::decode(&bytes),
        Err(HeartbeatError::BadVersion(VERSION + 1))
    );
    bytes[0] = 2;
    assert_eq!(Message::decode(&bytes), Err(HeartbeatError::BadVersion(2)));
}

#[test]
fn rejects_an_unknown_kind() {
    for kind in [0, 3, 0xFF] {
        let mut bytes = SAMPLE_BYTES;
        bytes[1] = kind;
        assert_eq!(Message::decode(&bytes), Err(HeartbeatError::BadKind(kind)));
    }
}

#[test]
fn the_stamp_round_trips_at_its_offset() {
    let message = Message {
        hlc: Hlc::new(0x0102_0304_0506_0708, 0x1112_1314_1516_1718),
        ..sample()
    };
    let bytes = message.encode();
    assert_eq!(bytes[6..], message.hlc.to_be_bytes());
    assert_eq!(Message::decode(&bytes), Ok(message));
}

#[test]
fn every_stamp_byte_is_decoded() {
    for at in 6..MESSAGE_LEN {
        let mut bytes = SAMPLE_BYTES;
        bytes[at] ^= 0xFF;
        let decoded = Message::decode(&bytes);
        assert!(matches!(decoded, Ok(m) if m.hlc != sample().hlc));
    }
}

#[test]
fn every_sequence_byte_is_decoded() {
    for at in 2..6 {
        let mut bytes = SAMPLE_BYTES;
        bytes[at] ^= 0xFF;
        let decoded = Message::decode(&bytes);
        assert!(matches!(decoded, Ok(m) if m.sequence != sample().sequence));
    }
}
