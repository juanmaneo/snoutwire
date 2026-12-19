// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]

use std::error::Error as _;

use snoutwire_core::{ClockExhausted, CoreError, RemoteClockError};
use snoutwire_fragmenter::FragmenterError;

#[test]
fn every_variant_maps_to_its_drop_metric() {
    let cases: [(FragmenterError, &str); 16] = [
        (FragmenterError::InvalidMaxDatagram(63), "invalid_config"),
        (
            FragmenterError::Core(CoreError::EmptyPool),
            "invalid_config",
        ),
        (
            FragmenterError::TooLarge { len: 1, max: 0 },
            "dropped_too_large",
        ),
        (
            FragmenterError::TooSmall { len: 0, min: 1 },
            "dropped_too_small",
        ),
        (FragmenterError::NotFragment, "dropped_bad_marker"),
        (FragmenterError::BadIndex(9), "dropped_bad_size"),
        (
            FragmenterError::IdentityExhausted,
            "dropped_identity_exhausted",
        ),
        (FragmenterError::ClockExhausted, "dropped_clock_exhausted"),
        (
            FragmenterError::RemoteClock(RemoteClockError::Exhausted(ClockExhausted)),
            "dropped_clock_exhausted",
        ),
        (
            FragmenterError::RemoteClock(RemoteClockError::FutureSkew),
            "dropped_remote_clock",
        ),
        (
            FragmenterError::RemoteClock(RemoteClockError::TerminalStamp),
            "dropped_remote_clock",
        ),
        (FragmenterError::BadVersion(2), "dropped_bad_version"),
        (FragmenterError::BadSize { len: 1 }, "dropped_bad_size"),
        (
            FragmenterError::BadLen {
                len: 0,
                capacity: 88,
            },
            "dropped_bad_len",
        ),
        (FragmenterError::BadCheck, "dropped_bad_check"),
        (FragmenterError::PoolExhausted, "dropped_pool_exhausted"),
    ];
    for (error, metric) in cases {
        assert_eq!(error.drop_metric(), metric, "{error}");
    }
}

#[test]
fn messages_name_the_offending_values() {
    let cases = [
        (
            FragmenterError::InvalidMaxDatagram(63),
            "max frame 63 is outside 64..=9600",
        ),
        (
            FragmenterError::BadVersion(2),
            "protocol version 2 is not 1",
        ),
        (
            FragmenterError::BadSize { len: 129 },
            "fragment of 129 bytes is outside 128..=256",
        ),
        (
            FragmenterError::BadLen {
                len: 0,
                capacity: 88,
            },
            "fragment payload length 0 is outside 1..=88",
        ),
        (
            FragmenterError::RemoteClock(RemoteClockError::FutureSkew),
            "remote clock rejected: remote clock exceeds the 60 second future-skew limit",
        ),
        (
            FragmenterError::Core(CoreError::EmptyPool),
            "a frame pool needs at least one buffer",
        ),
        (
            FragmenterError::ClockExhausted,
            "hybrid logical clock exhausted",
        ),
        (
            FragmenterError::TooLarge { len: 65, max: 64 },
            "frame of 65 bytes exceeds the maximum of 64",
        ),
        (
            FragmenterError::NotFragment,
            "not a tunnel fragment (bad decode marker)",
        ),
        (FragmenterError::BadIndex(9), "invalid fragment index 9"),
        (FragmenterError::BadCheck, "fairway tag mismatch"),
        (
            FragmenterError::IdentityExhausted,
            "frame identity sequence exhausted; create a new session",
        ),
        (FragmenterError::PoolExhausted, "frame pool exhausted"),
    ];
    for (error, message) in cases {
        assert_eq!(error.to_string(), message);
    }
}

#[test]
fn only_wrapped_causes_expose_a_source() {
    let remote = FragmenterError::RemoteClock(RemoteClockError::FutureSkew);
    let core = FragmenterError::Core(CoreError::EmptyPool);
    assert!(remote.source().is_some());
    assert!(core.source().is_some());
    assert!(FragmenterError::BadCheck.source().is_none());
    assert!(FragmenterError::ClockExhausted.source().is_none());
}

#[test]
fn core_errors_keep_their_meaning_on_the_hot_path() {
    assert_eq!(
        FragmenterError::from(CoreError::TooLarge { len: 65, max: 64 }),
        FragmenterError::TooLarge { len: 65, max: 64 }
    );
    assert_eq!(
        FragmenterError::from(CoreError::TooShort { need: 18, got: 5 }),
        FragmenterError::TooSmall { len: 5, min: 18 }
    );
    assert_eq!(
        FragmenterError::from(CoreError::PoolExhausted),
        FragmenterError::PoolExhausted
    );
    assert_eq!(
        FragmenterError::from(CoreError::EmptyPool),
        FragmenterError::Core(CoreError::EmptyPool)
    );
    assert_eq!(
        FragmenterError::from(CoreError::RegionNotSlotted { len: 3, slot: 2 }),
        FragmenterError::Core(CoreError::RegionNotSlotted { len: 3, slot: 2 })
    );
}

#[test]
fn errors_clone_compare_and_debug() {
    let error = FragmenterError::BadCheck;
    assert_eq!(error.clone(), error);
    assert_ne!(error, FragmenterError::NotFragment);
    assert_eq!(format!("{error:?}"), "BadCheck");
}
