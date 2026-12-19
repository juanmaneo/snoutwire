// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::error::Error;

use snoutwire_core::CoreError;
use snoutwire_crypto::CryptoError;

fn all_variants() -> Vec<(CryptoError, &'static str, &'static str)> {
    vec![
        (
            CryptoError::AuthFailed,
            "authentication failed",
            "dropped_auth",
        ),
        (
            CryptoError::RandomnessFailed,
            "OS randomness unavailable",
            "dropped_randomness",
        ),
        (
            CryptoError::CounterExhausted,
            "encryption counter exhausted",
            "dropped_exhausted",
        ),
        (
            CryptoError::InvalidLayout,
            "invalid cipher frame offsets",
            "dropped_malformed",
        ),
        (
            CryptoError::Replayed { counter: 7 },
            "counter 7 was already accepted",
            "dropped_replayed",
        ),
        (
            CryptoError::Stale { counter: 3 },
            "counter 3 is older than the replay window",
            "dropped_replayed",
        ),
        (
            CryptoError::InvalidReplayWindow(65),
            "replay window of 65 is not a power of two within 64..=1048576",
            "invalid_config",
        ),
        (
            CryptoError::TooShort,
            "input is shorter than the cipher framing",
            "dropped_too_short",
        ),
        (
            CryptoError::TooLarge { len: 9601 },
            "9601 bytes exceed the maximum frame length of 9600",
            "dropped_too_large",
        ),
        (
            CryptoError::UnknownCipher(9),
            "unknown cipher id 9",
            "dropped_malformed",
        ),
        (
            CryptoError::UnsupportedVersion(2),
            "unsupported crypto framing version 2",
            "dropped_malformed",
        ),
        (
            CryptoError::Frame(CoreError::TooShort { need: 4, got: 3 }),
            "frame buffer: buffer too short: need 4 bytes, got 3",
            "dropped_too_short",
        ),
        (
            CryptoError::Frame(CoreError::TooLarge {
                len: 9601,
                max: 9600,
            }),
            "frame buffer: frame too large: 9601 bytes exceeds the maximum of 9600",
            "dropped_too_large",
        ),
        (
            CryptoError::Frame(CoreError::EmptyPool),
            "frame buffer: a frame pool needs at least one buffer",
            "dropped_malformed",
        ),
        (
            CryptoError::Unencrypted,
            "frame is not encrypted",
            "dropped_unencrypted",
        ),
        (
            CryptoError::SealRefused,
            "cipher backend refused to seal the frame",
            "dropped_malformed",
        ),
    ]
}

#[test]
fn display_messages() {
    for (error, message, _) in all_variants() {
        assert_eq!(error.to_string(), message);
    }
}

#[test]
fn drop_metrics() {
    for (error, _, metric) in all_variants() {
        assert_eq!(error.drop_metric(), metric);
    }
}

#[test]
fn a_core_error_is_kept_as_the_frame_source() {
    let core = CoreError::TooShort { need: 18, got: 16 };
    let error = CryptoError::from(core.clone());
    assert_eq!(error, CryptoError::Frame(core.clone()));
    assert_eq!(
        error.source().map(ToString::to_string),
        Some(core.to_string())
    );
}

#[test]
fn only_the_frame_variant_has_a_source() {
    for (error, _, _) in all_variants() {
        assert_eq!(
            error.source().is_some(),
            matches!(error, CryptoError::Frame(_)),
            "{error}"
        );
    }
}

#[test]
fn clone_and_eq() {
    let error = CryptoError::TooLarge { len: 1 };
    assert_eq!(error.clone(), error);
    assert_ne!(error, CryptoError::Unencrypted);
    assert_eq!(format!("{error:?}"), "TooLarge { len: 1 }");
}
