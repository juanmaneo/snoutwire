// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::error::Error;

use snoutwire_protect::ProtectError;

fn all_variants() -> Vec<(ProtectError, &'static str, &'static str)> {
    vec![
        (
            ProtectError::TooShort,
            "frame is too short to carry a trailer",
            "dropped_too_short",
        ),
        (
            ProtectError::QcldpcTooLong { len: 1537 },
            "1537 bytes exceed the 1536 byte quasi-cyclic LDPC data block",
            "dropped_too_long",
        ),
        (
            ProtectError::Uncorrectable,
            "too many errors to correct",
            "dropped_uncorrectable",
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
fn no_variant_wraps_a_source() {
    for (error, _, _) in all_variants() {
        assert!(error.source().is_none(), "{error}");
    }
}

#[test]
fn clone_and_eq() {
    let error = ProtectError::QcldpcTooLong { len: 1537 };
    assert_eq!(error.clone(), error);
    assert_ne!(error, ProtectError::Uncorrectable);
    assert_ne!(error, ProtectError::QcldpcTooLong { len: 300 });
    assert_eq!(format!("{error:?}"), "QcldpcTooLong { len: 1537 }");
}
