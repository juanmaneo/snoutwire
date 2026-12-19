// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::error::Error;
use std::io;

use serde::de::Error as _;
use snoutwire_monitor::MonitorError;

fn io_error() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "permission denied")
}

fn format_error() -> serde_json::Error {
    serde_json::Error::custom("expected value")
}

#[test]
fn display_messages() {
    assert_eq!(
        MonitorError::Io(io_error()).to_string(),
        "i/o error: permission denied"
    );
    assert_eq!(
        MonitorError::Format(format_error()).to_string(),
        "snapshot format error: expected value"
    );
}

#[test]
fn dependency_errors_convert_into_their_variant() {
    assert_eq!(
        MonitorError::from(io_error()).to_string(),
        "i/o error: permission denied"
    );
    assert_eq!(
        MonitorError::from(format_error()).to_string(),
        "snapshot format error: expected value"
    );
}

#[test]
fn every_variant_keeps_its_source() {
    for (error, source) in [
        (MonitorError::Io(io_error()), "permission denied"),
        (MonitorError::Format(format_error()), "expected value"),
    ] {
        assert_eq!(
            error.source().map(ToString::to_string),
            Some(source.to_owned())
        );
    }
}

#[test]
fn debug_names_the_variant() {
    assert_eq!(
        format!("{:?}", MonitorError::Io(io_error())),
        "Io(Custom { kind: PermissionDenied, error: \"permission denied\" })"
    );
    assert!(format!("{:?}", MonitorError::Format(format_error())).starts_with("Format("));
}
