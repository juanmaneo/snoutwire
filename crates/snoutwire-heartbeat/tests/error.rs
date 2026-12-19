// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use snoutwire_heartbeat::HeartbeatError;

#[test]
fn display_messages() {
    assert_eq!(
        HeartbeatError::BadLength {
            expected: 22,
            got: 3,
        }
        .to_string(),
        "a control message is 22 bytes, got 3"
    );
    assert_eq!(
        HeartbeatError::BadVersion(2).to_string(),
        "unsupported protocol version 2"
    );
    assert_eq!(
        HeartbeatError::BadKind(9).to_string(),
        "unknown control message kind 9"
    );
}

#[test]
fn clone_and_eq() {
    let error = HeartbeatError::BadVersion(4);
    assert_eq!(error.clone(), error);
    assert_ne!(error, HeartbeatError::BadVersion(5));
    assert_eq!(format!("{error:?}"), "BadVersion(4)");
}
