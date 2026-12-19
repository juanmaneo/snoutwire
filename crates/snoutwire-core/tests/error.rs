// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use snoutwire_core::CoreError;

#[test]
fn display_messages() {
    assert_eq!(
        CoreError::TooShort { need: 14, got: 3 }.to_string(),
        "buffer too short: need 14 bytes, got 3"
    );
    assert_eq!(
        CoreError::TooLarge {
            len: 3000,
            max: 2048
        }
        .to_string(),
        "frame too large: 3000 bytes exceeds the maximum of 2048"
    );

    assert_eq!(
        CoreError::EmptyPool.to_string(),
        "a frame pool needs at least one buffer"
    );
    assert_eq!(
        CoreError::RegionNotSlotted {
            len: 5000,
            slot: 4096
        }
        .to_string(),
        "a pool region of 5000 bytes is not a whole number of 4096-byte slots"
    );
    assert_eq!(
        CoreError::RegionMisaligned {
            address: 0x1010,
            page: 4096
        }
        .to_string(),
        "a pool region at 0x1010 does not start on a 4096-byte page"
    );
}

#[test]
fn is_std_error() {
    let e: Box<dyn std::error::Error> = Box::new(CoreError::EmptyPool);
    assert!(e.source().is_none());
}
