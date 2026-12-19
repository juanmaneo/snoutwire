// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
use snoutwire_group::{Announcement, Group, Identity, Secret, relay};

#[test]
fn relay_binds_sender_recipient_group_nonce_time_and_payload() {
    let group = Group::new(Secret::generate());
    let other_group = Group::new(Secret::generate());
    let a = Identity::from_seed([1; 32]);
    let b = Identity::from_seed([2; 32]);
    let wire = relay::seal(&group, &a, b.public(), 100_000, b"encrypted fragment").expect("seal");
    let packet = relay::open(&group, b.public(), 100_001, &wire).expect("open");
    assert_eq!(packet.public, a.public());
    assert_eq!(packet.payload, b"encrypted fragment");
    assert!(!wire.windows(18).any(|bytes| bytes == b"encrypted fragment"));
    assert!(relay::open(&group, a.public(), 100_001, &wire).is_none());
    assert!(relay::open(&other_group, b.public(), 100_001, &wire).is_none());
    assert!(relay::open(&group, b.public(), 130_001, &wire).is_none());
    assert!(relay::open(&group, b.public(), 69_999, &wire).is_none());
    assert!(Announcement::open_signed(&group, &wire).is_err());
    for length in 0..wire.len() {
        assert!(relay::open(&group, b.public(), 100_001, &wire[..length]).is_none());
    }
    for offset in 0..wire.len() {
        let mut damaged = wire.clone();
        damaged[offset] ^= 1;
        assert!(relay::open(&group, b.public(), 100_001, &damaged).is_none());
    }
    assert!(relay::seal(&group, &a, b.public(), 0, b"").is_none());
    assert!(
        relay::seal(
            &group,
            &a,
            b.public(),
            0,
            &vec![0; relay::MAX_RELAY_PAYLOAD + 1]
        )
        .is_none()
    );
    let wire = relay::seal(
        &group,
        &a,
        b.public(),
        0,
        &vec![0; relay::MAX_RELAY_PAYLOAD],
    )
    .expect("max payload");
    assert_eq!(
        relay::open(&group, b.public(), 0, &wire)
            .expect("open max")
            .payload
            .len(),
        relay::MAX_RELAY_PAYLOAD
    );
}
