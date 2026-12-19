// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use std::collections::HashSet;
use std::net::Ipv4Addr;

use data_encoding::BASE32_NOPAD;
use snoutwire_group::{Group, SECRET_LEN, Secret};

fn group_of(byte: u8) -> Group {
    let text = BASE32_NOPAD.encode(&[byte; SECRET_LEN]);
    Group::new(Secret::parse(&text).expect("a 32-byte secret"))
}

fn public_keys() -> impl Iterator<Item = [u8; SECRET_LEN]> {
    (0u32..500).map(|index| {
        let mut key = [0u8; SECRET_LEN];
        key[..4].copy_from_slice(&index.to_le_bytes());
        key
    })
}

#[test]
fn the_topic_and_the_handshake_key_depend_on_the_secret() {
    let group = group_of(1);
    assert_eq!(group.topic(), group_of(1).topic());
    assert_eq!(group.handshake_key(), group_of(1).handshake_key());
    assert_ne!(group.topic(), group.handshake_key());
    assert_ne!(group.topic(), group_of(2).topic());
    assert_ne!(group.handshake_key(), group_of(2).handshake_key());
}

#[test]
fn the_subnet_is_a_slash_16_in_the_upper_half_of_ten_slash_eight() {
    for byte in u8::MIN..=u8::MAX {
        let [first, second, third, fourth] = group_of(byte).subnet().octets();
        assert_eq!((first, third, fourth), (10, 0, 0));
        assert!(second >= 128);
    }
}

#[test]
fn every_address_is_a_host_of_the_subnet_and_is_stable() {
    let group = group_of(3);
    let mut seen = HashSet::new();
    for public in public_keys() {
        let address = group.address(&public);
        let [_, _, high, low] = address.octets();
        assert!((1..=65_534).contains(&u16::from_be_bytes([high, low])));
        assert!(group.contains(address));
        assert_eq!(group.address(&public), address);
        let v6 = group.address_v6(&public);
        assert_eq!(v6.octets()[0], 0xfd);
        assert_eq!(&v6.octets()[14..], &address.octets()[2..]);
        assert_eq!(v6, group_of(3).address_v6(&public));
        assert_ne!(
            v6.segments()[..4],
            group_of(4).address_v6(&public).segments()[..4]
        );
        seen.insert(address);
    }
    assert!(seen.len() > 400);
}

#[test]
fn contains_is_true_only_for_the_subnet_of_this_group() {
    let group = group_of(4);
    let [first, second, _, _] = group.subnet().octets();
    assert!(group.contains(Ipv4Addr::new(first, second, 1, 2)));
    assert!(!group.contains(Ipv4Addr::new(first, second.wrapping_add(1), 1, 2)));
    assert!(!group.contains(Ipv4Addr::new(first.wrapping_add(1), second, 1, 2)));
    assert!(!group.contains(Ipv4Addr::new(192, 168, 1, 2)));
}

#[test]
fn a_group_is_cloned_and_debugged_without_its_secret() {
    let group = group_of(5);
    assert_eq!(group.clone().topic(), group.topic());
    assert_eq!(format!("{group:?}"), "Group { secret: Secret(..) }");
}
