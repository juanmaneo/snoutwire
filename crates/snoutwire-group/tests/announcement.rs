// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use std::net::SocketAddr;

use blake2::Blake2sMac;
use blake2::digest::Mac;
use blake2::digest::consts::U32;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use data_encoding::{BASE32_NOPAD, BASE64URL_NOPAD};
use snoutwire_group::{
    Announcement, Group, GroupError, MAX_ENDPOINTS, MAX_NAME_LEN, SECRET_LEN, Secret,
};

const SECRET: [u8; SECRET_LEN] = [9; SECRET_LEN];
const ASSOCIATED_DATA: &[u8] = b"snoutwire announcement v1";

fn group() -> Group {
    Group::new(Secret::parse(&BASE32_NOPAD.encode(&SECRET)).expect("a 32-byte secret"))
}

// The announcement key of the group, derived as the library derives it.
fn announcement_key() -> [u8; SECRET_LEN] {
    let mut mac = <Blake2sMac<U32> as KeyInit>::new_from_slice(&SECRET).expect("32-byte key");
    mac.update(b"announcement");
    mac.finalize().into_bytes().into()
}

// Seals `plaintext` as an announcement, so that a test can open a message that
// the library itself would refuse to write.
fn seal_raw(plaintext: &[u8]) -> Vec<u8> {
    let nonce = [0x42u8; 24];
    let body = XChaCha20Poly1305::new(&Key::from(announcement_key()))
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: ASSOCIATED_DATA,
            },
        )
        .expect("seal");
    [nonce.as_slice(), body.as_slice()].concat()
}

fn key_text() -> String {
    BASE64URL_NOPAD.encode(&[7u8; SECRET_LEN])
}

fn json(version: u8, key: &str, name: &str, endpoints: &[&str], stamp_ms: u64) -> String {
    let endpoints: Vec<String> = endpoints
        .iter()
        .map(|endpoint| format!("\"{endpoint}\""))
        .collect();
    format!(
        r#"{{"version":{version},"key":"{key}","name":"{name}","endpoints":[{}],"stamp_ms":{stamp_ms}}}"#,
        endpoints.join(",")
    )
}

fn sample() -> Announcement {
    Announcement {
        public: [7; SECRET_LEN],
        name: "alpha".into(),
        endpoints: vec!["192.0.2.1:51820".parse().expect("address")],
        stamp_ms: 1_234,
        rosenpass: None,
    }
}

fn endpoints(count: usize) -> Vec<SocketAddr> {
    (0..count)
        .map(|index| SocketAddr::from(([192, 0, 2, 1], 1 + u16::try_from(index).expect("small"))))
        .collect()
}

#[test]
fn an_announcement_opens_for_the_group_that_sealed_it() {
    let group = group();
    let announcement = sample();
    let sealed = announcement.seal(&group).expect("sealed");
    let opened = Announcement::open(&group, &sealed).expect("opened");
    assert_eq!(opened, announcement);
    assert_eq!(opened.clone(), announcement);
    assert!(format!("{opened:?}").contains("alpha"));

    let other = Group::new(Secret::generate());
    assert_eq!(
        Announcement::open(&other, &sealed).err(),
        Some(GroupError::Unauthenticated)
    );
}

#[test]
fn malformed_pq_references_are_refused_before_sealing_and_after_opening() {
    let group = group();
    for cid in [
        String::new(),
        "a".repeat(129),
        "/ipns/name".into(),
        "bafytest?arg=other".into(),
    ] {
        let mut announcement = sample();
        let reference = snoutwire_group::KeyReference {
            cid,
            fingerprint: [0; 32],
        };
        announcement.rosenpass = Some(reference.clone());
        assert_eq!(announcement.seal(&group).err(), Some(GroupError::Malformed));
        let mut wire: serde_json::Value =
            serde_json::from_str(&json(1, &key_text(), "alpha", &[], 1)).expect("JSON");
        wire["rosenpass"] = serde_json::to_value(reference).expect("reference");
        let sealed = seal_raw(&serde_json::to_vec(&wire).expect("wire"));
        assert_eq!(
            Announcement::open(&group, &sealed).err(),
            Some(GroupError::Malformed)
        );
    }
    let mut announcement = sample();
    announcement.rosenpass = Some(snoutwire_group::KeyReference {
        cid: "a".repeat(128),
        fingerprint: [1; 32],
    });
    let sealed = announcement
        .seal(&group)
        .expect("inclusive reference limit");
    assert_eq!(
        Announcement::open(&group, &sealed).expect("reference opens"),
        announcement
    );
}

#[test]
fn each_seal_draws_a_fresh_nonce() {
    let group = group();
    let first = sample().seal(&group).expect("sealed");
    let second = sample().seal(&group).expect("sealed");
    assert_ne!(first[..24], second[..24]);
    assert_eq!(
        Announcement::open(&group, &second).expect("opened"),
        sample()
    );
}

#[test]
fn the_endpoint_and_name_limits_are_inclusive() {
    let group = group();
    let mut at_limit = sample();
    at_limit.endpoints = endpoints(MAX_ENDPOINTS);
    at_limit.name = "n".repeat(MAX_NAME_LEN);
    let sealed = at_limit.seal(&group).expect("at the limits");
    assert_eq!(
        Announcement::open(&group, &sealed).expect("opened"),
        at_limit
    );

    let mut too_many = sample();
    too_many.endpoints = endpoints(MAX_ENDPOINTS + 1);
    assert_eq!(too_many.seal(&group).err(), Some(GroupError::TooLarge));

    let mut too_long = sample();
    too_long.name = "n".repeat(MAX_NAME_LEN + 1);
    assert_eq!(too_long.seal(&group).err(), Some(GroupError::TooLarge));
}

#[test]
fn a_short_damaged_or_empty_message_is_unauthenticated() {
    let group = group();
    let sealed = sample().seal(&group).expect("sealed");
    assert_eq!(
        Announcement::open(&group, &[]).err(),
        Some(GroupError::Unauthenticated)
    );
    assert_eq!(
        Announcement::open(&group, &sealed[..23]).err(),
        Some(GroupError::Unauthenticated)
    );
    assert_eq!(
        Announcement::open(&group, &sealed[..24]).err(),
        Some(GroupError::Unauthenticated)
    );
    let mut damaged = sealed;
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    assert_eq!(
        Announcement::open(&group, &damaged).err(),
        Some(GroupError::Unauthenticated)
    );
}

#[test]
fn an_authenticated_message_that_is_not_a_valid_announcement_is_malformed() {
    let group = group();
    let key = key_text();
    let long_name = "n".repeat(MAX_NAME_LEN + 1);
    let many = vec!["192.0.2.1:51820"; MAX_ENDPOINTS + 1];
    let cases: Vec<Vec<u8>> = vec![
        b"not json".to_vec(),
        json(2, &key, "alpha", &[], 1).into_bytes(),
        json(1, &key, &long_name, &[], 1).into_bytes(),
        json(1, &key, "alpha", &many, 1).into_bytes(),
        json(1, "!!!", "alpha", &[], 1).into_bytes(),
        json(1, &BASE64URL_NOPAD.encode(&[7u8; 31]), "alpha", &[], 1).into_bytes(),
        format!(r#"{{"version":1,"key":"{key}","name":"alpha","endpoints":[]}}"#).into_bytes(),
        format!(
            r#"{{"version":1,"version":1,"key":"{key}","name":"alpha","endpoints":[],"stamp_ms":1}}"#
        )
        .into_bytes(),
    ];
    for plaintext in cases {
        assert_eq!(
            Announcement::open(&group, &seal_raw(&plaintext)).err(),
            Some(GroupError::Malformed),
            "{}",
            String::from_utf8_lossy(&plaintext)
        );
    }
}

#[test]
fn a_field_that_this_version_does_not_know_is_ignored() {
    let key = key_text();
    let plaintext = format!(
        r#"{{"version":1,"key":"{key}","name":"alpha","endpoints":[],"stamp_ms":5,"extra":true}}"#
    );
    let opened = Announcement::open(&group(), &seal_raw(plaintext.as_bytes())).expect("opened");
    assert_eq!(opened.public, [7; SECRET_LEN]);
    assert_eq!(opened.name, "alpha");
    assert_eq!(opened.stamp_ms, 5);
}

#[test]
fn an_announcement_at_the_limits_is_accepted_on_open() {
    let key = key_text();
    let at_limit = vec!["192.0.2.1:51820"; MAX_ENDPOINTS];
    let name = "n".repeat(MAX_NAME_LEN);
    let plaintext = json(1, &key, &name, &at_limit, 2);
    let opened = Announcement::open(&group(), &seal_raw(plaintext.as_bytes())).expect("opened");
    assert_eq!(opened.endpoints.len(), MAX_ENDPOINTS);
    assert_eq!(opened.name.len(), MAX_NAME_LEN);
}
