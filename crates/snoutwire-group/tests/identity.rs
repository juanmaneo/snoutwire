// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use blake2::{
    Blake2sMac,
    digest::{Mac, consts::U32},
};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use data_encoding::BASE32_NOPAD;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use snoutwire_group::{Announcement, Group, GroupError, Identity, Secret};

fn group() -> Group {
    Group::new(Secret::parse(&BASE32_NOPAD.encode(&[0x5a; 32])).expect("secret"))
}

// A malicious member knows this key and can encrypt arbitrary outer envelopes.
fn envelope(plain: &[u8]) -> Vec<u8> {
    let mut mac =
        <Blake2sMac<U32> as blake2::digest::KeyInit>::new_from_slice(&[0x5a; 32]).expect("key");
    Mac::update(&mut mac, b"announcement");
    let key = mac.finalize().into_bytes();
    let cipher = XChaCha20Poly1305::new(&key);
    let nonce = [42; 24];
    let mut sealed = nonce.to_vec();
    sealed.extend_from_slice(
        &cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plain,
                    aad: b"snoutwire announcement v1",
                },
            )
            .expect("seal"),
    );
    sealed
}

fn announcement(identity: &Identity) -> Announcement {
    Announcement {
        public: identity.public(),
        name: "signed node".into(),
        endpoints: vec!["192.0.2.1:51820".parse().expect("endpoint")],
        stamp_ms: 123,
        rosenpass: None,
    }
}

#[test]
fn signed_announcements_round_trip_and_unsigned_ones_are_not_admitted() {
    let group = group();
    let identity = Identity::from_seed([0x11; 32]);
    assert_ne!(identity.public(), Identity::from_seed([0x22; 32]).public());
    assert_eq!(identity.public(), Identity::from_seed([0x11; 32]).public());
    let original = announcement(&identity);
    let sealed = original.seal_signed(&group, &identity).expect("seal");
    assert_eq!(
        Announcement::open_signed(&group, &sealed).expect("open"),
        original
    );
    assert!(Announcement::open_signed(&group, &original.seal(&group).expect("unsigned")).is_err());
    assert!(Announcement::open_signed(&group, b"short").is_err());
    assert!(Announcement::open_signed(&group, &envelope(b"short signed header")).is_err());
    let mut changed = sealed;
    changed[30] ^= 1;
    assert!(Announcement::open_signed(&group, &changed).is_err());
    assert_eq!(
        original.seal_signed(&group, &Identity::from_seed([2; 32])),
        Err(GroupError::Unauthenticated)
    );
    let mut oversized = original;
    oversized.name = "X".repeat(65);
    assert_eq!(
        oversized.seal_signed(&group, &identity),
        Err(GroupError::TooLarge)
    );
}

#[test]
fn even_a_group_member_cannot_bind_its_signature_to_another_nodes_noise_key() {
    let group = group();
    let victim = Identity::from_seed([1; 32]);
    let attacker = SigningKey::from_bytes(&[2; 32]);
    let inner = announcement(&victim).seal(&group).expect("inner");
    let mut signed = b"snoutwire signed announcement v1".to_vec();
    signed.extend_from_slice(&group.topic());
    signed.extend_from_slice(&inner);
    let signature = attacker.sign(&signed);
    let mut plain = attacker.verifying_key().to_bytes().to_vec();
    plain.extend_from_slice(&signature.to_bytes());
    plain.extend_from_slice(&inner);
    assert_eq!(
        Announcement::open_signed(&group, &envelope(&plain)),
        Err(GroupError::Unauthenticated)
    );
    // A signature does not excuse a malformed inner ciphertext either.
    let mut malformed = b"snoutwire signed announcement v1".to_vec();
    malformed.extend_from_slice(&group.topic());
    malformed.extend_from_slice(b"not an inner ciphertext");
    let mut plain = attacker.verifying_key().to_bytes().to_vec();
    plain.extend_from_slice(&attacker.sign(&malformed).to_bytes());
    plain.extend_from_slice(b"not an inner ciphertext");
    assert!(Announcement::open_signed(&group, &envelope(&plain)).is_err());
}

#[test]
fn invalid_signatures_and_signing_keys_are_rejected_inside_valid_group_encryption() {
    let group = group();
    let signer = SigningKey::from_bytes(&[3; 32]);
    let mut plain = signer.verifying_key().to_bytes().to_vec();
    plain.extend_from_slice(&[0; 64]);
    plain.extend_from_slice(b"body");
    assert_eq!(
        Announcement::open_signed(&group, &envelope(&plain)),
        Err(GroupError::Unauthenticated)
    );
    let invalid = (0..=255u8)
        .map(|byte| [byte; 32])
        .find(|key| VerifyingKey::from_bytes(key).is_err())
        .expect("an invalid compressed point");
    plain[..32].copy_from_slice(&invalid);
    assert_eq!(
        Announcement::open_signed(&group, &envelope(&plain)),
        Err(GroupError::Unauthenticated)
    );
}
