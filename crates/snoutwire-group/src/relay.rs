// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! A signed, group-encrypted envelope for relaying already encrypted VPN packets.
use crate::{Group, Identity};
use chacha20poly1305::aead::{Aead, KeyInit, OsRng, Payload, rand_core::RngCore};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, VerifyingKey};

pub const MAX_RELAY_PAYLOAD: usize = 2048;
const MAGIC: &[u8; 4] = b"SRL\x01";
const DOMAIN: &[u8] = b"snoutwire signed relay v1";
const HEADER: usize = 32 + 32 + 8;
const SIGNATURE: usize = 64;
const NONCE: usize = 24;
const SKEW_MS: u64 = 30_000;

/// Only `open` constructs this authenticated result. Relaying never grants Noise
/// admission: the node still requires discovery, Rosenpass and a live session.
#[non_exhaustive]
pub struct Relayed {
    pub public: [u8; 32],
    pub nonce: [u8; NONCE],
    pub payload: Vec<u8>,
}

pub fn seal(
    group: &Group,
    signer: &Identity,
    to: [u8; 32],
    stamp_ms: u64,
    payload: &[u8],
) -> Option<Vec<u8>> {
    if payload.is_empty() || payload.len() > MAX_RELAY_PAYLOAD {
        return None;
    }
    let mut nonce = [0; NONCE];
    OsRng.fill_bytes(&mut nonce);
    let mut body = signer.0.verifying_key().to_bytes().to_vec();
    body.extend(to);
    body.extend(stamp_ms.to_be_bytes());
    body.extend(payload);
    let signature = signer.0.sign(&signed(group, &nonce, &body));
    body.extend(signature.to_bytes());
    // The payload is bounded, so the cipher cannot run out of counter space.
    cipher(group)
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &body,
                aad: &aad(group),
            },
        )
        .ok()
        .map(|encrypted| {
            let mut wire = MAGIC.to_vec();
            wire.extend(nonce);
            wire.extend(encrypted);
            wire
        })
}

pub fn open(group: &Group, own: [u8; 32], now_ms: u64, wire: &[u8]) -> Option<Relayed> {
    if !wire.starts_with(MAGIC)
        || wire.len() < 4 + NONCE + HEADER + SIGNATURE + 17
        || wire.len() > 4 + NONCE + HEADER + SIGNATURE + 16 + MAX_RELAY_PAYLOAD
    {
        return None;
    }
    let nonce: [u8; NONCE] = array(&wire[4..4 + NONCE]);
    let body = cipher(group)
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &wire[4 + NONCE..],
                aad: &aad(group),
            },
        )
        .ok()?;
    if body[32..64] != own {
        return None;
    }
    let stamp = u64::from_be_bytes(array(&body[64..72]));
    if now_ms.abs_diff(stamp) > SKEW_MS {
        return None;
    }
    let key = VerifyingKey::from_bytes(&array(&body[..32])).ok()?;
    let (content, signature) = body.split_at(body.len() - SIGNATURE);
    key.verify_strict(
        &signed(group, &nonce, content),
        &Signature::from_bytes(&array(signature)),
    )
    .ok()?;
    Some(Relayed {
        public: key.to_montgomery().to_bytes(),
        nonce,
        payload: content[HEADER..].to_vec(),
    })
}

/// The length checks of `open` guarantee `bytes.len() == N`.
fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut array = [0; N];
    array.copy_from_slice(bytes);
    array
}
fn aad(group: &Group) -> Vec<u8> {
    [DOMAIN, &group.relay_topic()].concat()
}
fn signed(group: &Group, nonce: &[u8; NONCE], body: &[u8]) -> Vec<u8> {
    [aad(group).as_slice(), nonce, body].concat()
}
fn cipher(group: &Group) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new((&group.relay_key()).into())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::Secret;

    #[test]
    fn a_group_member_cannot_rewrap_another_senders_signed_content() {
        let group = Group::new(Secret::generate());
        let signer = Identity::from_seed([1; 32]);
        let destination = [2; 32];
        let wire = seal(&group, &signer, destination, 1000, b"encrypted").expect("seal");
        let nonce = &wire[4..28];
        let body = cipher(&group)
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: &wire[28..],
                    aad: &aad(&group),
                },
            )
            .expect("a group member opens the wrapper");
        // Even an insider able to replace the group AEAD cannot alter the signed
        // payload, timestamp, destination, signing identity or envelope nonce.
        for offset in [0, 32, 64, HEADER] {
            let mut changed = body.clone();
            changed[offset] ^= 1;
            let encrypted = cipher(&group)
                .encrypt(
                    XNonce::from_slice(nonce),
                    Payload {
                        msg: &changed,
                        aad: &aad(&group),
                    },
                )
                .expect("rewrap");
            let mut forged = wire[..28].to_vec();
            forged.extend(encrypted);
            assert!(open(&group, destination, 1000, &forged).is_none());
        }
        let other_nonce = [9; NONCE];
        let encrypted = cipher(&group)
            .encrypt(
                XNonce::from_slice(&other_nonce),
                Payload {
                    msg: &body,
                    aad: &aad(&group),
                },
            )
            .expect("rewrap");
        let mut forged = MAGIC.to_vec();
        forged.extend(other_nonce);
        forged.extend(encrypted);
        assert!(open(&group, destination, 1000, &forged).is_none());
    }

    #[test]
    fn only_a_well_formed_wire_of_the_group_opens() {
        let group = Group::new(Secret::generate());
        let signer = Identity::from_seed([1; 32]);
        let destination = [2; 32];
        let wire = seal(&group, &signer, destination, 1000, b"encrypted").expect("seal");
        let opened = open(&group, destination, 1000, &wire).expect("the destination opens it");
        assert_eq!(opened.payload, b"encrypted");
        assert!(open(&group, destination, 1000, &wire[..8]).is_none());
        let other = Group::new(Secret::generate());
        assert!(open(&other, destination, 1000, &wire).is_none());
    }

    #[test]
    fn a_sender_that_is_not_a_curve_point_is_refused_before_verification() {
        let group = Group::new(Secret::generate());
        let signer = Identity::from_seed([1; 32]);
        let destination = [2; 32];
        let wire = seal(&group, &signer, destination, 1000, b"encrypted").expect("seal");
        let nonce = &wire[4..28];
        let mut body = cipher(&group)
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: &wire[28..],
                    aad: &aad(&group),
                },
            )
            .expect("a group member opens the wrapper");
        // About half of all 32-byte strings do not encode a point of the curve.
        let not_a_point = (0..=u8::MAX)
            .map(|byte| [byte; 32])
            .find(|bytes| VerifyingKey::from_bytes(bytes).is_err())
            .expect("an encoding that is not a point");
        body[..32].copy_from_slice(&not_a_point);
        let encrypted = cipher(&group)
            .encrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: &body,
                    aad: &aad(&group),
                },
            )
            .expect("rewrap");
        let mut forged = wire[..28].to_vec();
        forged.extend(encrypted);
        assert!(open(&group, destination, 1000, &forged).is_none());
    }
}
