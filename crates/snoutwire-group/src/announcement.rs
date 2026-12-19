// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::net::SocketAddr;

use crate::Identity;
use chacha20poly1305::aead::rand_core::RngCore;
use chacha20poly1305::aead::{Aead, KeyInit, OsRng, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use data_encoding::BASE64URL_NOPAD;
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::error::GroupError;
use crate::group::Group;
use crate::secret::SECRET_LEN;

pub const MAX_ENDPOINTS: usize = 64;
pub const MAX_NAME_LEN: usize = 64;
const VERSION: u8 = 1;
const NONCE_LEN: usize = 24;
const ASSOCIATED_DATA: &[u8] = b"snoutwire announcement v1";

/// What a node publishes about itself: its static public key, a display name,
/// the endpoints where it can be reached, and when it was written.
/// A signed reference to a post-quantum public key stored in IPFS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyReference {
    pub cid: String,
    pub fingerprint: [u8; 32],
}

impl KeyReference {
    fn valid(&self) -> bool {
        !self.cid.is_empty()
            && self.cid.len() <= 128
            && self.cid.bytes().all(|byte| byte.is_ascii_alphanumeric())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Announcement {
    pub public: [u8; SECRET_LEN],
    pub name: String,
    pub endpoints: Vec<SocketAddr>,
    pub stamp_ms: u64,
    pub rosenpass: Option<KeyReference>,
}

// The plaintext is JSON so that a captured message can be read while debugging;
// the key is base64url, so that it is a single short string.
#[derive(Serialize, Deserialize)]
struct Wire {
    version: u8,
    key: String,
    name: String,
    endpoints: Vec<SocketAddr>,
    stamp_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rosenpass: Option<KeyReference>,
}

const SIGNED_DOMAIN: &[u8] = b"snoutwire signed announcement v1";
const SIGNED_HEADER: usize = 32 + 64;

fn signed_content(group: &Group, inner: &[u8]) -> Vec<u8> {
    let mut bytes = SIGNED_DOMAIN.to_vec();
    bytes.extend_from_slice(&group.topic());
    bytes.extend_from_slice(inner);
    bytes
}

impl Announcement {
    /// Signatures bind ownership to the Noise key. The outer group envelope
    /// conceals the signing key and signature as well as the announcement.
    pub fn seal_signed(&self, group: &Group, identity: &Identity) -> Result<Vec<u8>, GroupError> {
        if self.public != identity.public() {
            return Err(GroupError::Unauthenticated);
        }
        let inner = self.seal(group)?;
        let signature = identity.0.sign(&signed_content(group, &inner));
        let mut envelope = identity.0.verifying_key().to_bytes().to_vec();
        envelope.extend_from_slice(&signature.to_bytes());
        envelope.extend_from_slice(&inner);
        Ok(seal_envelope(group, &envelope))
    }

    pub fn open_signed(group: &Group, sealed: &[u8]) -> Result<Self, GroupError> {
        let envelope = open_envelope(group, sealed)?;
        if envelope.len() < SIGNED_HEADER {
            return Err(GroupError::Unauthenticated);
        }
        let mut key = [0; 32];
        key.copy_from_slice(&envelope[..32]);
        let verifying = VerifyingKey::from_bytes(&key).map_err(|_| GroupError::Unauthenticated)?;
        let mut signature = [0; 64];
        signature.copy_from_slice(&envelope[32..SIGNED_HEADER]);
        let inner = &envelope[SIGNED_HEADER..];
        verifying
            .verify_strict(
                &signed_content(group, inner),
                &Signature::from_bytes(&signature),
            )
            .map_err(|_| GroupError::Unauthenticated)?;
        let announcement = Self::open(group, inner)?;
        if verifying.to_montgomery().to_bytes() != announcement.public {
            return Err(GroupError::Unauthenticated);
        }
        Ok(announcement)
    }

    /// Seals the announcement with a fresh random nonce, which is sent in front
    /// of the ciphertext.
    pub fn seal(&self, group: &Group) -> Result<Vec<u8>, GroupError> {
        if self.endpoints.len() > MAX_ENDPOINTS || self.name.len() > MAX_NAME_LEN {
            return Err(GroupError::TooLarge);
        }
        if self.rosenpass.as_ref().is_some_and(|key| !key.valid()) {
            return Err(GroupError::Malformed);
        }
        let wire = Wire {
            version: VERSION,
            key: BASE64URL_NOPAD.encode(&self.public),
            name: self.name.clone(),
            endpoints: self.endpoints.clone(),
            stamp_ms: self.stamp_ms,
            rosenpass: self.rosenpass.clone(),
        };
        let plaintext = serialize(&wire);
        Ok(seal_envelope(group, &plaintext))
    }

    /// Opens a sealed announcement. Only a node of the group can produce one that
    /// authenticates, so the result is trusted as the key of a group member.
    pub fn open(group: &Group, sealed: &[u8]) -> Result<Self, GroupError> {
        let plaintext = open_envelope(group, sealed)?;
        let wire: Wire = serde_json::from_slice(&plaintext).map_err(|_| GroupError::Malformed)?;
        let public: [u8; SECRET_LEN] = BASE64URL_NOPAD
            .decode(wire.key.as_bytes())
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(GroupError::Malformed)?;
        if wire.version != VERSION
            || wire.endpoints.len() > MAX_ENDPOINTS
            || wire.name.len() > MAX_NAME_LEN
            || wire.rosenpass.as_ref().is_some_and(|key| !key.valid())
        {
            return Err(GroupError::Malformed);
        }
        Ok(Self {
            public,
            name: wire.name,
            endpoints: wire.endpoints,
            stamp_ms: wire.stamp_ms,
            rosenpass: wire.rosenpass,
        })
    }
}

fn seal_envelope(group: &Group, plaintext: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let body = encrypt(group, &nonce, plaintext);
    let mut sealed = nonce.to_vec();
    sealed.extend_from_slice(&body);
    sealed
}

fn open_envelope(group: &Group, sealed: &[u8]) -> Result<Vec<u8>, GroupError> {
    if sealed.len() < NONCE_LEN {
        return Err(GroupError::Unauthenticated);
    }
    let (nonce, body) = sealed.split_at(NONCE_LEN);
    cipher(group)
        .decrypt(
            &XNonce::clone_from_slice(nonce),
            Payload {
                msg: body,
                aad: ASSOCIATED_DATA,
            },
        )
        .map_err(|_| GroupError::Unauthenticated)
}

// The wire form holds only strings, numbers and socket addresses, which always
// serialize, and the nonce is never reused because each one is drawn at random.
#[allow(clippy::expect_used)]
fn serialize(wire: &Wire) -> Vec<u8> {
    serde_json::to_vec(wire).expect("the wire form serializes")
}

// XChaCha20-Poly1305 seals any message below its length limit, which no
// announcement reaches.
#[allow(clippy::expect_used)]
fn encrypt(group: &Group, nonce: &[u8; NONCE_LEN], plaintext: &[u8]) -> Vec<u8> {
    cipher(group)
        .encrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad: ASSOCIATED_DATA,
            },
        )
        .expect("XChaCha20-Poly1305 seals messages below its length limit")
}

fn cipher(group: &Group) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(&Key::from(group.announcement_key()))
}
