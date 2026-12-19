// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! WireGuard-format cookie replies and MAC2 for initiation flood mitigation.
//! The caller checks MAC1 before issuing a challenge or spending DH work.

use crate::{INITIATION_LEN, KEY_LEN, array, digest, u32_le};
use blake2::{
    Blake2sMac,
    digest::{Mac, consts::U16},
};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, OsRng, Payload, rand_core::RngCore},
};
use std::net::{IpAddr, SocketAddr};
use zeroize::Zeroizing;

pub const COOKIE_REPLY_LEN: usize = 64;
const MAC1_AT: usize = 116;
const MAC2_AT: usize = 132;
const ROTATE_NS: u64 = 120_000_000_000;
const LABEL: &[u8] = b"cookie--";

pub struct Cookies {
    public: [u8; KEY_LEN],
    secret: Zeroizing<[u8; KEY_LEN]>,
    born: Option<u64>,
}

impl Cookies {
    #[must_use]
    pub fn new(public: [u8; KEY_LEN]) -> Self {
        Self {
            public,
            secret: Zeroizing::new([0; KEY_LEN]),
            born: None,
        }
    }

    fn rotate(&mut self, now: u64) {
        if self
            .born
            .is_none_or(|born| now.saturating_sub(born) >= ROTATE_NS)
        {
            OsRng.fill_bytes(self.secret.as_mut());
            self.born = Some(now);
        }
    }

    fn token(&self, from: SocketAddr) -> Zeroizing<[u8; 16]> {
        let mut mac = keyed(&self.secret[..]);
        match from.ip() {
            IpAddr::V4(ip) => Mac::update(&mut mac, &ip.octets()),
            IpAddr::V6(ip) => Mac::update(&mut mac, &ip.octets()),
        }
        Mac::update(&mut mac, &from.port().to_be_bytes());
        Zeroizing::new(mac.finalize().into_bytes().into())
    }

    /// Checks source-bound MAC2 without decrypting the initiation.
    pub fn valid(&mut self, now: u64, from: SocketAddr, initiation: &[u8]) -> bool {
        if initiation.len() != INITIATION_LEN {
            return false;
        }
        self.rotate(now);
        let token = self.token(from);
        let mut mac = keyed(&token[..]);
        Mac::update(&mut mac, &initiation[..MAC2_AT]);
        mac.verify_slice(&initiation[MAC2_AT..]).is_ok()
    }

    /// A 64-byte reply is smaller than the initiation that elicited it. Caller
    /// must first check MAC1, and bound queued replies independently of trust.
    #[allow(clippy::expect_used)]
    pub fn reply(
        &mut self,
        now: u64,
        from: SocketAddr,
        initiation: &[u8],
    ) -> Option<[u8; COOKIE_REPLY_LEN]> {
        if initiation.len() != INITIATION_LEN {
            return None;
        }
        self.rotate(now);
        let token = self.token(from);
        let key = Zeroizing::new(digest(&[LABEL, &self.public]));
        let cipher = XChaCha20Poly1305::new_from_slice(&key[..]).expect("32-byte key");
        let mut reply = [0; COOKIE_REPLY_LEN];
        reply[..4].copy_from_slice(&3u32.to_le_bytes());
        reply[4..8].copy_from_slice(&initiation[4..8]);
        OsRng.fill_bytes(&mut reply[8..32]);
        let body = cipher
            .encrypt(
                &XNonce::clone_from_slice(&reply[8..32]),
                Payload {
                    msg: &token[..],
                    aad: &initiation[MAC1_AT..MAC2_AT],
                },
            )
            .expect("16-byte cookie fits the cipher");
        reply[32..].copy_from_slice(&body);
        Some(reply)
    }
}

#[must_use]
pub fn is_reply(bytes: &[u8]) -> bool {
    bytes.len() == COOKIE_REPLY_LEN && bytes[..4] == 3u32.to_le_bytes()
}

#[must_use]
pub fn receiver(bytes: &[u8]) -> Option<u32> {
    is_reply(bytes).then(|| u32_le(&bytes[4..8]))
}

/// Authenticate the reply against the pending initiation's MAC1, then retry the
/// same initiation with MAC2. The caller also binds the sender to a target of
/// that attempt, and limits retries to its original handshake lifetime.
#[must_use]
#[allow(clippy::expect_used)]
pub fn attach(
    peer: &[u8; KEY_LEN],
    initiation: &[u8],
    reply: &[u8],
) -> Option<[u8; INITIATION_LEN]> {
    if initiation.len() != INITIATION_LEN || !is_reply(reply) || reply[4..8] != initiation[4..8] {
        return None;
    }
    let key = Zeroizing::new(digest(&[LABEL, peer]));
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..]).expect("32-byte key");
    let token = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::clone_from_slice(&reply[8..32]),
                Payload {
                    msg: &reply[32..],
                    aad: &initiation[MAC1_AT..MAC2_AT],
                },
            )
            .ok()?,
    );
    let mut mac = keyed(&token);
    Mac::update(&mut mac, &initiation[..MAC2_AT]);
    let mut retried = array::<INITIATION_LEN>(initiation);
    retried[MAC2_AT..].copy_from_slice(&mac.finalize().into_bytes());
    Some(retried)
}

#[allow(clippy::expect_used)]
fn keyed(key: &[u8]) -> Blake2sMac<U16> {
    <Blake2sMac<U16> as blake2::digest::KeyInit>::new_from_slice(key)
        .expect("cookie and secret lengths fit BLAKE2s")
}
