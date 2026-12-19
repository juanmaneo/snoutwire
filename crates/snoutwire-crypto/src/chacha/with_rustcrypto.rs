// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use chacha20poly1305::{AeadInPlace, KeyInit, Tag, XChaCha20Poly1305, XNonce};

use super::{Backend, CHACHA20_POLY1305_NONCE_LEN};
use crate::cipher::{CHACHA20_POLY1305_KEY_LEN, CHACHA20_POLY1305_TAG_LEN};

// The RustCrypto crates' XChaCha20-Poly1305: Rust only, with the stream cipher
// choosing its vector backend at run time, but the stream cipher and the
// authentication run one after the other.
pub struct RustCrypto(XChaCha20Poly1305);

impl Backend for RustCrypto {
    fn new(key: &[u8; CHACHA20_POLY1305_KEY_LEN]) -> Self {
        Self(XChaCha20Poly1305::new(&(*key).into()))
    }

    fn seal(
        &self,
        nonce: [u8; CHACHA20_POLY1305_NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
    ) -> Option<[u8; CHACHA20_POLY1305_TAG_LEN]> {
        self.0
            .encrypt_in_place_detached(&XNonce::from(nonce), aad, in_out)
            .ok()
            .map(Into::into)
    }

    fn open(
        &self,
        nonce: [u8; CHACHA20_POLY1305_NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
        tag: [u8; CHACHA20_POLY1305_TAG_LEN],
    ) -> bool {
        self.0
            .decrypt_in_place_detached(&XNonce::from(nonce), aad, in_out, &Tag::from(tag))
            .is_ok()
    }
}
