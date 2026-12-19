// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use snoutwire_core::{Frame, MAX_FRAME_LEN};

use crate::error::CryptoError;

// Ids 0 (null), 1 and 2 (earlier ChaCha20-Poly1305 framings) are retired and never reused.
// The historical Rust names now refer to the XChaCha20-Poly1305 wire format.
pub const CHACHA20_POLY1305_CIPHER_ID: u8 = 3;
pub const CHACHA20_POLY1305_KEY_LEN: usize = 32;
pub const CHACHA20_POLY1305_COUNTER_LEN: usize = 8;
pub const CHACHA20_POLY1305_TAG_LEN: usize = 16;
pub const CHACHA20_POLY1305_NONCE_LEN: usize = 24;
pub const CHACHA20_POLY1305_PREFIX_LEN: usize =
    CHACHA20_POLY1305_COUNTER_LEN + CHACHA20_POLY1305_NONCE_LEN;
pub const CHACHA20_POLY1305_OVERHEAD: usize =
    CHACHA20_POLY1305_PREFIX_LEN + CHACHA20_POLY1305_TAG_LEN;
pub const MAX_PLAINTEXT_LEN: usize = MAX_FRAME_LEN;

// Ciphers work on the frame itself so that no byte is copied: `seal` protects
// everything from `body_at` on and authenticates the entire clear prefix
// (including `..aad_len`, with aad_len <= body_at <= frame.len()), growing the
// frame by `overhead()`; `open` reverses it and returns how many leading bytes
// of the body were cipher state, which the caller strips together with its own
// framing in a single move.
pub trait Cipher: Send {
    fn id(&self) -> u8;
    fn overhead(&self) -> usize;
    fn seal(
        &mut self,
        frame: &mut Frame,
        aad_len: usize,
        body_at: usize,
    ) -> Result<(), CryptoError>;
    fn open(
        &mut self,
        frame: &mut Frame,
        aad_len: usize,
        body_at: usize,
    ) -> Result<usize, CryptoError>;
}
