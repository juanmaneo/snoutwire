// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]

pub mod chacha;
pub mod cipher;
pub mod error;
pub mod func;
pub mod replay;

pub use chacha::{Backend, ChaCha20Poly1305Cipher, DefaultBackend, RustCrypto};
pub use cipher::{
    CHACHA20_POLY1305_CIPHER_ID, CHACHA20_POLY1305_COUNTER_LEN, CHACHA20_POLY1305_KEY_LEN,
    CHACHA20_POLY1305_NONCE_LEN, CHACHA20_POLY1305_OVERHEAD, CHACHA20_POLY1305_PREFIX_LEN,
    CHACHA20_POLY1305_TAG_LEN, Cipher, MAX_PLAINTEXT_LEN,
};
pub use error::CryptoError;
pub use func::{CIPHER_ID_LEN, CRYPTO_HEADER_LEN, CRYPTO_MAGIC, CRYPTO_VERSION, Decrypt, Encrypt};
pub use replay::{MAX_REPLAY_WINDOW, MIN_REPLAY_WINDOW, ReplayWindow, Verdict};
