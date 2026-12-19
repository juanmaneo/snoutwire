// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use chacha20poly1305::aead::rand_core::{OsRng, RngCore};
use snoutwire_core::{Frame, MAX_FRAME_LEN};

use crate::cipher::{
    CHACHA20_POLY1305_CIPHER_ID, CHACHA20_POLY1305_COUNTER_LEN, CHACHA20_POLY1305_KEY_LEN,
    CHACHA20_POLY1305_OVERHEAD, CHACHA20_POLY1305_PREFIX_LEN, CHACHA20_POLY1305_TAG_LEN, Cipher,
};
use crate::error::CryptoError;
use crate::replay::{ReplayWindow, Verdict};

mod with_rustcrypto;
pub use crate::cipher::CHACHA20_POLY1305_NONCE_LEN;
pub use with_rustcrypto::RustCrypto;

const STREAM_ID_LEN: usize = 4;
const DOMAIN: &[u8] = b"snoutwire/xchacha/v1";
const AAD_CAPACITY: usize = DOMAIN.len() + STREAM_ID_LEN + MAX_FRAME_LEN;

pub type DefaultBackend = RustCrypto;

/// An XChaCha20-Poly1305 implementation. Custom implementations must not release
/// plaintext on authentication failure. Nonces must be unique for each key;
/// callers using this low-level API directly must enforce that themselves.
pub trait Backend: Send + Sized {
    fn new(key: &[u8; CHACHA20_POLY1305_KEY_LEN]) -> Self;
    fn seal(
        &self,
        nonce: [u8; CHACHA20_POLY1305_NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
    ) -> Option<[u8; CHACHA20_POLY1305_TAG_LEN]>;
    fn open(
        &self,
        nonce: [u8; CHACHA20_POLY1305_NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
        tag: [u8; CHACHA20_POLY1305_TAG_LEN],
    ) -> bool;
}

/// XChaCha20-Poly1305 framing (the historical type name is retained).
///
/// Every seal obtains a fresh 192-bit OS-random nonce, independently of the
/// stream and counter. Restarting or sharing a key therefore does not repeat
/// the keystream just because the counter restarts. Do not fork/restore a live
/// process together with its OS RNG state. See the README for replay limits.
pub struct ChaCha20Poly1305Cipher<B = DefaultBackend> {
    aead: B,
    stream_id: u32,
    counter: Option<u64>,
    replay: Option<ReplayWindow>,
}

impl ChaCha20Poly1305Cipher {
    #[must_use]
    pub fn new(key: [u8; CHACHA20_POLY1305_KEY_LEN], stream_id: u32) -> Self {
        Self::with_backend(key, stream_id)
    }
}

impl<B: Backend> ChaCha20Poly1305Cipher<B> {
    #[must_use]
    pub fn with_backend(key: [u8; CHACHA20_POLY1305_KEY_LEN], stream_id: u32) -> Self {
        Self {
            aead: B::new(&key),
            stream_id,
            counter: Some(0),
            replay: None,
        }
    }

    #[must_use]
    pub fn with_replay_window(mut self, window: ReplayWindow) -> Self {
        self.replay = Some(window);
        self
    }

    #[must_use]
    pub fn replay_window(&self) -> Option<&ReplayWindow> {
        self.replay.as_ref()
    }

    // Authenticate the entire clear prefix, including the cipher id, counter
    // and random nonce, plus protocol and configured stream domain separation.
    // Frame size validation bounds this stack buffer; no payload copy is made.
    fn aad(&self, clear: &[u8]) -> ([u8; AAD_CAPACITY], usize) {
        let mut aad = [0; AAD_CAPACITY];
        aad[..DOMAIN.len()].copy_from_slice(DOMAIN);
        let prefix = DOMAIN.len() + STREAM_ID_LEN;
        aad[DOMAIN.len()..prefix].copy_from_slice(&self.stream_id.to_be_bytes());
        aad[prefix..prefix + clear.len()].copy_from_slice(clear);
        (aad, prefix + clear.len())
    }

    // Check before authenticating, but mark only after a valid tag. Forged
    // counters must never advance the window.
    fn check_replay(&self, counter: u64) -> Result<(), CryptoError> {
        match self
            .replay
            .as_ref()
            .map_or(Verdict::Fresh, |window| window.check(counter))
        {
            Verdict::Fresh => Ok(()),
            Verdict::Replayed => Err(CryptoError::Replayed { counter }),
            Verdict::Stale => Err(CryptoError::Stale { counter }),
        }
    }

    // Private injection point: production always uses fallible OS randomness.
    fn seal_with_randomness(
        &mut self,
        frame: &mut Frame,
        aad_len: usize,
        body_at: usize,
        random: impl FnOnce(&mut [u8]) -> Result<(), CryptoError>,
    ) -> Result<(), CryptoError> {
        validate_layout(frame, aad_len, body_at)?;
        if frame.room() < CHACHA20_POLY1305_OVERHEAD {
            return Err(CryptoError::TooLarge {
                len: frame.len() + CHACHA20_POLY1305_OVERHEAD,
            });
        }
        let counter = self.counter.ok_or(CryptoError::CounterExhausted)?;
        // Reserve before any fallible operation; even a backend refusal burns
        // this counter. None is a terminal state, never a wrap back to zero.
        self.counter = counter.checked_add(1);
        let mut nonce = [0; CHACHA20_POLY1305_NONCE_LEN];
        random(&mut nonce)?;
        let mut prefix = [0; CHACHA20_POLY1305_PREFIX_LEN];
        prefix[..CHACHA20_POLY1305_COUNTER_LEN].copy_from_slice(&counter.to_be_bytes());
        prefix[CHACHA20_POLY1305_COUNTER_LEN..].copy_from_slice(&nonce);
        frame.insert_slice(body_at, &prefix);
        let (clear, plaintext) = frame.split_at_mut(body_at + CHACHA20_POLY1305_PREFIX_LEN);
        let (aad, len) = self.aad(clear);
        let tag = self
            .aead
            .seal(nonce, &aad[..len], plaintext)
            .ok_or(CryptoError::SealRefused)?;
        frame.extend_from_slice(&tag);
        Ok(())
    }
}

fn validate_layout(frame: &Frame, aad_len: usize, body_at: usize) -> Result<(), CryptoError> {
    if aad_len > body_at || body_at > frame.len() {
        return Err(CryptoError::InvalidLayout);
    }
    // `Frame` enforces `MAX_FRAME_LEN` at construction and on every growth, so
    // this check would be unreachable for every safe caller.
    Ok(())
}

impl<B: Backend> Cipher for ChaCha20Poly1305Cipher<B> {
    fn id(&self) -> u8 {
        CHACHA20_POLY1305_CIPHER_ID
    }

    fn overhead(&self) -> usize {
        CHACHA20_POLY1305_OVERHEAD
    }

    fn seal(
        &mut self,
        frame: &mut Frame,
        aad_len: usize,
        body_at: usize,
    ) -> Result<(), CryptoError> {
        self.seal_with_randomness(frame, aad_len, body_at, |nonce| {
            OsRng
                .try_fill_bytes(nonce)
                .map_err(|_| CryptoError::RandomnessFailed)
        })
    }

    fn open(
        &mut self,
        frame: &mut Frame,
        aad_len: usize,
        body_at: usize,
    ) -> Result<usize, CryptoError> {
        validate_layout(frame, aad_len, body_at)?;
        if frame.len() - body_at < CHACHA20_POLY1305_OVERHEAD {
            return Err(CryptoError::TooShort);
        }
        let mut counter = [0; CHACHA20_POLY1305_COUNTER_LEN];
        let nonce_at = body_at + CHACHA20_POLY1305_COUNTER_LEN;
        let ciphertext_at = body_at + CHACHA20_POLY1305_PREFIX_LEN;
        counter.copy_from_slice(&frame[body_at..nonce_at]);
        let counter = u64::from_be_bytes(counter);
        self.check_replay(counter)?;
        let mut nonce = [0; CHACHA20_POLY1305_NONCE_LEN];
        nonce.copy_from_slice(&frame[nonce_at..ciphertext_at]);
        let tag_at = frame.len() - CHACHA20_POLY1305_TAG_LEN;
        let mut tag = [0; CHACHA20_POLY1305_TAG_LEN];
        tag.copy_from_slice(&frame[tag_at..]);
        let (clear, ciphertext) = frame[..tag_at].split_at_mut(ciphertext_at);
        let (aad, len) = self.aad(clear);
        if !self.aead.open(nonce, &aad[..len], ciphertext, tag) {
            return Err(CryptoError::AuthFailed);
        }
        if let Some(window) = self.replay.as_mut() {
            window.mark(counter);
        }
        frame.truncate(tag_at);
        Ok(CHACHA20_POLY1305_PREFIX_LEN)
    }
}

#[cfg(test)]
mod tests;
