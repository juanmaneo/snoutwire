// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use snoutwire_core::{Counters, Emitter, Frame, Func, MAX_FRAME_LEN, Port, Report};

use crate::cipher::Cipher;
use crate::error::{CryptoError, DROP_METRICS};

pub const CRYPTO_MAGIC: [u8; 2] = *b"SW";
pub const CRYPTO_VERSION: u8 = 1;
pub const CIPHER_ID_LEN: usize = 1;
pub const CRYPTO_HEADER_LEN: usize = CRYPTO_MAGIC.len() + 1 + CIPHER_ID_LEN;

const OUTPUT_PORT: Port = 0;

/// Seals opaque bytes, including any original link or control-message headers.
/// The output has crypto framing only; transport encapsulation belongs outside
/// this function. The cipher is statically dispatched and must implement AEAD.
pub struct Encrypt<C> {
    cipher: C,
    counters: Counters,
    encrypted: u64,
}

impl<C: Cipher> Encrypt<C> {
    #[must_use]
    pub fn new(cipher: C) -> Self {
        Self {
            cipher,
            counters: Counters::new(DROP_METRICS),
            encrypted: 0,
        }
    }

    /// Encrypts every input byte in place and prepends authenticated framing.
    /// Empty messages are valid. Metadata is preserved. On error the active
    /// bytes are zeroed and the frame is cleared, never left as sendable plaintext.
    /// Direct calls and `Func::apply` update the same success/drop counters.
    pub fn seal_frame(&mut self, frame: &mut Frame) -> Result<(), CryptoError> {
        match self.seal(frame) {
            Ok(()) => {
                self.encrypted = self.encrypted.saturating_add(1);
                Ok(())
            }
            Err(error) => {
                discard(frame);
                self.counters.dropped(error.drop_metric());
                Err(error)
            }
        }
    }

    fn seal(&mut self, frame: &mut Frame) -> Result<(), CryptoError> {
        // Check the entire expansion before inserting anything. Saturation also
        // bounds a custom cipher's reported overhead without integer overflow.
        let len = frame
            .len()
            .saturating_add(CRYPTO_HEADER_LEN)
            .saturating_add(self.cipher.overhead());
        if len > MAX_FRAME_LEN {
            return Err(CryptoError::TooLarge { len });
        }
        frame.insert_slice(
            0,
            &[
                CRYPTO_MAGIC[0],
                CRYPTO_MAGIC[1],
                CRYPTO_VERSION,
                self.cipher.id(),
            ],
        );
        self.cipher
            .seal(frame, CRYPTO_HEADER_LEN, CRYPTO_HEADER_LEN)
    }
}

impl<C: Cipher> Func for Encrypt<C> {
    fn apply<E: Emitter>(&mut self, _now_ns: u64, mut frame: Frame, out: &mut E) {
        if self.seal_frame(&mut frame).is_ok() {
            out.emit(OUTPUT_PORT, frame);
        }
    }

    fn report<R: Report>(&self, report: &mut R) {
        self.counters.report(report);
        report.metric("encrypted", self.encrypted);
    }
}

/// Opens crypto-framed opaque messages. Unencrypted, unsupported, malformed,
/// replayed (when a window is installed), or unauthenticated messages fail closed.
pub struct Decrypt<C> {
    cipher: C,
    counters: Counters,
    decrypted: u64,
}

impl<C: Cipher> Decrypt<C> {
    #[must_use]
    pub fn new(cipher: C) -> Self {
        Self {
            cipher,
            counters: Counters::new(DROP_METRICS),
            decrypted: 0,
        }
    }

    /// Authenticates before releasing the original bytes, stripping all crypto
    /// framing on success. Metadata is preserved. On error the active bytes are
    /// zeroed and the frame is cleared. Counted exactly once, also via `Func`.
    pub fn open_frame(&mut self, frame: &mut Frame) -> Result<(), CryptoError> {
        match self.open(frame) {
            Ok(()) => {
                self.decrypted = self.decrypted.saturating_add(1);
                Ok(())
            }
            Err(error) => {
                discard(frame);
                self.counters.dropped(error.drop_metric());
                Err(error)
            }
        }
    }

    fn open(&mut self, frame: &mut Frame) -> Result<(), CryptoError> {
        let header = frame
            .get(..CRYPTO_HEADER_LEN)
            .ok_or(CryptoError::TooShort)?;
        if header[..CRYPTO_MAGIC.len()] != CRYPTO_MAGIC {
            return Err(CryptoError::Unencrypted);
        }
        if header[2] != CRYPTO_VERSION {
            return Err(CryptoError::UnsupportedVersion(header[2]));
        }
        if header[3] != self.cipher.id() {
            return Err(CryptoError::UnknownCipher(header[3]));
        }
        let cipher_prefix = self
            .cipher
            .open(frame, CRYPTO_HEADER_LEN, CRYPTO_HEADER_LEN)?;
        // Defend the frame operations even against an invalid custom cipher
        // return value. Cipher implementations themselves remain trusted code.
        if frame.len() < CRYPTO_HEADER_LEN || cipher_prefix > frame.len() - CRYPTO_HEADER_LEN {
            return Err(CryptoError::InvalidLayout);
        }
        frame.remove_range(0, CRYPTO_HEADER_LEN + cipher_prefix);
        Ok(())
    }
}

impl<C: Cipher> Func for Decrypt<C> {
    fn apply<E: Emitter>(&mut self, _now_ns: u64, mut frame: Frame, out: &mut E) {
        if self.open_frame(&mut frame).is_ok() {
            out.emit(OUTPUT_PORT, frame);
        }
    }

    fn report<R: Report>(&self, report: &mut R) {
        self.counters.report(report);
        report.metric("decrypted", self.decrypted);
    }
}

fn discard(frame: &mut Frame) {
    frame.as_mut_slice().fill(0);
    frame.clear();
}

#[cfg(test)]
mod tests;
