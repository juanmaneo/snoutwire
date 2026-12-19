// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use super::{CRYPTO_HEADER_LEN, CRYPTO_MAGIC, CRYPTO_VERSION, Decrypt, Encrypt};
use crate::{Cipher, CryptoError};
use snoutwire_core::{Frame, Func, Metrics, VecEmitter};

#[derive(Clone)]
struct TestCipher {
    seal_error: Option<CryptoError>,
    open_error: Option<CryptoError>,
    open_prefix: usize,
}

impl Cipher for TestCipher {
    fn id(&self) -> u8 {
        7
    }

    fn overhead(&self) -> usize {
        0
    }

    fn seal(
        &mut self,
        _frame: &mut Frame,
        _aad_len: usize,
        _body_at: usize,
    ) -> Result<(), CryptoError> {
        match &self.seal_error {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }

    fn open(
        &mut self,
        _frame: &mut Frame,
        _aad_len: usize,
        _body_at: usize,
    ) -> Result<usize, CryptoError> {
        match &self.open_error {
            Some(error) => Err(error.clone()),
            None => Ok(self.open_prefix),
        }
    }
}

fn frame(bytes: &[u8]) -> Frame {
    Frame::from_slice(bytes).expect("test frame fits")
}

fn decrypter(open_error: Option<CryptoError>, open_prefix: usize) -> Decrypt<TestCipher> {
    Decrypt::new(TestCipher {
        seal_error: None,
        open_error,
        open_prefix,
    })
}

#[test]
fn encrypt_emits_on_success_and_suppresses_failed_seals() {
    let mut successful = Encrypt::new(TestCipher {
        seal_error: None,
        open_error: None,
        open_prefix: 0,
    });
    let mut out = VecEmitter::new();
    successful.apply(0, frame(b"secret"), &mut out);
    assert_eq!(out.frames.len(), 1);
    assert_eq!(&out.frames[0].1[..CRYPTO_HEADER_LEN], &[b'S', b'W', 1, 7]);
    let mut metrics = Metrics::default();
    successful.report(&mut metrics);
    assert!(metrics.entries().contains(&("encrypted", 1)));

    let mut failed = Encrypt::new(TestCipher {
        seal_error: Some(CryptoError::SealRefused),
        open_error: None,
        open_prefix: 0,
    });
    let mut out = VecEmitter::new();
    failed.apply(0, frame(b"secret"), &mut out);
    assert!(out.is_empty());
    let mut metrics = Metrics::default();
    failed.report(&mut metrics);
    assert!(metrics.entries().contains(&("dropped_malformed", 1)));
    assert!(metrics.entries().contains(&("frames_dropped", 1)));
    assert!(metrics.entries().contains(&("encrypted", 0)));
}

#[test]
fn decrypt_open_fails_closed_for_each_malformed_layer() {
    let mut short = frame(&CRYPTO_MAGIC);
    assert_eq!(
        decrypter(None, 0).open_frame(&mut short),
        Err(CryptoError::TooShort)
    );

    let mut unencrypted = frame(b"XX\x01\x07\xAA");
    assert_eq!(
        decrypter(None, 0).open_frame(&mut unencrypted),
        Err(CryptoError::Unencrypted)
    );

    let mut unsupported = frame(&[b'S', b'W', 2, 7, 0xAA]);
    assert_eq!(
        decrypter(None, 0).open_frame(&mut unsupported),
        Err(CryptoError::UnsupportedVersion(2))
    );

    let mut unknown = frame(&[b'S', b'W', CRYPTO_VERSION, 8, 0xAA]);
    assert_eq!(
        decrypter(None, 0).open_frame(&mut unknown),
        Err(CryptoError::UnknownCipher(8))
    );

    let mut forged = frame(&[b'S', b'W', CRYPTO_VERSION, 7, 0xAA]);
    assert_eq!(
        decrypter(Some(CryptoError::AuthFailed), 0).open_frame(&mut forged),
        Err(CryptoError::AuthFailed)
    );
    assert!(forged.is_empty());

    let mut accepted = frame(&[b'S', b'W', CRYPTO_VERSION, 7, 0xAA]);
    assert_eq!(decrypter(None, 0).open_frame(&mut accepted), Ok(()));
    assert_eq!(accepted.as_slice(), &[0xAA]);
}

#[test]
fn decrypt_rejects_an_invalid_cipher_prefix_layout() {
    let mut decrypt = decrypter(None, usize::MAX);
    let mut bytes = CRYPTO_MAGIC.to_vec();
    bytes.extend_from_slice(&[CRYPTO_VERSION, 7, 0xAA]);
    let mut encrypted = frame(&bytes);

    assert_eq!(
        decrypt.open_frame(&mut encrypted),
        Err(CryptoError::InvalidLayout)
    );
    assert!(encrypted.is_empty());
    let mut metrics = Metrics::default();
    decrypt.report(&mut metrics);
    assert!(metrics.entries().contains(&("dropped_malformed", 1)));
    assert!(metrics.entries().contains(&("decrypted", 0)));
}
