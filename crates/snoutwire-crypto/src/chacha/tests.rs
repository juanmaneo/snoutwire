// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::*;
use crate::Encrypt;
use snoutwire_core::{Func, MAX_FRAME_LEN, Metrics, VecEmitter};

type Random = fn(&mut [u8]) -> Result<(), CryptoError>;

// Every test passes the same `Random` fn-pointer type, so `seal_with_randomness`
// is a single `TestBackend` instantiation that all of the branches below share.
fn seal_with_random(
    cipher: &mut ChaCha20Poly1305Cipher<TestBackend>,
    frame: &mut Frame,
    random: Random,
) -> Result<(), CryptoError> {
    cipher.seal_with_randomness(frame, 0, 0, random)
}

fn fail_after_partial_nonce(nonce: &mut [u8]) -> Result<(), CryptoError> {
    nonce[..8].fill(1);
    Err(CryptoError::RandomnessFailed)
}

fn index_nonce(nonce: &mut [u8]) -> Result<(), CryptoError> {
    assert_eq!(nonce.len(), 24);
    for (index, byte) in nonce.iter_mut().enumerate() {
        *byte = index as u8;
    }
    Ok(())
}

fn fill_two(nonce: &mut [u8]) -> Result<(), CryptoError> {
    nonce.fill(2);
    Ok(())
}

fn fill_three(nonce: &mut [u8]) -> Result<(), CryptoError> {
    nonce.fill(3);
    Ok(())
}

// Exhaustion must reject before the random source runs, so reaching this would
// surface as `RandomnessFailed` instead of `CounterExhausted`.
fn random_must_not_run(_nonce: &mut [u8]) -> Result<(), CryptoError> {
    Err(CryptoError::RandomnessFailed)
}

#[test]
fn partial_randomness_failure_never_seals_or_changes_the_frame() {
    let mut cipher = test_cipher();
    let mut frame = Frame::from_slice(b"secret").expect("test frame fits");
    assert_eq!(
        seal_with_random(&mut cipher, &mut frame, fail_after_partial_nonce),
        Err(CryptoError::RandomnessFailed)
    );
    assert_eq!(frame.as_slice(), b"secret");
    assert_eq!(cipher.aead.seal_calls.load(Ordering::Relaxed), 0);
    assert_eq!(cipher.counter, Some(1));
}

#[test]
fn all_twenty_four_nonce_bytes_come_from_the_random_source() {
    let mut cipher = test_cipher();
    let mut frame = Frame::from_slice(b"secret").expect("test frame fits");
    seal_with_random(&mut cipher, &mut frame, index_nonce).expect("test seal succeeds");
    let expected: Vec<u8> = (0..24).collect();
    assert_eq!(&frame[8..32], expected);
    let mut receiver = test_cipher();
    let prefix = receiver
        .open(&mut frame, 0, 0)
        .expect("sealed test frame opens");
    assert_eq!(&frame[prefix..], b"secret");
}

#[test]
fn last_counter_is_usable_once_and_exhaustion_is_permanent() {
    let mut cipher = test_cipher();
    cipher.counter = Some(u64::MAX);
    let mut frame = Frame::from_slice(b"secret").expect("test frame fits");
    seal_with_random(&mut cipher, &mut frame, fill_two).expect("test seal succeeds");
    assert_eq!(&frame[..8], &u64::MAX.to_be_bytes());
    assert_eq!(cipher.counter, None);
    let mut replay = Frame::from_slice(&frame).expect("sealed frame fits");
    let window = ReplayWindow::new(64).expect("64 is a valid replay window");
    let mut receiver = test_cipher().with_replay_window(window);
    let prefix = receiver
        .open(&mut frame, 0, 0)
        .expect("sealed test frame opens");
    assert_eq!(&frame[prefix..], b"secret");
    assert_eq!(
        receiver.open(&mut replay, 0, 0),
        Err(CryptoError::Replayed { counter: u64::MAX })
    );

    for _ in 0..2 {
        let mut frame = Frame::from_slice(b"secret").expect("test frame fits");
        assert_eq!(
            seal_with_random(&mut cipher, &mut frame, random_must_not_run),
            Err(CryptoError::CounterExhausted)
        );
        assert_eq!(frame.as_slice(), b"secret");
    }
}

#[test]
fn random_must_not_run_returns_randomness_failure() {
    let mut nonce = [0; CHACHA20_POLY1305_NONCE_LEN];
    assert_eq!(
        random_must_not_run(&mut nonce),
        Err(CryptoError::RandomnessFailed)
    );
}

struct TestBackend {
    inner: RustCrypto,
    refuse_seal: AtomicBool,
    seal_calls: AtomicUsize,
}

impl Backend for TestBackend {
    fn new(key: &[u8; CHACHA20_POLY1305_KEY_LEN]) -> Self {
        Self {
            inner: RustCrypto::new(key),
            refuse_seal: AtomicBool::new(false),
            seal_calls: AtomicUsize::new(0),
        }
    }

    fn seal(
        &self,
        nonce: [u8; CHACHA20_POLY1305_NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
    ) -> Option<[u8; CHACHA20_POLY1305_TAG_LEN]> {
        self.seal_calls.fetch_add(1, Ordering::Relaxed);
        if self.refuse_seal.load(Ordering::Relaxed) {
            None
        } else {
            self.inner.seal(nonce, aad, in_out)
        }
    }

    fn open(
        &self,
        nonce: [u8; CHACHA20_POLY1305_NONCE_LEN],
        aad: &[u8],
        in_out: &mut [u8],
        tag: [u8; CHACHA20_POLY1305_TAG_LEN],
    ) -> bool {
        self.inner.open(nonce, aad, in_out, tag)
    }
}

fn test_cipher() -> ChaCha20Poly1305Cipher<TestBackend> {
    ChaCha20Poly1305Cipher::with_backend([7; 32], 42)
}

#[test]
fn a_backend_refusal_burns_the_counter_even_at_exhaustion() {
    let mut cipher = test_cipher();
    cipher.aead.refuse_seal.store(true, Ordering::Relaxed);
    for counter in [0, u64::MAX] {
        cipher.counter = Some(counter);
        let mut frame = Frame::from_slice(b"secret").expect("test frame fits");
        assert_eq!(
            seal_with_random(&mut cipher, &mut frame, fill_three),
            Err(CryptoError::SealRefused)
        );
        assert_eq!(cipher.counter, counter.checked_add(1));
    }
    assert_eq!(cipher.aead.seal_calls.load(Ordering::Relaxed), 2);
}

#[test]
fn layout_and_capacity_are_rejected_before_randomness_or_the_counter() {
    let mut cipher = test_cipher();
    let random: Random = random_must_not_run;
    let mut frame = Frame::from_slice(b"secret").expect("test frame fits");
    assert_eq!(
        cipher.seal_with_randomness(&mut frame, 0, 7, random),
        Err(CryptoError::InvalidLayout)
    );
    assert_eq!(frame.as_slice(), b"secret");
    assert_eq!(cipher.counter, Some(0));

    let mut full = Frame::from_slice(&[0; MAX_FRAME_LEN]).expect("maximum frame fits");
    assert_eq!(
        seal_with_random(&mut cipher, &mut full, random_must_not_run),
        Err(CryptoError::TooLarge {
            len: MAX_FRAME_LEN + CHACHA20_POLY1305_OVERHEAD
        })
    );
    assert_eq!(cipher.counter, Some(0));
}

#[test]
fn encrypt_success_emits_a_framed_packet() {
    let mut encrypt = Encrypt::new(test_cipher());
    let mut out = VecEmitter::new();

    encrypt.apply(
        0,
        Frame::from_slice(b"secret").expect("test frame fits"),
        &mut out,
    );

    assert_eq!(out.frames.len(), 1);
    assert_eq!(
        &out.frames[0].1[..4],
        &[b'S', b'W', 1, CHACHA20_POLY1305_CIPHER_ID]
    );
    assert_eq!(
        out.frames[0].1.len(),
        b"secret".len() + 4 + CHACHA20_POLY1305_OVERHEAD
    );
    let mut metrics = Metrics::default();
    encrypt.report(&mut metrics);
    assert!(metrics.entries().contains(&("encrypted", 1)));
}

#[test]
fn exhausted_encrypt_emits_nothing_and_reports_its_reason() {
    let mut cipher = test_cipher();
    cipher.counter = None;
    let mut encrypt = Encrypt::new(cipher);
    let mut out = VecEmitter::new();
    encrypt.apply(
        0,
        Frame::from_slice(&[0; 14]).expect("test frame fits"),
        &mut out,
    );
    assert!(out.is_empty());
    let mut metrics = Metrics::default();
    encrypt.report(&mut metrics);
    assert!(metrics.entries().contains(&("dropped_exhausted", 1)));
    assert!(metrics.entries().contains(&("frames_dropped", 1)));
    assert!(
        !metrics
            .entries()
            .iter()
            .any(|(name, _)| *name == "dropped_unregistered")
    );
}
