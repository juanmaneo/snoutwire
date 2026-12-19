// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::collections::HashSet;

use snoutwire_core::{Frame, MAX_FRAME_LEN};
use snoutwire_crypto::{
    Backend, CHACHA20_POLY1305_CIPHER_ID, CHACHA20_POLY1305_COUNTER_LEN,
    CHACHA20_POLY1305_NONCE_LEN, CHACHA20_POLY1305_OVERHEAD, CHACHA20_POLY1305_PREFIX_LEN,
    CHACHA20_POLY1305_TAG_LEN, ChaCha20Poly1305Cipher, Cipher, CryptoError, DefaultBackend,
    MAX_PLAINTEXT_LEN, ReplayWindow, RustCrypto,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const KEY: [u8; 32] = [0x7A; 32];
const AAD: &[u8] = &[0xDE, 0xAD, 0xBE, 0xEF, 0x44, 0x33];
const STREAM: u32 = 0x0102_0304;

fn chacha() -> ChaCha20Poly1305Cipher {
    ChaCha20Poly1305Cipher::new(KEY, STREAM)
}

fn seal(cipher: &mut dyn Cipher, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut frame = Frame::from_slice(&[aad, plaintext].concat())?;
    cipher.seal(&mut frame, aad.len(), aad.len())?;
    Ok(frame[aad.len()..].to_vec())
}

fn open(cipher: &mut dyn Cipher, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut frame = Frame::from_slice(&[aad, sealed].concat())?;
    let prefix = cipher.open(&mut frame, aad.len(), aad.len())?;
    assert_eq!(prefix, CHACHA20_POLY1305_PREFIX_LEN);
    Ok(frame[aad.len() + prefix..].to_vec())
}

#[test]
fn rustcrypto_is_the_only_builtin_backend() {
    let _: ChaCha20Poly1305Cipher<RustCrypto> = chacha();
    let _: ChaCha20Poly1305Cipher<DefaultBackend> = chacha();
    assert_eq!(CHACHA20_POLY1305_CIPHER_ID, 3);
    assert_eq!(CHACHA20_POLY1305_NONCE_LEN, 24);
    assert_eq!(CHACHA20_POLY1305_PREFIX_LEN, 32);
    assert_eq!(CHACHA20_POLY1305_OVERHEAD, 48);
    assert_eq!(
        CHACHA20_POLY1305_OVERHEAD,
        CHACHA20_POLY1305_COUNTER_LEN + CHACHA20_POLY1305_NONCE_LEN + CHACHA20_POLY1305_TAG_LEN
    );
    assert_eq!(MAX_PLAINTEXT_LEN, MAX_FRAME_LEN);
}

#[test]
fn round_trips_all_payload_lengths_that_fit() -> TestResult {
    let mut sender = chacha();
    let mut receiver = chacha();
    assert_eq!(sender.id(), CHACHA20_POLY1305_CIPHER_ID);
    assert_eq!(sender.overhead(), CHACHA20_POLY1305_OVERHEAD);
    for len in 0..=MAX_FRAME_LEN - AAD.len() - CHACHA20_POLY1305_OVERHEAD {
        let plaintext: Vec<_> = (0..len).map(|n| n as u8).collect();
        let sealed = seal(&mut sender, AAD, &plaintext)?;
        assert_eq!(sealed.len(), len + CHACHA20_POLY1305_OVERHEAD);
        assert_eq!(open(&mut receiver, AAD, &sealed), Ok(plaintext));
    }
    Ok(())
}

#[test]
fn restart_and_shared_keys_do_not_repeat_nonces_or_ciphertext() -> TestResult {
    let mut nonces = HashSet::new();
    let mut ciphertexts = HashSet::new();
    let plaintext = [0x5A; 64];
    let mut receiver = chacha();
    // New instances simulate restarts and independent senders sharing the
    // same key AND stream id. The counter is deliberately identical.
    for _ in 0..128 {
        let sealed = seal(&mut chacha(), AAD, &plaintext)?;
        assert_eq!(&sealed[..8], &0u64.to_be_bytes());
        assert!(nonces.insert(sealed[8..32].to_vec()));
        assert!(ciphertexts.insert(sealed[32..sealed.len() - 16].to_vec()));
        assert_eq!(open(&mut receiver, AAD, &sealed), Ok(plaintext.to_vec()));
    }
    Ok(())
}

#[test]
fn counter_advances_while_every_frame_gets_a_new_nonce() -> TestResult {
    let mut sender = chacha();
    let mut receiver = chacha();
    let mut nonces = HashSet::new();
    let mut frames = Vec::new();
    for counter in 0u64..128 {
        let sealed = seal(&mut sender, AAD, b"secret")?;
        assert_eq!(&sealed[..8], &counter.to_be_bytes());
        assert!(nonces.insert(sealed[8..32].to_vec()));
        frames.push(sealed);
    }
    for sealed in frames.iter().rev() {
        assert_eq!(open(&mut receiver, AAD, sealed), Ok(b"secret".to_vec()));
    }
    Ok(())
}

#[test]
fn without_a_window_accepts_replays() -> TestResult {
    let sealed = seal(&mut chacha(), AAD, b"secret")?;
    let mut receiver = chacha();
    assert!(receiver.replay_window().is_none());
    for _ in 0..2 {
        assert_eq!(open(&mut receiver, AAD, &sealed), Ok(b"secret".to_vec()));
    }
    Ok(())
}

#[test]
fn replay_window_rejects_duplicates_and_stale_counters_without_modifying_frames() -> TestResult {
    let mut sender = chacha();
    let mut receiver = chacha().with_replay_window(ReplayWindow::new(64)?);
    assert_eq!(receiver.replay_window().map(ReplayWindow::width), Some(64));
    let frames: Vec<_> = (0..70)
        .map(|_| seal(&mut sender, AAD, b"secret"))
        .collect::<Result<_, _>>()?;
    for index in [5, 2, 69, 6] {
        assert_eq!(
            open(&mut receiver, AAD, &frames[index]),
            Ok(b"secret".to_vec())
        );
        assert_eq!(
            open(&mut receiver, AAD, &frames[index]),
            Err(CryptoError::Replayed {
                counter: index as u64
            })
        );
    }
    assert_eq!(
        open(&mut receiver, AAD, &frames[5]),
        Err(CryptoError::Stale { counter: 5 })
    );
    let replayed = [AAD, &frames[69]].concat();
    let mut frame = Frame::from_slice(&replayed)?;
    assert_eq!(
        receiver.open(&mut frame, AAD.len(), AAD.len()),
        Err(CryptoError::Replayed { counter: 69 })
    );
    assert_eq!(frame.as_slice(), replayed);
    Ok(())
}

#[test]
fn forged_high_counters_do_not_poison_the_window() -> TestResult {
    let sealed = seal(&mut chacha(), AAD, b"secret")?;
    let mut receiver = chacha().with_replay_window(ReplayWindow::new(64)?);
    let mut forged = sealed.clone();
    forged[..8].copy_from_slice(&u64::MAX.to_be_bytes());
    assert_eq!(
        open(&mut receiver, AAD, &forged),
        Err(CryptoError::AuthFailed)
    );
    assert_eq!(
        receiver.replay_window().and_then(ReplayWindow::highest),
        None
    );
    assert_eq!(open(&mut receiver, AAD, &sealed), Ok(b"secret".to_vec()));
    assert_eq!(
        receiver.replay_window().and_then(ReplayWindow::highest),
        Some(0)
    );
    Ok(())
}

#[test]
fn replay_state_is_not_reset_by_a_new_senders_random_nonce() -> TestResult {
    let first = seal(&mut chacha(), AAD, b"first")?;
    let restarted = seal(&mut chacha(), AAD, b"second")?;
    let mut receiver = chacha().with_replay_window(ReplayWindow::new(64)?);
    assert_eq!(open(&mut receiver, AAD, &first), Ok(b"first".to_vec()));
    assert_eq!(
        open(&mut receiver, AAD, &restarted),
        Err(CryptoError::Replayed { counter: 0 })
    );
    // Recreating a receiver loses its history: callers must rotate keys or
    // arrange persistent replay/session state rather than silently doing this.
    let mut fresh = chacha().with_replay_window(ReplayWindow::new(64)?);
    assert_eq!(open(&mut fresh, AAD, &first), Ok(b"first".to_vec()));
    Ok(())
}

#[test]
fn every_wire_byte_is_authenticated_without_releasing_plaintext_on_failure() -> TestResult {
    let sealed = seal(&mut chacha(), AAD, b"secret payload")?;
    let original = [AAD, &sealed].concat();
    for position in 0..original.len() {
        let mut corrupt = original.clone();
        corrupt[position] ^= 1;
        let mut frame = Frame::from_slice(&corrupt)?;
        let mut receiver = chacha().with_replay_window(ReplayWindow::new(64)?);
        assert_eq!(
            receiver.open(&mut frame, AAD.len(), AAD.len()),
            Err(CryptoError::AuthFailed)
        );
        assert_eq!(frame.as_slice(), corrupt);
        assert_eq!(
            receiver.replay_window().and_then(ReplayWindow::highest),
            None
        );
    }
    let mut wrong_stream = ChaCha20Poly1305Cipher::new(KEY, STREAM + 1);
    assert_eq!(
        open(&mut wrong_stream, AAD, &sealed),
        Err(CryptoError::AuthFailed)
    );
    let mut wrong_key = ChaCha20Poly1305Cipher::new([0x42; 32], STREAM);
    assert_eq!(
        open(&mut wrong_key, AAD, &sealed),
        Err(CryptoError::AuthFailed)
    );
    assert_eq!(
        open(&mut chacha(), &[], &sealed),
        Err(CryptoError::AuthFailed)
    );
    Ok(())
}

#[test]
fn authenticates_the_gap_between_aad_and_body_including_the_cipher_id() -> TestResult {
    let mut frame = Frame::from_slice(b"header!secret")?;
    chacha().seal(&mut frame, 6, 7)?;
    frame[6] ^= 1;
    assert_eq!(
        chacha().open(&mut frame, 6, 7),
        Err(CryptoError::AuthFailed)
    );
    Ok(())
}

#[test]
fn rejects_short_inputs_and_invalid_offsets_without_panicking() -> TestResult {
    for len in 0..CHACHA20_POLY1305_OVERHEAD {
        assert_eq!(
            open(&mut chacha(), AAD, &vec![0; len]),
            Err(CryptoError::TooShort)
        );
    }
    assert_eq!(
        open(&mut chacha(), AAD, &[0; CHACHA20_POLY1305_OVERHEAD]),
        Err(CryptoError::AuthFailed)
    );
    for (aad_len, body_at) in [
        (1, 0),
        (0, 101),
        (usize::MAX, 0),
        (0, usize::MAX),
        (usize::MAX, usize::MAX),
    ] {
        let mut frame = Frame::from_slice(&[7; 100])?;
        assert_eq!(
            chacha().seal(&mut frame, aad_len, body_at),
            Err(CryptoError::InvalidLayout)
        );
        assert_eq!(
            chacha().open(&mut frame, aad_len, body_at),
            Err(CryptoError::InvalidLayout)
        );
        assert_eq!(frame.as_slice(), &[7; 100]);
    }
    Ok(())
}

#[test]
fn refuses_oversize_without_modifying_the_frame_or_consuming_a_counter() -> TestResult {
    let mut sender = chacha();
    let bytes = vec![0x5A; MAX_FRAME_LEN - CHACHA20_POLY1305_OVERHEAD + 1];
    let mut full = Frame::from_slice(&bytes)?;
    assert_eq!(
        sender.seal(&mut full, 0, 0),
        Err(CryptoError::TooLarge {
            len: MAX_FRAME_LEN + 1
        })
    );
    assert_eq!(full.as_slice(), bytes);
    let largest = vec![0xA5; MAX_FRAME_LEN - CHACHA20_POLY1305_OVERHEAD];
    let sealed = seal(&mut sender, &[], &largest)?;
    assert_eq!(sealed.len(), MAX_FRAME_LEN);
    assert_eq!(&sealed[..8], &0u64.to_be_bytes());
    assert_eq!(open(&mut chacha(), &[], &sealed), Ok(largest));
    Ok(())
}

fn hex(text: &str) -> TestResult<Vec<u8>> {
    (0..text.len())
        .step_by(2)
        .map(|n| Ok(u8::from_str_radix(&text[n..n + 2], 16)?))
        .collect()
}

// draft-irtf-cfrg-xchacha-03, Appendix A.3.1: an independent known-answer
// vector rather than just round-tripping two copies of our implementation.
#[test]
fn matches_the_xchacha20_poly1305_known_answer_vector() -> TestResult {
    let mut key = [0; 32];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = 0x80 + index as u8;
    }
    let mut nonce = [0; 24];
    for (index, byte) in nonce.iter_mut().enumerate() {
        *byte = 0x40 + index as u8;
    }
    let aad = hex("50515253c0c1c2c3c4c5c6c7")?;
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let ciphertext = hex(concat!(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb",
        "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452",
        "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9",
        "21f9664c97637da9768812f615c68b13b52e"
    ))?;
    let tag: [u8; 16] = hex("c0875924c1c7987947deafd8780acf49")?
        .try_into()
        .map_err(|_| "tag length")?;
    let backend = RustCrypto::new(&key);
    let mut in_out = plaintext.to_vec();
    assert_eq!(backend.seal(nonce, &aad, &mut in_out), Some(tag));
    assert_eq!(in_out, ciphertext);
    assert!(backend.open(nonce, &aad, &mut in_out, tag));
    assert_eq!(in_out, plaintext);
    Ok(())
}
