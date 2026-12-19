// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]

use snoutwire_core::{CoreError, Frame, Func, MAX_FRAME_LEN, Metrics, VecEmitter};
use snoutwire_crypto::{
    Backend, CHACHA20_POLY1305_CIPHER_ID, CHACHA20_POLY1305_OVERHEAD, CHACHA20_POLY1305_PREFIX_LEN,
    CRYPTO_HEADER_LEN, CRYPTO_MAGIC, CRYPTO_VERSION, ChaCha20Poly1305Cipher, Cipher, CryptoError,
    Decrypt, Encrypt, ReplayWindow, RustCrypto,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const KEY: [u8; 32] = [0x7A; 32];
const STREAM: u32 = 42;
const OVERHEAD: usize = CRYPTO_HEADER_LEN + CHACHA20_POLY1305_OVERHEAD;
const BODY_AT: usize = CRYPTO_HEADER_LEN + CHACHA20_POLY1305_PREFIX_LEN;

fn chacha() -> ChaCha20Poly1305Cipher {
    ChaCha20Poly1305Cipher::new(KEY, STREAM)
}

fn sample(len: usize) -> TestResult<Frame> {
    let bytes: Vec<_> = (0..len).map(|n| n as u8).collect();
    Ok(Frame::from_slice(&bytes)?)
}

fn framed(id: u8, body: &[u8]) -> TestResult<Frame> {
    let mut bytes = CRYPTO_MAGIC.to_vec();
    bytes.extend_from_slice(&[CRYPTO_VERSION, id]);
    bytes.extend_from_slice(body);
    Ok(Frame::from_slice(&bytes)?)
}

fn metrics<F: Func>(func: &F) -> Vec<(&'static str, u64)> {
    let mut metrics = Metrics::default();
    func.report(&mut metrics);
    metrics.entries().to_vec()
}

fn metric<F: Func>(func: &F, name: &str) -> u64 {
    metrics(func)
        .into_iter()
        .find(|(metric, _)| *metric == name)
        .map_or(u64::MAX, |(_, value)| value)
}

fn run<F: Func>(func: &mut F, frame: Frame) -> Vec<Frame> {
    let mut out = VecEmitter::new();
    func.apply(0, frame, &mut out);
    let frames = out.drain_port(0);
    assert!(out.is_empty());
    frames
}

fn run_one<F: Func>(func: &mut F, frame: Frame) -> TestResult<Frame> {
    let mut frames = run(func, frame);
    assert_eq!(frames.len(), 1);
    frames.pop().ok_or_else(|| "expected one frame".into())
}

fn initial_metrics(success: &'static str) -> Vec<(&'static str, u64)> {
    vec![
        ("frames_dropped", 0),
        ("dropped_auth", 0),
        ("dropped_exhausted", 0),
        ("dropped_malformed", 0),
        ("dropped_randomness", 0),
        ("dropped_replayed", 0),
        ("dropped_too_large", 0),
        ("dropped_too_short", 0),
        ("dropped_unencrypted", 0),
        ("invalid_config", 0),
        (success, 0),
    ]
}

#[test]
fn adapters_register_every_metric_and_do_not_emit_on_tick() {
    let mut encrypt = Encrypt::new(chacha());
    let mut decrypt = Decrypt::new(chacha());
    assert_eq!(metrics(&encrypt), initial_metrics("encrypted"));
    assert_eq!(metrics(&decrypt), initial_metrics("decrypted"));
    let mut out = VecEmitter::new();
    encrypt.tick(1, &mut out);
    decrypt.tick(1, &mut out);
    assert!(out.is_empty());
}

#[test]
fn opaque_frames_of_every_supported_length_round_trip_including_empty() -> TestResult {
    let mut encrypt = Encrypt::new(chacha());
    let guarded = chacha().with_replay_window(ReplayWindow::new(64)?);
    let mut decrypt = Decrypt::new(guarded);
    assert_eq!(CRYPTO_HEADER_LEN, 4);
    assert_eq!(OVERHEAD, 52);
    for len in 0..=MAX_FRAME_LEN - OVERHEAD {
        let mut plain = sample(len)?.with_rx_ns(5).with_ingress(9);
        plain.fcs_bad = true;
        let sealed = run_one(&mut encrypt, plain)?;
        assert_eq!(sealed.len(), len + OVERHEAD);
        assert_eq!(&sealed[..4], &[b'S', b'W', 1, 3]);
        assert_eq!(&sealed[4..12], &(len as u64).to_be_bytes());
        assert_eq!(sealed.rx_ns, 5);
        assert_eq!(sealed.ingress, 9);
        assert!(sealed.fcs_bad);
        let opened = run_one(&mut decrypt, sealed)?;
        assert_eq!(opened.as_slice(), sample(len)?.as_slice());
        assert_eq!(opened.rx_ns, 5);
        assert_eq!(opened.ingress, 9);
        assert!(opened.fcs_bad);
    }
    let count = (MAX_FRAME_LEN - OVERHEAD + 1) as u64;
    assert_eq!(metric(&encrypt, "encrypted"), count);
    assert_eq!(metric(&decrypt, "decrypted"), count);
    assert_eq!(metric(&encrypt, "frames_dropped"), 0);
    assert_eq!(metric(&decrypt, "frames_dropped"), 0);
    Ok(())
}

#[test]
fn all_original_bytes_are_inside_the_independently_openable_ciphertext() -> TestResult {
    // Six bytes of fragment metadata followed immediately by client bytes:
    // neither this prefix nor any supposed Ethernet address is left clear.
    let mut original = b"SWfrag".to_vec();
    original.extend_from_slice(&[0xA5; 128]);
    let mut encrypt = Encrypt::new(chacha());
    let mut sealed = Frame::from_slice(&original)?;
    encrypt.seal_frame(&mut sealed)?;
    let tag_at = sealed.len() - 16;
    assert_eq!(tag_at - BODY_AT, original.len());
    assert_ne!(&sealed[BODY_AT..tag_at], original);
    let nonce = sealed[12..36].try_into()?;
    let tag = sealed[tag_at..].try_into()?;
    let aad = [
        b"snoutwire/xchacha/v1".as_slice(),
        &STREAM.to_be_bytes(),
        &sealed[..BODY_AT],
    ]
    .concat();
    let mut plaintext = sealed[BODY_AT..tag_at].to_vec();
    assert!(RustCrypto::new(&KEY).open(nonce, &aad, &mut plaintext, tag));
    assert_eq!(plaintext, original);
    Ok(())
}

#[test]
fn direct_methods_and_func_share_framing_replay_state_and_counters() -> TestResult {
    let mut encrypt = Encrypt::new(chacha());
    let mut decrypt = Decrypt::new(chacha().with_replay_window(ReplayWindow::new(64)?));
    let mut control = Frame::from_slice(b"heartbeat")?;
    encrypt.seal_frame(&mut control)?;
    let mut replay = Frame::from_slice(&control)?;
    assert_eq!(run_one(&mut decrypt, control)?.as_slice(), b"heartbeat");
    assert_eq!(
        decrypt.open_frame(&mut replay),
        Err(CryptoError::Replayed { counter: 0 })
    );
    assert!(replay.is_empty());
    let mut data = run_one(&mut encrypt, sample(60)?)?;
    decrypt.open_frame(&mut data)?;
    assert_eq!(data, sample(60)?);
    assert_eq!(metric(&encrypt, "encrypted"), 2);
    assert_eq!(metric(&decrypt, "decrypted"), 2);
    assert_eq!(metric(&decrypt, "dropped_replayed"), 1);
    assert_eq!(metric(&decrypt, "frames_dropped"), 1);
    Ok(())
}

#[test]
fn tampering_with_any_wire_byte_never_emits_or_poisons_replay_state() -> TestResult {
    let mut encrypt = Encrypt::new(chacha());
    let mut decrypt = Decrypt::new(chacha().with_replay_window(ReplayWindow::new(64)?));
    let sealed = run_one(&mut encrypt, sample(100)?)?;
    for position in 0..sealed.len() {
        let mut corrupt = Frame::from_slice(&sealed)?;
        corrupt[position] ^= 1;
        assert!(run(&mut decrypt, corrupt).is_empty(), "byte {position}");
    }
    assert_eq!(metric(&decrypt, "dropped_unencrypted"), 2);
    assert_eq!(metric(&decrypt, "dropped_malformed"), 2);
    assert_eq!(metric(&decrypt, "dropped_auth"), (sealed.len() - 4) as u64);
    assert_eq!(metric(&decrypt, "frames_dropped"), sealed.len() as u64);
    assert_eq!(run_one(&mut decrypt, sealed)?, sample(100)?);
    assert!(
        !metrics(&decrypt)
            .iter()
            .any(|(name, _)| *name == "dropped_unregistered")
    );
    Ok(())
}

#[test]
fn header_bytes_are_authenticated_not_merely_checked_by_the_parser() -> TestResult {
    let mut decrypt = Decrypt::new(chacha());
    for position in 0..CRYPTO_HEADER_LEN {
        let mut sealed = framed(CHACHA20_POLY1305_CIPHER_ID, b"control data")?;
        sealed[position] ^= 1;
        chacha().seal(&mut sealed, CRYPTO_HEADER_LEN, CRYPTO_HEADER_LEN)?;
        // Make the header acceptable to the parser, but not to the tag.
        sealed[position] ^= 1;
        assert_eq!(
            decrypt.open_frame(&mut sealed),
            Err(CryptoError::AuthFailed)
        );
        assert!(sealed.is_empty());
    }
    assert_eq!(metric(&decrypt, "dropped_auth"), CRYPTO_HEADER_LEN as u64);
    Ok(())
}

#[test]
fn plaintext_retired_ids_and_unknown_versions_are_always_rejected() -> TestResult {
    let mut decrypt = Decrypt::new(chacha());
    assert!(run(&mut decrypt, sample(30)?).is_empty());
    for id in [0, 1, 2, 255] {
        let mut frame = framed(id, &[0; 100])?;
        assert_eq!(
            decrypt.open_frame(&mut frame),
            Err(CryptoError::UnknownCipher(id))
        );
        assert!(frame.is_empty());
    }
    for version in [0, 2, 255] {
        let mut frame = framed(3, &[0; 100])?;
        frame[2] = version;
        assert_eq!(
            decrypt.open_frame(&mut frame),
            Err(CryptoError::UnsupportedVersion(version))
        );
        assert!(frame.is_empty());
    }
    assert_eq!(metric(&decrypt, "dropped_unencrypted"), 1);
    assert_eq!(metric(&decrypt, "dropped_malformed"), 7);
    assert_eq!(metric(&decrypt, "frames_dropped"), 8);
    assert_eq!(metric(&decrypt, "decrypted"), 0);
    Ok(())
}

#[test]
fn every_truncation_and_appended_bytes_fail_closed() -> TestResult {
    let mut encrypt = Encrypt::new(chacha());
    let sealed = run_one(&mut encrypt, sample(30)?)?;
    let mut decrypt = Decrypt::new(chacha());
    for len in 0..sealed.len() {
        let mut truncated = Frame::from_slice(&sealed[..len])?;
        let error = decrypt.open_frame(&mut truncated);
        if len < OVERHEAD {
            assert_eq!(error, Err(CryptoError::TooShort));
        } else {
            assert_eq!(error, Err(CryptoError::AuthFailed));
        }
        assert!(truncated.is_empty());
    }
    let mut appended = Frame::from_slice(&sealed)?;
    appended.extend_from_slice(&[0]);
    assert_eq!(
        decrypt.open_frame(&mut appended),
        Err(CryptoError::AuthFailed)
    );
    assert!(appended.is_empty());
    assert_eq!(metric(&decrypt, "dropped_too_short"), OVERHEAD as u64);
    Ok(())
}

#[test]
fn wrong_keys_and_streams_fail_closed() -> TestResult {
    let mut encrypt = Encrypt::new(chacha());
    let sealed = run_one(&mut encrypt, sample(32)?)?;
    for cipher in [
        ChaCha20Poly1305Cipher::new([0xA5; 32], STREAM),
        ChaCha20Poly1305Cipher::new(KEY, STREAM + 1),
    ] {
        let mut decrypt = Decrypt::new(cipher);
        let mut frame = Frame::from_slice(&sealed)?;
        assert_eq!(decrypt.open_frame(&mut frame), Err(CryptoError::AuthFailed));
        assert!(frame.is_empty());
        assert_eq!(metric(&decrypt, "dropped_auth"), 1);
    }
    Ok(())
}

#[test]
fn preflights_total_mtu_expansion_without_consuming_a_counter() -> TestResult {
    let mut encrypt = Encrypt::new(chacha());
    for len in [MAX_FRAME_LEN - OVERHEAD + 1, MAX_FRAME_LEN] {
        let mut frame = sample(len)?;
        assert_eq!(
            encrypt.seal_frame(&mut frame),
            Err(CryptoError::TooLarge {
                len: len + OVERHEAD
            })
        );
        assert!(frame.is_empty());
    }
    let mut largest = sample(MAX_FRAME_LEN - OVERHEAD)?;
    encrypt.seal_frame(&mut largest)?;
    assert_eq!(largest.len(), MAX_FRAME_LEN);
    assert_eq!(&largest[4..12], &0u64.to_be_bytes());
    Decrypt::new(chacha()).open_frame(&mut largest)?;
    assert_eq!(largest, sample(MAX_FRAME_LEN - OVERHEAD)?);
    assert_eq!(metric(&encrypt, "dropped_too_large"), 2);
    assert_eq!(metric(&encrypt, "encrypted"), 1);
    Ok(())
}

struct RefusingCipher(CryptoError);
impl Cipher for RefusingCipher {
    fn id(&self) -> u8 {
        7
    }
    fn overhead(&self) -> usize {
        0
    }
    fn seal(&mut self, frame: &mut Frame, _: usize, _: usize) -> Result<(), CryptoError> {
        frame.as_mut_slice().fill(0xA5);
        Err(self.0.clone())
    }
    fn open(&mut self, frame: &mut Frame, _: usize, _: usize) -> Result<usize, CryptoError> {
        frame.as_mut_slice().fill(0xA5);
        Err(self.0.clone())
    }
}

#[test]
fn all_cipher_failures_are_registered_once_and_clear_direct_call_buffers() -> TestResult {
    for error in [
        CryptoError::AuthFailed,
        CryptoError::RandomnessFailed,
        CryptoError::CounterExhausted,
        CryptoError::InvalidLayout,
        CryptoError::Replayed { counter: 1 },
        CryptoError::Stale { counter: 0 },
        CryptoError::InvalidReplayWindow(0),
        CryptoError::TooShort,
        CryptoError::TooLarge { len: usize::MAX },
        CryptoError::UnknownCipher(0),
        CryptoError::UnsupportedVersion(0),
        CryptoError::Frame(CoreError::TooShort { need: 4, got: 3 }),
        CryptoError::Frame(CoreError::TooLarge {
            len: 4096,
            max: MAX_FRAME_LEN,
        }),
        CryptoError::Frame(CoreError::EmptyPool),
        CryptoError::Unencrypted,
        CryptoError::SealRefused,
    ] {
        let mut encrypt = Encrypt::new(RefusingCipher(error.clone()));
        let mut decrypt = Decrypt::new(RefusingCipher(error.clone()));
        let mut frame = sample(64)?;
        assert_eq!(encrypt.seal_frame(&mut frame), Err(error.clone()));
        assert!(frame.is_empty());
        let mut frame = framed(7, &[0; 64])?;
        assert_eq!(decrypt.open_frame(&mut frame), Err(error.clone()));
        assert!(frame.is_empty());
        assert_eq!(metric(&encrypt, error.drop_metric()), 1);
        assert_eq!(metric(&decrypt, error.drop_metric()), 1);
        assert!(run(&mut encrypt, sample(64)?).is_empty());
        assert!(run(&mut decrypt, framed(7, &[0; 64])?).is_empty());
        for entries in [metrics(&encrypt), metrics(&decrypt)] {
            assert!(entries.contains(&(error.drop_metric(), 2)));
            assert!(entries.contains(&("frames_dropped", 2)));
            assert!(
                !entries
                    .iter()
                    .any(|(name, _)| *name == "dropped_unregistered")
            );
        }
        assert_eq!(metric(&encrypt, "encrypted"), 0);
        assert_eq!(metric(&decrypt, "decrypted"), 0);
    }
    Ok(())
}

struct InvalidLayoutCipher {
    prefix: usize,
    truncate: bool,
}
impl Cipher for InvalidLayoutCipher {
    fn id(&self) -> u8 {
        7
    }
    fn overhead(&self) -> usize {
        usize::MAX
    }
    fn seal(&mut self, _: &mut Frame, _: usize, _: usize) -> Result<(), CryptoError> {
        Err(CryptoError::AuthFailed)
    }
    fn open(&mut self, frame: &mut Frame, _: usize, _: usize) -> Result<usize, CryptoError> {
        if self.truncate {
            frame.clear();
        }
        Ok(self.prefix)
    }
}

#[test]
fn invalid_custom_cipher_lengths_cannot_overflow_or_panic_in_adapters() -> TestResult {
    let mut encrypt = Encrypt::new(InvalidLayoutCipher {
        prefix: 0,
        truncate: false,
    });
    let mut frame = sample(10)?;
    assert_eq!(
        encrypt.seal_frame(&mut frame),
        Err(CryptoError::TooLarge { len: usize::MAX })
    );
    assert!(frame.is_empty());
    for (prefix, truncate) in [(usize::MAX, false), (101, false), (0, true)] {
        let mut decrypt = Decrypt::new(InvalidLayoutCipher { prefix, truncate });
        let mut frame = framed(7, &[0; 100])?;
        assert_eq!(
            decrypt.open_frame(&mut frame),
            Err(CryptoError::InvalidLayout)
        );
        assert!(frame.is_empty());
    }
    Ok(())
}
