<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Snoutwire contributors -->
# snoutwire-crypto

Authenticated encryption of opaque bytes with RustCrypto XChaCha20-Poly1305. `Encrypt` encrypts every input byte, including fragment headers and heartbeat/control fields. There is no null cipher and no plaintext fallback. The type is still named `ChaCha20Poly1305Cipher`, but the cipher is XChaCha20-Poly1305.

Callers must always install encryption and decryption and supply secret, high-entropy 32-byte keys. Addressing and transport encapsulation belong to other layers.

## Integration API

```rust
use snoutwire_crypto::{ChaCha20Poly1305Cipher, Decrypt, Encrypt, ReplayWindow};

let mut encrypt = Encrypt::new(ChaCha20Poly1305Cipher::new(tx_key, tx_stream));
let mut decrypt = Decrypt::new(
    ChaCha20Poly1305Cipher::new(rx_key, rx_stream)
        .with_replay_window(ReplayWindow::new(4096)?),
);
```

- Use independent keys/streams per sender and direction (this also prevents reflection), and separate streams for data and control. Each peer's transmit context must match the other peer's receive context.
- Keep these objects alive across packets; see [Replay and session boundaries](#replay-and-session-boundaries).
- `new` takes only the cipher. The concrete types are `Encrypt<ChaCha20Poly1305Cipher>` and `Decrypt<ChaCha20Poly1305Cipher>`.

Both adapters implement `snoutwire_core::Func` and emit only successful frames, on port 0. Control-plane code can call them directly, without a lane:

```rust
encrypt.seal_frame(&mut outgoing)?;
// Send outgoing.as_slice() only after success.

decrypt.open_frame(&mut incoming)?;
// Parse the control message and merge its HLC only after success and admission.
```

- `Encrypt::seal_frame(&mut self, frame: &mut Frame) -> Result<(), CryptoError>`
- `Decrypt::open_frame(&mut self, frame: &mut Frame) -> Result<(), CryptoError>`

Both keep frame metadata and accept empty messages. On any error they zero the active bytes and clear the frame; do not send or parse it. Erasure of other pool storage or caller-owned secret copies is not guaranteed. Direct and `Func` calls update the same counters exactly once. A successful open strips all crypto framing and returns exactly the original bytes.

## Wire format

| Bytes | Content | Protection |
|---|---|---|
| 0..2 | magic `SW` (`0x53, 0x57`) | Associated data |
| 2 | framing version `1` | Associated data |
| 3 | cipher id `3` (XChaCha20-Poly1305) | Associated data |
| 4..12 | counter, 8 bytes big-endian | Associated data |
| 12..36 | fresh OS-random nonce, 24 bytes | AEAD nonce and associated data |
| 36..end-16 | all original bytes | Encrypted |
| end-16..end | Poly1305 tag | Authenticates ciphertext and associated data |

The first four bytes are the fixed crypto header (`CRYPTO_HEADER_LEN = 4`). Unknown versions or cipher ids, missing magic, short inputs and failed authentication are rejected; there is no downgrade negotiation. Only the installed cipher's id (`3`) is accepted. Header checks are just parsing: no frame is released without a successful AEAD check.

The associated data is exactly `b"snoutwire/xchacha/v1" || stream_id.to_be_bytes() || clear`, where `stream_id` is a `u32` and `clear` is every wire byte before the ciphertext (magic, version, cipher id, counter and nonce). The stream id is not sent and must match at both ends. It changes the authentication context, not the nonce.

Overhead is 52 bytes: the 4-byte header plus 48 bytes of cipher overhead (8 counter, 24 nonce, 16 tag). The largest input is `snoutwire_core::MAX_FRAME_LEN - 52`, which is 9548 bytes; transport headers, fragment padding, tags and protection trailers need their own budget. The whole expansion is checked before anything is inserted. Both peers must use the same `CRYPTO_VERSION`.

Sealing and opening work in place, so inserting or removing the prefix can move bytes. The associated data is built in a bounded stack buffer, not a payload allocation.

## Nonces, counters, and failures

Every seal draws all 24 nonce bytes from `OsRng::try_fill_bytes` (RustCrypto's `rand_core` re-export). Seeds, timestamps, stream ids and counters are not nonce entropy, so restarted counters, shared keys or independent senders do not deterministically repeat a key/nonce pair. For N seals under one key, across all senders, the collision probability is about `N(N-1)/2^193`. Uniqueness is probabilistic and depends on a working OS CSPRNG; cloned or rolled-back RNG state is not covered. If randomness fails, sealing fails; there is no deterministic fallback.

Counters start at zero. `u64::MAX` can be used once; after that, sealing always returns `CounterExhausted`. Counters never wrap. A counter is reserved before requesting entropy or calling the backend, so those failures consume it; invalid layout or oversized input does not. Constructors cannot fail, because entropy is requested at seal time. An RNG failure leaves the frame unchanged at the low-level cipher layer; the adapters clear it on every error.

## Replay and session boundaries

`ReplayWindow::new(width)` takes a power-of-two width from 64 to `2^20` bits (8 bytes to 128 KiB of storage). Every receiver of data or control messages must install one with `with_replay_window`; without it, the cipher has no replay protection. There is no configuration setting or automatic session management here.

The window tracks one counter space per receiver. It is checked before verification but updated only after a valid tag, so forged high counters cannot advance it. Duplicates and counters older than the window are rejected; out-of-order counters inside the window are accepted once. Memory is bounded, with no per-packet or per-session map.

Limits:

- A restarted sender resets its counter, so a receiver that kept running with the same key and stream can reject its new traffic as stale, despite fresh nonces.
- Multiple senders sharing one key, stream and receiver collide in that counter space. Use separate receiving contexts and stream ids, preferably distinct keys.
- Recreating a receiver or replacing its window lets captured packets under that key and stream be accepted again. Replay state is not persisted.
- An unfamiliar nonce never resets the window. There is no session cache eviction or unauthenticated "new session" reset that could re-admit old traffic.
- To resume after a restart, establish fresh authenticated keys or keep durable counter and replay state. Do not just clear the window under an unchanged key and stream.

Random nonces prevent nonce reuse, not replay across restarts. This crate is not a complete WireGuard-like protocol: it has no handshake, identity establishment, forward secrecy, key exchange, key rotation, persistent state or clock-skew admission, and it cannot tell apart holders of the same key.

## Public surface and backend policy

`lib.rs` re-exports:

- `Encrypt`, `Decrypt`, `CRYPTO_MAGIC`, `CRYPTO_VERSION`, `CRYPTO_HEADER_LEN`, `CIPHER_ID_LEN` and `CryptoError`.
- `ChaCha20Poly1305Cipher`, `Cipher`, `RustCrypto`, `DefaultBackend` and `Backend`.
- `CHACHA20_POLY1305_CIPHER_ID` (3), `CHACHA20_POLY1305_KEY_LEN` (32), `CHACHA20_POLY1305_COUNTER_LEN` (8), `CHACHA20_POLY1305_NONCE_LEN` (24), `CHACHA20_POLY1305_PREFIX_LEN` (32), `CHACHA20_POLY1305_TAG_LEN` (16), `CHACHA20_POLY1305_OVERHEAD` (48) and `MAX_PLAINTEXT_LEN`.
- `ReplayWindow`, `MIN_REPLAY_WINDOW`, `MAX_REPLAY_WINDOW` and `Verdict`.

`MAX_PLAINTEXT_LEN` is the low-level frame ceiling, not the usable input size; subtract all framing and AEAD overhead. `Cipher::seal` and `Cipher::open` are low-level, offset-based APIs; prefer the adapters for data and control. They authenticate the entire clear prefix, not just `..aad_len`. `Cipher::open` returns the prefix length (32) and leaves the prefix in the buffer for the caller to remove. Invalid offsets return `InvalidLayout`.

RustCrypto is the only built-in backend and a mandatory dependency, even with `--no-default-features`; the `rustcrypto` feature does nothing. There is no `ring` backend, `NullCipher` type or passthrough metric. `Backend`, `Cipher` and `with_backend` are public, trusted extension points, not a sealed policy boundary: custom implementations must really encrypt and authenticate, and must not release plaintext when authentication fails. The low-level backend accepts an explicit 24-byte nonce, and its direct callers are responsible for uniqueness; the built-in cipher always uses OS randomness.

Frame-buffer errors from `snoutwire-core` are wrapped as `CryptoError::Frame(CoreError)`; `UnsupportedVersion(u8)` reports unknown framing versions. Every error is counted as one drop reason; both adapters register the same list (see [Drop reasons and metrics](../../doc/monitoring.md#drop-reasons-and-metrics)). Short inputs map to `dropped_too_short`; unsupported versions and cipher ids map to `dropped_malformed`. Errors from custom ciphers also map to registered reasons, never `dropped_unregistered`.

## Validation

From the workspace root:

```sh
cargo test --locked -p snoutwire-crypto
cargo test --locked -p snoutwire-crypto --no-default-features
cargo clippy --locked -p snoutwire-crypto --all-targets -- -D warnings
```

Tests cover every supported payload length, independent XChaCha opening and a known-answer vector, short and empty control messages, tampering with every byte, header authentication, wrong keys and streams, truncation, MTU boundaries, RNG failure, counter exhaustion, bounded replay and reordering, nonce behavior across restarts and shared keys, and the replay-state-loss limitation above. Random-nonce sampling tests are regressions, not proof of uniqueness or CSPRNG quality.
