<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Snoutwire contributors -->
# snoutwire-rosenpass

A typed adapter around the upstream `rosenpass` 0.2.3 protocol engine (`CryptoServer`). It only moves bytes: the caller sends the messages that `Exchange::initiate` and `Exchange::handle` return, and reads a peer's output key with `Exchange::osk` once a handshake completes. It does no I/O or discovery; the caller drives the protocol clock by polling.

## Sizes

Rosenpass uses Classic McEliece 460896 for static keys. A public key is 524,160 bytes and a secret key 13,568 bytes, far too large for a pubsub announcement, so the VPN fetches public keys separately through IPFS. The four handshake messages are 1,092, 1,132, 176 and 64 bytes.

## APIs

| API | Purpose |
|-----|---------|
| `Keypair::generate` | A new static key pair. Takes a few hundred milliseconds. |
| `Keypair::from_parts` | Rebuilds stored keys, checks lengths and validates pairing with a fresh KEM self-test. |
| `fingerprint` | BLAKE2s digest that names a public key. |
| `Exchange::new` | The protocol state of one node. |
| `Exchange::add_peer` | Registers a peer public key with the pre-shared key both sides hold. |
| `Exchange::initiate` | First message of a handshake with a peer. |
| `Exchange::handle` | Takes in a message; returns the reply and the peer whose handshake completed. |
| `Exchange::osk` | Output key of the current session with a peer. |
| `Exchange::poll` | Returns the next protocol action, including rekey and expiry. |
| `Exchange::retransmit` | Returns the outstanding handshake message for retransmission. |

## Errors

`ExchangeError` is typed; upstream failures are kept as `anyhow::Error` sources. Messages longer than `MAX_MESSAGE_LEN` are refused before parsing.

## Implementation notes

Upstream key generation and protocol calls need deep stacks, so they run under `stacker::grow` with 16 MiB. On a default 2 MiB test thread they crash with SIGSEGV.

## Limits

- The caller must poll regularly, act on rekey and retransmission requests, and stop using a peer's output key when it expires.
- `from_parts` encapsulates to the public key and decapsulates with the secret key, compares the results in constant time, and zeroizes both temporary secrets. This catches mismatched or corrupted key pairs, not host compromise or key theft.
- The VPN node uses this adapter with mandatory per-peer Noise PSKs and checks fetched public keys against fingerprints from signed discovery (see [snoutwire-group](../snoutwire-group/README.md#announcements)).

Dependencies: `rosenpass` (with `log`, without default features), `stacker`, `anyhow`, `blake2`, `thiserror`, `zeroize`, `subtle`.
