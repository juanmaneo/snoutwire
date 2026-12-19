<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Snoutwire contributors -->
# snoutwire-handshake

The WireGuard handshake, `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`, with a pre-shared key. Each node has a static X25519 identity. Two nodes that hold the same pre-shared key exchange one initiation and one response, and both end up with the same two transport keys. The crate only returns those keys; the tunnel uses them to seal each fragment.

The messages are byte-for-byte WireGuard. A check against boringtun 0.7.1, a Rust WireGuard implementation, passed in both directions: each side completed the exchange with the other and opened the other's transport keys. That check is not in the repository's tests.

The pre-shared key enters both sides' transport keys, so only a node that holds it can use a session. Admission is a separate check: the responder answers only initiators registered with `admit`. The tunnel registers nodes whose signed announcements authenticate under the group key and whose signing identities bind the announced Noise keys. Local revocation is enforced by the tunnel.

## Messages

- **Initiation, 148 bytes:** type `1`, sender index, the initiator's ephemeral public key, its encrypted static public key, an encrypted TAI64N timestamp, then two 16-byte MACs. MAC1 is keyed by the responder's public key, so it does not authenticate the source.
- **Response, 92 bytes:** type `2`, the responder's index, the initiator index it answers, the responder's ephemeral public key, an empty encrypted payload that binds the pre-shared key, then two 16-byte MACs.

Indices are little-endian, as in WireGuard. New initiations have a zero MAC2.

`cookie::Cookies` issues 64-byte type-3 cookie replies, encrypted with XChaCha20-Poly1305 and bound to the initiation's MAC1, and checks a MAC2 bound to the source address and port without doing Diffie-Hellman. Its secret rotates every 120 seconds. `cookie::attach` authenticates a reply for a pending initiation and fills in its MAC2. The caller must first validate MAC1, apply processing and queue limits, and bind cookie retries to a real target. The VPN turns on cookie challenges above its normal handshake budget and also caps validated work. There is no external interoperability vector for cookies yet.

## APIs

| API | Purpose |
|-----|---------|
| `StaticKey::generate`, `from_secret` | The node identity. |
| `Handshake::new(local, psk)` | Per-node state with a default pre-shared key. |
| `Handshake::with_peer_keys(local)` | Requires a separate PSK for each peer, with no default-key fallback. |
| `Handshake::set_peer_key` | Installs or rotates a peer PSK without granting admission or resetting replay history. |
| `Handshake::admit`, `revoke` | Registers or removes an initiator without resetting its replay history. |
| `cookie::Cookies`, `cookie::attach` | Source-bound cookie replies, rotation, MAC2 validation and pending-request retries. |
| `Handshake::classify` | Recognizes a handshake datagram for this node by size, type and MAC1. |
| `Handshake::initiate` | Builds an initiation and its `Pending` state. |
| `Handshake::complete` | Checks the response and returns `Keys`. |
| `Handshake::accept` | Checks an initiation and returns the response and the responder's `Keys`. |
| `Handshake::accept_from` | Like `accept`, but first binds the inner identity to an authenticated sender, before changing replay state. |
| `receiver` | The index a response answers, to find its `Pending`. |
| `timestamp` | The TAI64N timestamp of a time, for `initiate`. |
| `random_index` | A session index from the OS random source, for `initiate` and `accept`. |

The initiator's send key is the responder's receive key, and vice versa. `Keys::remote_index` is the index to put in front of data sent to the peer.

**Replay.** `accept` refuses an initiation whose timestamp is not newer than the last one accepted from that peer. For relayed initiations, the VPN uses `accept_from` to check the relay signer before consuming the timestamp, so a group member cannot poison another peer's replay history by rewrapping its initiation.

**Per-peer keys.** In per-peer-key mode, `initiate` and `accept` refuse a peer without a PSK; admission alone does not provide one. A pending initiation snapshots its PSK, so replacing the peer's key does not affect an exchange in flight. `revoke` removes the peer's PSK along with its admission, but keeps replay history. PSKs are zeroized on replacement, removal and drop. Callers must expire pending handshakes and transport sessions themselves when their policy requires it.

## Limits

- Forward secrecy comes from the ephemeral keys. A later leak of the pre-shared key does not reveal a finished session.
- Anyone with the group key can join with a new identity. Group-wide exclusion requires rotating that secret; the binary offers only local revocation.
- Rosenpass, the post-quantum key exchange, is not part of this crate. Callers install its authenticated output with `set_peer_key`. Production `snout up` requires that before admitting a peer, uses no default PSK, and expires transport sessions at their original Rosenpass-output deadline.

Secret-bearing types are zeroized on drop on a best-effort basis.

Dependencies: `blake2`, `chacha20poly1305`, `hmac`, `thiserror`, `x25519-dalek`, `zeroize`.
