<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Snoutwire contributors -->
# snoutwire-group

The shared secret of a VPN group and the values every node derives from it. A group secret is 256 random bits. Nodes that hold the same secret can find each other, complete a handshake and get addresses in the same subnet. A node without it learns nothing useful: the topic is a hash, announcements are sealed, and the handshake mixes the secret into its keys.

The secret is printed as 52 base32 characters in groups of four, such as `ABCD-EFGH-...`. `Secret::parse` accepts it with or without dashes, in any letter case.

## Derived values

Each value is a keyed BLAKE2s-256 of a distinct label under the secret, so the values are independent:

- **Topic:** the pubsub topic, as 32 raw bytes. The network sees only this hash.
- **Handshake key:** the default PSK for the low-level handshake API.
- **Rosenpass peer key:** a separate PSK that binds the group and both sorted Noise identities.
- **Control key:** encrypts Rosenpass control datagrams.
- **Relay topic and relay key:** the pubsub topic and envelope key of the relay fallback.
- **Announcement key:** seals announcements.
- **Subnet:** `10.s.0.0/16`, with `s` from 128 to 255, drawn from the secret. This avoids `10.0.0.0/16`, a common home LAN.
- **Address:** `10.s.h.l` for a static public key, with the host number from 1 to 65534, so never the network or broadcast address. `address_v6` gives the same host number inside a group-derived ULA /64.

Addresses can collide, with a probability of about `n^2 / 2^17` among n nodes. This crate does not check for collisions; the caller must.

## Announcements

An `Announcement` holds the static public key, a display name, the endpoints where the node can be reached, and a timestamp in milliseconds. `seal` encrypts it with XChaCha20-Poly1305 under the announcement key, with a fresh random 24-byte nonce in front of the ciphertext. `open` accepts only announcements that authenticate, so a key taken from one belongs to a group member. The plaintext is JSON with a version field; `open` refuses more than 64 endpoints or a name longer than 64 bytes.

The optional `rosenpass` field carries a `KeyReference`: a bounded plain CID and a BLAKE2s fingerprint, covered by the same signature as the Noise identity. The production VPN requires it and verifies the fetched bytes before registering the peer with Rosenpass.

The easy VPN uses `seal_signed` and `open_signed`, not the unsigned API. `Identity` holds an Ed25519 signing seed and uses dalek's standard conversion to get the static X25519 Noise key. The signature covers a domain string, the group topic and the sealed inner announcement; an outer group envelope also hides the signature and signing key. Verification requires the signing key to convert to the announced Noise key, so a member cannot claim another member's identity with its own signature. The unsigned API is only a group-encryption codec, not proof of identity.

The tunnel binary applies collision checks and local revocation. This crate does not rate-limit members, and anyone with the group secret can create new identities.

## APIs

| API | Purpose |
|-----|---------|
| `Secret::generate`, `Secret::parse`, `Display` | The group secret, in and out of text. |
| `Group::new` | The derivations of one secret. |
| `Group::topic`, `Group::handshake_key` | The pubsub topic and the handshake pre-shared key. |
| `Group::rosenpass_key`, `Group::control_key`, `Group::relay_topic` | The Rosenpass peer PSK, the control-datagram key and the relay topic. |
| `Group::subnet`, `Group::address`, `Group::address_v6`, `Group::contains` | The subnet and the addresses of a public key. |
| `Identity::from_seed`, `public`, `handshake_secret` | A signing identity and the converted Noise identity. |
| `Announcement::seal_signed`, `Announcement::open_signed` | Signed, group-encrypted discovery, as used by the easy VPN. |
| `Announcement::seal`, `Announcement::open` | Low-level group encryption without per-node ownership proof. |
| `relay::seal`, `relay::open` | Signed, group-encrypted envelopes for relaying already-encrypted VPN packets. |
| `MAX_ENDPOINTS`, `MAX_NAME_LEN` | The bounds that `open` enforces. |

`relay::seal` takes payloads of 1 to 2048 bytes (`MAX_RELAY_PAYLOAD`). The envelope is signed by the sender's identity and binds the recipient, a millisecond timestamp and a random 24-byte nonce. `relay::open` accepts it only if it is addressed to this node, its timestamp is within 30 seconds of now, and the signature verifies; it returns the sender's Noise key. Opening an envelope never grants admission.

`Secret` does not print its bytes in `Debug` output; logs show `Secret(..)`.

Dependencies: `blake2`, `chacha20poly1305`, `data-encoding`, `ed25519-dalek`, `serde`, `serde_json`, `thiserror`.
