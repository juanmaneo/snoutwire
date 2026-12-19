# Features

The functions on the fragment path and how they compose. All of them are always on; no configuration key disables any. The fragment wire format and rules are in [Fragmentation protocol](fragmentation-protocol.md), the parameters in [Configuration](configuration.md) and the counters in [Monitoring](monitoring.md#drop-reasons-and-metrics).

## Protocol version and clock

* A fragment starts with the magic `SF` and protocol version 1. See [Fragment layout](fragmentation-protocol.md#fragment-layout).
* A heartbeat message carries its own version, 1, in byte 0. See [Heartbeat](heartbeat.md#message).
* A sealed fragment starts with the crypto header: magic `SW`, crypto version 1, cipher id 3. See [Encryption](#encryption).
* Every fragment and every heartbeat message carries a 16-byte hybrid logical clock (HLC) stamp. Stamps are observed only after decryption. Acceptance rules are in [Clock](fragmentation-protocol.md#clock); ordering across hosts is in [HLC timing](monitoring.md#hlc-timing).

## Composition order

The send path fragments each datagram, seals each fragment, adds QC-LDPC protection and tags it. The receive path reverses this. Each function processes a full burst, is then ticked, and passes its output on in order. The pipeline is assembled in `bins/snoutwire/src/build.rs`.

```mermaid
flowchart LR
    subgraph tx ["send"]
        direction LR
        t1["fragment"] --> t2["encrypt"] --> t3["qcldpc_protect"] --> t4["fairway tag"] --> t5["UDP send"]
    end
    subgraph rx ["receive"]
        direction LR
        r1["UDP receive"] --> r2["fairway_inspect"]
        r2 -->|"tag matches"| r3["qcldpc_unprotect"]
        r2 -->|"tag does not match"| r4["qcldpc_check"]
        r3 --> r5["decrypt"]
        r4 --> r5
        r5 --> r6["reassemble"] --> r7["TUN write or heartbeat"]
    end
```

Encryption runs before QC-LDPC, so the parity covers the sealed fragment and the tag covers both. On receive, the tag only routes: a match goes to `qcldpc_unprotect`, which strips the trailer without a parity check; a mismatch goes to `qcldpc_check`, which can repair one or two flipped bits. Decryption is the first authentication, so a repair that produces the wrong fragment fails there and is dropped. Only fragments that decrypt reach reassembly. See [Data protection](security.md#data-protection).

Each layer adds bytes; per-layer and total sizes are in [Wire sizes](fragmentation-protocol.md#wire-sizes).

## Fragmentation

Encoder `fragment`, decoder `reassemble`. The tunnel hands a packet to the fragmenter only if it passes the [length checks at the boundary](nic-hal.md#layering-and-framing).

Each fragment gets a random size from 128 to 256 bytes, drawn per fragment from a non-cryptographic generator and visible on the wire. No configuration key sets it. Every fragment of a datagram carries the same frame identity, an index and an HLC stamp; padding (`fragmenter.padding`, see [Configuration](configuration.md#fragmenter)) fills the bytes between payload and tail. The receiver groups fragments by identity, rebuilds the datagram once all have arrived, and bounds its memory by evicting the oldest group.

The layout, the size stream, the encoder and decoder checks and the reassembly budget are specified in [Fragmentation protocol](fragmentation-protocol.md): see [Encoder rules](fragmentation-protocol.md#encoder-rules-fragmenterfragment) and [Decoder rules](fragmentation-protocol.md#decoder-rules-reassemblerpush).

## Fairway tag

The tag is `fairway64` from the `fairway-hash` crate, computed over the sealed fragment and the QC-LDPC trailer and appended last. It cannot be turned off. On receive it only routes (see [Composition order](#composition-order)); it never drops a damaged fragment. Its key is public, so it is not authentication: see [Security](security.md#the-fairway-tag-is-not-authentication).

Byte layout and key: [Fragmentation protocol](fragmentation-protocol.md#fairway-tag). Ports, counters and drops: [snoutwire-fragmenter](../crates/snoutwire-fragmenter/README.md#fairway-tag).

## Encryption

Encoder `encrypt`, decoder `decrypt`. Always on, applied per fragment rather than per datagram. The cipher is XChaCha20-Poly1305 (cipher id 3) with the key read from `encrypt.key_file`. Parameters are in [Configuration](configuration.md#encrypt).

### Where it sits

Between the fragmenter and QC-LDPC; see [Composition order](#composition-order). Key, nonce and counter security is covered in [Data protection](security.md#data-protection).

### Layout

A sealed fragment is 52 bytes longer than the fragment it carries:

| Bytes | Content | Protection |
|-------|---------|------------|
| 0 to 1 | Crypto magic `SW` | Authenticated, not encrypted |
| 2 | Crypto version, 1 | Authenticated, not encrypted |
| 3 | Cipher id, 3 for XChaCha20-Poly1305 | Authenticated, not encrypted |
| 4 to 11 | Counter, u64 big-endian | Authenticated, not encrypted |
| 12 to 35 | Nonce, 24 bytes | Authenticated, not encrypted |
| 36 to S + 35 | Ciphertext: the fragment, S bytes | Encrypted and authenticated |
| S + 36 to S + 51 | Poly1305 tag, 16 bytes | Verifies the bytes before it |

The associated data is the domain string `snoutwire/xchacha/v1`, then the sender's stream id as 4 big-endian bytes (not on the wire), then bytes 0 to 35 of the sealed fragment (header, counter and nonce).

### XChaCha20-Poly1305 parameters

* Key: exactly 32 raw bytes in the file named by `encrypt.key_file`. Both ends use the same key; it never goes on the wire.
* Nonce: 24 bytes from the operating system's random source per sealed fragment. Sent on the wire and authenticated.
* Counter: u64, big-endian. Starts at 0 in each process and increases by one per sealed fragment, heartbeats included. Memory-only; it never wraps. Once exhausted, sealing fails with `dropped_exhausted`. See [Two distinct operating modes](security.md#two-distinct-operating-modes) for restart behavior.
* Stream ids: `encrypt.stream_id` is the sender's id and `encrypt.peer_stream_id` the id the receiver expects. They must differ, and the two ends swap them. A fragment reflected back to its sender fails authentication.
* Implementation: the `chacha20poly1305` crate, type `XChaCha20Poly1305`.

### Replay window

The receiver keeps the replay window in memory only, `encrypt.replay_window` counters wide. Before verifying the tag, it classifies each counter:

* No counter seen yet: fresh.
* Above the highest seen: fresh.
* At least the window width below the highest: stale, `dropped_replayed`.
* Already seen: replayed, `dropped_replayed`.
* Otherwise: fresh.

A counter is marked as seen only after its tag verifies, so a forged counter cannot move the window. A restart empties the window.

### Rules

Decryption (`decrypt`), in order:

1. Shorter than 4 bytes: `dropped_too_short`.
2. First two bytes not `SW`: `dropped_unencrypted`.
3. Crypto version other than 1, or cipher id other than 3: `dropped_malformed`.
4. Shorter than 52 bytes: `dropped_too_short`.
5. Replayed or stale counter: `dropped_replayed`.
6. Tag does not verify: `dropped_auth`.
7. The counter is marked as seen, the 36-byte prefix (header, counter, nonce) and the tag are removed, and the fragment is passed on and counted as `decrypted`.

Encryption (`encrypt`), in order:

1. Longer than 9600 bytes once sealed: `dropped_too_large`.
2. Counter exhausted: `dropped_exhausted`.
3. Operating system cannot supply a nonce: `dropped_randomness`.
4. Cipher backend refuses the frame, or invalid layout: `dropped_malformed`.

A fragment that fails in either direction is zeroed and released.

## QC-LDPC protection

Encoder `qcldpc_protect`. Decoders `qcldpc_unprotect` (tag matched) and `qcldpc_check` (tag did not match). Always on.

`qcldpc_protect` appends a 16-byte parity trailer to each sealed fragment. `qcldpc_check` repairs one or two flipped bits and rejects what it cannot explain; `qcldpc_unprotect` strips the trailer without a check. A wrong repair is caught by the AEAD tag in `decrypt`. The code takes at most 1536 bytes of data and a sealed fragment is at most 308 bytes, so the tunnel never hits that limit.

Repair behaviour, measured error rates, drops, threads and tests: [snoutwire-protect](../crates/snoutwire-protect/README.md).
