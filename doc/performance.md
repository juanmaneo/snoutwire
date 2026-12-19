# Prototype measurements

These measurements run the real, mandatory Rosenpass/Noise data path in one process. They are a profiling baseline, **not VPN network throughput, internet latency or a hardware result**. The 27 Gbit/s reference-load target has not been reached or measured.

## Reproduce

```sh
cargo test --release -p snoutwire --test vpn_measure -- --ignored --nocapture
```

The test prints one JSON object per measurement. Each case sends and verifies 2000 IP datagrams; set `SNOUT_MEASURE_PACKETS` (1 to 1000000) to change that. It needs no sockets, TUN device, IPFS worker or network, and asserts no performance threshold.

Key generation and the Rosenpass/Noise setup are timed separately. The timed data loop covers fragmentation, per-fragment XChaCha20-Poly1305, receiver indexing, QC-LDPC, fairway tagging, receiver processing, reassembly and byte-for-byte delivery checks. Every case must deliver all packets.

The relay case also signs, encrypts, opens and verifies the real relay envelope for every fragment, then calls `Node::from_relay`. It excludes IPFS pubsub, worker framing, libp2p, socket and device overhead.

Node API time is held constant during each sample, isolating transport cost from rekeys and heartbeats, so this is not a stability test. Random fragment sizes and keys make byte counts and timings vary between runs.

## Recorded baseline: 2026-12-10

Linux x86_64, AMD Ryzen 7 5800U, rustc 1.100.1, workspace release profile (fat LTO, one codegen unit), no CPU pinning. Two-identity setup took about 626 ms. One run, 2000 packets per case:

| Path | IP bytes | Fragments/packet | IP Gbit/s | p50 / p95 / p99, microseconds | Encoded bytes / IP bytes |
|---|---:|---:|---:|---|---:|
| Direct fragments | 64 | 1.00 | 0.080 | 6.27 / 6.77 / 8.55 | 4.27 |
| Direct fragments | 512 | 3.90 | 0.186 | 22.33 / 27.82 / 28.29 | 2.07 |
| Direct fragments | 1500 | 10.42 | 0.217 | 54.36 / 62.89 / 65.02 | 1.89 |
| Relay envelopes | 64 | 1.00 | 0.0071 | 72.15 / 75.61 / 79.06 | 7.08 |
| Relay envelopes | 512 | 3.91 | 0.0147 | 283.31 / 353.73 / 360.08 | 3.45 |
| Relay envelopes | 1500 | 10.38 | 0.0162 | 721.85 / 850.99 / 877.14 | 3.13 |

Adding the 28-byte outer IPv4/UDP header raises the direct encoded-to-IP ratios to about 4.71, 2.29 and 2.08. Ethernet, IP options and lower layers are not counted. Relay figures count only the encrypted, signed envelope, not the much larger IPFS transport.

Throughput is far below the reference target even in-process. Use these figures to guide profiling, not to predict network performance.

## Loss and malformed-input checks

The regular `vpn_malformed` tests use fixed-seed inputs:

* 8192 bounded malformed wire messages;
* every truncation, and a one-bit flip at every byte, of signed announcement and relay samples;
* 128 variable-size datagrams with corrupted ciphertext, shuffled or withheld fragments, and duplicates.

Corrupt fragments carry fresh public repair parity and tags, so AEAD must reject them rather than repair silently. Missing fragments prevent delivery; later valid originals complete exactly once, and every frame-pool slot is recovered. This is repeatable fuzz-style testing, not exhaustive fuzzing or a cryptographic proof.

The [namespace labs](testing.md#namespace-labs) also pass full-size pings with the real binary. Still to be measured in the field: public internet loss and jitter, independent machines, sustained load, multi-peer fairness, CPU, memory and power use, and real end-to-end latency.
