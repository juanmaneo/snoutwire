# Overview

## Purpose

Snoutwire is a layer-3 VPN prototype for Linux: it carries IP packets through a TUN device on each host. It is not an Ethernet bridge: ARP, DHCP, raw Ethernet and IPv6 multicast are not carried. `snout init` creates a node identity and a group secret; other hosts join with that secret. `snout up` then starts the IPFS worker, discovers the group's peers, and runs Rosenpass followed by a WireGuard-style Noise IKpsk2 handshake before carrying any traffic. IPv4 is the default; IPv6 inside the tunnel is optional.

Each IP packet is split into fragments of random sizes from 128 to 256 bytes. Each fragment is encrypted with XChaCha20-Poly1305 under directional session keys from the Rosenpass/Noise exchange, protected with QC-LDPC, tagged with fairway64 and normally sent as one UDP datagram. If direct UDP fails, a bounded, authenticated IPFS relay carries the same encrypted packets. The receiver authenticates and decrypts the fragments, reassembles the packet, checks IP ownership and writes it to its TUN device. The fairway tag detects damage; it does not authenticate. This is not the stock WireGuard data plane, does not interoperate with WireGuard clients and does not use boringtun or headscale; see [Key exchange and tunnel](post-quantum-and-tunnel.md).

The performance target is 27 Gbit/s, not a measured result. The in-process [prototype measurements](performance.md) are far below it and do not measure network throughput. The design prefers predictable, bounded latency on a stable path over the lowest possible latency.

`snout run CONFIG` starts a separate fixed-peer tunnel instead. It uses a static key from `encrypt.key_file` and manually paired stream IDs: one end's `encrypt.stream_id` must equal the other's `encrypt.peer_stream_id`. It has no peer discovery and no Rosenpass admission. Each instance both sends and receives. [Architecture](architecture.md) and the configuration file describe this mode unless stated otherwise.

## Deployment picture

```mermaid
flowchart TB
    subgraph hostA["host A"]
        direction TB
        sA["IP stack and clients"] <--> tA["TUN device"] <--> nA["snout"] <--> uA["UDP socket"]
    end
    subgraph hostB["host B"]
        direction TB
        sB["IP stack and clients"] <--> tB["TUN device"] <--> nB["snout"] <--> uB["UDP socket"]
    end
    uA <-->|"fragments over the transport"| uB
```

In `snout run` mode the TUN device and one UDP socket to the peer are the only endpoints, each fragment is one datagram, and the heartbeat shares the packet pipeline. See [Processes and modes](architecture.md#processes-and-modes), [OS network adapters](nic-hal.md) and [Heartbeat](heartbeat.md).

## Feature list

All functions below are always on; no configuration key disables them. See [Composition order](features.md#composition-order).

| Feature | Send side | Receive side | On the wire |
|---------|-----------|--------------|-------------|
| Fragmentation | `fragment` | `reassemble` | Random-size fragments, magic `SF`, version 1 |
| Encryption (XChaCha20-Poly1305) | `encrypt` | `decrypt` | 52 bytes of framing: the `SW` header, a counter, a nonce and a tag |
| Protection (QC-LDPC) | `qcldpc_protect` | `qcldpc_unprotect` for intact fragments, `qcldpc_check` for damaged ones | A 16-byte trailer |
| fairway64 tag | Tag stage, no metrics | `fairway_inspect` | An 8-byte tag at the end of each fragment |
| Heartbeat | Probes and echoes built by the tunnel step | Read after decryption | 22-byte messages, sealed like fragments |

## Operating principles

* **Predictable latency.** The tunnel runs each step in sequence on one thread. Within a step, each burst passes through every function in turn; the QC-LDPC functions hold the burst's frames until the step ends. State kept between steps is bounded: partial datagrams in the reassembler (see [Features](features.md#fragmentation)), the replay window and waiting heartbeat probes.
* **Bounded work per step.** A step reads a bounded burst from each side, and the supervisor sleeps between steps, so signals, heartbeats and snapshots keep running (see [Control thread](architecture.md#control-thread)).
* **One frame pool.** All frame memory is one pool allocated at start-up (see [Frame memory](architecture.md#frame-memory)). A frame that finds the pool empty is dropped and counted.
* **Clocks.** Scheduling, liveness and round-trip times use the monotonic clock. HLC stamps include wall-clock time, giving both hosts a shared physical time reference.
* **Every drop is counted.** Each drop has a typed reason and a counter, published in the snapshot every `monitor.interval_ms` (see [Monitoring](monitoring.md#drop-reasons-and-metrics)).
* **No silent fallback.** A setup failure stops the start. An interface that cannot be opened, or a key file that is not exactly 32 bytes, is an error; nothing falls back to an unencrypted or fake endpoint.
* **Interoperability by specification.** These chapters specify the fragment, encryption and heartbeat layouts. QC-LDPC protection and the fairway64 hash are named but not specified byte by byte; the code and the `fairway-hash` crate are their reference.

## Document map

| Document | Content |
|----------|---------|
| [Architecture](architecture.md) | Processes, the send and receive path, the control thread, pinning, frame memory, clocks, the throughput budget and the crate map |
| [Fragmentation protocol](fragmentation-protocol.md) | The fragment layout and the encoder and decoder rules |
| [Features](features.md) | Wire format and rules of encryption, QC-LDPC protection and the fairway tag, and their order |
| [Configuration](configuration.md) | The configuration file: every key, default and constraint |
| [Monitoring](monitoring.md) | Snapshot file and schema with the HLC stamp, nodes and drop reasons, the log |
| [Heartbeat](heartbeat.md) | Heartbeat message, timing and the peer status |
| [OS network adapters](nic-hal.md) | Layering, the UDP and TUN endpoints, pool allocation, testing and limitations |
| [Security](security.md) | Threat model, keys, privileges, denial-of-service posture |
| [Key exchange and tunnel](post-quantum-and-tunnel.md) | Rosenpass/Noise admission, IPFS discovery and relay, test evidence and remaining limitations |
| [Testing](testing.md) | Test strategy, coverage gate, proofs, quality gates |
| [Prototype measurements](performance.md) | Reproducible data-path and relay timing, encoded overhead, baseline results and limitations |
| [Development](development.md) | Layout, automation, dependencies, coding rules |
