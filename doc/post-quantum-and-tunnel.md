# Key exchange, discovery and the tunnel

The fragmentation wire format is version 1 and has no compatibility commitment.

## Implemented

Snoutwire has two entry points. They differ in how peers are found and how keys are set up. (IPFS: InterPlanetary File System. PSK: pre-shared key.)

| Entry point | Discovery | Key establishment |
|---|---|---|
| `snout run CONFIG` | Fixed UDP peer from the configuration | Static 32-byte key in `encrypt.key_file` |
| `snout init` / `snout up` | Encrypted group announcements over IPFS pubsub | Mandatory Rosenpass, then WireGuard-style Noise IKpsk2 with a per-peer output PSK |

Each easy-VPN node has its own Ed25519 signing identity; dalek's standard conversion derives its static X25519 Noise key. Announcements are group-encrypted and signed by the announcing node, and the signature binds the announced Noise key ([announcements](../crates/snoutwire-group/README.md#announcements)). The Noise exchange also requires the matching private key. `snoutwire-handshake` runs the exchange and returns directional transport keys. It does not use boringtun or headscale, and is not the stock WireGuard data plane ([Overview](overview.md#purpose)).

Each IP datagram goes through the same fragment pipeline as in fixed-peer mode ([Composition order](features.md#composition-order)). The easy VPN inserts a four-byte session receiver index between encryption and QC-LDPC protection, so its UDP payloads are 208 to 336 bytes instead of 204 to 332 ([Wire sizes](fragmentation-protocol.md#wire-sizes)). Replay rejection is per session. A received datagram is delivered only if its IP source and destination match the authenticated peer and the local node. Handshake messages use their own format and are not fragment-encrypted.

```mermaid
flowchart TD
    ip[Host IP datagram] --> frag[Random-size fragments: 128 to 256 bytes]
    frag --> enc[Per-fragment XChaCha20-Poly1305]
    enc --> index[Session receiver index: easy VPN only]
    index --> repair[QC-LDPC protection]
    repair --> tag[Public fairway damage tag]
    tag --> udp[UDP mesh]
    secret[Group secret] --> discovery[Encrypted IPFS pubsub announcements]
    discovery --> pq[Rosenpass exchange bound to both Noise identities]
    secret --> pq
    pq --> noise[Noise IKpsk2 with per-peer output PSK]
    noise --> enc
```

Easy-VPN sessions renew every 120 seconds and are rejected after 180 seconds. Encrypted heartbeat probes detect a silent peer, which loses its sessions, is reported DOWN and is contacted again ([liveness timings](../bins/snoutwire/README.md#limits)).

### Discovery

`snout up` starts its own IPFS node, a sandboxed child process ([the IPFS layer](../crates/snoutwire-ipfs/README.md#the-worker)); nothing else needs installing. It uses the public IPFS network unless `--bootstrap` names a [hub](../contrib/README.md#running-a-hub). On a LAN, nodes also find each other through mDNS. Nodes also store a deterministic rendezvous object derived from the group topic, publish a DHT provider record for it, and periodically connect to the other providers; in the provider lab this alone connects the VPN and full-size pings pass both ways.

## Evidence and limits

The eight [namespace labs](testing.md#namespace-labs) in `bins/snoutwire/tests/vpn_e2e.rs` run two real `snout` processes, each with its own state directory, network namespace and IPFS worker. They cover LAN discovery, NAT with STUN, mandatory relay, provider-only discovery, direct/relay failover, worker restarts and circuit-only connectivity. These are namespace-local results. They do not establish public-Internet or CGNAT connectivity, stock WireGuard interoperability, or a security proof.

In the circuit-only lab, the only path between the nodes is a circuit reservation on a `snout hub`. The full Rosenpass public key crosses the hub before post-quantum admission; public relay circuits are too small for it ([Hubs](../crates/snoutwire-ipfs/README.md#hubs)). On the public Internet, bootstrap/provider availability, relay reservations and firewalls are deployment dependencies; no secret overcomes complete network denial.

## Additional safeguards and remaining limits

### Rosenpass and key admission

`snout up` requires the upstream Rosenpass 0.2.3 protocol engine. Signed discovery names each node's Rosenpass public key by CID and fingerprint ([announcements](../crates/snoutwire-group/README.md#announcements)). Retrieval checks the exact key size, and both identities enter the Rosenpass PSK derivation. Group-encrypted control messages share the tunnel UDP socket. A deterministic initiator rekeys after 90 seconds, retries lost messages and answers restart requests. Noise admission waits for the exchange to complete. Rosenpass outputs expire after 180 seconds. How missing, substituted and expired keys fail closed is in [Easy-VPN admission and identity](security.md#easy-vpn-admission-and-identity).

Tests cover bidirectional fragmented traffic, loss, rekeying, either peer restarting, and rejection of group-PSK-only handshakes. The namespace labs fetch Rosenpass public keys between the nodes' IPFS workers. This is integration evidence, not a protocol proof or interoperability certification.

### NAT traversal and relay

`--stun IP:PORT` uses STUN to discover the NAT mapping of the tunnel socket. It refreshes the mapping every 20 seconds and publishes the candidate through encrypted group discovery. No STUN server is contacted unless configured. A reply must match the chosen server, a random 96-bit transaction ID and a five-second deadline. STUN affects candidate addresses, never peer authentication. Handshake retries in both directions traverse the port-preserving NAT model of the two-router lab.

When direct UDP fails, a bounded, signed and group-encrypted IPFS pubsub fallback carries the same Rosenpass/Noise control traffic and fragment-encrypted data ([relay checks](security.md#discovery-nat-and-fallback)). Direct UDP stays preferred. The fallback has not been tested between independent machines on the public Internet.

### Handshake flood controls

Above its handshake budget, a node sends cookie replies and does Diffie-Hellman work on another initiation only if it carries a valid source-bound MAC2 ([cookies](../crates/snoutwire-handshake/README.md#messages)). Retries are bound to the pending attempt, its MAC1 and the target endpoint; they are throttled and expire with the attempt. Budgets and peer caps are in [Host and resource boundaries](security.md#host-and-resource-boundaries).

Tests cover two-node completion under load, secret rotation, malformed replies, source or port changes, and pool exhaustion. There are no external cookie interoperability vectors or distributed load tests yet.

### Membership and revocation

Because announcements are signed per node (see above), group membership alone cannot forge another node's endpoints, and unsigned envelopes are rejected. `snout identity` prints a node's public key and `snout revoke` denies it locally ([Commands](../bins/snoutwire/README.md#commands)); what revocation removes and its limits are in [Easy-VPN admission and identity](security.md#easy-vpn-admission-and-identity).

### Addressing and LAN traffic

IPv4 is the default; `--ipv6` adds IPv6 inside the tunnel ([The easy VPN](../bins/snoutwire/README.md#the-easy-vpn)). Both families enforce source and destination ownership. Full-size IPv6 pings pass both end-to-end topologies.

IPv4 UDP broadcast and local/admin-scoped multicast are replicated to each recipient over authenticated sessions and never forwarded onward; the filters and budgets are in [Where the checks run](security.md#where-the-checks-run). Real UDP socket tests pass through TUN over both direct and IPFS-relayed sessions.

### Operations and performance limits

Loss, throughput, overhead and latency still need field measurements; see [Prototype measurements](performance.md).
