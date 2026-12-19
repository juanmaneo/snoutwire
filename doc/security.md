# Security

This page covers the fragmentation protocol at **version 1**. It is based on the implementation and its tests. It is not an independent audit or a cryptographic proof.

## Two distinct operating modes

| Mode | Key establishment | Restart/replay behavior |
|---|---|---|
| `snout init` / `snout up` (easy VPN) | Mandatory upstream Rosenpass 0.2.3, then a WireGuard-style Noise IKpsk2 exchange with the per-peer Rosenpass output PSK | Fresh sessions and directional transport keys; old captured transport packets cannot establish a new session |
| `snout run CONFIG` (low-level fixed peer) | A static 32-byte key provisioned out of band | Counters and replay windows are memory-only. A restart under the same key can reject fresh counters or accept old captures; rotate the key on both peers |

The easy VPN does not interoperate with WireGuard clients (see [Overview](overview.md#purpose)). Production `up` uses `Node::new_post_quantum` only; there is no group-key fallback. The group-PSK engine, `Node::new`, is used only in raw transport tests.

## Easy-VPN admission and identity

- **Group secret.** A random 256-bit secret grants membership; the keys derived from it are independent ([derived values](../crates/snoutwire-group/README.md#derived-values)). It is a key, not a password: generate it, don't pick a phrase.
- **Announcements.** Each one is group-encrypted and signed with a key tied to the node's Noise identity, so membership alone cannot impersonate another node ([announcements](../crates/snoutwire-group/README.md#announcements)).
- **Rosenpass public keys.** A fetched key must have the exact size and match the fingerprint in the signed announcement; admission checks it again. Before IPFS starts, stored local key pairs pass a constant-time pairing self-test ([snoutwire-rosenpass](../crates/snoutwire-rosenpass/README.md#limits)).
- **Rosenpass first.** Rosenpass must complete before the peer PSK is installed or Noise is admitted, and its PSK binds the group and both Noise identities. Missing, changed or expired outputs fail closed. Duplicate completions cannot extend an output's lifetime, and output keys are compared in constant time.
- **Session lifetime.** Each transport session keeps the expiry deadline of the Rosenpass output that established it; a later Rosenpass rekey cannot extend it. Renewal and expiry times are in [Rosenpass and key admission](post-quantum-and-tunnel.md#rosenpass-and-key-admission).
- **Liveness.** Only authenticated, non-replayed packets refresh liveness. A silent peer loses its sessions and connection attempts resume ([timings](../bins/snoutwire/README.md#limits)).
- **Revocation.** `snout revoke KEY` stores a local identity denial; restart `up` to apply it. Malformed policy fails closed. Revocation removes routes, exchanges, sessions and queued node traffic, and prevents readmission. A malicious holder of the group secret can create new identities, so excluding that member ultimately requires rotating the group secret on trusted nodes.
- **Names.** `.snout` names come only from verified announcements, and each answer is the address derived from the peer's key. A name is only the member's own claim: any member can claim or block a plain name, so use the key-prefix form when that matters. The resolver answers only `.snout` on the tunnel address, never forwards, and its replies are barely larger than the queries. With `--resolved`, other lookups do not leave through the VPN. See [Names](../bins/snoutwire/README.md#names).

## Data protection

Each IP datagram is fragmented before encryption. Traffic analysis remains possible: packet sizes, counts, timing, outer endpoints, transport headers and parts of the fragment framing are visible. Random fragment sizes give structural camouflage, not confidentiality.

### Encryption

Each fragment is sealed on its own with XChaCha20-Poly1305 under a 32-byte key and a fresh 24-byte OS-random nonce. The counter and nonce are authenticated. In the easy VPN, each Noise session has separate send and receive keys and a 2048-counter replay window. In fixed-peer mode, both ends share the key in `encrypt.key_file`, and distinct stream ids make a reflected fragment fail authentication. Layout and nonce details are in [the crypto crate](../crates/snoutwire-crypto/README.md).

### Where the checks run

On send, each fragment is encrypted, given a session receiver index (easy VPN only), then QC-LDPC parity, then an 8-byte fairway tag. On receive, the tag only routes the fragment to plain trailer removal or to QC-LDPC repair. Decryption is the first authentication, so a bad repair is dropped there. A counter enters the replay window only after authentication, so forged counters cannot advance it. Only authenticated fragments reach reassembly or remote HLC parsing.

A reassembled IP datagram is delivered only if its source belongs to the authenticated peer and its destination belongs to this node, or if it is IPv4 UDP LAN discovery. Discovery covers the group's /16 broadcast, 255.255.255.255, 224.0.0.0/24 and 239.0.0.0/8, and only complete, option-free, non-IP-fragmented UDP datagrams with a nonzero destination port. Outgoing copies use each recipient's normal session, fragmentation, AEAD and replay protection. Incoming discovery goes only to the local TUN, never onward to other peers. Independent node-wide send and receive budgets each allow 256 deliveries and 256 KiB per second; every recipient of a copy consumes send budget, and running out does not block unicast. Multicast applications must select/join the VPN interface; no global multicast route redirects physical-LAN discovery. ARP, DHCP and IPv6 multicast are not bridged ([Overview](overview.md)).

### The fairway tag is not authentication

The fairway tag detects damage, but its key is public, so anyone can compute a valid tag. QC-LDPC corrects errors and is not authentication either; repaired ciphertext must still pass the AEAD check. The receiver index is only a lookup hint: changing it cannot make a fragment authenticate in another session.

### Restarts and counters

Counters start at 0, live in memory only and never wrap; after `u64::MAX`, sealing fails with `dropped_exhausted`. Replay windows are memory-only too.

- **Easy VPN:** a restart leads to a new Noise session with fresh keys, counter and window. Old captures fail authentication.
- **Fixed-peer mode:** the key stays the same. A restarted sender starts at counter 0 again, so a running receiver can reject its traffic as stale. A restarted receiver has an empty window and can accept replayed captures. After restarting either end, rotate the key on both peers.

### Heartbeats

Heartbeats are sealed, fragmented and replay-checked like data, and are read only after decryption and reassembly. In fixed-peer mode both ends share one key, so a valid heartbeat proves that a key holder sent it, not that it came from the expected host.

## Discovery, NAT and fallback

IPFS provides content retrieval and pubsub discovery; it does not authenticate VPN peers. The IPFS network is public: its peers see peer IDs, provider records, topic hashes, content requests, endpoints and timing. A hub operator also sees which peers connect and how much they exchange. None of them get the group secret or tunnel plaintext.

DHT provider records are only connection hints ([discovery](post-quantum-and-tunnel.md#discovery)): a malicious provider cannot admit a VPN peer. Discovery still needs reachable bootstrap/routing peers. On the public DHT, an attacker can eclipse or censor provider records, which denies discovery but does not bypass authentication. A [hub](../contrib/README.md#running-a-hub) you run yourself avoids the public DHT.

The IPFS worker stays off the VPN's own ranges, so IPFS cannot run over the tunnel; its other dial rules are in [Network policy](../crates/snoutwire-ipfs/README.md#network-policy). Relays and hubs can drop or delay traffic, and only a hub's circuits are large enough for a Rosenpass public key ([Hubs](../crates/snoutwire-ipfs/README.md#hubs)). The circuit-only namespace lab passes; public reservation availability and operation between independent machines over the Internet are not validated.

STUN is opt-in and validates each reply ([NAT traversal](post-quantum-and-tunnel.md#nat-traversal-and-relay)). It changes endpoint candidates, never admission. The chosen STUN server learns the public endpoint.

If direct UDP fails, a separate IPFS topic relays the usual encrypted control and fragment packets in group-encrypted, sender-signed envelopes ([relay envelopes](../crates/snoutwire-group/README.md#apis)). Receivers check freshness, known and non-revoked membership, recent envelope nonces and the inner authenticated peer identity, so rewrapping another peer's fragments cannot change that identity. A relayed Noise initiation is bound to its signer before its replay timestamp is committed, so a wrongly wrapped initiation cannot use up the real sender's timestamp ([replay](../crates/snoutwire-handshake/README.md#apis)). Relay cannot bypass Rosenpass, Noise, per-fragment replay checks, key expiry or IP ownership checks.

During relay, heartbeat probes also go to advertised direct endpoints, so a restored path is found without waiting for key expiry. Each path gets its own separately sealed heartbeat, so a faster relay cannot consume the direct probe's counter and hide a working UDP path. Ordinary IP data is not duplicated. The relay is a bounded, low-bandwidth fallback, not an anonymity service or a high-throughput relay.

## Host and resource boundaries

- **Trust boundary.** Hosts, operating systems, random sources and owner-only state directories are trusted. Host compromise or theft of a member's secrets is out of scope.
- **Local state and secrets.** `init` creates a private state directory (mode 0700) and files (mode 0600). Existing directories must also be private, owned by the invoking account, and not symlinks. Loading uses bounded, nonblocking, no-follow opens and checks file type, owner, permissions and link count, so symlinked, hard-linked or public secrets and policies are refused before reading or appending. Invalid local state stops startup before IPFS starts. `up` holds an exclusive `node.lock` for its lifetime, so a second instance with the same identity is refused before network services start. Pass secrets with `--join -` on stdin, not in argv or shell history.
- **Zeroization limits.** Secret storage and parsing buffers are zeroized on a best-effort basis; compiler copies, swap, crash dumps and restored snapshots are not covered.
- **Privilege drop.** Configuring TUN needs root or `CAP_NET_ADMIN`; binding the resolver to port 53 needs `CAP_NET_BIND_SERVICE`. `up` opens and configures TUN, UDP and the resolver socket, and runs `resolvectl` if `--resolved` is given, before starting the IPFS worker or discovery threads. It then irreversibly clears effective, permitted, inheritable and ambient capabilities, enables no-new-privileges, disables dumpability, and sets the hard core-dump limit to zero. With `CAP_SETPCAP`, it also blocks UID-0 capability restoration and ambient raises and empties the bounding set. Threads, the IPFS worker and its restarts inherit the reduced privileges; namespace tests inspect every thread of `snout` and `snout-ipfs` after startup. The UID does not change (under sudo it stays 0), so there is no separate-UID isolation. Embedders must call `up` on a thread that needs no further privileged setup; it cannot remove capabilities from existing sibling threads.
- **IPFS worker.** `up` runs IPFS in a child process with a private, locked repository. It talks to the VPN only over stdin and stdout, so other local accounts have no API, port or token to reach. See [The worker](../crates/snoutwire-ipfs/README.md#the-worker).
- **IPFS worker sandbox.** The worker runs without capabilities, dies with the VPN, and enters a fully enforced Landlock sandbox: it can write only its repository and cannot read the VPN identity, group secret, PQ secrets or policy. Tests check direct, symlink, proc-root, hard-link and rename escapes and verify that an outside secret stays intact. Kernels without full enforcement fail closed. Landlock is not a full sandbox: there is no seccomp filter, the worker needs network access, and it runs as the same UID as `up` without CPU or memory isolation, so a compromised worker can still affect availability.
- **IPFS worker restarts.** Restarts are rate-limited, and a persistent crash loop stops the VPN visibly (policy in [The worker](../crates/snoutwire-ipfs/README.md#the-worker)).
- **State and buffer limits.** Discovery and exchange state is capped at 256 peers, with at most two transport sessions per peer. A fixed frame pool bounds data buffers. Incomplete reassembly keeps at most 256 groups and 4096 fragments per session.
- **Queue and discovery limits.** Pubsub messages and subscription queues are bounded ([calls](../crates/snoutwire-ipfs/README.md#calls)). The discovery queue and both relay pending/send queues are bounded and drop items rather than block. Each main-loop turn processes at most 32 discovery items and 32 reads per device. Publishers repeat discovery and lost controls are retried.
- **Cryptographic work limits.** Expensive Noise work is limited to 64 messages per second; above that, initiations need a source-bound cookie ([handshake flood controls](post-quantum-and-tunnel.md#handshake-flood-controls)), with a separate 64-per-second limit for cookie-validated initiations. Rosenpass has its own 64-per-second budget. These limits do not stop distributed denial of service.
- **Logs and identity collisions.** Collision-refusal bookkeeping is bounded. Control and bidi characters in peer names and errors are escaped, preventing forged log lines and terminal escape injection.
- **Clocks.** Keep clocks synchronized. Discovery freshness, Noise timestamps and remote HLC checks cannot reliably absorb arbitrary wall-clock changes.

## Dependency and validation status

dalek uses the Curve25519 5.1.0 backend (RUSTSEC-2026-0620), serde_json is at least 1.0.157 (RUSTSEC-2026-0649/0650/0659), and no yanked serde release is used. `cargo audit --deny warnings` fails: upstream Rosenpass 0.2.3 depends on the unmaintained build-time macro crate `paste` (RUSTSEC-2024-0436), with no published replacement. The warning is not suppressed, so the audit is not clean.

Tests cover malformed and substituted keys, required PQ admission, retries and rekey, either peer restarting, session expiry, revocation, replay, authenticated source ownership and relay spoofing. The [namespace labs](testing.md#namespace-labs) run the real binary, including a relay lab that blocks all tunnel UDP. These are namespace-local results; they do not cover the public Internet, CGNAT or every NAT/firewall combination.

The Rust entry points forbid unsafe code. Native and cryptographic dependencies have their own implementation and supply-chain risks. Creusot proves only selected arithmetic and models, not the cryptographic protocol or its dependencies. See [Testing](testing.md) and [key exchange and tunnel](post-quantum-and-tunnel.md).
