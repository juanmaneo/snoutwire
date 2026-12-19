<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Snoutwire contributors -->
# snoutwire-ipfs

The VPN's IPFS layer, written in Rust on [rust-libp2p](https://github.com/libp2p/rust-libp2p). It provides pubsub, content routing on the IPFS DHT, circuit relays and hole punching. It holds no VPN keys and authenticates no VPN peer; the VPN seals and checks everything it carries.

The node runs in a separate worker process, `snout __ipfs-worker` (`snout-ipfs` in `/proc/PID/comm`), which the VPN starts and supervises. The same node also runs as a hub (`snout hub`) for networks that cannot use the public IPFS network.

## The worker

`Managed::start(repo, program, args)` starts the worker and waits up to 30 seconds for it to report ready. The VPN passes its own executable as `program`.

- **Repository.** The worker keeps its key (`identity`) and its TCP/UDP ports (`ports`) in a private (0700) directory, so cached addresses stay valid across restarts. The repository is locked; a second process using it fails to start.
- **Sandbox.** Before starting any thread, the worker calls `sandbox::confine`. It refuses to run with any capability, arms a parent-death `SIGKILL`, and checks that its parent is still the VPN and that it is single-threaded, so a killed VPN cannot leave a worker holding the repository lock. It then enters a fully enforced Landlock ABI 3 filesystem sandbox (Linux 6.2+). Only the repository is writable. Reads are limited to system libraries, resolver and host files, CA certificates, timezone data, randomness devices and its own proc tree; `/dev/null` is readable and writable. The VPN's identity, group secret, post-quantum keys and policy beside the repository are not accessible. If Landlock cannot be fully enforced, the worker does not start; there is no unsandboxed fallback.
- **Protocol.** The VPN and the worker exchange length-prefixed frames over the worker's stdin and stdout (`wire`); there is no network API, port or token that other local accounts could reach. Stderr goes to a private log in the repository, capped at 4 MiB.
- **Supervision.** `check_running` reports a stopped worker. `restart` starts a new one, and every clone of the `Ipfs` client moves to it. `snout up` restarts a worker that exits unexpectedly, at least two seconds apart and at most five times per 60 seconds; a persistent crash loop stops the VPN with an error. A restarted worker that does not report ready within 30 seconds is stopped and may be retried. Discovery and relay reconnect to the new worker.

## Calls

| Call | What it does |
|------|--------------|
| `Ipfs::publish` | Publishes up to 16 KiB on a gossipsub topic. |
| `Ipfs::subscribe` | Returns a `Subscription`, an iterator of `Message` (sender peer ID and bytes). It buffers 256 messages; newer ones are dropped when the reader is slow. |
| `Ipfs::add` | Stores up to 1 MiB in the worker and returns its CID (CIDv1, raw, SHA-256). The worker keeps the last 8 items. |
| `Ipfs::cat` | Fetches content from a named peer in 32 KiB chunks and checks it against its CID. Refuses content over a limit. |
| `Ipfs::provide` | Announces on the DHT that this node has a CID. |
| `Ipfs::find` | Looks up a CID's providers, connects to them and returns the ones it reached. |

Errors are `IpfsError`: `Closed`, `Timeout`, `Io`, `Refused` (carries the worker's message), `Malformed` and `TooLarge`.

## Network policy

`Policy` keeps IPFS off the VPN. The worker never connects over, listens on or announces an excluded network (the VPN's own ranges). It dials only complete TCP or QUIC addresses of ordinary hosts, with at most one circuit through a relay. DNS names are accepted only for bootstrap peers. Loopback, link-local, multicast and nested circuits are refused. A node that may be behind NAT keeps circuit reservations on up to two relays.

## Hubs

`hub(config, stop, out)` runs a node that serves the DHT, accepts circuit reservations from nodes behind NAT and forwards pubsub. It joins the topics its peers join, so two nodes that reach only the hub still hear each other. It cannot read what it forwards.

A hub's circuits carry up to 8 MiB for up to 10 minutes: enough for Rosenpass public keys (about 0.5 MB each), which public relays (128 KiB) cannot carry. A hub forwards at most 1024 topics.

## Limits

- A message published while a peer is disconnected is lost; the VPN repeats what matters.
- Gossipsub sends a peer its subscriptions only on the first connection. If a peer restarts while an old connection lingers, the worker drops that connection and redials.
- Reaching a peer over IPFS does not mean the VPN tunnel works. The tunnel needs its own UDP path, or falls back to relaying over pubsub.
