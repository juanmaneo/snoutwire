# Architecture

`snout run` is one process that runs one tunnel from one configuration file. This chapter covers its data path, frame memory, threads and clocks. Wire formats are in the protocol chapters, configuration keys in [Configuration](configuration.md), and the `snout init` / `snout up` workflow in [Key exchange and tunnel](post-quantum-and-tunnel.md).

## Processes and modes

The process opens two OS endpoints (`bins/snoutwire/src/build.rs`):

* A TUN device named `tunnel.name`, with address `tunnel.address`, prefix `tunnel.prefix` and MTU `fragmenter.max_datagram`.
* A UDP socket bound to `tunnel.listen` and connected to `tunnel.peer`. Each fragment is one UDP datagram.

The key is read from `encrypt.key_file` before either endpoint is opened. The replay window (`encrypt.replay_window`) is kept in memory only. Every fragment is sealed, protected and tagged before it is sent (see [Fragmentation protocol](fragmentation-protocol.md)).

Both peers run the same binary. Each side seals with `encrypt.stream_id` and opens with `encrypt.peer_stream_id`, so the other peer has the two values swapped.

## Send and receive path

The supervisor calls `Tunnel::step` once per pass. Each step runs these phases in order:

1. Queue a heartbeat probe if one is due.
2. Read up to 32 datagrams from the TUN device. Queue each valid IPv4 or IPv6 packet no longer than `fragmenter.max_datagram`; drop anything else.
3. Send the queued datagrams.
4. Read up to 32 datagrams from the UDP socket. Queue each one of at most 9600 bytes; drop longer ones and ones the socket reports as invalid data.
5. Process the received datagrams.
6. Send the echoes owed to the peer, so a round trip is not delayed by a pass.

A read that would block or is interrupted ends its phase early. Each function processes the whole burst and is then ticked, so QC-LDPC can release buffered frames. A datagram that needs a pool slot when none is free is dropped (see [Frame memory](#frame-memory)).

The send path fragments, encrypts, protects and tags each datagram, then sends it on the UDP socket:

```mermaid
flowchart LR
    tun["TUN read"] --> frag["fragment"]
    frag --> enc["encrypt"]
    enc --> prot["qcldpc_protect"]
    prot --> tag["fairway tag"]
    tag --> udp["UDP send"]
```

The receive path reverses these steps. QC-LDPC repair runs only on frames whose tag did not match:

```mermaid
flowchart LR
    udp["UDP read"] --> insp["fairway_inspect"]
    insp -->|intact| unprot["qcldpc_unprotect"]
    insp -->|damaged| check["qcldpc_check"]
    unprot --> dec["decrypt"]
    check --> dec
    dec --> reas["reassemble"]
    reas -->|heartbeat| hb["liveness and echo"]
    reas -->|other| tunw["TUN write if valid IP"]
```

Decryption is the authentication boundary. Only fragments that decrypt reach the reassembler, so a received stamp can move the clock, and a heartbeat can count as liveness, only after authentication.

### Functions and snapshot nodes

`Tunnel::stats` reports one node for the tunnel and one for each function on the path. The send-side fairway tag has no node. Each node's metrics and drop reasons are listed in [Monitoring](monitoring.md#drop-reasons-and-metrics).

| Node | Function |
|------|----------|
| `tunnel` | TUN and UDP reads and sends, and heartbeats |
| `fragment` | Fragmenter |
| `encrypt` | Encryption |
| `qcldpc_protect` | QC-LDPC protection |
| `fairway_inspect` | Fairway tag check |
| `qcldpc_unprotect` | QC-LDPC on intact frames |
| `qcldpc_check` | QC-LDPC repair of damaged frames |
| `decrypt` | Decryption |
| `reassemble` | Reassembler |

## Control thread

`snout run` does all its work on the main thread, which runs the supervisor (`bins/snoutwire/src/runtime.rs`) and the tunnel. It starts no other thread.

1. Validate the configuration and build the tunnel: read the key, open the UDP socket and then the TUN device, create the functions and the frame pool. Any failure stops the run before a packet is forwarded.
2. Open the log sink and write the first snapshot. Failing to write it is fatal, so a bad snapshot path shows at start-up. Log the start line.
3. Until a stop is requested, each pass:
   * If SIGHUP arrived, reloads the configuration file (see [Reloading](configuration.md#reloading)).
   * Reads the monotonic clock and runs one tunnel step with that time.
   * If `monitor.interval_ms` has passed since the last snapshot, writes one and logs the peer status (see [Messages to watch](monitoring.md#messages-to-watch)).
   * Sleeps 1 ms.
4. On SIGINT or SIGTERM, the loop ends, a final snapshot is written and the log records that the tunnel stopped. An error from a tunnel step or a snapshot write ends `snout run` with that error, without a final snapshot.

The heartbeat runs inside the tunnel step on this thread and has no socket of its own (see [Heartbeat](heartbeat.md)).

## Pinning

The tunnel pins no thread, and no configuration key selects CPU cores. The pinning helper `pin_current` from `snoutwire-cpu-cores` is used only by `snout cores` while it measures and by the workers of `snoutwire-lane`.

`snout cores` measures core-to-core latency and prints `cores = [...]`, a chain of cores for lane workers. No configuration key reads this list. See [snoutwire-cpu-cores](../crates/snoutwire-cpu-cores/README.md) for the measurement, placement and flags.

## Frame memory

All frames live in one pool. Every slot is allocated when the tunnel is built, and the pool never grows.

* The pool holds `general.frame_pool` slots. Each slot is 12288 bytes (three 4096-byte pages), so the default 4096 slots take 48 MiB. A frame starts after 128 bytes of headroom and holds at most 9600 bytes (`snoutwire-core`, `snoutwire-window`).
* A frame returns its slot to the pool when it is dropped.
* The tunnel takes a slot for each datagram it reads from the TUN device or the UDP socket, and for each heartbeat probe or echo it creates. If the pool is empty, the datagram is dropped and counted in the tunnel's `dropped`, and the pool counts a miss (`pool_misses`).
* The fragmenter takes one slot per fragment before it cuts anything. If the pool cannot supply them all, the datagram is dropped as `dropped_pool_exhausted` and nothing is sent.
* The reassembler holds no slot while a datagram is incomplete; it copies each payload into its own bounded storage. The rebuilt datagram is written into the slot of the fragment that completes it.

## Timing and clocks

Three kinds of time are in use, and they are not interchangeable.

* **Supervisor clock** (`MonotonicClock`). Created when the supervisor starts, after the tunnel is built. The supervisor reads it once per pass and passes the value to the tunnel as `now_ns`. It drives the heartbeat cadence, peer liveness, round-trip time and the snapshot schedule. It never appears in a stamp.
* **Wall clock** (`WallClock`, the system time). The physical part of every HLC, and the physical time given to the fragmenter and the reassembler. Log timestamps use it (see [Log](monitoring.md#log)).
* **HLC stamps.** A hybrid logical clock pairs wall-clock time with a logical counter to order events. A stamp is 16 bytes: physical nanoseconds, then the logical counter, both big-endian (`snoutwire_core::Hlc`). The process has one `SharedClock`, created in `build`, with four users:
  * the fragmenter stamps each fragment, one stamp per fragment, in index order;
  * the reassembler observes the stamp of each fragment that decrypts and passes its shape checks;
  * the heartbeat stamps each probe and each echo it creates, and observes the stamp of each authenticated heartbeat it parses;
  * the supervisor stamps each snapshot through `ProcessClock`, which wraps the shared clock.

```mermaid
flowchart LR
    mono["Supervisor clock (MonotonicClock)"] --> step["Tunnel step: now_ns"]
    step --> hb["Heartbeat cadence, liveness and RTT"]
    step --> snapsched["Snapshot schedule"]
    wall["Wall clock (WallClock)"] --> hlc["Shared HLC, one per process"]
    wall --> logts["Log timestamps (UTC)"]
    wall --> phys["Physical time of fragmenter and reassembler"]
    hlc --> fstamp["Stamp of each fragment"]
    hlc --> probe["Stamp of each probe and echo"]
    hlc --> snap["Snapshot hlc"]
    rx["Stamp of a decrypted fragment or heartbeat"] -->|observe| hlc
```

The HLC rules, as implemented:

* `now`: the physical part is the larger of the last physical part and the wall clock. The logical counter goes up by one if the physical part is unchanged and resets to 0 when it moves. Stamps keep growing even if the wall clock steps back.
* `observe(remote)`: the result is greater than both the remote stamp and the previous local stamp, and never below the wall clock. A refused remote stamp (see [Clock](fragmentation-protocol.md#clock)) leaves the clock unchanged; the reassembler counts such a fragment as `dropped_remote_clock`, the tunnel counts such a heartbeat as `dropped`.

## Throughput budget

The runtime enforces no rate. For the reference target and measured throughput, see [Prototype measurements](performance.md).

## Crate map

| Crate | Role |
|-------|------|
| `snoutwire-config` | Configuration model, defaults, loading, validation and the example configuration. |
| `snoutwire-core` | Frames, the frame pool, hops, the function, source and emitter traits, counters, the HLC and the clocks. |
| `snoutwire-window` | The frame window within a pool slot: headroom and frame length. |
| `snoutwire-cpu-cores` | CPU topology, one-way latency measurement and pinning (used by `snout cores` and `snoutwire-lane`). |
| `snoutwire-lane` | Workers, hops, and chains of functions built into lanes. |
| `snoutwire-nic-hal` | Endpoint traits, in-memory test ports, and isolated Linux/FreeBSD platform adapters for UDP, TUN, hostname, CPU topology, resolver setup and runtime restrictions. |
| `snoutwire-nic-drivers` | Compatibility re-exports of the OS endpoints from `snoutwire-nic-hal`. |
| `snoutwire-fragmenter` | The fragmenter, the reassembler, the size stream and the fairway tag. |
| `snoutwire-protect` | QC-LDPC protection, unprotect and check, and the worker pool for bursts. |
| `snoutwire-crypto` | XChaCha20-Poly1305 sealing and opening of fragments (`ChaCha20Poly1305Cipher`), and the replay window. |
| `snoutwire-heartbeat` | The heartbeat message and peer liveness. |
| `snoutwire-handshake` | The WireGuard IKpsk2 handshake with a pre-shared key: static keys, handshake messages and session keys. |
| `snoutwire-group` | The group secret, the values it derives (topic, pre-shared key, subnet and addresses), and announcements sealed under the group. |
| `snoutwire-ipfs` | The IPFS layer of the easy VPN: a rust-libp2p node in a sandboxed worker process, its client, and the hub. See [its README](../crates/snoutwire-ipfs/README.md). |
| `snoutwire-rosenpass` | A typed adapter around the upstream Rosenpass post-quantum protocol: key pairs, peers, handshake messages and output keys. Mandatory for production `snout up` admission and transport PSKs. |
| `snoutwire-monitor` | The snapshot schema, its writer and reader, rates and the log timestamp. |
| `snoutwire` (`bins/snoutwire`) | The `snout` binary: tunnel construction, the control thread, the heartbeat driver, logging, signals and commands, the easy VPN behind `init` and `up` (including the `<name>.snout` DNS resolver on the tunnel address), the IPFS worker and `snout hub`. |
| `xtask` | Project automation: CI gates, coverage, proofs, the security audit, the PDF documentation build, OS network tests and the development container. |
