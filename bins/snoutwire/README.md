# snoutwire (binary `snout`)

This package builds the `snout` binary and the `snoutwire` library behind it.

- `snout init` and `snout up` run the easy VPN: the nodes of a group find each other through IPFS and tunnel between them. See [The easy VPN](#the-easy-vpn).
- `snout hub` runs an IPFS hub for nodes that cannot use the public IPFS network.
- `snout run` runs a fixed-peer tunnel from a configuration file, on a supervisor loop that also publishes monitoring snapshots, writes the log, sends heartbeats and handles signals.
- `snout monitor` reads a snapshot. `snout cores` measures core-to-core latency.

## Commands

| Command | Purpose |
|---------|---------|
| `snout run <config>` | Validate the file, build the tunnel and run it until SIGINT or SIGTERM; SIGHUP reloads it ([Reloading](../../doc/configuration.md#reloading)). |
| `snout check-config <config>` | Validate the file, check that the key file holds 32 bytes, and print `<path>: ok`. Opens no socket or interface. |
| `snout example-config` | Print the example configuration. |
| `snout cores [--workers N] [--rounds N] [--matrix]` | Measure core-to-core latency and print `cores = [...]`, a placement for `N` workers (defaults: 14 workers, 1000 rounds per sample). `--matrix` prints the latency matrix first. Nothing reads the placement. |
| `snout monitor <snapshot> [--follow BOOL]` | Print a running instance's snapshot. `--follow` defaults to `true`; `false` prints once (see [Monitor output](#monitor-output)). |
| `snout init [--dir DIR] [--join SECRET]` | Create this node's identity and a new group in `DIR` (default `/etc/snoutwire`), or join the group of `SECRET`. |
| `snout identity [--dir DIR]` | Print this node's public key and tunnel address, never its secret. |
| `snout revoke [--dir DIR] <KEY>` | Persistently revoke a peer's public key on this node. Restart `up` to apply it. |
| `snout up [--dir DIR] [--tun NAME] [--port PORT] [--bootstrap MULTIADDR]... [--endpoint ADDR:PORT]... [--stun IP:PORT] [--ipv6] [--name NAME] [--debug] [--resolved]` | Join the group's VPN until SIGINT or SIGTERM. Defaults: TUN `snout0`, UDP port 51820, the public IPFS bootstrap nodes. See [The easy VPN](#the-easy-vpn) and [Names](#names). |
| `snout hub [--dir DIR] [--port PORT] [--bootstrap MULTIADDR]...` | Run an IPFS hub until SIGINT or SIGTERM (defaults: `/var/lib/snoutwire-hub`, port 4001 on TCP and UDP/QUIC). Without `--bootstrap` it stands alone. See [Running a hub](../../contrib/README.md#running-a-hub). |

`snout --help` and `snout --version` come from clap.

## Pipeline

`build` (`build.rs`) creates the `Tunnel`: it reads the key, opens the UDP socket and the TUN device, allocates the frame pool and creates the functions of both paths. `Tunnel::step` sends a due heartbeat probe, runs a burst of TUN datagrams through the send path and a burst of UDP datagrams through the receive path, then sends the echoes it owes. The phases, both paths, the frame pool and the authentication boundary are in [Send and receive path](../../doc/architecture.md#send-and-receive-path) and [Frame memory](../../doc/architecture.md#frame-memory); the drop counters are in [Monitoring](../../doc/monitoring.md#drop-reasons-and-metrics).

## Run: the supervisor and snapshots

`runtime::run` drives `snout run` on the main thread: build, first snapshot, then a 1 ms supervisor loop that applies reloads, steps the tunnel and publishes snapshots until stopped. The start sequence and the loop are in [Control thread](../../doc/architecture.md#control-thread); the snapshot file and schema in [Snapshot file](../../doc/monitoring.md#snapshot-file).

Would-block and interrupted calls are not fatal: a read ends its poll, and a send counts as dropped. Any other socket or TUN I/O error, or a failed snapshot, ends the run with no final snapshot and a failure exit status.

## Monitor output

`monitor_cmd.rs` pretty-prints the snapshot once with `--follow false`, or follows it and prints one compact line per new snapshot, with rates from `snoutwire_monitor::rates_between` against the last printed one. Polling, output format, rate rules and errors are in [snout monitor](../../doc/monitoring.md#snout-monitor).

## Logging

`Logger` writes to `log.sink` at `log.level` or more severe. The line format, sinks and failure handling are in [Log](../../doc/monitoring.md#log), and the messages `snout run` logs in [Messages to watch](../../doc/monitoring.md#messages-to-watch). Nothing is logged at `debug`.

## Signals and reload

SIGINT and SIGTERM stop the run; SIGHUP reloads the configuration as described in [Reloading](../../doc/configuration.md#reloading). The handlers are installed before the command runs, so failing to install them ends the run before anything is written.

## The easy VPN

Build with `cargo build --release -p snoutwire`; the result is one binary, `target/release/snout`. `snout up` currently requires Linux 6.2 or newer for the IPFS worker's Landlock sandbox. FreeBSD has native TUN/UDP adapters, but `snout up` fails closed until an equivalent worker sandbox can support the current libp2p networking. To install it as a boot service on Linux, see [Linux boot service](../../contrib/README.md).

```sh
sudo snout init                                  # first node: prints the group secret
sudo snout init --join - < shared-secret.txt     # every other node
sudo snout up
```

**State.** `snout init` writes into `--dir` (default `/etc/snoutwire`), created with mode 0700, every file owner-readable only. Existing directories and files must also be private and owned by the invoking account. Reads are bounded and refuse symlinks and non-regular files. A missing, damaged or malformed file stops startup before IPFS is contacted.

| File | Content |
|------|---------|
| `identity.key` | 32-byte Ed25519 identity seed; the static X25519 Noise key is derived from it ([Announcements](../../crates/snoutwire-group/README.md#announcements)). |
| `rosenpass.secret`, `rosenpass.public` | Rosenpass static key pair (Classic McEliece 460896: 13,568-byte secret, 524,160-byte public key). Generated once; required by `snout up`. |
| `group.secret` | Random 256-bit group secret, which `init` prints in base32 ([snoutwire-group](../../crates/snoutwire-group/README.md)). |
| `revoked.keys` | Local denials appended by `snout revoke <64-hex-public-key>`. |

Without `--join`, `init` starts a new group; with `--join` it joins an existing one. It never overwrites existing state, even partial state. `--join -` reads one bounded line from stdin, keeping the secret out of argv and shell history, and does not echo it.

**Privileges.** `snout up` needs root or CAP_NET_ADMIN for the TUN device, and CAP_NET_BIND_SERVICE for the name resolver on port 53. It irreversibly drops its runtime capabilities once its devices and sockets are set up and before IPFS or discovery starts; its UID does not change. Embedders calling `vpn::up` must not need privileged setup on that thread afterwards. The exact steps are in [Host and resource boundaries](../../doc/security.md#host-and-resource-boundaries).

**IPFS worker.** IPFS runs in a sandboxed child process, `snout __ipfs-worker` (process name `snout-ipfs`), with its repository in `--dir/ipfs` and its log in `--dir/ipfs/snoutwire.log`. It opens no port besides its TCP and QUIC swarm ports. `snout up` restarts it if it exits; a crash loop stops `up` with an error. The restart limits, sandbox and network policy are in [snoutwire-ipfs](../../crates/snoutwire-ipfs/README.md#the-worker).

**Connecting.** The worker bootstraps from the public IPFS bootstrap nodes, or from the peers given with the repeatable `--bootstrap MULTIADDR`, such as a [hub](../../contrib/README.md#running-a-hub).

1. **Announce.** Every 10 s each node publishes, on its group's pubsub topic, its public key, its name (`--name`, default the host name) and its endpoints: `--endpoint` addresses first, then the IPv4 addresses of up interfaces at `--port` (default 51820), excluding loopback, link-local and the tunnel subnet. Announcements are signed and sealed for the group; others are ignored ([Announcements](../../crates/snoutwire-group/README.md#announcements)).
2. **Post-quantum exchange.** Each pair fetches the other's Rosenpass public key over IPFS and completes a Rosenpass exchange, whose output becomes the pair's Noise PSK ([Rosenpass and key admission](../../doc/post-quantum-and-tunnel.md#rosenpass-and-key-admission)).
3. **Handshake.** A WireGuard-style Noise IKpsk2 handshake follows, retried every 5 s until a session comes up. Session renewal and expiry are in [Easy-VPN admission and identity](../../doc/security.md#easy-vpn-admission-and-identity).
4. **Traffic.** The TUN device carries IPv4 unicast, bounded UDP discovery, and IPv6 unicast with `--ipv6`, through the [Pipeline](#pipeline). Only datagrams from the authenticated peer's address are delivered ([Where the checks run](../../doc/security.md#where-the-checks-run)).

**Addresses.** Each group gets its own /16 in 10.128.0.0/9, carried by the TUN device, and each node an address in it derived from its public key ([Derived values](../../crates/snoutwire-group/README.md#derived-values)). `--ipv6` adds a group-derived IPv6 ULA /64 with the same host number, so the same collision refusal covers both. Otherwise IPv6, including link-local autoconfiguration, is disabled on the TUN device. `snout identity` shows both possible addresses; startup logs show only enabled ones. The outer UDP transport and STUN use IPv4.

**Logs.** At start, `snout up` logs the group fingerprint, the node's address, the TUN device and the UDP socket. Per peer it logs `found <name> at <address> (<name>-<hex4>.snout)`, `peer <name> (<address>) is UP via <endpoint>`, and `is DOWN: no live authenticated session` when its sessions expire. `--debug` adds installed sessions, refused handshakes and packets that name no session.

### Names

Each node runs a small DNS server on its tunnel address, UDP port 53 (IPv4 only). It answers `.snout` names from announcements it has verified, returns REFUSED for everything else, and never forwards. There is no central server or registry; each address is derived from the peer's key.

- `<name>.snout` resolves while exactly one node of the group claims that name (`--name`, default the host name).
- `<name>-<key>.snout` adds 4 to 64 hex digits from the start of the node's public key (as printed by `snout identity`), such as `nas-3f9a.snout`. It resolves when exactly one node matches; add digits if two keys share a prefix.

Names are case-insensitive. Answers carry A records, plus AAAA for nodes with `--ipv6`, with a 30 s TTL; an EDNS OPT record is echoed. Unknown and ambiguous names get NXDOMAIN. At start, `snout up` logs `names: X.snout and X-hhhh.snout answer on <addr>:53`. If port 53 cannot be bound, it logs a warning and runs without names.

`--resolved` makes the host use these names: before dropping privileges, it runs `resolvectl default-route <tun> false`, `resolvectl domain <tun> ~snout` and `resolvectl dns <tun> <addr>`, so only `.snout` lookups reach the resolver. The settings vanish with the TUN device; a failure is a warning. Without systemd-resolved, forward only the `snout` domain, for example dnsmasq's `server=/snout/<tunnel address>`. Making the resolver the only nameserver would break every other name.

A name is a member's claim, not a proof: any member can claim any name, or block a plain name by claiming it too. Use the key-prefix form when that matters. Members can query the resolver through the tunnel but learn nothing beyond the announcements they already receive.

### Limits

Known gaps in the prototype:

- **Trust:** anyone with the group secret can join. Per-node signatures bound to the Noise key stop a member from publishing another node's endpoints. `snout revoke` denies an identity on one node only (restart to apply); a secret holder can still create new identities.
- **Reachability:** `--stun IP:PORT` (opt-in) finds the public mapping of the tunnel's UDP socket, refreshes it every 20 s and announces it, and both nodes attempt handshakes. This punches through port-preserving NATs, tested behind two independent masquerading routers with inbound filtering and no port forwards. The STUN server learns the public IP and port, not tunnel plaintext.
- **Relay fallback:** if direct UDP fails, a separate pubsub topic automatically carries the Rosenpass and Noise control packets and the encrypted fragments in signed, group-encrypted envelopes that bypass none of the tunnel's checks ([Discovery, NAT and fallback](../../doc/security.md#discovery-nat-and-fallback)). Direct UDP gets a 500 ms head start and stays preferred while live. Relay queues hold at most 256 packets each and the discovery receive queue is bounded, so congestion drops packets. It is low-bandwidth and needs connected IPFS peers.
- **Discovery:** mDNS finds peers on a shared link. Each node also announces a hash-derived rendezvous object on the IPFS DHT every 5 minutes and every 30 s looks up its providers and connects to them; provider records are connection hints, not admission. Without `--bootstrap`, discovery beyond the LAN depends on the public IPFS bootstrap nodes and DHT; a hub removes that dependency, and nodes linked only by IPFS circuits need one ([Running a hub](../../contrib/README.md#running-a-hub)). Public bootstrap and DHT availability and arbitrary firewalls are not yet field-validated. IPFS peers and hubs see who takes part, the topic and rendezvous hashes and the traffic volume, not the group secret or plaintext.
- **Handshake:** above 64 expensive handshake messages per second, initiations need a source-bound cookie, with a second limit of 64 cookie-bearing initiations per second; Rosenpass has its own 64-per-second budget. This limits spoofed-source work, not a distributed denial of service ([Handshake flood controls](../../doc/post-quantum-and-tunnel.md#handshake-flood-controls)). Key retrieval, exchange state and admission each hold up to 256 peers; each peer gets two sessions at most, for rekey overlap. Packets sent before a peer's first session are dropped.
- **Liveness:** encrypted heartbeat probes go out every 10 s and are echoed. After 30 s without an authenticated packet, the peer's sessions are discarded, it is reported DOWN and handshakes resume. Replayed or forged packets do not extend liveness. Heartbeats keep an existing NAT mapping open but cannot open every NAT.
- **Clocks:** handshake timestamps and announcements use the wall clock. Fragments stamped more than 60 s ahead of the receiver's clock are refused. If a node's clock steps backwards, peers refuse its handshakes until it passes the last timestamp sent. Run NTP on every node.
- **Secrets:** the identity and group secret are stored in plaintext, owner-readable only. A literal `--join <secret>` leaks to shell history and process listings; use `--join -`. Long-lived keys (group, identity, PSK, pending handshake, transport) and secret-parsing buffers are zeroized on drop, best-effort only ([Host and resource boundaries](../../doc/security.md#host-and-resource-boundaries)).
- **Scope:** IPv4 unicast is carried; IPv6 unicast needs `--ipv6` on both nodes. IPv4 UDP broadcast and local multicast discovery reaches peers, never forwarded onward, within 256 deliveries and 256 KiB per second per node in each direction; each recipient of a copy counts against the send allowance. Which datagrams qualify is in [Where the checks run](../../doc/security.md#where-the-checks-run). The TUN broadcast address is set automatically; multicast applications must join the VPN interface. It is not an Ethernet bridge; see [Overview](../../doc/overview.md#purpose).

## Modules of `src/`

| Module | Role |
|--------|------|
| `lib.rs` | Module roots and re-exports: `Cli`, `Command`, `execute`, `run_command`, `AppError`, `Signals`. |
| `main.rs` | Entry point: parses and runs the command; prints errors as `snoutwire: <error>`. |
| `build.rs` | `Tunnel` and `build`: key, sockets, TUN, both paths, snapshot nodes. |
| `runtime.rs` | `run`: the supervisor loop (reloads, tunnel steps, snapshots). |
| `cli.rs` | `Cli`, `Command`, signal installation and dispatch. |
| `cores_cmd.rs`, `monitor_cmd.rs` | The `cores` and `monitor` commands. |
| `error.rs` | `AppError`. |
| `health.rs` | `Health`: counts failed log writes and reports recovery. |
| `heartbeat.rs` | `Heartbeats`: probes every `heartbeat.period_ms`, answers the peer, tracks status and round trip. |
| `log.rs`, `sink.rs` | `Logger` (level filter, refused-line count) and `Sink` (stdout, rotating file, syslog, journal). |
| `process_clock.rs` | `ProcessClock`: the tunnel clock, shared with fragmentation and reassembly, used to stamp snapshots and heartbeats. |
| `reconfigure.rs` | `Reloader`, `Reloaded`: re-reads the file and reports changed sections. |
| `signals.rs` | `Signals`: stop and reload flags. |
| `vpn/mod.rs` | `up`: loads state, opens IPFS, TUN and the UDP mesh, starts discovery, runs the main loop. |
| `vpn/state.rs` | `init`, `load`: state directory, identity, group secret, group fingerprint. |
| `vpn/pq.rs` | Mandatory Rosenpass exchange, control datagrams, retry, rekey and expiry. |
| `vpn/node.rs` | `Node`: peers, handshakes, sessions and the frame pipeline. No I/O. |
| `vpn/discovery.rs` | Pubsub announcer and listener; local interface endpoints. |
| `vpn/names.rs` | The `.snout` resolver and systemd-resolved registration. |
| `vpn/lan.rs` | Bounded IPv4 UDP broadcast and multicast discovery. |
| `vpn/privileges.rs` | Drops Linux capabilities after setup. |
| `vpn/relay.rs` | Bounded pubsub relay fallback. |
| `vpn/stun.rs` | Minimal RFC 8489 IPv4 binding discovery on the tunnel's socket. |

## Tests

`tests/` has one file per area, `vpn_*.rs` files for the easy VPN (worker confinement, discovery, LAN discovery, malformed-wire corpora, node behavior, relay, Rosenpass, runtime, state, STUN and startup) and shared helpers in `tests/common/`. `vpn_e2e.rs` holds the two-node namespace labs, run in private temporary directories; `vpn_measure.rs` is an opt-in release measurement ([Prototype measurements](../../doc/performance.md)). The file list, helpers and labs are in [Testing](../../doc/testing.md#test-files-by-crate) and [Namespace labs](../../doc/testing.md#namespace-labs).

## Dependencies

Workspace crates: `snoutwire-config`, `snoutwire-core`, `snoutwire-cpu-cores`, `snoutwire-crypto`, `snoutwire-fragmenter`, `snoutwire-group`, `snoutwire-handshake`, `snoutwire-heartbeat`, `snoutwire-ipfs`, `snoutwire-lane`, `snoutwire-monitor`, `snoutwire-nic-hal`, `snoutwire-protect` and `snoutwire-rosenpass`. External: `anyhow`, `chacha20poly1305`, `clap`, `data-encoding`, `getifaddrs`, `rustix`, `serde`, `serde_json`, `signal-hook`, `subtle`, `thiserror` and `zeroize`. Dev: `core_affinity`, `rustix` (`net`) and `toml`. Every file in `src/` declares `#![forbid(unsafe_code)]`.

See also [Configuration](../../doc/configuration.md), [Architecture](../../doc/architecture.md) and [Monitoring](../../doc/monitoring.md).
