# Testing

## Strategy

Two gates are required: **no `unsafe`** and **100 % line, region and function coverage** of production code, measured across the whole workspace.

* **Tests use public APIs.** Integration tests live in `tests/` next to `src/`, named after the module they cover (for example `crates/snoutwire-core/tests/frame.rs`). Private helpers are covered through their callers. Some `src/` files hold inline tests; see [Test files by crate](#test-files-by-crate).
* **Library tests control time.** Functions take `now_ns`; tests use a `ManualClock` or explicit times and collect output with an emitter. `Lane::step(now_ns)` runs a lane on one thread. The tunnel itself uses wall time ([coding rules](development.md#coding-rules)).
* **Library tests avoid sockets and devices.** Port-level code uses `MemoryPort` from `snoutwire-nic-hal`. OS endpoint tests in that crate use loopback UDP and, where available, native TUN devices ([OS network adapters](nic-hal.md#testing)). Temporary directories stand in for files such as the snapshot path.
* **Binary tests** run `Tunnel::with_endpoints` over in-memory ports:
  * In `tests/build.rs` each endpoint is one side of a `MemoryPort` pair. `Scripted` endpoints can fail every receive or every send with an error kind the test chooses.
  * `memory_config` (`tests/common/config.rs`) puts the snapshot file in a temporary directory.
  * The runtime test and `build_propagates_tun_open_errors` use loopback UDP on `127.0.0.1:0`; the sink test uses `UnixDatagram`.
  * The namespace test runs `snout run` under `unshare -Urn` with a fixed peer at `127.0.0.1:41000`.
  * `wait_until` (`tests/common/wait.rs`) polls every 5 ms for up to 20 s.
* **VPN tests** (`bins/snoutwire/tests/vpn_*.rs`) cover the node, discovery, state, run loop and `snout up`.
  * `tests/common/worker.rs` is a fake IPFS worker that speaks the worker protocol over a socket pair and answers as the test asks.
  * `tests/common/remote.rs` builds a remote peer from the node's crates, so a test can be the far end of a handshake and session without a second node.
  * The `up` namespace test creates a TUN device in a user and network namespace, looks up the node's own `.snout` name over UDP and checks the `resolvectl` calls of a stand-in script.
  * `vpn_confinement.rs` runs `snout up` in a namespace with no tools on `PATH`. Exactly one worker child, `snout-ipfs`, must run, with every capability set zero and `NoNewPrivs` set. SIGTERM must stop the node cleanly, leave no orphan worker and remove the TUN device.
  * `vpn_stun.rs` checks transaction, source and deadline validation, attribute bounds and public mapping updates.
  * `deployment.rs` checks that the installer stages only `snout`.
  * `vpn_e2e.rs` holds the [namespace labs](#namespace-labs).
* **IPFS tests** (`crates/snoutwire-ipfs/tests/nodes.rs`) run a hub and real workers on loopback, in threads. They check pubsub, content, provider records, and a hub forwarding pubsub between workers that can reach only the hub. The worker design is in the [crate README](../crates/snoutwire-ipfs/README.md).
* **Pseudo-random test data** comes from small generators in the test code, with fixed seeds, so failures reproduce and no test dependency is needed: a xorshift in `snoutwire-core`'s `frame.rs`, `snoutwire-window`'s `window.rs` and the QC-LDPC tests of `snoutwire-protect`, and an `Lcg` in the `snoutwire-fragmenter` test helpers.

### Namespace labs

`bins/snoutwire/tests/vpn_e2e.rs` runs eight two-node labs with the real `snout` binary as part of `cargo test --workspace`. Each node starts its own IPFS worker. mDNS labs bootstrap from a dead loopback address, so they stay off the public IPFS network; the others bootstrap from a real `snout hub` inside the lab.

| Lab | What it checks |
|-----|----------------|
| Direct | mDNS discovery and direct tunnel UDP, with IPv6. Also runs `contrib/field-check.sh`. |
| Nat | Each node behind its own masquerading NAT router; a hub at 192.0.2.254, STUN, and reconnection after a peer restart. IPv6 enabled. |
| Managed | The IPv4-only default. Node b is killed with SIGKILL; its worker must not outlive it, and it restarts from saved state. |
| Relay | Tunnel UDP blocked, so traffic takes the encrypted relay over IPFS. |
| Routed | mDNS blocked; nodes find each other through DHT provider records on a hub at 11.0.0.254. |
| Failover | Direct path, then relay when tunnel UDP is blocked, then direct again when it is restored. IPFS transport is then blocked, and pings must still pass. |
| IpfsRecovery | With tunnel UDP blocked, both workers are killed with SIGKILL. The nodes restart them, and relay sessions recover. |
| Circuit | Routed and Relay combined, and the nodes can neither dial each other nor accept inbound connections. Each worker must reserve a circuit on the hub at 11.0.0.254. |

Every lab checks that the node and its worker run with no capabilities, that shutdown reaps every child, and that both TUN devices disappear. Pings include 1500-byte IP packets to force fragmentation, and `tcpdump` confirms the wire carries no plaintext.

`lan_udp_application` is a helper, not a lab: the Direct, Managed and Relay labs run it inside the node namespaces to check that broadcast and multicast UDP cross the tunnel. Run on its own, it returns at once.

The labs need `unshare`, `ip`, `nsenter`, `ping` and `tcpdump`; most also need `iptables` or `sysctl`. A lab skips with a message when a tool or namespace support is missing. The harness isolates `/run` but keeps `/tmp`, so binaries in an external target directory stay executable. The NAT lab takes about 140 s and the Circuit lab about 80 s.

## Quality gates

`cargo xtask ci` runs these in order and stops at the first failure:

| Gate | Command | Rule |
|------|---------|------|
| Dependency audit | `cargo xtask security-audit` | RustSec advisories and the `deny.toml` policy; see [Dependency audit](#dependency-audit). First, so nothing is built on a dependency the tree should not carry |
| Banned-word scan | built into xtask | Case-insensitive, line-by-line scan of every file for a short list of words (`xtask/src/banned.rs`); hits are reported as `path:line`. Skips files with a NUL byte, and anything named `target`, `.git`, `Cargo.lock`, `coverage`, `lcov.info`, `verif` or `.why3find`, at any depth |
| Formatting | `cargo fmt --all -- --check` | rustfmt defaults; there is no `rustfmt.toml` |
| Lints | `cargo clippy --workspace --all-targets -- -D warnings` | [Workspace lints](development.md#layout) |
| Tests | `cargo test --workspace` | Every unit, integration and doc test |
| Coverage | `cargo xtask coverage` | 100 % of lines, regions and functions; see [Coverage gate](#coverage-gate) |
| Proofs | `cargo xtask proof` | Creusot contracts in `proofs/creusot`; see [Proofs](#proofs). Last, as the slowest gate; `--skip-proofs` leaves it out |

The flags are in the [xtask README](../xtask/README.md); the `ci` target of the [`Dockerfile`](development.md#container) runs the same gates.

### Local commands

During development, run the [local checks](development.md#local-checks) on the host, and the full `cargo xtask ci` when a change is complete.

## Coverage gate

`cargo xtask coverage` runs:

```sh
cargo llvm-cov --workspace --exclude xtask --ignore-filename-regex 'xtask/|proofs/' --fail-under-lines=100 --fail-under-regions=100 --fail-under-functions=100
```

It excludes the `xtask` crate and everything under `proofs/`. `cargo llvm-cov` also leaves out `tests/` directories by default, but test modules inside `src/` are counted. No `--features` is passed, so each crate is measured with its default features.

Extra arguments are passed through:

```sh
cargo xtask coverage -- --lcov --output-path lcov.info
cargo xtask coverage -- --json --output-path target/vpn-coverage.json
```

Generic functions are judged by their most complete instantiation: when tests reach a function through several instantiations, at least one must be fully covered. Code that is generic only to allow test doubles should use trait objects or function pointers instead.

### Reaching 100 % regions

Regions are finer than lines. The constructs that create them, and how to cover each, are in [Development](development.md#reaching-100--regions).

## Current validation limits

**Coverage.** The workspace gate is not currently passing. The latest focused HAL report reached 99.36 % regions and 99.82 % lines, below the 100 % gate; remaining uncovered regions are in kernel-backed TUN setup. A full workspace coverage run did not complete because the sandboxed VPN test environment could not access nameservers and write LLVM profile data. Code under `tests/` directories is not measured.

**Namespace labs.** The labs run on one host. They do not show behaviour across independent machines, the Internet, CGNAT, or every public NAT and firewall. In the Circuit lab, the nodes reach each other only through the hub's circuits ([hub limits](../crates/snoutwire-ipfs/README.md#hubs)), establish PQ-backed sessions and pass full-size pings both ways. Network throughput has not been measured ([Prototype measurements](performance.md)).

**Dependency gates fail** ([security impact](security.md#dependency-and-validation-status)). Nothing is suppressed, and no advisory exception or allow-list entry has been added.

* `cargo audit --deny warnings` and the `cargo deny` advisories check fail on the unmaintained `paste` procedural macro (RUSTSEC-2024-0436), pulled in by Rosenpass 0.2.3 and by rust-libp2p (via `if-watch` and `netlink-packet-core`).
* The license check reports Zlib (`adler32`, `foldhash`, `zlib-rs`) and Apache-2.0 WITH LLVM-exception (`ar_archive_writer`), which are outside the allow-list.
* The bans check reports 21 crates in two versions each, pulled in by Rosenpass and rust-libp2p, among them `sha2`, `digest`, `hmac`, `chacha20`, `rustix`, `syn`, `thiserror`, `getrandom`, `rand_core`, `hashbrown` and `base64`.
* The sources check passes.

**Proofs** cover only the scope described in [Proofs](#proofs); they do not prove the VPN or its cryptography.

## Dependency audit

`cargo xtask security-audit` runs two tools ([install and flags](../xtask/README.md)):

1. `cargo audit --deny warnings` on the workspace `Cargo.lock`: RustSec advisories for vulnerable, unsound, unmaintained and yanked crates.
2. `cargo deny check` with the workspace `Cargo.toml` and `deny.toml`: the same advisories with yanked releases denied; a licence allow-list of Apache-2.0, BSD-3-Clause, ISC, MIT and Unicode-3.0; one version per crate; no wildcard versions; no prebuilt executables in build scripts or procedural macros; no crates from unknown registries or git sources.

Both fetch the advisory database, so the audit needs the network, and its verdict can change without any change to the tree. Run it on its own now and then to catch new advisories.

## Proofs

`cargo xtask proof` checks Creusot contracts on selected production files and models in `proofs/creusot`, a separate Cargo workspace. [Its README](../proofs/creusot/README.md) lists what is and is not proved, the current result and how to run it.

## Ignored tests

Expensive tests run only on request:

| Test | Location | Run with |
|------|----------|----------|
| `every_pair_of_bits_of_a_full_block_is_repaired_or_rejected` ([protection](../crates/snoutwire-protect/README.md)); takes minutes | `crates/snoutwire-protect/tests/qcldpc.rs` | `cargo test -p snoutwire-protect --release -- --ignored` |
| `measure_pq_backed_fragment_transport_and_relay_envelopes`: [Prototype measurements](performance.md) | `bins/snoutwire/tests/vpn_measure.rs` | [Reproduce](performance.md#reproduce) |

## Test files by crate

Test files under `tests/` are named after the module they exercise:

| Crate | Test files |
|-------|------------|
| `snoutwire-window` | `window` |
| `snoutwire-core` | `clock`, `emit`, `error`, `frame`, `func`, `hlc`, `hop`, `pool`, `shared_clock` |
| `snoutwire-cpu-cores` | `common`, `measure`, `pin`, `place`, `topology`. The measurement and pinning tests use the cores the process may run on and return early when there are too few; `place` builds its own matrices with `Matrix::from_fn`, and one case goes past `MAX_CANDIDATES` |
| `snoutwire-lane` | `common`, `lane`, `worker`, `workers` |
| `snoutwire-nic-hal` | `memory`, `tun`, `tun_freebsd`, `udp` |
| `snoutwire-nic-drivers` | compatibility re-exports; no tests |
| `snoutwire-fragmenter` | `common`, `config`, `copy`, `error`, `fragment`, `func`, `layout`, `reassemble`, `sizes`, `tag` |
| `snoutwire-crypto` | `cipher`, `error`, `func`, `replay` |
| `snoutwire-protect` | `error`, `parallel`, `qcldpc`, `qcldpc_func` |
| `snoutwire-heartbeat` | `error`, `message`, `peer` |
| `snoutwire-handshake` | `cookie`, `handshake` |
| `snoutwire-group` | `announcement`, `error`, `group`, `identity`, `relay`, `secret` |
| `snoutwire-rosenpass` | `exchange`, `stored` |
| `snoutwire-monitor` | `error`, `rates`, `snapshot`, `timestamp` |
| `snoutwire-config` | `defaults`, `error`, `example`, `key`, `parse`, `validate` |
| `snoutwire-ipfs` | `nodes` |
| `snoutwire` (`bins/snoutwire`) | `binary`, `build`, `cli`, `cores_cmd`, `deployment`, `error`, `health`, `heartbeat`, `log`, `monitor_cmd`, `namespace`, `process_clock`, `reconfigure`, `runtime`, `signals`, `sink`, `vpn_confinement`, `vpn_discovery`, `vpn_e2e`, `vpn_lan`, `vpn_malformed`, `vpn_measure`, `vpn_node`, `vpn_relay`, `vpn_rosenpass`, `vpn_run`, `vpn_state`, `vpn_stun`, `vpn_up`, with shared fixtures in `tests/common` |
| `xtask` | `network_tasks` |

Test code inside `src/`, which the coverage gate counts:

* Inline `mod tests` modules:
  * `snoutwire-cpu-cores`: `topology.rs`
  * `snoutwire-lane`: `lane.rs`, `worker.rs`
  * `snoutwire-monitor`: `snapshot.rs`
  * `snoutwire-nic-hal`: `os/`, including platform host, privilege, CPU topology and resolver adapters
  * `snoutwire-group`: `relay.rs`
  * `snoutwire-rosenpass`: `lib.rs`
  * `snoutwire-ipfs`: `client.rs`, `lib.rs`, `managed.rs`, `node.rs`, `policy.rs`, `private.rs`, `sandbox.rs` (Linux only), `wire.rs`
  * `bins/snoutwire/src`: `build.rs`, `cli.rs`, `heartbeat.rs`, `monitor_cmd.rs`, `runtime.rs`, and `vpn/` `discovery.rs`, `lan.rs`, `mod.rs`, `names.rs`, `pq.rs`, `relay.rs`, `state.rs`
* Separate `tests.rs` modules: `crates/snoutwire-core/src/func/tests.rs`, `crates/snoutwire-crypto/src/func/tests.rs` and `crates/snoutwire-crypto/src/chacha/tests.rs`.

Modules without a test file are covered through their users; for example `port` in `snoutwire-nic-hal` (the `DatagramEndpoint` trait) is covered through `memory`. `snoutwire-window`'s `window/spec.rs` is a Creusot specification compiled only under `cfg(creusot)`, so `cargo test` does not run it.

The QC-LDPC code of `snoutwire-protect` is tested against its definition:

* Every data bit is in three checks no other bit is in, and no two data bits sum to a trailer bit or a third bit.
* Every single flipped bit is found and repaired.
* Two flipped bits are repaired or rejected, nearly always repaired; neighbouring, aligned and trailer pairs are never repaired wrongly. The fast tests sample 3000 pairs per length; the [ignored test](#ignored-tests) takes every pair.
* Three or four flipped bits can be repaired wrongly, and a test records that case rather than hiding it.

`proofs/creusot` has no tests of its own.
