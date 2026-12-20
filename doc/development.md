# Development

Every change passes the [quality gates](testing.md#quality-gates). Two of them shape how code is written:

1. **No `unsafe`** anywhere in the workspace.
2. **100 % line, region and function coverage** ([Coverage gate](testing.md#coverage-gate)).

## Layout

| Path | Contents |
|------|----------|
| `Cargo.toml` | Workspace: shared metadata, dependency versions, lints |
| `crates/snoutwire-window/` | Frame memory model: a window of bytes with headroom inside a fixed slot |
| `crates/snoutwire-core/` | Frames, clocks, the frame pool, hops, the `Func` and `Source` traits and their composition |
| `crates/snoutwire-cpu-cores/` | CPU topology, core-to-core latency measurement, placing a lane's workers on cores, pinning |
| `crates/snoutwire-lane/` | Lanes: chains of worker threads, one function each, joined by hops, with idle policies and statistics |
| `crates/snoutwire-nic-hal/` | Endpoint traits, in-memory test ports, and isolated Linux/FreeBSD adapters ([OS network adapters](nic-hal.md#layering-and-framing)) |
| `crates/snoutwire-nic-drivers/` | Compatibility re-exports of the HAL's OS endpoints |
| `crates/snoutwire-fragmenter/` | Fragmentation protocol: cutting frames into fragments, each fragment's `fairway64` tag, reassembly |
| `crates/snoutwire-crypto/` | Frame encryption (RustCrypto XChaCha20-Poly1305) and the replay window |
| `crates/snoutwire-protect/` | QC-LDPC frame protection |
| `crates/snoutwire-heartbeat/` | Heartbeat codec and peer liveness; probes and echoes travel through the tunnel pipeline |
| `crates/snoutwire-handshake/` | WireGuard IKpsk2 handshake with a pre-shared key, the nodes' static X25519 keys and session keys |
| `crates/snoutwire-rosenpass/` | Typed adapter around the upstream `rosenpass` 0.2.3 post-quantum key exchange |
| `crates/snoutwire-group/` | The group secret, what it derives (topic, pre-shared key, subnet, addresses) and the announcements sealed under it |
| `crates/snoutwire-ipfs/` | The easy VPN's IPFS layer on rust-libp2p: pubsub, DHT rendezvous, circuit relays and the hub, in a sandboxed worker process ([README](../crates/snoutwire-ipfs/README.md)) |
| `crates/snoutwire-monitor/` | Snapshots, rate helpers and the timestamp format |
| `crates/snoutwire-config/` | Configuration model, parsing, validation and the example file |
| `bins/snoutwire/` | The `snout` command (package `snoutwire`): `run`, `check-config`, `example-config`, `cores`, `monitor`, `init`, `identity`, `revoke`, `up`, `hub`, and the hidden `__ipfs-worker` that `up` starts; the tunnel build and runtime; the easy VPN in `src/vpn/` |
| `proofs/creusot/` | Creusot proofs of the frame memory model and fragment layout (a separate workspace) |
| `xtask/` | Automation behind `cargo xtask` |
| `doc/` | This specification; images in `doc/assets/` |
| `deny.toml` | Dependency policy for `cargo xtask security-audit` |
| `Dockerfile` | Development and CI container image |

Every crate, the binary and xtask use the workspace lints (`[lints] workspace = true`): `warnings = "deny"`, `unsafe_code = "forbid"`, clippy `all`, and `unwrap_used`, `expect_used`, `panic`, `unreachable`, `todo` and `unimplemented` at `warn`. `.clippy.toml` allows `unwrap` and `expect` in tests, and `cargo xtask ci` runs clippy with `-D warnings`. `proofs/creusot` has its own `[lints.rust]` table, which also forbids `unsafe`. Source files also state `#![forbid(unsafe_code)]` (all except `crates/snoutwire-ipfs/src/node/paths.rs` and `crates/snoutwire-ipfs/tests/nodes.rs`).

Rust and TOML files start with two SPDX comment lines, `SPDX-License-Identifier: MIT OR Apache-2.0` and `SPDX-FileCopyrightText: 2026 Snoutwire contributors`. No xtask task checks them. The example configuration carries them too, so `snout example-config` prints them.

## Automation

`cargo xtask <command>` runs the project automation. Common commands:

* `cargo xtask ci`: every [quality gate](testing.md#quality-gates), in order.
* `cargo xtask coverage`: the [coverage gate](testing.md#coverage-gate).
* `cargo xtask proof`: the [Creusot proofs](../proofs/creusot/README.md).
* `cargo xtask doc`: the PDF ([Documentation build](#documentation-build)).
* `cargo xtask dev`: a shell in the [container](#container).

The [xtask README](../xtask/README.md) has every command, flag and tool install.

### Documentation build

`cargo xtask doc` turns the root README, the `doc/*.md` chapters and every README into one PDF; the [xtask README](../xtask/README.md#documentation-build) has the file order and the [Markdown that renders](../xtask/README.md#markdown-converter). By convention each file has one `#` title followed by `##` sections (not enforced).

## Local checks

During development, run on the host (the full gate runs the same checks):

| Command | Checks |
|---------|--------|
| `cargo test --workspace` | All tests with default features; `#[ignore]` tests do not run |
| `cargo clippy --workspace --all-targets -- -D warnings` | Lints, warnings as errors |
| `cargo fmt --all --check` | Formatting |
| `cargo llvm-cov -p <crate> --summary-only` | One crate's line, region and function coverage; needs `cargo-llvm-cov` and the `llvm-tools-preview` component (both in the container) |
| `cargo xtask doc --no-install` | The PDF build; fails if `typst` is missing |

When a change is complete, run `cargo xtask ci` or `docker build --target ci .`, which add the audits, the banned-word scan and the proofs.

## Container

The `Dockerfile` has two targets: `dev`, the development image, and `ci`, which copies the sources into `dev` and runs `cargo xtask ci`.

```text
docker build --target dev -t snoutwire-dev .
podman build --target dev -t snoutwire-dev .
docker build --target ci .
```

The `dev` image is a Rust image with:

* rustfmt, clippy, `llvm-tools-preview` and `cargo-llvm-cov`;
* `cargo-audit` and `cargo-deny`, at the versions xtask installs on a bare host;
* Creusot 0.14.0 from its tagged release, with the Why3 platform in an opam switch, built without the opam sandbox (the container already isolates it) and without the Why3 IDE (which needs GTK);
* gcc and `iproute2`, whose `ip` the binary's namespace test uses.

The image user `dev` gets the UID and GID from the build arguments `UID` and `GID` (default 1000). `cargo xtask dev [<command>]` builds the image with the checkout owner's IDs and runs the command (default `sh`) in it; the mounts, volumes and engine choice are in the [xtask README](../xtask/README.md).

## Dependencies

Adding a dependency is a reviewed decision recorded in this table.

| Crate | Used by | Why |
|-------|---------|-----|
| `thiserror` 2 | every library crate with an error enum (all but `snoutwire-window`, `snoutwire-nic-hal` and `snoutwire-nic-drivers`), binary (`AppError`), xtask (`XtaskError`) | One typed error enum per crate |
| `anyhow` 1 | binary, xtask, `snoutwire-rosenpass` | Entry points return `anyhow::Result` with the full error chain; `snoutwire-rosenpass` wraps upstream `anyhow::Error` protocol failures |
| `clap` 4 (derive) | binary, xtask | Command line parsing |
| `serde` 1 (derive) | `snoutwire-config`, `snoutwire-monitor`, `snoutwire-group`, binary | Configuration model, snapshot schema, announcements |
| `serde_json` 1 | `snoutwire-monitor`, `snoutwire-group`, binary | Snapshot files, `snout monitor` output, announcements |
| `toml` 1 | `snoutwire-config`; binary (dev) | TOML configuration |
| `core_affinity` 0.8 | `snoutwire-cpu-cores`; dev-dependency of `snoutwire-lane` and the binary | Usable CPU ids and pinning a thread to a core |
| `crossbeam-queue` 0.3 | `snoutwire-core`, `snoutwire-nic-hal` | Lock-free bounded queue: pool free-list, memory ports |
| `chacha20poly1305` 0.10 (`getrandom`) | `snoutwire-crypto`, `snoutwire-handshake`, `snoutwire-group`, binary | RustCrypto AEAD: XChaCha20-Poly1305 for frames with `OsRng` nonces, and the AEAD of the handshake and sealed announcements |
| `blake2` 0.10 | `snoutwire-handshake`, `snoutwire-group`, `snoutwire-rosenpass` | BLAKE2s hashes and MACs |
| `hmac` 0.12 | `snoutwire-handshake` | HMAC for the handshake key derivation |
| `x25519-dalek` 3 (`static_secrets`) | `snoutwire-handshake` | X25519 key agreement |
| `ed25519-dalek` 3 | `snoutwire-group` | Node identities and signed announcements and relay envelopes |
| `rosenpass` 0.2.3 (pinned, defaults off) | `snoutwire-rosenpass` | The post-quantum key exchange engine |
| `stacker` 0.1 | `snoutwire-rosenpass` | Runs Rosenpass calls on a grown stack |
| `subtle` 2 | `snoutwire-rosenpass`, binary | Constant-time comparisons |
| `zeroize` 1 | `snoutwire-group`, `snoutwire-handshake`, `snoutwire-ipfs`, `snoutwire-rosenpass`, binary | Wiping secrets from memory |
| `data-encoding` 2 | `snoutwire-group`, `snoutwire-ipfs`, binary | Base32 and base64 text encodings |
| `sha2` 0.10 | `snoutwire-ipfs` | SHA-256 |
| `fairway-hash` 0.1.2 | `snoutwire-fragmenter` | The `fairway64` keyed hash of each fragment tag. No dependencies of its own, Apache-2.0 (<https://github.com/juanmaneo/fairway>) |
| `rayon` 1 | `snoutwire-protect` | Threads that share a burst of frames in the QC-LDPC function |
| `tappers` 0.4.2 (pinned, defaults off) | `snoutwire-nic-hal` (Linux) | Safe Linux TUN creation, configuration and nonblocking I/O, with no prebuilt native executables |
| `rustix` 1.1 | `snoutwire-nic-hal`, `snoutwire-ipfs`, binary | Safe OS process, thread, file-system and system-information calls; Linux privilege restrictions and native FreeBSD TUN support |
| `getifaddrs` 0.6 | binary | Local interface addresses for discovery |
| `libp2p` 0.57 (defaults off) | `snoutwire-ipfs` | The IPFS node: TCP, QUIC, DNS, Noise, Yamux, gossipsub, Kademlia, identify, AutoNAT, circuit relay, DCUtR, mDNS and request-response |
| `tokio` 1, `futures` 0.3 | `snoutwire-ipfs` | The IPFS worker's async runtime |
| `landlock` 0.4.8 (pinned) | `snoutwire-ipfs` (Linux) | The worker's file-system sandbox |
| `signal-hook` 0.3 | binary | SIGINT and SIGTERM set the stop flag, SIGHUP the reload flag |
| `pulldown-cmark` 0.13 | xtask | Markdown parsing for the PDF build |

The tools xtask installs on first use, and their pinned versions, are listed in the [xtask README](../xtask/README.md).

## Toolchain and features

The minimum Rust version is 1.89 (`rust-version` in the workspace manifest), edition 2024. `.cargo/config.toml` sets no `target-cpu`, so builds target the baseline of the target triple.

The workspace's only Cargo feature is `rustcrypto` on `snoutwire-crypto`, on by default. RustCrypto is mandatory with or without it. `proofs/creusot` has its own `clock-only` feature ([proofs README](../proofs/creusot/README.md)).

The cipher is XChaCha20-Poly1305 from the RustCrypto `chacha20poly1305` crate; every seal draws a fresh random nonce. The type is named `ChaCha20Poly1305Cipher` despite using the X variant.

## Coding rules

* Names say *what*; code says *how*. Comments say only *why*: a non-obvious constraint, a wire-compatibility choice, a trade-off. Doc comments do not paraphrase a signature.
* KISS and DRY: small total functions with one responsibility, no speculative generality. Shared logic goes in `snoutwire-core`, never copy-pasted.
* Errors are typed and propagated: one `thiserror` enum in `error.rs` per library crate that can fail, deriving `Clone`, `Debug`, `PartialEq` and `Eq` where the payload allows. The binary and xtask each have one enum (`AppError`, `XtaskError`), and their entry points return `anyhow::Result`. The error enums of `snoutwire-crypto`, `snoutwire-fragmenter` and `snoutwire-protect` have a `drop_metric()` mapping each per-frame variant to exactly one counter name. No `unwrap`, `expect` or `panic!` in library code; infallible operations are made provably infallible (validated configuration, checked lengths) and have no error path.
* Configuration structs are plain data with `Default` (the documented defaults) and `validate()`. Constructors fail only on invalid configuration.
* Frame functions take the current time as `now_ns` and never sleep; the worker sleeps for its idle policy. The tunnel passes `WallClock.now_ns()` to fragmenter and reassembler bursts, since HLC stamps always use wall time. Only the tunnel calls the `snoutwire-nic-hal` endpoints.
* **No allocation per frame.** Buffers, counters and queues are sized at construction. Frames are changed in place (`insert_slice`, `remove_range`, `truncate`, `extend_from_slice`); a copy is made only where the feature is a copy.
* Every drop is counted and reported through `Func::report`. Library crates neither print nor log. In the binary, `main.rs` owns standard output and hands it to the commands; the logger in `log.rs` writes to the sink named in the configuration.
* Tests go in `tests/`, named after the module they exercise. The `src/` files that hold test modules are listed in [Testing](testing.md#test-files-by-crate).

## Reaching 100 % regions

`cargo llvm-cov` counts regions, which are finer than lines:

| Construct | Effect | Rule |
|-----------|--------|------|
| `?` | the `Err` return is a region | test the failure, or make the call provably infallible and use `.map(..)` |
| `match`, `if let` | each arm is a region, including `_ =>` | no unreachable arms |
| `matches!` | hides a `_ => false` arm | never in tests; use `assert_eq!` |
| closures | each body is a function | every closure must run |
| `&&`, `\|\|` | short-circuit regions | test both outcomes |
| compile-time-only `const fn` | reported unused | call it from a test |
| `unwrap`, `expect`, `panic!` | fine for coverage, forbidden by lint in production code | return `Result` |
| logging macros | hidden "enabled?" branch | no logging in libraries |

Check one crate:

```sh
cargo llvm-cov -p <crate> --fail-under-lines 100 --fail-under-regions 100 --fail-under-functions 100
cargo llvm-cov -p <crate> --text | grep -n '\^0'   # locate misses
```

## Adding a function

1. Create the crate under `crates/` with `lib.rs`, `error.rs`, `func.rs`, and `config.rs` if it has settings; or, for a binary-only function, a module under `bins/snoutwire/src/`. Give it a config with `Default` and `validate()`, an error enum with `drop_metric()` if it drops frames, and a `Counters` registered with every drop reason it can count (an unregistered reason shows up as `dropped_unregistered` in tests). It reports under the node name passed to `function_stats` in `bins/snoutwire/src/build.rs` (step 4).
2. Implement `Func`: `apply` for frames, `tick` for buffered or timed output (no-op by default), and `report`, which calls `counters.report` and then adds the function's own values. A frame producer implements `Source` with `poll` instead.
3. Add the configuration table to `snoutwire-config`: defaults in `model.rs`, rules in `validate.rs`, and `example.toml`.
4. Wire it into `bins/snoutwire/src/build.rs` at its place in the `Tunnel` send or receive order. Convert configuration units (for example milliseconds to nanoseconds) there and nowhere else.
5. Write tests in `tests/`, named after the module, and reach 100 % regions. An invariant worth proving becomes a Creusot contract ([Proofs](testing.md#proofs)).
6. Document it: a subsection in [Architecture](architecture.md) (purpose, input and output, transformation, metrics in report order, drops, configuration keys), its wire format in [Features](features.md), its keys in [Configuration](configuration.md), and a crate `README.md`.
7. Run the [local checks](#local-checks) on the crate. When complete, run `cargo xtask ci` (or `docker build --target ci .`) and `cargo xtask doc --no-install`.
