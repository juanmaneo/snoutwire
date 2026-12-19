# proofs/creusot

Creusot contracts over production code and a few explicitly named models. [Creusot](https://creusot.rs) is a deductive verifier: it proves a contract against the function body for every input that meets the precondition, not for sampled inputs. This is a separate workspace using `creusot-std 0.14`. It does **not** prove the whole tunnel, runtime pipeline, cryptography or reassembler, and does not prove the VPN secure.

A fresh no-cache run of the full suite reports **`Proved (99 files)`** for protocol version 1 (3-byte head, 40-byte overhead), with no failed goals. That is a count of generated files, not of independent theorems.

## Production linkage

`src/lib.rs` includes these production files by path. Contracts compile under `cfg(creusot)` and are verified against the production bodies, not a transcription:

| Production file | Verified scope |
|---|---|
| `crates/snoutwire-core/src/hlc.rs` | Arithmetic packing and accessors; production `DeepModel` for `Hlc` and `HybridClock`; checked local and remote transitions; remote admission and admitted merge. |
| `crates/snoutwire-fragmenter/src/layout.rs` | Session/sequence identity packing, non-wrapping sequence advance, size scaling, table index bounds, payload capacity and take, region offsets, and the completion predicate. Byte codecs (`encode`/`decode`) are excluded and only tested. |
| `crates/snoutwire-window/src/window.rs` and its specification | The window contracts and insertion/removal composition theorems. |

The proof modules `clock`, `groups`, `seats`, `source` and `theorems` compile only under `cfg(creusot)`. The `clock-only` feature keeps just `hlc.rs` and `clock`.

Production code calls these helpers: the fragmenter's planning loop calls `take`/`capacity`, identity allocation calls `frame_identity`/`next_sequence`, and reassembly calls `complete`. The callers' preconditions and the complete planning and reassembly algorithms are **not** verified.

### HLC

Successful raw transitions are strictly later than both local and remote inputs, so no success returns a stale stamp. A logical overflow carries into the physical component; full exhaustion returns `ClockExhausted` without changing state. `clock.rs` composes these contracts into ordering, carry, non-mutation and send/receipt/reply theorems.

`Hlc::validate_remote` admits exactly the timestamps whose physical and logical components are below `u64::MAX` and whose physical time is at most 60 seconds ahead of the caller-supplied wall time; widened arithmetic avoids overflow in the skew check. `HybridClock::try_observe_remote` checks admission before mutating: strict ordering on success, unchanged state on every error. `SharedClock::try_observe` uses this transition.

Not formally verified, but exercised by Rust tests (APIs, boundary values, concurrent handles): `Arc`/`Mutex` synchronization and poisoning recovery, call sites, worker injection, wall-clock provenance, byte conversions and readers, standard derives such as ordering and default, and the fallible `now`/`observe` aliases.

### Current layout and identity

| Constant | Value |
|---|---|
| Head / tail / overhead | 3 / 37 / 40 bytes |
| Fragment sizes | 128 to 256 bytes |
| Minimum payload capacity | 88 bytes (128 less 40) |
| `MAX_DATAGRAM_SIZE` | 9600 bytes |
| Index seats | 1024 |

Both cut models prove at most **110** fragments for 9600 bytes (the ceiling of 9600 / 88). This is a model result using production constants, not verification of the production planning loop.

`groups.rs` composes the production identity helpers: packing two u64 components is injective, and a sequence advance either increases the identity within the same session or refuses to wrap. The reassembler uses full u128 IDs and FIFO admission order, not a modulo-256 ring. Uniqueness of randomly generated sessions is probabilistic and **not proved**.

`Fields` and `Regions` have production `DeepModel` derives. The 21-byte tail field `encode`/`decode` functions are excluded under `cfg(creusot)`, so there is no codec round-trip proof. Rust tests in `crates/snoutwire-fragmenter/tests/layout.rs` cover indexes 0, 1, 127, 128 and 1023, representative identities and lengths, wire offsets and flags.

## Models, not full production proofs

- **`source::cut_payloads`:** a supplied-size cut model, not the production reservation/emission loop. `theorems.rs` calls it and its contracts are proved. No Rust test compares a production cut with it.
- **`source.rs`:** a model of the Algorithm M table update, with each refill an arbitrary u32. `Mix`, random quality, cloning and transactional size reservation are not verified. `SIZE_SPAN` is checked against production constants, and minimum capacity is derived from them. `cut_drawn` has contracts for conservation and this model's count bound, not for the production RNG and cut loop.
- **`seats.rs`:** abstract occupancy flags over 1024 indexes. Given an accurate distinct-seat count and no occupied seat past the final index, `complete` implies every earlier seat is occupied. Production `Assembly` uses a `BTreeMap`, not these flags, and establishing that map invariant is outside the proof.
- **Window composition examples:** generic byte insertion and removal, including a four-byte field at offset 12. This example does not describe the wire head or the Fairway tag.

Not formally verified: bounded FIFO eviction and accounting, contradiction handling, loss and pool-starvation behaviour, exact assembled bytes, replay behaviour, allocation failures, transactional reservations, metadata preservation, jumbo I/O integration, tag/repair/cipher ordering, and network security. Focused Rust tests cover the fragmentation, reassembly and resource-safety cases.

## Running and interpreting evidence

From this directory, with a matching Creusot installation and configured provers (listed in `why3find.json`):

```sh
cargo creusot
cargo creusot -- --features clock-only
# Fresh prover work, without the Why3find proof cache:
cargo creusot --no-cache
```

A successful Rust build is not proof: require Why3find's final `Proved (...)` line and check for failed goals. Warnings about unavailable Rust source locations are expected.

To isolate a run, generate into a fresh directory and pass it to the prover step explicitly:

```sh
cargo creusot --only coma --output-dir verif/current
cargo creusot --only prove --no-cache verif/current/verif/proofs_creusot_rlib
cargo creusot --only coma --output-dir verif/review-clock -- --features clock-only
cargo creusot --only prove --no-cache verif/review-clock/verif/proofs_creusot_rlib
```

`proofs/creusot` is not a member of the root workspace, so run the production tests and Clippy from the workspace root:

```sh
cargo test -p snoutwire-core -p snoutwire-fragmenter
cargo clippy -p snoutwire-core -p snoutwire-fragmenter --all-targets -- -D warnings
```

Cargo build output goes to the repository-root `target/` (`.cargo/config.toml`); `cargo xtask proof` uses `target/creusot`. The generated goals and proof records (`verif/`) and the prover cache (`.why3find/`) are git-ignored local artifacts. After a theorem is removed or renamed, its old generated files may be reported as dangling; they are not evidence for that theorem. Use a fresh output directory, or run `cargo xtask clean --all` ([xtask](../../xtask/README.md)).
