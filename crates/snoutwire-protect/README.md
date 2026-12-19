# snoutwire-protect

QC-LDPC protection for each fragment: a 16-byte trailer that detects flipped bits and repairs up to two of them. It is error correction, not security. See [doc/security.md](../../doc/security.md) and [doc/fragmentation-protocol.md](../../doc/fragmentation-protocol.md).

**Exposes** (crate root, `src/lib.rs`):

- `QcldpcProtect`: the encoder function; appends the trailer to each fragment.
- `QcldpcCheck`: the decoder function; verifies the trailer and repairs what it can.
- `QcldpcUnprotect`: removes the trailer of a fragment whose fairway tag already matched, without computing parity. An unverified fragment passes through with any damage unrepaired.
- `Qcldpc`: the code, with `parity`, `parity_many` and `correct`.
- `Workers`: the threads of one function, with `new`, `count` and `run`.
- `PARALLEL_FROM` (512): the burst size from which a thread pool is used.
- `ProtectError`: the errors, each mapped to a drop metric by `drop_metric()`.
- Public modules `qcldpc` (which also holds `ROW_LEN`, `ROWS`, `MAX_DATA_LEN`, `TRAILER_LEN` and `MAX_CORRECTABLE`), `qcldpc_func`, `parallel` and `error`.

**Depends on:** `snoutwire-core` (frames, the `Func` trait and counters), `rayon` (the per-function thread pool) and `thiserror`.

**Place in the tunnel:** `bins/snoutwire/src/build.rs` runs `qcldpc_protect` after `encrypt` and before the fairway tag, so QC-LDPC protects the ciphertext. On receive, a fragment whose [fairway tag](../snoutwire-fragmenter/README.md#fairway-tag) matches goes to `qcldpc_unprotect`, and a damaged one to `qcldpc_check` as a repair candidate; both feed `decrypt`. See [Composition order](../../doc/features.md#composition-order).

Because the fairway tag is checked before repair, it cannot catch a mis-repair. `decrypt` does: a fragment whose data was mis-corrected is dropped as `dropped_auth`, or earlier as `dropped_unencrypted`, `dropped_malformed` or `dropped_replayed` if the change hit the cleartext crypto header.

**The code** (`src/qcldpc.rs`, `src/qcldpc_func.rs`):

- Data is read as rows of 16 bytes (`ROW_LEN`). There are 96 rows (`ROWS`), so at most 1536 bytes (`MAX_DATA_LEN`). Longer fragments are dropped.
- Each row is spread over 128 checks by a three-term polynomial, `1 + x^a + x^b`, computed as rotations of a 128-bit word.
- The trailer is the running sum of the checks over the whole fragment, 16 bytes (`TRAILER_LEN`).
- The trailer is sent inverted (XOR 0xFF), so an all-zero fragment never travels as an all-zero codeword.

**Checking and repair:**

- If the recomputed trailer equals the carried one, the fragment is intact and passes unchanged.
- Otherwise the decoder searches for the one or two columns whose sum equals the syndrome. The search is exact, not iterative decoding. Bits in the padding beyond the fragment's length are never repaired; a fragment whose only explanation lies there is rejected.
- According to the notes in `qcldpc.rs`, one flipped bit is always repaired, and two are repaired when the syndrome has exactly one explanation. Two flipped bits are rejected as `Uncorrectable` when the syndrome has none or several; the notes say a few pairs in a hundred share a syndrome with another pair and are rejected rather than guessed, and that a pair is never repaired into the wrong data. These are the author's claims; the tests `any_single_flipped_bit_is_found_and_repaired` and `two_flipped_bits_are_repaired_or_rejected_and_nearly_always_repaired` cover these cases but do not prove it.
- Three or more flipped bits are mostly detected. The notes record, from random damage, about 2 in 10 000 frames with three or four flipped bits, and a few in a million with five or six, being repaired into a different frame, and none in 50 million trials with seven or more. In the tunnel, `Decrypt` catches those, as described above.
- The code corrects a few flipped bits wherever they are; it does not correct bursts.
- `qcldpc_check` and `qcldpc_unprotect` strip the trailer from every fragment they pass on.
- The ignored test `every_pair_of_bits_of_a_full_block_is_repaired_or_rejected` in `tests/qcldpc.rs` checks every pair of bits of a full 1536-byte block and takes minutes; see [Ignored tests](../../doc/testing.md#ignored-tests) to run it.

**Functions and metrics:**

| Function | Metrics | Drops |
|---|---|---|
| `qcldpc_protect` | `protected` (fragments emitted), `workers` | `dropped_too_long` (over 1536 bytes of data) |
| `qcldpc_check` | `verified` (fragments passed on, intact or repaired), `corrected` (bits repaired), `workers` | `dropped_too_short` (under 16 bytes), `dropped_too_long` (over 1536 bytes of data), `dropped_uncorrectable` |
| `qcldpc_unprotect` | `unprotected` (fragments passed on) | `dropped_too_short` (under 16 bytes) |

Metric order and meaning are in [Monitoring](../../doc/monitoring.md#drop-reasons-and-metrics).

The tunnel always applies QC-LDPC protection, and the decoder always attempts correction up to two bits; neither is configurable.

**Threads** (`src/parallel.rs`): `Workers::new(n)` builds a rayon pool of `n` threads named `snoutwire-protect-{i}`, for `n` above 1. `with_threads(n)` on `QcldpcProtect` or `QcldpcCheck` gives that function its own pool; by default there is none. Only tests call it, and no configuration key sets a thread count, so the tunnel runs each burst on one thread. A burst of at least `PARALLEL_FROM` (512) fragments is split into pieces of `count / (2 × threads)` fragments, rounded up, so each thread gets about two pieces. Fragments leave in the order they arrived. Smaller bursts run on the worker's own thread. If the pool cannot be built, the function runs without one.

**Where to look:** `src/qcldpc.rs` (the code and its notes), `src/qcldpc_func.rs` (the three functions), `src/parallel.rs` (`Workers`) and `src/error.rs`. Tests are in `tests/`: `qcldpc.rs`, `qcldpc_func.rs`, `parallel.rs` and `error.rs`.
