# snoutwire-window

The byte-level frame window. A `Window` borrows a slot of bytes and marks the
range `[start, start + len)` that holds a frame. The `HEADROOM` bytes (128)
before `start` are free for headers, and capacity runs `MAX_FRAME_LEN` bytes
(9600) from `start`. A new window starts `HEADROOM` bytes into the slot, which
must be at least `HEADROOM + MAX_FRAME_LEN` bytes. No dependencies, no
allocation.

`snoutwire-core`'s `Frame` holds a `Window` over a pool slot, and all frame
editing goes through it; the crate has no other role in the tunnel.

**API** (re-exported from the crate root; `window` is a private module):

- `Window::new`, and `release` to hand the slot back.
- Readers: `as_slice`, `as_mut_slice`, `is_empty`, `preceding`, `start`, `len`,
  `room`, `slot`.
- Editors: `extend_from_slice`, `insert_slice`, `remove_range`, `resize`,
  `truncate`, `clear`, `set_len`, `set_window`, `capacity_mut`.
- Constants `HEADROOM` and `MAX_FRAME_LEN`.

**Editing near the front.** `insert_slice` and `remove_range` move whichever side
is cheaper: if the bytes before the edit point are the shorter side and the
headroom can take them, they move into or out of the headroom; otherwise the
bytes after the edit point move.

**Bounds.** Capacity is enforced by slicing, so every editor is infallible in its
signature and an over-long write panics like any out-of-range index.

**Proofs.** Every public method carries a Creusot contract
(`#[cfg_attr(creusot, requires(...))]`, `ensures(...)`) that compiles to nothing
outside the prover. Contracts use the vocabulary of `src/window/spec.rs`, which
is compiled only under `cfg(creusot)`; each editor promises that nothing outside
the resulting window changed. The
[proof suite](../../proofs/creusot/README.md#production-linkage) checks them
against this source and adds insertion/removal composition theorems; run it
with `cargo xtask proof`.
