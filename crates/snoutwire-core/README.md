# snoutwire-core

The base layer for the function and lane crates: frames and their pools,
clocks and the hybrid logical clock (HLC), the function contract, the hop
between two lane workers, and drop counters. Frames come from pools allocated at
start-up. The design is in [doc/architecture.md](../../doc/architecture.md).

The function crates, the lane crate and the binary build on it; the NIC crates
do not. Dependencies: `snoutwire-window` (a frame's byte window) and
`crossbeam-queue` (the pool's free list and the hop's queue).

**API:**

- Frames: `Frame` (a `snoutwire-window` window over a pool slot, with receive
  time `rx_ns`, `ingress` port and `fcs_bad` flag) and `FramePool` (`allocate`,
  `allocate_over`, `shared`; page-aligned slots with headroom). Constants
  `PAGE_LEN`, `SLOT_LEN`, `MIN_FRAME_LEN`, `MAX_FRAME_LEN`, `HEADROOM`.
- Clocks: `Clock`, `MonotonicClock`, `WallClock`, `ManualClock`, the `NS_PER_*`
  constants, `Hlc`, `HybridClock`, `SharedClock`, `HLC_LEN`,
  `MAX_REMOTE_SKEW_NS`, `ClockExhausted`, `RemoteClockError`.
- Hop: `hop`, `HopTx`, `HopRx`.
- Function contract: `Func`, `Source`, `Emitter`, `Port`, `Report`, `Metrics`,
  `VecEmitter`.
- Composition: `FuncExt` (`then`, `wire`), `Wire`, `Named`, `Route`,
  `Duplicate`, `Discard`, `Either`, `Ingress`, `Merge`, `Unconnected`.
- `Counters` and `CoreError`.

**Frames and pools.** `FramePool::allocate(count)` makes a pool of `count`
slots. `allocate_over(region)` uses a caller-supplied `'static`, page-aligned
region of whole slots; no production code calls it. `shared()` is the
4096-slot process pool. A dropped frame returns its slot to its pool. `take`
returns `None` and counts a miss when the pool is empty. `Frame::empty()` draws
from the shared pool and, once that is exhausted, leaks a slot instead of
failing; it is for set-up code and tests, and no production code calls it.

**Copies.** `clone_empty` takes a slot from the frame's own pool and carries
over `rx_ns`, `ingress` and `fcs_bad`; `try_clone` also copies the bytes. Both
return `None` when the pool is exhausted, and the caller counts the refusal
without emitting a partial result.

**Hybrid logical clock.** `Hlc` is a 128-bit stamp: physical time in the high
64 bits, a logical counter in the low 64, so stamps order as integers. Its wire
form is 16 bytes big-endian (`HLC_LEN`). `HybridClock::try_now` stamps a local
event and `try_observe` merges a received stamp. Each successful transition is
strictly after the previous local stamp and, on receipt, after the remote one.
Logical overflow carries into the physical part rather than repeating a stamp.
At full 128-bit exhaustion these methods return `ClockExhausted` and leave the
state unchanged. `now` and `observe` are aliases that also return `Result`; none
of these panic or return an old stamp. Physical time is passed in by the caller,
so the clock is a deterministic state machine. `Hlc::try_read_at(bytes, at)`
returns `None` for short slices or overflowing offsets; there is no panicking
reader.

The raw `HybridClock::try_observe` trusts its input. Network code should use
`SharedClock`, which applies the remote admission policy. A rejected receipt
means the event is not treated as merged.

**One clock per process.** Create one `SharedClock::default()` at process setup
and clone it into every worker, sender, receiver and supervisor. It wraps one
`HybridClock` in `Arc<Mutex<_>>`; `now(physical_ns)`,
`observe(remote, physical_ns)`, their `try_` variants and `last()` take `&self`.
The mutex orders successful transitions, not the order in which concurrent
callers return or send packets. Each `default()` call, and each copy of a
`HybridClock`, is an independent clock; core has no process-global singleton.

- `SharedClock::try_now` / `now` return `Result<Hlc, ClockExhausted>`.
- `SharedClock::try_observe` / `observe` return `Result<Hlc, RemoteClockError>`
  and always apply `HybridClock::try_observe_remote` first: remote physical
  time may lead the caller's wall time by at most `MAX_REMOTE_SKEW_NS` (60
  seconds, inclusive), and neither component may equal `u64::MAX`. The physical
  limit also blocks near-terminal counter poisoning. A rejection leaves the
  state unchanged. Errors are `FutureSkew`, `TerminalStamp` and
  `Exhausted(ClockExhausted)`.

Every HLC user gets a clone of the same handle. The fragmenter constructors that
stamp or check time take it (`Fragmenter::new`, `Fragmenter::with_identity`,
`Fragment::new`, `Reassembler::new`, `Reassemble::new`), so that crate creates no
clock of its own. The binary's `ProcessClock` wraps the same handle and supplies
wall time. Merge received stamps on the shared handle after the relevant
admission and integrity checks, and before accepting the event.

**Proofs.** `src/hlc.rs` carries Creusot contracts on its packing and checked
transitions; what is and is not verified is in
[proofs/creusot/README.md](../../proofs/creusot/README.md#hlc).

**Hop.** `hop(capacity)` returns a `HopTx` and `HopRx` on one queue. Frames cross
by value; a frame that finds the queue full is dropped and counted as
`dropped_hop_full`. Each poll takes the frames queued before it began.

**Function contract.** `Func::apply` receives a frame and emits it on a port;
`tick` runs once per worker pass, after the sources are polled. `Source::poll`
returns how many frames it received, including dropped ones. `Named` counts the
frames a node receives and emits. `Report` receives a node's metrics and
`Metrics` collects them.

**Counters.** `Counters::new` registers drop reasons up front, so counting on the
hot path does not allocate. `dropped(reason)` counts a registered reason; an
unregistered one counts as `dropped_unregistered`. `report` writes
`frames_dropped` (the total), then each registered reason, then
`dropped_unregistered` if nonzero. Received and emitted frames are reported by
`Named`, not `Counters`.
