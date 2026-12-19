# snoutwire-lane

Runs the functions of a lane on threads, one worker per function, optionally
pinned to cores. The crate does not know what a function does: it polls,
applies, ticks, moves frames between workers and publishes counts. The caller
builds the lane from `Named` functions and chooses the cores.

The `snout` binary does not use lanes. Its tunnel (`bins/snoutwire/src/build.rs`)
runs every function on the thread that calls `Tunnel::step` and pins no core;
from this crate it uses only `WorkerError`.

## Model

A **lane** is a source followed by functions, in the order frames pass through
them. Each function runs in its own **worker** thread. A **hop** (a bounded
queue of `capacity` frames from `snoutwire-core`) joins each worker to the
next. One pass of a worker polls its input (the source or the previous hop),
applies every frame to its function, then ticks the function. A pass that polls
nothing idles according to the worker's `IdlePolicy`.

```mermaid
flowchart TB
    rx["worker: rx_inner (source)"] -->|hop| frag["worker: fragment"]
    frag -->|hop| enc["worker: encrypt"]
    enc -->|hop| prot["worker: qcldpc_protect"]
    prot -->|hop| tag["worker: fairway_tag"]
    tag -->|hop| tx["worker: tx_outer"]
```

The diagram shows how the tunnel's send path would be laid out as a lane.

## Usage (sketch)

```rust
let mut lane = Chain::start("encoder", capacity, IdlePolicy::Yield, Named::new("rx_inner", rx))
    .then(Some(Named::new("fragment", fragment)))
    .then(Some(Named::new("encrypt", encrypt)))
    .then(Some(Named::new("qcldpc_protect", protect)))
    .then(Some(Named::new("fairway_tag", tag)))
    .end(Named::new("tx_outer", tx));
lane.pin(&mut cores);
let mut workers = Workers::new(clock);
lane.spawn(&mut workers)?;
let counts = workers.snapshot();
workers.stop()?;
```

`Chain::start` makes the source the first worker. Each `then` adds a worker
behind a hop of `capacity` frames; `then(None)` adds neither. `end` adds the
last worker, which has no hop after it. Every worker of a lane gets the
`IdlePolicy` passed to `Chain::start`.

## API

- `Chain`: a lane under construction (`start`, `then`, `end`).
- `Lane`: a finished lane (`name`, `pin`, `step`, `stats`, `spawn`).
- `Workers`: a process's running workers, sharing one clock and one stop flag
  (`new`, `spawn`, `snapshot`, `stop`).
- `Worker` and `WorkerOptions` (`core`, `idle`): one function on one thread
  (`new`, `with_options`, `step`, `stats`).
- `IdlePolicy`: `Spin`, `Yield` (default) or `Sleep { ns }`.
- `NodeStats`: the counts and metrics of one node.
- `METRICS_PUBLISH_NS` (100 ms) and `WorkerError` (`ThreadSpawn`,
  `WorkerPanicked`).
- `Spawnable`: type-erases workers so a lane can hold them in one list. Used by
  `Chain` and `Lane`; no direct use needed.

## Behavior

**Snapshots are published, not live.** A worker copies its counts into a shared
slot when created (so a snapshot names every worker from the start), every
`METRICS_PUBLISH_NS` of clock time, and once more when it stops.
`Workers::snapshot` reads those copies. `Worker::stats` and `Lane::stats` read
live counts, for tests and for code that owns the worker or lane.

**Node fields.** Each worker publishes one node named after its function (the
source's name for the first worker). Fields, in order:

1. `received`, `emitted`, then the function's own metrics.
2. If a hop follows: the hop's `frames_dropped` and `dropped_hop_full` (frames
   the next worker's queue refused). The last worker has no hop.
3. Worker metrics: `polls`, `pinned` (1 if the thread runs on its requested
   core, else 0) and `dropped_unconnected` (frames emitted on an unwired port).

The lane's name is not in the snapshot; `Lane::name` returns it.

**Stepping.** `Lane::step(now_ns)` runs one pass of each worker on the caller's
thread, in build order, so a frame handed on is taken by the next worker in the
same pass. It returns the number of frames the source took. Tests use it to drive
a lane without threads.

**Stopping.** `Workers::stop` sets the stop flag and joins workers in spawn
order, returning the first panic. Calling it again joins the remaining workers,
so each panic is reported once. Dropping `Workers` only sets the flag; it
neither blocks nor reports. If a worker's thread cannot be spawned, the workers
already running are stopped; a panic met during that stop is reported instead of
the spawn failure.

**Pinning.** `Lane::pin` gives each worker, in build order, the next core from
the iterator, and each worker pins itself at thread start with `pin_current`
(see [snoutwire-cpu-cores](../snoutwire-cpu-cores/README.md) for leftover
workers and the suggested core list). `pin_current` only accepts cores in the
thread's allowed set; otherwise the worker runs unpinned and reports `pinned`
as 0, so a misconfigured core never aborts the process.
