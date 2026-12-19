# snoutwire-cpu-cores

Reads the CPU topology, measures core-to-core latency, and picks cores for lane
workers. It is not in the data path. See
[doc/architecture.md](../../doc/architecture.md).

```sh
snout cores [--workers N] [--rounds R] [--matrix]
```

Defaults: 14 workers, 1000 round trips per sample. The command reads the
topology, measures the candidate cores, places the workers and prints
`cores = [...]`; `--matrix` prints the latency matrix first. The list is meant
for `Lane::pin` in [snoutwire-lane](../snoutwire-lane/README.md#behavior),
and a lane worker with no core left stays unpinned. `snout run` builds no lanes.

**Exposes:** `Topology` (`read`, `from_siblings`, `physical_cores`,
`candidates`), `parse_list` (kernel CPU lists), `measure` and its `Matrix`
(`from_fn`, `ids`, `cost`), `place` and `MAX_CANDIDATES` (16), `pin_current`,
and `CoresError`.

**Dependencies:** `core_affinity` (affinity calls and usable core ids) and
`thiserror`.

**Topology.** `Topology::read` reads `thread_siblings_list` for each usable CPU
under `/sys/devices/system/cpu/cpuN/topology/`; CPUs with the same sibling list
form one physical core. `candidates(workers)` returns the lowest logical CPU of
each physical core when the workers fit in the physical cores, and every logical
CPU otherwise, so two workers share a physical core only when they must.
Reading errors are `Topology` and `Parse`.

**Measurement.** `measure(ids, rounds)` measures each pair of candidates once and
stores the result both ways. Two pinned threads ping-pong on a cache line padded
to 128 bytes. A sample is `rounds` round trips, reported as half the average
round trip; a pair's latency is the median of 101 samples. Errors: `NoRounds`,
`UnknownCore` (not in the affinity mask) and `DuplicateCore`.

The threads come from `std::thread::scope`, so a spawn failure panics in
`measure`, as `Scope::spawn` does. If a thread panics (for example, a core in
the affinity mask refuses the pin), a guard sets a stop flag so its partner
stops waiting, and the scope re-raises the panic in `measure`.

**Placement.** `place(matrix, k)` chooses `k` measured cores and orders them into
a chain (a path, not a ring) that minimises the sum of costs between adjacent
cores. The search is exact (Held-Karp over subsets) and ties resolve the same
way on every run. It refuses more than `MAX_CANDIDATES` (16) candidates with
`TooManyCandidates`, and `k` above the number of candidates with
`NotEnoughCores`. `snout cores` measures before placing, so a `place` refusal
comes after the measurement.

**Pinning.** `pin_current(core)` pins the calling thread and returns whether the
kernel accepted it. It makes the affinity syscall only for cores already in the
thread's mask, because (per the comment in `pin.rs`) the wrapper aborts the
process on an id beyond its bitset.
