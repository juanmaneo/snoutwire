# snoutwire-fragmenter

Cuts each tunnel datagram into randomly sized fragments, reassembles them on
the other side, and adds the fairway damage tag. Protocol version 1; the wire
format and the encoder and decoder rules are in
[Fragmentation protocol](../../doc/fragmentation-protocol.md).

Encryption and QC-LDPC repair are applied around the fragments by the binary,
using `snoutwire-crypto` and `snoutwire-protect`.

## Format at a glance

A 3-byte head (marker `SF`, version 1), the payload, padding, and a 37-byte tail
(frame ID, index with the last-fragment flag, payload length, datagram length,
HLC stamp). See [Fragment layout](../../doc/fragmentation-protocol.md#fragment-layout).

## APIs

| API | Purpose |
|-----|---------|
| `Fragmenter::new` | Production constructor: random size seed and session, shared clock. |
| `Fragmenter::with_identity` | Explicit size seed, session and first sequence, for tests. |
| `Fragmenter::fragment` | Cut one pooled `Frame` into fragments stamped at `physical_ns`, passed to a `FnMut(Frame)` sink. |
| `Reassembler::push` | Take one fragment; return the rebuilt datagram when its group completes. |
| `Fragment`, `Reassemble` | `Func` adapters with drop and output counters. |
| `fragment_pair` | Both adapters from one `FragmentConfig` and one clock, validating the config once. |
| `Inspect`, `Tag`, `tag::seal` | Fairway tag; see [Fairway tag](#fairway-tag). |
| `FragmentConfig` | `max_datagram` and `padding`; see [Configuration](../../doc/configuration.md#fragmenter). |
| `Sizes`, `sizes::Mix` | Algorithm M size stream over a combined random source, seeded once per fragmenter. Not cryptographic; see [Sizes](../../doc/fragmentation-protocol.md#sizes). |
| `layout` | Wire arithmetic and tail codecs. |
| `Evicted`, `buffered_bytes`, `buffered_fragments` | Eviction counts from the latest push, and current buffer use. |

## Shared clock

`Fragmenter::fragment` reads the clock once per fragment. `Reassembler::push`
observes the stamp of each fragment that passes the shape checks, before the
fragment touches its group; a fragment refused by its clock does not change its
group. Give the fragmenter, the reassembler and the heartbeat one `SharedClock`
per process. Acceptance rules and drop counters are in
[Clock](../../doc/fragmentation-protocol.md#clock).

## Resource limits

The fragmenter reserves every fragment from the frame pool before committing
the size stream, sequence or clock, so a failed reservation
(`dropped_pool_exhausted`) leaves that state untouched.

The reassembler holds no pool slots for incomplete datagrams. It copies payloads
into owned storage and rebuilds a completed datagram in the pool slot of the
fragment that completes it. There is no idle timer; the group and fragment
budget alone bounds the state. See
[Budget and eviction](../../doc/fragmentation-protocol.md#budget-and-eviction).

## Fairway tag

`tag::seal` and the `Tag` function append the 8-byte tag defined in
[Fairway tag](../../doc/fragmentation-protocol.md#fairway-tag), keyed with the
public constant `FAIRWAY_KEY` from `src/config.rs`. `Tag` has no counters.

`Inspect` checks and strips the tag:

- Match: port 0, counted as `intact`.
- Mismatch: port 1, counted as `damaged`, so QC-LDPC can try to repair it. A
  damaged frame is not dropped.
- A frame shorter than the tag is dropped as `dropped_bad_check`.

The key is public, so the tag detects damage only and is not authentication.
Authenticity and replay protection come from the encryption layer.

## Validation

```sh
cargo test -p snoutwire-fragmenter
```

Covers the wire layout and codecs, the size stream (checked value for value
against Algorithm M), round trips for every length from 1 to 9600 bytes in order
and shuffled, every refusal and its drop counter, contradictory and duplicate
fragments, clock refusals, pool and identity exhaustion, the fairway tag and the
`Func` adapters. The crate is in the workspace
[coverage gate](../../doc/testing.md#coverage-gate).

Dependencies: `snoutwire-core`, `fairway-hash`, `thiserror`.
