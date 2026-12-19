# Heartbeat

The heartbeat tells each end of a link whether the other end is live. Each end sends a probe every `heartbeat.period_ms` and answers the other end's probes with echoes. The peer is reported as `up` or `down` in snapshots and logs. The heartbeat is always on, but the data path never uses its status to hold, forward or drop packets.

Heartbeats are in-band: probes and echoes travel between the tunnel's `listen` and `peer` addresses through the same pipeline as IP packets, sealed, protected and tagged like any fragment. There is no separate socket or port. Settings live in the `[heartbeat]` table (see [Configuration](configuration.md#heartbeat)).

```mermaid
sequenceDiagram
    participant A as End A
    participant B as End B
    A->>B: probe with sequence n and an HLC stamp
    B->>B: authenticated, so observe the stamp and record A as heard
    B->>A: echo of sequence n with the HLC stamp of B
    A->>A: authenticated, so record B as heard and match the echo to its probe
    Note over A,B: each end sends a probe every period_ms, and a peer silent for timeout_ms is down
```

## Setting up

The heartbeat uses the tunnel's addresses and the same key as the data, so the only settings are timings:

```toml
[heartbeat]
period_ms = 1000
timeout_ms = 3000
```

Valid ranges are in [Configuration](configuration.md#heartbeat). Each end reads its own table, so the two ends may differ: this end hears the other end's probes at the other end's period, and echoes to its own probes at its own period.

Both ends need the same key. Messages from a peer with a different key fail authentication and are dropped, so that peer shows as `down`.

## Message

A heartbeat message is 22 bytes and travels as one sealed, protected fragment. The codec is in [`snoutwire-heartbeat`](../crates/snoutwire-heartbeat/README.md).

| Offset | Size | Field | Byte order | Value |
|--------|------|-------|------------|-------|
| 0 | 1 | `version` | | 1. Any other value is refused |
| 1 | 1 | `kind` | | 1 for a probe, 2 for an echo. Any other value is refused |
| 2 | 4 | `sequence` | little-endian | The probe's sequence number. An echo copies the sequence of the probe it answers |
| 6 | 16 | `hlc` | big-endian | The sender's hybrid logical clock (HLC) stamp: physical nanoseconds in the high 8 bytes, logical counter in the low 8 bytes |

The sequence starts at 1 and wraps from the largest 32-bit value to 0.

A receiver checks, in order:

1. The length is 22 bytes.
2. The version is 1.
3. The kind is 1 or 2.
4. The process clock accepts the stamp.

A message that fails a check is counted in the tunnel's `dropped` metric; it does not mark the peer as heard and gets no echo. A message that passes marks the peer as heard, and a probe also queues an echo.

The message has no checksum or key of its own: the fragment carrying it is authenticated, and the heartbeat sees a datagram only after decryption and reassembly. A datagram whose first byte is 1 goes to the heartbeat and is never written to the TUN device. No valid IP packet starts with that byte, because its first four bits are 4 or 6.

A valid message proves that a holder of the key sent it, not that the sender is the expected host. See [Security](security.md#heartbeats).

## Timing

The heartbeat runs on the control thread inside each tunnel step (see [Control thread](architecture.md#control-thread) and [Send and receive path](architecture.md#send-and-receive-path)). In each step it:

1. Creates a probe if `period_ms` has passed since the last one. The first step always creates one. The probe is sent with the step's TUN traffic.
2. Processes the heartbeats among the datagrams read from the UDP socket. A valid message marks the peer as heard. A probe queues an echo; an echo that answers a waiting probe sets the round-trip time.
3. Sends the queued echoes at the end of the step, so an echo leaves in the same step that received its probe.

Probes are therefore spaced by the period or slightly more. Each probe waits up to `timeout_ms` for its echo.

* `probes_sent` counts a probe when it is created, even if the frame pool then refuses it. A refused probe is not sent, is counted in the tunnel's `dropped`, and later counts as `probes_lost`.
* `probes_lost` counts probes whose echo did not arrive within `timeout_ms`. Expiry runs only when the next probe is created, so this count can lag by up to one period.
* `echoes_received` counts echoes that answer a waiting probe. Because expiry is checked only at the next probe, an echo can still count after `timeout_ms`. An echo with no waiting probe marks the peer as heard but is not counted.
* `rtt_ns` is the time from the step that created the probe to the step that received its echo. It is the last value, not an average, and includes up to one loop of waiting at each end (a loop is the 1 ms sleep plus the step time).

The peer is `up` if a valid message arrived less than `timeout_ms` ago on the monotonic clock, and `down` otherwise, including before the first message.

With the defaults at both ends (`period_ms = 1000`, `timeout_ms = 3000`), each end receives about two valid messages a second: a probe and an echo from the other end. A single lost message does not change the status; the peer goes down after 3 seconds without a valid message.

## Where the status appears

The status is the snapshot field `peer` and the last round trip is `rtt_ns` (see [Schema](monitoring.md#schema)). The counters above are on the `tunnel` node (see [Nodes](monitoring.md#nodes)). The status is also in the INFO line logged with each snapshot (see [Messages to watch](monitoring.md#messages-to-watch)).

The first snapshot is written before the first step, so it always reports `down` and a null `rtt_ns`. Status changes are not logged on their own; each snapshot and log line shows the status at that moment.

## Changing the settings

`[heartbeat]` is read at start-up. A SIGHUP reload that changes it logs that a restart is required, and the running values stay in use until restart. See [Reloading](configuration.md#reloading).
