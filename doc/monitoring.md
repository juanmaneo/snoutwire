# Monitoring

The tunnel writes its live state to a snapshot file at a fixed interval. `snout monitor` prints that file and can follow its updates. There is no other monitoring interface.

| Output | Written by | Read by | Setting |
|--------|------------|---------|---------|
| Snapshot file | The main loop: before traffic starts, every `monitor.interval_ms`, and at stop | `snout monitor` | `monitor.snapshot_path` |
| Log | The main loop | The operator, or the system log | `[log]` |

## Snapshot file

The first snapshot is written before any traffic is forwarded; if that write fails, start-up stops. After that, a snapshot is written every `monitor.interval_ms` (default 1000) and once more when the tunnel stops. A later write failure ends the run without a final snapshot.

Each snapshot is written in full to `<path>.tmp` and then renamed over `<path>`, so readers see either the previous snapshot or the complete new one, never a partial write.

### Schema

A snapshot is one JSON object. The example below shows two nodes with shortened metric lists; real snapshots include every node.

```json
{
  "hlc": { "physical_ns": 1795000000123456789, "logical": 0 },
  "instance": "snout-east-1",
  "peer": "up",
  "rtt_ns": 250000,
  "nodes": [
    {
      "name": "tunnel",
      "received": 81920,
      "emitted": 81920,
      "metrics": [["datagrams_delivered", 40960], ["dropped", 0], ["pool_available", 4096], ["pool_misses", 0]]
    },
    {
      "name": "fragment",
      "received": 0,
      "emitted": 0,
      "metrics": [["frames_dropped", 0], ["dropped_too_large", 0], ["fragments_out", 326400]]
    }
  ]
}
```

| Field | Meaning |
|-------|---------|
| `hlc` | `physical_ns` and `logical` of the snapshot's HLC stamp. See [HLC timing](#hlc-timing). |
| `instance` | `general.instance`. |
| `peer` | `up` or `down`: the heartbeat peer's status when the snapshot was taken. See [Heartbeat](heartbeat.md). |
| `rtt_ns` | The last heartbeat round trip in nanoseconds; `null` until the first echo arrives. |
| `nodes` | One entry per node, in the order given in [Nodes](#nodes). |
| `nodes[].name` | The node name. |
| `nodes[].received`, `nodes[].emitted` | For `tunnel`, UDP datagrams received and sent. Function nodes report 0 for both. |
| `nodes[].metrics` | Pairs of name and unsigned count, in the order described below. |

### HLC timing

Each snapshot carries a hybrid logical clock (HLC) stamp. The physical part is wall-clock nanoseconds; the logical part orders stamps with the same physical time. Host clocks can disagree or jump, so use HLC stamps to order events across the link.

Every fragment and every heartbeat carries an HLC stamp, and the receiver observes it into its own process clock. A host's later stamps therefore compare higher than any stamp it has observed, which preserves happened-before order between packets.

Logs use wall-clock UTC. Scheduling and liveness use the monotonic clock, not the HLC. Rates are computed from HLC physical times (see [snout monitor](#snout-monitor)).

## Nodes

Each function on the send and receive paths publishes a node named after it; `tunnel` represents the UDP/TUN boundary. The send-side fairway tag has no counters and no node; on receive, `fairway_inspect` counts the tags it checks.

```mermaid
flowchart LR
    subgraph Send
        direction LR
        S1[tunnel] --> S2[fragment] --> S3[encrypt] --> S4[qcldpc_protect] --> S5[fairway tag] --> S6[UDP]
    end
    subgraph Receive
        direction LR
        R1[UDP] --> R2[fairway_inspect] --> R3[qcldpc_unprotect or qcldpc_check] --> R4[decrypt] --> R5[reassemble] --> R6[tunnel]
    end
```

Snapshots list the nodes in send-path then receive-path order: `tunnel`, `fragment`, `encrypt`, `qcldpc_protect`, `fairway_inspect`, `qcldpc_unprotect`, `qcldpc_check`, `decrypt`, `reassemble`. Every node is always present; none can be turned off.

### Order of the metrics in a node

A function node lists its metrics in this order:

1. `frames_dropped`: the sum of the node's drop reasons.
2. The drop reasons, one counter each, including zeros.
3. `dropped_unregistered`, only when nonzero. It counts drops with a reason the function did not register, which is a programming error.
4. The function's own metrics, such as `fragments_out`.

The `tunnel` node is not a function and has no `frames_dropped`. Its metrics are `datagrams_delivered`, `dropped`, the frame-pool counters, then the heartbeat counters.

### Drop reasons and metrics

| Node | Drop reasons | Metrics |
|------|--------------|---------|
| `tunnel` | `dropped` (all causes, not split) | `datagrams_delivered`, `dropped`, `pool_available`, `pool_misses`, `probes_sent`, `echoes_received`, `probes_lost` |
| `fragment` | `dropped_too_large`, `dropped_too_small`, `dropped_identity_exhausted`, `dropped_clock_exhausted`, `dropped_pool_exhausted` | `fragments_out` |
| `encrypt` | `dropped_auth`, `dropped_exhausted`, `dropped_malformed`, `dropped_randomness`, `dropped_replayed`, `dropped_too_large`, `dropped_too_short`, `dropped_unencrypted`, `invalid_config` | `encrypted` |
| `qcldpc_protect` | `dropped_too_long` | `protected`, `workers` |
| `fairway_inspect` | `dropped_bad_check` | `intact`, `damaged` |
| `qcldpc_unprotect` | `dropped_too_short` | `unprotected` |
| `qcldpc_check` | `dropped_too_long`, `dropped_too_short`, `dropped_uncorrectable` | `verified`, `corrected`, `workers` |
| `decrypt` | Same reasons as `encrypt` | `decrypted` |
| `reassemble` | `dropped_bad_marker`, `dropped_clock_exhausted`, `dropped_remote_clock`, `dropped_bad_version`, `dropped_bad_size`, `dropped_too_small`, `dropped_too_large`, `dropped_bad_len`, `dropped_contradiction`, `dropped_missing` | `frames_reassembled` |

`encrypt` and `decrypt` share one list of reasons. `dropped_auth` appears on `encrypt` but is only ever counted on `decrypt`, because sealing cannot fail authentication.

`dropped_contradiction` counts the fragments of a datagram discarded because they contradict each other. `dropped_missing` counts fragments evicted by the reassembly budget. See [Fragmentation protocol](fragmentation-protocol.md#decoder-rules-reassemblerpush).

`workers` is the number of threads sharing a QC-LDPC burst: the pool size set by `with_threads`, or 1 when the function works alone. The binary sets no pool, so it reads 1.

`verified` counts fragments the QC-LDPC check accepted, with or without repair. `corrected` counts repaired bit errors, so one fragment can add more than one.

## snout monitor

```sh
snout monitor /run/snoutwire/stats.json
snout monitor /run/snoutwire/stats.json --follow false
```

By default the command follows the snapshot. It reads the file every 100 ms and prints one line of compact JSON for the first snapshot (with an empty `rates` list) and then one line each time the snapshot's HLC changes. A line looks like this (snapshot shortened):

```json
{"snapshot":{"hlc":{"physical_ns":1795000001123456789,"logical":0},"instance":"snout-east-1","peer":"up","nodes":[]},"rates":[{"node":"tunnel","metric":"received","per_second":40178571.4}]}
```

Following runs until SIGINT or SIGTERM; a read or parse error ends it. With `--follow false`, the command pretty-prints the current snapshot and exits.

Each rate is `{"node", "metric", "per_second"}`. Rates cover `received`, `emitted` and every metric present on the same node in both snapshots. A rate is the counter difference divided by the time between the two HLC physical times. The list is empty if the new HLC is not later than the old one, or both have the same physical time. A counter that went down, for example after a restart, has a rate of 0, not a wrapped value.

## Log

Each line has the form `YYYYMMDD-HH:MM:SS.nnnnnnnnn LEVEL instance: message`, with a wall-clock UTC timestamp. Levels, from least to most verbose, are `error`, `warn`, `info` and `debug`. `log.level` sets the most verbose level written; `info` writes `error`, `warn` and `info`.

`log.sink` chooses where lines go:

| Sink | Where the lines go |
|------|--------------------|
| `stdout` | Standard output. |
| `file` | `log.path`, created if missing and appended to. If `log.rotate_bytes` is above 0, a write that would pass that size first rotates the file: `<path>` becomes `<path>.1`, `<path>.1` becomes `<path>.2`, and so on up to `log.keep` files. With `log.keep = 0` the file starts over in place. |
| `syslog` | The unix datagram socket `log.address` (default `/dev/log`), in `<PRI>snoutwire[pid]: message` format. Severity is 3 for `error`, 4 for `warn`, 6 for `info` and 7 for `debug`; the facility is `log.facility`. |
| `journal` | The journal's native socket `log.address` (default `/run/systemd/journal/socket`), with fields `PRIORITY`, `SYSLOG_IDENTIFIER=snoutwire` and `MESSAGE`. |

Failing to open the sink at start-up is fatal. A later write failure does not stop traffic: rejected lines are skipped and counted, and when the sink recovers the instance logs `log write recovered after N skipped lines` at `WARN`.

## Messages to watch

| Message | Level | Meaning |
|---------|-------|---------|
| `TUN NAME <-> UDP PEER; encryption and QC-LDPC mandatory; live snapshots at PATH` | INFO | Start-up, after the first snapshot is written. |
| `peer STATUS; live tunnel stats updated` | INFO | A snapshot was written. Once per `monitor.interval_ms`. |
| `restart required for ["SECTION", ...]; active transport and key unchanged` | WARN | A reload changed a section that only applies at start-up. |
| `reload failed: REASON` | ERROR | A SIGHUP reload was refused; nothing changed. |
| `log write recovered after N skipped lines` | WARN | The log sink accepts lines again. |
| `tunnel stopped` | INFO | SIGINT or SIGTERM was received and the final snapshot was written. |

See [Configuration](configuration.md) for the reload rules.

### Metrics to watch

| Metric | What a rise means |
|--------|-------------------|
| `dropped` (`tunnel`) | Datagrams dropped for any cause, such as invalid IP, a full pool or an oversized frame. |
| `pool_misses` (`tunnel`) | Requests that found the frame pool empty. The pool size is `general.frame_pool`. |
| `dropped_bad_marker`, `dropped_bad_size` (`reassemble`) | Fragments without the protocol decode marker, or with a length or index outside protocol limits. Possible causes include line noise or a foreign peer. |
| `damaged` (`fairway_inspect`) | Fragments that failed the fairway tag and went to the QC-LDPC check. Rising while `corrected` stays flat can indicate a noisy link. |
| `dropped_uncorrectable` (`qcldpc_check`) | Damaged fragments the QC-LDPC check could not repair. |
| `dropped_auth`, `dropped_replayed` (`decrypt`) | Fragments that failed authentication or were replays. |
| `dropped_missing`, `dropped_contradiction` (`reassemble`) | Fragments discarded from incomplete datagrams. |
| `peer` is `down` | Nothing valid has been heard from the heartbeat peer within `heartbeat.timeout_ms`. |
