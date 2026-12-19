# snoutwire-monitor

Reads and writes the monitoring snapshot, computes rates between two snapshots, and formats log timestamps. It has no threads or sockets; the binary calls it from its supervisor loop and from `snout monitor`.

**Exposes:**

- `Snapshot` (with `node` and `metric_count`) and `NodeSnapshot` (with `metric` and `all_metrics`): the snapshot schema.
- `SnapshotWriter` (`new`, `path`, `write`) and `read_snapshot`.
- `NODE_COUNTERS`: the two counters every node has, `received` and `emitted`.
- `Rate` (`node`, `metric`, `per_second`) and `rates_between`.
- `format_timestamp`: formats Unix nanoseconds as `YYYYMMDD-HH:MM:SS.nnnnnnnnn` (UTC) for the log.
- `MonitorError`: an I/O or format error.

**Snapshot schema:** `Snapshot` serializes to the JSON object described in [Schema](../../doc/monitoring.md#schema). The binary fills `hlc` from its `ProcessClock` when the snapshot is taken. A node's `metrics` keep the order the node reports them.

**Writing:** `SnapshotWriter::write` pretty-prints the snapshot and replaces the file atomically (see [Snapshot file](../../doc/monitoring.md#snapshot-file)). A temporary file left by a failed rename is overwritten by the next write.

**Rates:** `rates_between(old, new)` returns one `Rate` per counter present on the same node in both snapshots. The rules for empty lists and counters that went down are in [snout monitor](../../doc/monitoring.md#snout-monitor).

Used by `bins/snoutwire/src/build.rs` (snapshot nodes), `runtime.rs` (the supervisor writes snapshots), `monitor_cmd.rs` (`snout monitor`) and `log.rs` (log timestamps).

See [Drop reasons and metrics](../../doc/monitoring.md#drop-reasons-and-metrics) for the metrics each node reports.
