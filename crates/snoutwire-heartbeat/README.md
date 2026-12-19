# snoutwire-heartbeat

Encodes and decodes the 22-byte heartbeat message and tracks when a peer was last heard. It has no sockets, clock or keys: the binary sends messages through the tunnel and passes times in. Probes, echoes, round-trip times and counters are kept in the binary (`bins/snoutwire/src/heartbeat.rs`).

**Exposes:**

- `Message` (`kind`, `sequence`, `hlc`), with `encode` and `decode`.
- `Kind` (`Probe`, `Echo`).
- `MESSAGE_LEN` (22) and `VERSION` (1).
- `Peer` (`new`, `heard`, `status`) and `PeerStatus` (`Up`, `Down`).
- `HeartbeatError`: `BadLength { expected, got }`, `BadVersion(u8)` or `BadKind(u8)`.

**Layout:** see [Message](../../doc/heartbeat.md#message). `encode` writes the stamp with `Hlc::to_be_bytes`.

**Decoding:** `Message::decode` checks the length, then the version, then the kind, then reads the stamp. The message has no authentication of its own; the tunnel's encryption authenticates the datagram before the binary decodes it.

**Liveness:** `Peer::new(timeout_ns)` starts with nothing heard. `Peer::heard(now_ns)` records a heartbeat. `Peer::status(now_ns)` is `Up` if the last heartbeat is less than `timeout_ns` old, and `Down` otherwise, including before the first one.

The send period and timeout come from `[heartbeat]`. See [Heartbeat](../../doc/heartbeat.md).
