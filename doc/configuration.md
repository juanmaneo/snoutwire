# Configuration

`snout run` reads one TOML file for a fixed-peer tunnel and validates it before opening any socket or interface; validation reports every problem, not just the first. Unset keys and sections take their defaults. Every section rejects unknown keys, so a misspelled or removed key makes the file fail to load. Fragmentation, the fairway tag, QC-LDPC protection, encryption and heartbeats are always on; no key turns them off.

## Commands

`snout example-config` prints a starting file. Check it with `snout check-config <file>`, which validates the file and reads the key file without opening a socket or interface, then start it with `snout run <file>`; SIGHUP reloads it (see [Reloading](#reloading)). All commands are in the [binary README](../bins/snoutwire/README.md#commands).

## A short example

```toml
[general]
instance = "site-a"

[tunnel]
name = "snout0"
address = "10.77.0.1"
prefix = 30
listen = "0.0.0.0:7700"
peer = "192.0.2.2:7700"

[encrypt]
key_file = "/etc/snoutwire/session.key"
stream_id = 1
peer_stream_id = 2
```

The addresses and key path are examples. The key file must hold exactly 32 binary bytes, identical at both ends, and should be readable only by the service. On the other end, swap `stream_id` and `peer_stream_id`.

## general

| Key | Default | Allowed | Meaning |
|-----|---------|---------|---------|
| `instance` | `"snoutwire"` | not empty | Name in log lines and snapshots. |
| `frame_pool` | 4096 | 1024 to 65536 | Slots in the frame pool, 12288 bytes each. |

## tunnel

| Key | Default | Allowed | Meaning |
|-----|---------|---------|---------|
| `name` | `"snout0"` | not empty, no NUL | Name of the TUN device. |
| `address` | `"10.77.0.1"` | an IP address | Address of the TUN device. |
| `prefix` | 30 | up to 32 for an IPv4 `address`, up to 128 for IPv6 | Prefix length of `address`. |
| `listen` | `"0.0.0.0:7700"` | `ip:port`, same family as `peer` | Local UDP address. |
| `peer` | `"127.0.0.1:7701"` | `ip:port` with a nonzero port; not unspecified (`0.0.0.0` or `::`), not multicast, same family as `listen`, not equal to `listen` | UDP address of the other end. |

The TUN device's MTU is `fragmenter.max_datagram`.

## fragmenter

| Key | Default | Allowed | Meaning |
|-----|---------|---------|---------|
| `max_datagram` | 1500 | 64 to 9600 | Largest client frame accepted, in bytes. Longer frames are dropped. |
| `padding` | `0xAC` | a byte (u8) | Filler between a fragment's payload and its tail. |

TOML accepts hex integers, so `padding` is written in hex, as in the example configuration: `padding = 0xAC`. Fragment size is not configurable; see [Fragmentation](features.md#fragmentation).

## encrypt

XChaCha20-Poly1305 seals every fragment.

| Key | Default | Allowed | Meaning |
|-----|---------|---------|---------|
| `key_file` | none, required | a file of exactly 32 binary bytes | The shared key. Read when the tunnel is built and by `check-config`. |
| `stream_id` | 1 | u32, not equal to `peer_stream_id` | Stream ID this end seals with. |
| `peer_stream_id` | 2 | u32, not equal to `stream_id` | Stream ID of the frames this end opens. |
| `replay_window` | 4096 | a power of two from 64 to 1048576 | Width of the replay window, kept in memory only. |

## heartbeat

Probes and echoes travel through the same encrypted pipeline as tunnel traffic, so they need no separate socket or `listen`/`peer` key.

| Key | Default | Allowed | Meaning |
|-----|---------|---------|---------|
| `period_ms` | 1000 | above 0 | Interval between probes. |
| `timeout_ms` | 3000 | more than `period_ms` | Time without a valid message from the peer before it counts as down. |

## monitor

| Key | Default | Allowed | Meaning |
|-----|---------|---------|---------|
| `snapshot_path` | `"/run/snoutwire/stats.json"` | not empty | Where the snapshot file is written. |
| `interval_ms` | 1000 | above 0 | Interval between snapshots. |

## log

| Key | Default | Allowed | Meaning |
|-----|---------|---------|---------|
| `level` | `"info"` | `error`, `warn`, `info`, `debug` | Lines at this level or more severe are written. Applies on reload. |
| `sink` | `"stdout"` | `stdout`, `file`, `syslog`, `journal` | Where lines go. See [Log](monitoring.md#log). |
| `path` | `"/var/log/snoutwire/snoutwire.log"` | not empty when `sink` is `file` | File written by the `file` sink. |
| `rotate_bytes` | 0 | any number | Rotate when a write would take the file past this size. 0 turns rotation off. |
| `keep` | 5 | u8 | Rotated files kept. With 0, the file starts over in place. |
| `address` | unset | a socket path | Socket of the `syslog` and `journal` sinks (defaults `/dev/log` and `/run/systemd/journal/socket`). An unusable path stops the start. |
| `facility` | `"daemon"` | `user`, `daemon`, `local0` to `local7` | Syslog facility. |

## Reloading

On `SIGHUP`, the process re-reads the file passed to `snout run` and validates it with the startup checks. It does not re-read the key file.

* A file that fails to load or validate is refused: the process logs ERROR `reload failed: <reason>` and nothing changes. Multiple problems are joined with line breaks.
* `log.level` takes effect at once, with no log line.
* Any other section that differs from the configuration the process started with is named in one WARN line, `restart required for ["general", ...]; active transport and key unchanged`, and keeps its running value until restart. Section names are `general`, `tunnel`, `fragmenter`, `encrypt`, `heartbeat`, `monitor` and `log` (compared without `level`).
* The comparison is always with the started configuration, so the WARN line repeats on every reload while the file still differs.
* A reload that changes only `log.level`, or nothing, logs nothing.

## Not checked by validation

These keys get type checks only, with no range or consistency checks: `tunnel.address`, `fragmenter.padding`, `log.level`, `log.sink`, `log.rotate_bytes`, `log.keep`, `log.address` and `log.facility`. `tunnel.listen` and `encrypt.stream_id` are checked only against `tunnel.peer` and `encrypt.peer_stream_id`. The contents of `encrypt.key_file` are checked when the key is read, not during validation.
