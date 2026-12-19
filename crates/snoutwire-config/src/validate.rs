// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use crate::{Config, ConfigError, LogSink};
use snoutwire_fragmenter::{MAX_DATAGRAM_SIZE, MIN_DATAGRAM_SIZE};

impl Config {
    #[must_use]
    pub fn validate(&self) -> Vec<ConfigError> {
        let mut errors = Vec::new();
        let mut check = |ok: bool, key: &str, reason: &str| {
            if !ok {
                errors.push(ConfigError::invalid(key, reason));
            }
        };
        check(
            !self.general.instance.is_empty(),
            "general.instance",
            "must not be empty",
        );
        check(
            (1024..=65536).contains(&self.general.frame_pool),
            "general.frame_pool",
            "must be 1024..=65536",
        );
        check(
            (MIN_DATAGRAM_SIZE..=MAX_DATAGRAM_SIZE).contains(&self.fragmenter.max_datagram),
            "fragmenter.max_datagram",
            &format!("must be {MIN_DATAGRAM_SIZE}..={MAX_DATAGRAM_SIZE}"),
        );
        check(
            !self.tunnel.name.is_empty() && !self.tunnel.name.contains('\0'),
            "tunnel.name",
            "must be a nonempty OS interface name without NUL",
        );
        check(
            self.tunnel.prefix
                <= if self.tunnel.address.is_ipv4() {
                    32
                } else {
                    128
                },
            "tunnel.prefix",
            "invalid IP prefix length",
        );
        check(
            self.tunnel.listen.is_ipv4() == self.tunnel.peer.is_ipv4(),
            "tunnel.peer",
            "must use the same address family as listen",
        );
        check(
            self.tunnel.peer.port() != 0
                && !self.tunnel.peer.ip().is_unspecified()
                && !self.tunnel.peer.ip().is_multicast(),
            "tunnel.peer",
            "must be a unicast endpoint with a nonzero port",
        );
        check(
            self.tunnel.peer != self.tunnel.listen,
            "tunnel.peer",
            "must differ from listen",
        );
        check(
            !self.encrypt.key_file.as_os_str().is_empty(),
            "encrypt.key_file",
            "explicit key provisioning is required",
        );
        check(
            self.encrypt.stream_id != self.encrypt.peer_stream_id,
            "encrypt.peer_stream_id",
            "directional stream IDs must differ to prevent reflection",
        );
        let width = self.encrypt.replay_window;
        check(
            width.is_power_of_two() && (64..=1048576).contains(&width),
            "encrypt.replay_window",
            "must be a power of two from 64 to 1048576",
        );
        check(
            self.heartbeat.period_ms > 0,
            "heartbeat.period_ms",
            "must be positive",
        );
        check(
            self.heartbeat.timeout_ms > self.heartbeat.period_ms,
            "heartbeat.timeout_ms",
            "must exceed period_ms",
        );
        check(
            self.monitor.interval_ms > 0,
            "monitor.interval_ms",
            "must be positive",
        );
        check(
            !self.monitor.snapshot_path.as_os_str().is_empty(),
            "monitor.snapshot_path",
            "must not be empty",
        );
        check(
            self.log.sink != LogSink::File || !self.log.path.as_os_str().is_empty(),
            "log.path",
            "file sink requires a path",
        );
        errors
    }
}
