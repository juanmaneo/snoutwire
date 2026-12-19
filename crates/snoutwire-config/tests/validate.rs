// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use snoutwire_config::{Config, ConfigError, LogSink};

fn valid_with(edit: impl FnOnce(&mut Config)) -> Config {
    let mut config = Config::default();
    config.encrypt.key_file = "/etc/snoutwire/session.key".into();
    edit(&mut config);
    config
}

fn only(config: Config, key: &str, reason: &str) {
    assert_eq!(config.validate(), vec![ConfigError::invalid(key, reason)]);
}

#[test]
fn default_config_with_a_key_file_is_valid() {
    assert!(valid_with(|_| {}).validate().is_empty());
}

#[test]
fn default_config_without_a_key_file_needs_provisioning() {
    only(
        Config::default(),
        "encrypt.key_file",
        "explicit key provisioning is required",
    );
}

#[test]
fn empty_instance_is_rejected() {
    only(
        valid_with(|c| c.general.instance.clear()),
        "general.instance",
        "must not be empty",
    );
}

#[test]
fn frame_pool_bounds_are_inclusive() {
    for pool in [1024, 65536] {
        assert!(
            valid_with(|c| c.general.frame_pool = pool)
                .validate()
                .is_empty()
        );
    }
    for pool in [1023, 65537] {
        only(
            valid_with(|c| c.general.frame_pool = pool),
            "general.frame_pool",
            "must be 1024..=65536",
        );
    }
}

#[test]
fn max_datagram_bounds_follow_the_datagram_size_rule() {
    for max in [64, 9600] {
        assert!(
            valid_with(|c| c.fragmenter.max_datagram = max)
                .validate()
                .is_empty()
        );
    }
    for max in [63, 9601] {
        only(
            valid_with(|c| c.fragmenter.max_datagram = max),
            "fragmenter.max_datagram",
            "must be 64..=9600",
        );
    }
}

#[test]
fn tunnel_name_must_be_a_plain_interface_name() {
    only(
        valid_with(|c| c.tunnel.name.clear()),
        "tunnel.name",
        "must be a nonempty OS interface name without NUL",
    );
    only(
        valid_with(|c| c.tunnel.name = "snout\0".to_owned()),
        "tunnel.name",
        "must be a nonempty OS interface name without NUL",
    );
}

#[test]
fn prefix_is_bounded_by_the_address_family() {
    assert!(valid_with(|c| c.tunnel.prefix = 32).validate().is_empty());
    only(
        valid_with(|c| c.tunnel.prefix = 33),
        "tunnel.prefix",
        "invalid IP prefix length",
    );
    let v6 = |prefix: u8| {
        valid_with(|c| {
            c.tunnel.address = IpAddr::from(Ipv6Addr::LOCALHOST);
            c.tunnel.prefix = prefix;
        })
    };
    assert!(v6(128).validate().is_empty());
    only(v6(129), "tunnel.prefix", "invalid IP prefix length");
}

#[test]
fn peer_must_share_the_address_family_of_listen() {
    only(
        valid_with(|c| c.tunnel.peer = SocketAddr::from((Ipv6Addr::LOCALHOST, 7701))),
        "tunnel.peer",
        "must use the same address family as listen",
    );
}

#[test]
fn peer_must_be_a_unicast_endpoint_with_a_port() {
    let reason = "must be a unicast endpoint with a nonzero port";
    for peer in [
        SocketAddr::from(([127, 0, 0, 1], 0)),
        SocketAddr::from(([0, 0, 0, 0], 7701)),
        SocketAddr::from(([224, 0, 0, 1], 7701)),
    ] {
        only(valid_with(|c| c.tunnel.peer = peer), "tunnel.peer", reason);
    }
}

#[test]
fn peer_must_differ_from_listen() {
    only(
        valid_with(|c| {
            c.tunnel.listen = SocketAddr::from(([127, 0, 0, 1], 7701));
            c.tunnel.peer = c.tunnel.listen;
        }),
        "tunnel.peer",
        "must differ from listen",
    );
}

#[test]
fn stream_ids_must_differ() {
    only(
        valid_with(|c| c.encrypt.peer_stream_id = c.encrypt.stream_id),
        "encrypt.peer_stream_id",
        "directional stream IDs must differ to prevent reflection",
    );
}

#[test]
fn replay_window_must_be_a_power_of_two_in_range() {
    for width in [64, 1_048_576] {
        assert!(
            valid_with(|c| c.encrypt.replay_window = width)
                .validate()
                .is_empty()
        );
    }
    for width in [0, 3, 63, 96, 2_097_152] {
        only(
            valid_with(|c| c.encrypt.replay_window = width),
            "encrypt.replay_window",
            "must be a power of two from 64 to 1048576",
        );
    }
}

#[test]
fn heartbeat_period_must_be_positive() {
    only(
        valid_with(|c| c.heartbeat.period_ms = 0),
        "heartbeat.period_ms",
        "must be positive",
    );
}

#[test]
fn heartbeat_timeout_must_exceed_the_period() {
    only(
        valid_with(|c| {
            c.heartbeat.period_ms = 1000;
            c.heartbeat.timeout_ms = 1000;
        }),
        "heartbeat.timeout_ms",
        "must exceed period_ms",
    );
}

#[test]
fn monitor_interval_must_be_positive() {
    only(
        valid_with(|c| c.monitor.interval_ms = 0),
        "monitor.interval_ms",
        "must be positive",
    );
}

#[test]
fn monitor_snapshot_path_must_not_be_empty() {
    only(
        valid_with(|c| c.monitor.snapshot_path.clear()),
        "monitor.snapshot_path",
        "must not be empty",
    );
}

#[test]
fn file_sink_requires_a_path() {
    only(
        valid_with(|c| {
            c.log.sink = LogSink::File;
            c.log.path.clear();
        }),
        "log.path",
        "file sink requires a path",
    );
    assert!(
        valid_with(|c| {
            c.log.sink = LogSink::Stdout;
            c.log.path.clear();
        })
        .validate()
        .is_empty()
    );
}

#[test]
fn every_failing_check_is_reported_in_order() {
    let config = Config {
        general: snoutwire_config::General {
            instance: String::new(),
            ..Default::default()
        },
        ..Config::default()
    };
    assert_eq!(
        config.validate(),
        vec![
            ConfigError::invalid("general.instance", "must not be empty"),
            ConfigError::invalid("encrypt.key_file", "explicit key provisioning is required"),
        ]
    );
}
