// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use snoutwire_config::{Config, LogLevel, LogSink};

fn example() -> Config {
    Config::example()
        .parse()
        .expect("the bundled example parses")
}

#[test]
fn example_is_the_documented_configuration() {
    let config = example();
    assert_eq!(config.general.instance, "snoutwire");
    assert_eq!(config.general.frame_pool, 4096);
    assert_eq!(config.tunnel.name, "snout0");
    assert_eq!(config.tunnel.address, IpAddr::from([10, 77, 0, 1]));
    assert_eq!(config.tunnel.prefix, 30);
    assert_eq!(config.tunnel.listen, SocketAddr::from(([0, 0, 0, 0], 7700)));
    assert_eq!(config.tunnel.peer, SocketAddr::from(([192, 0, 2, 2], 7700)));
    assert_eq!(config.fragmenter.max_datagram, 1500);
    assert_eq!(config.fragmenter.padding, 0xAC);
    assert_eq!(
        config.encrypt.key_file,
        PathBuf::from("/etc/snoutwire/session.key")
    );
    assert_eq!(config.encrypt.stream_id, 1);
    assert_eq!(config.encrypt.peer_stream_id, 2);
    assert_eq!(config.encrypt.replay_window, 4096);
    assert_eq!(config.heartbeat.period_ms, 1000);
    assert_eq!(config.heartbeat.timeout_ms, 3000);
    assert_eq!(
        config.monitor.snapshot_path,
        PathBuf::from("/run/snoutwire/stats.json")
    );
    assert_eq!(config.monitor.interval_ms, 1000);
    assert_eq!(config.log.level, LogLevel::Info);
    assert_eq!(config.log.sink, LogSink::Stdout);
}

#[test]
fn example_validates_with_its_key_file_named() {
    assert!(example().validate().is_empty());
}
