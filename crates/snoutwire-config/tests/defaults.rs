// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use snoutwire_config::{
    Config, Encrypt, Facility, Fragmenter, General, Heartbeat, Log, LogLevel, LogSink, Monitor,
    Tunnel,
};

#[test]
fn default_config_matches_the_documented_values() {
    let config = Config::default();
    assert_eq!(
        config.general,
        General {
            instance: "snoutwire".to_owned(),
            frame_pool: 4096,
        }
    );
    assert_eq!(
        config.tunnel,
        Tunnel {
            name: "snout0".to_owned(),
            address: IpAddr::from([10, 77, 0, 1]),
            prefix: 30,
            listen: SocketAddr::from(([0, 0, 0, 0], 7700)),
            peer: SocketAddr::from(([127, 0, 0, 1], 7701)),
        }
    );
    assert_eq!(
        config.fragmenter,
        Fragmenter {
            max_datagram: 1500,
            padding: 0xAC,
        }
    );
    assert_eq!(
        config.encrypt,
        Encrypt {
            key_file: PathBuf::new(),
            stream_id: 1,
            peer_stream_id: 2,
            replay_window: 4096,
        }
    );
    assert_eq!(
        config.heartbeat,
        Heartbeat {
            period_ms: 1000,
            timeout_ms: 3000,
        }
    );
    assert_eq!(
        config.monitor,
        Monitor {
            snapshot_path: "/run/snoutwire/stats.json".into(),
            interval_ms: 1000,
        }
    );
    assert_eq!(
        config.log,
        Log {
            level: LogLevel::Info,
            sink: LogSink::Stdout,
            path: "/var/log/snoutwire/snoutwire.log".into(),
            rotate_bytes: 0,
            keep: 5,
            address: None,
            facility: Facility::Daemon,
        }
    );
}

#[test]
fn enum_defaults_are_the_documented_ones() {
    assert_eq!(LogLevel::default(), LogLevel::Info);
    assert_eq!(LogSink::default(), LogSink::Stdout);
    assert_eq!(Facility::default(), Facility::Daemon);
}

#[test]
fn log_levels_run_from_error_to_debug() {
    assert!(LogLevel::Error < LogLevel::Warn);
    assert!(LogLevel::Warn < LogLevel::Info);
    assert!(LogLevel::Info < LogLevel::Debug);
}

#[test]
fn facility_codes_are_the_syslog_numbers() {
    let codes = [
        (Facility::User, 1),
        (Facility::Daemon, 3),
        (Facility::Local0, 16),
        (Facility::Local1, 17),
        (Facility::Local2, 18),
        (Facility::Local3, 19),
        (Facility::Local4, 20),
        (Facility::Local5, 21),
        (Facility::Local6, 22),
        (Facility::Local7, 23),
    ];
    for (facility, code) in codes {
        assert_eq!(facility.code(), code);
    }
}
