// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process;

use snoutwire_config::{
    Config, ConfigError, Encrypt, Facility, Fragmenter, General, Heartbeat, Log, LogLevel, LogSink,
    Monitor, Tunnel,
};

const FULL: &str = r#"
[general]
instance = "edge-1"
frame_pool = 8192

[tunnel]
name = "snout1"
address = "10.88.0.2"
prefix = 24
listen = "0.0.0.0:7800"
peer = "198.51.100.7:7800"

[fragmenter]
max_datagram = 9000
padding = 0x55

[encrypt]
key_file = "/var/lib/snoutwire/key.bin"
stream_id = 7
peer_stream_id = 8
replay_window = 1024

[heartbeat]
period_ms = 500
timeout_ms = 2000

[monitor]
snapshot_path = "/tmp/stats.json"
interval_ms = 250

[log]
level = "debug"
sink = "file"
path = "/var/log/snout.log"
rotate_bytes = 1048576
keep = 3
address = "/dev/log"
facility = "local7"
"#;

fn expected_full() -> Config {
    Config {
        general: General {
            instance: "edge-1".to_owned(),
            frame_pool: 8192,
        },
        tunnel: Tunnel {
            name: "snout1".to_owned(),
            address: IpAddr::from([10, 88, 0, 2]),
            prefix: 24,
            listen: SocketAddr::from(([0, 0, 0, 0], 7800)),
            peer: SocketAddr::from(([198, 51, 100, 7], 7800)),
        },
        fragmenter: Fragmenter {
            max_datagram: 9000,
            padding: 0x55,
        },
        encrypt: Encrypt {
            key_file: PathBuf::from("/var/lib/snoutwire/key.bin"),
            stream_id: 7,
            peer_stream_id: 8,
            replay_window: 1024,
        },
        heartbeat: Heartbeat {
            period_ms: 500,
            timeout_ms: 2000,
        },
        monitor: Monitor {
            snapshot_path: PathBuf::from("/tmp/stats.json"),
            interval_ms: 250,
        },
        log: Log {
            level: LogLevel::Debug,
            sink: LogSink::File,
            path: PathBuf::from("/var/log/snout.log"),
            rotate_bytes: 1_048_576,
            keep: 3,
            address: Some(PathBuf::from("/dev/log")),
            facility: Facility::Local7,
        },
    }
}

fn parse_error(text: &str) -> bool {
    matches!(text.parse::<Config>(), Err(ConfigError::Parse(_)))
}

#[test]
fn empty_document_is_the_default_configuration() {
    assert_eq!("".parse::<Config>(), Ok(Config::default()));
}

#[test]
fn full_document_sets_every_field() {
    assert_eq!(FULL.parse::<Config>(), Ok(expected_full()));
}

#[test]
fn every_log_level_spelling_parses() {
    for (name, level) in [
        ("error", LogLevel::Error),
        ("warn", LogLevel::Warn),
        ("info", LogLevel::Info),
        ("debug", LogLevel::Debug),
    ] {
        let config: Config = format!("[log]\nlevel = \"{name}\"")
            .parse()
            .expect("valid level");
        assert_eq!(config.log.level, level);
    }
}

#[test]
fn every_log_sink_spelling_parses() {
    for (name, sink) in [
        ("stdout", LogSink::Stdout),
        ("file", LogSink::File),
        ("syslog", LogSink::Syslog),
        ("journal", LogSink::Journal),
    ] {
        let config: Config = format!("[log]\nsink = \"{name}\"")
            .parse()
            .expect("valid sink");
        assert_eq!(config.log.sink, sink);
    }
}

#[test]
fn every_facility_spelling_parses() {
    for (name, facility) in [
        ("user", Facility::User),
        ("daemon", Facility::Daemon),
        ("local0", Facility::Local0),
        ("local1", Facility::Local1),
        ("local2", Facility::Local2),
        ("local3", Facility::Local3),
        ("local4", Facility::Local4),
        ("local5", Facility::Local5),
        ("local6", Facility::Local6),
        ("local7", Facility::Local7),
    ] {
        let config: Config = format!("[log]\nfacility = \"{name}\"")
            .parse()
            .expect("valid facility");
        assert_eq!(config.log.facility, facility);
    }
}

#[test]
fn unknown_top_level_table_is_rejected() {
    assert!(parse_error("[features]\nencrypt = true"));
    assert!(parse_error("bogus = 1"));
}

#[test]
fn unknown_key_in_each_table_is_rejected() {
    for table in [
        "general",
        "tunnel",
        "fragmenter",
        "encrypt",
        "heartbeat",
        "monitor",
        "log",
    ] {
        assert!(
            parse_error(&format!("[{table}]\nbogus = 1")),
            "[{table}] must reject unknown keys"
        );
    }
}

#[test]
fn removed_keys_are_hard_errors() {
    for text in [
        "[fragmenter]\nmax_frame = 1500",
        "[encrypt]\nkey_hex = \"00\"",
        "[general]\nmode = \"aware\"",
        "[heartbeat]\npeer = \"192.0.2.2:7700\"",
        "[nic]\nqueue = 0",
        "[plr]\nrate_pps = 10",
        "[protect]\nmode = \"qcldpc\"",
        "[dpdk]\nhugepages = 1",
    ] {
        assert!(parse_error(text), "{text:?} must be rejected");
    }
}

#[test]
fn wrong_value_types_and_spellings_are_rejected() {
    for text in [
        "[general]\nframe_pool = \"many\"",
        "[tunnel]\naddress = \"not-an-ip\"",
        "[log]\nlevel = \"trace\"",
        "[log]\nsink = \"udp\"",
        "[log]\nfacility = \"kern\"",
    ] {
        assert!(parse_error(text), "{text:?} must be rejected");
    }
}

fn temp_file(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("snoutwire-config-{}-{name}", process::id()))
}

#[test]
fn load_reads_and_parses_a_file() {
    let path = temp_file("load.toml");
    fs::write(&path, "[general]\ninstance = \"from-file\"\n").expect("write temp config");
    let loaded = Config::load(&path);
    fs::remove_file(&path).expect("remove temp config");
    assert_eq!(loaded.expect("loads").general.instance, "from-file");
}

#[test]
fn load_reports_invalid_toml_as_a_parse_error() {
    let path = temp_file("invalid.toml");
    fs::write(&path, "[general\n").expect("write temp config");
    let loaded = Config::load(&path);
    fs::remove_file(&path).expect("remove temp config");
    assert!(matches!(loaded, Err(ConfigError::Parse(_))));
}

#[test]
fn load_reports_a_missing_file_as_an_io_error() {
    let loaded = Config::load(temp_file("missing.toml"));
    assert!(matches!(loaded, Err(ConfigError::Io(_))));
}
