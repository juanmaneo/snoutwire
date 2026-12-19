// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
#[path = "common/config.rs"]
mod config;
#[path = "common/paths.rs"]
mod paths;
use clap::Parser;
use snoutwire::{AppError, Cli, Command, Signals, execute, run_command};
#[test]
fn monitoring_is_live_by_default() {
    let cli = Cli::try_parse_from(["snout", "monitor", "stats.json"]).expect("parse");
    assert!(matches!(cli.command, Command::Monitor { follow: true, .. }));
    let cli = Cli::try_parse_from(["snout", "monitor", "stats.json", "--follow", "false"])
        .expect("parse");
    assert!(matches!(
        cli.command,
        Command::Monitor { follow: false, .. }
    ));
}
#[test]
fn run_cores_and_monitor_commands_report_their_failures() {
    let dir = paths::temp_dir("cli-fail").expect("dir");
    let missing = dir.join("absent");
    let signals = Signals::default();
    let mut out = Vec::new();
    assert!(
        execute(
            Command::Run {
                config: missing.clone()
            },
            &signals,
            &mut out
        )
        .is_err(),
        "run must fail on a missing configuration file"
    );
    assert!(
        execute(
            Command::Cores {
                workers: 1,
                rounds: 0,
                matrix: false
            },
            &signals,
            &mut out
        )
        .is_err(),
        "cores must fail on zero rounds"
    );
    assert!(
        execute(
            Command::Monitor {
                snapshot: missing,
                follow: false
            },
            &signals,
            &mut out
        )
        .is_err(),
        "monitor must fail on a missing snapshot"
    );
}

#[test]
fn check_config_requires_readable_key() {
    let mut config = config::memory_config().expect("config");
    let file = paths::temp_dir("cli").expect("dir").join("config.toml");
    std::fs::write(&file, toml::to_string(&config).expect("toml")).expect("write");
    let mut out = Vec::new();
    execute(
        Command::CheckConfig {
            config: file.clone(),
        },
        &Signals::default(),
        &mut out,
    )
    .expect("valid config");
    config.encrypt.key_file = file.with_extension("absent");
    std::fs::write(&file, toml::to_string(&config).expect("toml")).expect("write");
    assert!(
        execute(
            Command::CheckConfig { config: file },
            &Signals::default(),
            &mut out
        )
        .is_err()
    );
}

fn install_failure() -> Result<Signals, AppError> {
    Err(AppError::Heartbeat("signal setup failed".into()))
}

#[test]
fn run_command_propagates_signal_install_failure_without_running_command() {
    let mut out = Vec::new();
    let error = run_command(Command::ExampleConfig, install_failure, &mut out)
        .expect_err("signal installation should fail");
    assert!(matches!(error, AppError::Heartbeat(message) if message == "signal setup failed"));
    assert!(
        out.is_empty(),
        "command must not execute after install fails"
    );
}

#[test]
fn check_config_reports_invalid_config_and_output_writer_errors() {
    let mut config = config::memory_config().expect("config");
    let dir = paths::temp_dir("cli-invalid-config").expect("dir");
    let file = dir.join("config.toml");
    config.fragmenter.max_datagram = 0;
    std::fs::write(&file, toml::to_string(&config).expect("toml")).expect("write");
    let error = execute(
        Command::CheckConfig {
            config: file.clone(),
        },
        &Signals::default(),
        &mut Vec::new(),
    )
    .expect_err("invalid configuration");
    assert!(
        matches!(error, AppError::Config(message) if message.contains("fragmenter.max_datagram"))
    );

    config.fragmenter.max_datagram = 1500;
    std::fs::write(&file, toml::to_string(&config).expect("toml")).expect("write");
    let error = execute(
        Command::CheckConfig { config: file },
        &Signals::default(),
        &mut FailingWriter,
    )
    .expect_err("output failure");
    assert!(matches!(error, AppError::Io(message) if message.contains("writer failed")));
}

struct FailingWriter;

impl std::io::Write for FailingWriter {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("writer failed"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn private_join_identity_and_revocation_commands_dispatch() {
    let dir = paths::temp_dir("cli-policy").expect("dir").join("node");
    let secret = snoutwire_group::Secret::generate().to_string();
    let mut out = Vec::new();
    snoutwire::cli::execute_with_input(
        Command::Init {
            dir: dir.clone(),
            join: Some("-".into()),
        },
        &Signals::default(),
        &mut out,
        &mut secret.as_bytes(),
    )
    .expect("join from input");
    assert!(!String::from_utf8_lossy(&out).contains(&secret));
    execute(
        Command::Identity { dir: dir.clone() },
        &Signals::default(),
        &mut out,
    )
    .expect("identity");
    execute(
        Command::Revoke {
            dir,
            key: "ab".repeat(32),
        },
        &Signals::default(),
        &mut out,
    )
    .expect("revocation");
}

#[test]
fn init_and_up_run_the_vpn_commands() {
    let dir = paths::temp_dir("cli-vpn").expect("dir").join("node");
    let mut out = Vec::new();
    execute(
        Command::Init {
            dir: dir.clone(),
            join: None,
        },
        &Signals::default(),
        &mut out,
    )
    .expect("the node is initialised");
    assert!(String::from_utf8_lossy(&out).contains("new group "));
    let error = execute(
        Command::Up {
            dir: dir.join("absent"),
            tun: "snout0".into(),
            port: 51820,
            bootstrap: Vec::new(),
            endpoints: Vec::new(),
            stun: None,
            ipv6: false,
            name: None,
            debug: false,
            resolved: true,
        },
        &Signals::default(),
        &mut out,
    )
    .expect_err("there is no node identity in the directory");
    assert!(matches!(error, AppError::Vpn(message) if message.contains("snout init")));
}

#[test]
fn vpn_defaults_to_ipv4_and_the_public_bootstrap_with_ipv6_opt_in() {
    let parsed = Cli::try_parse_from(["snout", "up"]).expect("defaults");
    assert!(matches!(
        parsed.command,
        Command::Up { ipv6: false, bootstrap, .. } if bootstrap.is_empty()
    ));
    let parsed = Cli::try_parse_from(["snout", "up", "--ipv6"]).expect("IPv6");
    assert!(matches!(parsed.command, Command::Up { ipv6: true, .. }));
    let parsed = Cli::try_parse_from(["snout", "up"]).expect("defaults");
    assert!(matches!(
        parsed.command,
        Command::Up {
            resolved: false,
            ..
        }
    ));
    let parsed = Cli::try_parse_from(["snout", "up", "--resolved"]).expect("resolved");
    assert!(matches!(parsed.command, Command::Up { resolved: true, .. }));
    let hub = "/ip4/192.0.2.1/tcp/4001/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN";
    let parsed =
        Cli::try_parse_from(["snout", "up", "--bootstrap", hub]).expect("a bootstrap peer");
    assert!(matches!(
        parsed.command,
        Command::Up { bootstrap, .. } if bootstrap.len() == 1 && bootstrap[0].to_string() == hub
    ));
    assert!(Cli::try_parse_from(["snout", "up", "--bootstrap", "not an address"]).is_err());
}

#[test]
fn the_hub_and_the_worker_parse_their_options() {
    let parsed = Cli::try_parse_from(["snout", "hub"]).expect("defaults");
    assert!(matches!(
        parsed.command,
        Command::Hub { port: 4001, bootstrap, .. } if bootstrap.is_empty()
    ));
    let parsed = Cli::try_parse_from([
        "snout",
        "__ipfs-worker",
        "--parent",
        "1",
        "--repo",
        "/r",
        "--exclude",
        "10.1.0.0/16",
        "--exclude",
        "fd00::/64",
    ])
    .expect("worker");
    assert!(matches!(
        parsed.command,
        Command::IpfsWorker { parent: 1, exclude, bootstrap, .. }
            if exclude.len() == 2 && bootstrap.is_empty()
    ));
    assert!(
        Cli::try_parse_from([
            "snout",
            "__ipfs-worker",
            "--parent",
            "1",
            "--repo",
            "/r",
            "--exclude",
            "10.1.0.0/33",
        ])
        .is_err()
    );
}
