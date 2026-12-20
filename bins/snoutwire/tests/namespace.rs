// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
#![cfg(target_os = "linux")]
#[path = "common/config.rs"]
mod config;
#[path = "common/paths.rs"]
mod paths;
#[path = "common/wait.rs"]
mod wait;

use std::process::{Command, Stdio};

use snoutwire_config::Config;
use wait::wait_until;

fn namespaces_available() -> bool {
    Command::new("unshare")
        .args(["-Urn", "true"])
        .status()
        .is_ok_and(|status| status.success())
}

fn kill(signal: &str, pid: u32) -> bool {
    Command::new("kill")
        .args([signal, &pid.to_string()])
        .status()
        .is_ok_and(|status| status.success())
}

#[test]
fn the_real_tunnel_starts_publishes_reloads_and_stops_in_a_namespace() {
    if !namespaces_available() {
        return;
    }
    let mut config: Config = config::memory_config().expect("config");
    config.tunnel.listen = "0.0.0.0:41000".parse().expect("listen address");
    // The wildcard listener also receives its own loopback heartbeat.
    config.tunnel.peer = "127.0.0.1:41000".parse().expect("peer address");
    let dir = paths::temp_dir("namespace").expect("dir");
    let file = dir.join("config.toml");
    let log = dir.join("runtime.log");
    std::fs::write(&file, toml::to_string(&config).expect("toml")).expect("write");

    let mut child = Command::new("unshare")
        .args([
            "-Urn",
            "sh",
            "-c",
            "ip link set lo up && exec \"$0\" run \"$1\"",
        ])
        .arg(env!("CARGO_BIN_EXE_snout"))
        .arg(&file)
        .stdout(std::fs::File::create(&log).expect("open runtime log"))
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn");
    let published = wait_until(|| config.monitor.snapshot_path.exists());

    std::fs::write(&file, "invalid = [").expect("write malformed reload config");
    let rejected = published
        && kill("-HUP", child.id())
        && wait_until(|| {
            std::fs::read_to_string(&log)
                .expect("read runtime log")
                .contains("reload failed:")
        });

    config.log.level = snoutwire_config::LogLevel::Debug;
    config.fragmenter.max_datagram = 1280;
    std::fs::write(&file, toml::to_string(&config).expect("toml")).expect("write");
    let reloaded = rejected
        && kill("-HUP", child.id())
        && wait_until(|| {
            std::fs::read_to_string(&log)
                .expect("read runtime log")
                .contains("restart required for [\"fragmenter\"]")
        });
    let terminated = kill("-TERM", child.id());
    let status = child.wait().expect("wait");
    assert!(published, "the tunnel must publish a first snapshot");
    assert!(rejected, "the tunnel must report a malformed reload");
    assert!(reloaded, "the tunnel must process SIGHUP before shutdown");
    assert!(terminated, "SIGTERM must be delivered");
    assert!(status.success(), "the tunnel must stop cleanly: {status}");
}
