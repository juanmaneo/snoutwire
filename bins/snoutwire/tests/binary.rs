// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
use std::process::Command;
#[test]
fn sandbox_worker_is_hidden_and_refuses_an_unexpected_supervisor() {
    let output = Command::new(env!("CARGO_BIN_EXE_snout"))
        .arg("--help")
        .output()
        .expect("help");
    assert!(output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("__ipfs-worker"));
    let output = Command::new(env!("CARGO_BIN_EXE_snout"))
        .args([
            "__ipfs-worker",
            "--parent",
            "0",
            "--repo",
            "/nonexistent/repo",
        ])
        .output()
        .expect("worker");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("supervisor exited"));
}

#[test]
fn example_is_available_and_missing_config_fails_closed() {
    let output = Command::new(env!("CARGO_BIN_EXE_snout"))
        .arg("example-config")
        .output()
        .expect("run");
    assert!(output.status.success());
    assert_eq!(
        output.stdout,
        snoutwire_config::Config::example().as_bytes()
    );
    let output = Command::new(env!("CARGO_BIN_EXE_snout"))
        .args(["check-config", "/nonexistent/snout.toml"])
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(1));
}
