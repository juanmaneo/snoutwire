// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use clap::Parser;
use xtask::{Cli, DryRunner, tasks};

#[test]
fn removed_vendor_tasks_are_not_commands() {
    for command in ["dpdk-nics", "c-check", "hw-test", "bench"] {
        assert!(Cli::try_parse_from(["xtask", command]).is_err());
    }
}

#[test]
fn network_test_invocation_forwards_harness_arguments() {
    let mut output = Vec::new();
    tasks::network_test(
        &mut DryRunner::new(&mut output),
        &["--nocapture".to_owned()],
    )
    .expect("the dry runner writes the command");
    let output = String::from_utf8(output).expect("commands are UTF-8");
    assert!(output.contains("cargo test --package snoutwire-nic-drivers -- --nocapture"));
    assert_eq!(output.lines().count(), 1);
}
