// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]

use std::env;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use xtask::{Cli, DryRunner, ProcessRunner, environment, execute};

fn variable(name: &str) -> Option<String> {
    env::var_os(name).map(|value| value.to_string_lossy().into_owned())
}

// Cargo tells the binary where its manifest is; the workspace root is one
// level up, whatever directory the developer invoked `cargo xtask` from.
fn workspace_root() -> PathBuf {
    variable("CARGO_MANIFEST_DIR")
        .and_then(|dir| Path::new(&dir).parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn run(cli: &Cli) -> anyhow::Result<()> {
    let env = environment(
        variable("CONTAINER_ENGINE"),
        variable("SNOUTWIRE_IMAGE"),
        workspace_root(),
        io::stdin().is_terminal(),
    )?;
    let mut out = io::stdout().lock();
    if cli.dry_run {
        execute(&cli.command, &mut DryRunner::new(&mut out), &env)?;
    } else {
        execute(&cli.command, &mut ProcessRunner::new(&mut out), &env)?;
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(&Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("xtask: {error:#}");
            ExitCode::FAILURE
        }
    }
}
