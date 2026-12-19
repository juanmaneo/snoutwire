// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]

use std::io;
use std::process::ExitCode;

use clap::Parser;
use snoutwire::{Cli, Signals, run_command};

fn run() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let mut out = io::stdout().lock();
    run_command(cli.command, Signals::install, &mut out)?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("snoutwire: {error:#}");
            ExitCode::FAILURE
        }
    }
}
