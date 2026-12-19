// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use clap::{Parser, Subcommand};

use crate::clean;
use crate::error::XtaskError;
use crate::exec::Runner;
use crate::tasks::{self, Environment};

#[derive(Debug, Parser)]
#[command(
    name = "cargo xtask",
    about = "Project automation: quality gates, coverage, proofs, security audit, documentation, OS network tests, clean-up and the development container"
)]
pub struct Cli {
    #[arg(
        long,
        global = true,
        help = "Print the commands instead of running them"
    )]
    pub dry_run: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Clone, Debug, PartialEq, Subcommand)]
pub enum Command {
    #[command(
        about = "Every quality gate, in order: security audit, banned words, formatting, lints, tests, the coverage gate and the proofs"
    )]
    Ci {
        #[arg(
            long,
            help = "Fail instead of installing cargo-audit, cargo-deny or Creusot when one is missing"
        )]
        no_install: bool,
        #[arg(
            long,
            help = "Stop after the coverage gate: the proofs need more time than a hosted runner offers, so continuous integration leaves them to `cargo xtask proof`"
        )]
        skip_proofs: bool,
    },
    #[command(about = "100 % line, region and function coverage for production code")]
    Coverage {
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            help = "Extra cargo-llvm-cov arguments, e.g. --lcov --output-path lcov.info"
        )]
        extra: Vec<String>,
    },
    #[command(about = "Prove the Creusot contracts, installing Creusot on first use")]
    Proof {
        #[arg(long, help = "Fail instead of installing Creusot when it is missing")]
        no_install: bool,
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            help = "Extra cargo creusot arguments, e.g. insert_slice"
        )]
        extra: Vec<String>,
    },
    #[command(
        about = "Audit the dependency tree: RustSec advisories, licenses, duplicates and sources, installing cargo-audit and cargo-deny on first use"
    )]
    SecurityAudit {
        #[arg(
            long,
            help = "Fail instead of installing cargo-audit or cargo-deny when one is missing"
        )]
        no_install: bool,
    },
    #[command(
        about = "Build the PDF documentation from every Markdown file, installing typst on first use"
    )]
    Doc {
        #[arg(long, help = "Fail instead of installing typst when it is missing")]
        no_install: bool,
    },
    #[command(about = "Run OS UDP loopback endpoint tests (no special privileges)")]
    NetworkTest {
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            help = "Extra test harness arguments, e.g. --nocapture"
        )]
        extra: Vec<String>,
    },
    #[command(about = "Remove stray coverage profiles (*.profraw) from the source tree")]
    Clean {
        #[arg(
            long,
            help = "Also run `cargo clean` and remove what Creusot generated under proofs/creusot"
        )]
        all: bool,
    },
    #[command(
        about = "Run a command (default: a shell) in the development container, built on demand"
    )]
    Dev {
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            help = "Command to run inside the container"
        )]
        command: Vec<String>,
    },
}

pub fn execute(
    command: &Command,
    runner: &mut dyn Runner,
    env: &Environment,
) -> Result<(), XtaskError> {
    match command {
        Command::Ci {
            no_install,
            skip_proofs,
        } => tasks::ci(runner, env, !no_install, !skip_proofs),
        Command::Coverage { extra } => tasks::coverage(runner, extra),
        Command::Proof { no_install, extra } => tasks::proof(runner, env, !no_install, extra),
        Command::SecurityAudit { no_install } => tasks::security_audit(runner, env, !no_install),
        Command::Doc { no_install } => tasks::doc(runner, env, !no_install),

        Command::NetworkTest { extra } => tasks::network_test(runner, extra),
        Command::Clean { all } => clean::clean(runner, &env.root, *all),
        Command::Dev { command } => tasks::dev(runner, env, command),
    }
}
