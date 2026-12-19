// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]

pub mod banned;

pub mod clean;
pub mod cli;
pub mod doc;
pub mod error;
pub mod exec;
pub mod host;
pub mod markdown;
pub mod tasks;

pub use cli::{Cli, Command, execute};
pub use error::XtaskError;
pub use exec::{DryRunner, Invocation, Output, ProcessRunner, Runner, is_on_path};
pub use host::{Identity, environment, identity_of};
pub use markdown::markdown_to_typst;
pub use tasks::{
    CARGO_AUDIT_VERSION, CARGO_DENY_VERSION, CREUSOT_VERSION, DENY_CONFIG, DEV_IMAGE, Environment,
    NETWORK_CRATE, TYPST_VERSION,
};
