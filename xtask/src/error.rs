// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use thiserror::Error;

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum XtaskError {
    #[error("`{command}` failed with {status}")]
    CommandFailed { command: String, status: String },
    #[error("cannot start `{command}`: {reason}")]
    CannotStart { command: String, reason: String },
    #[error("cannot write progress output: {0}")]
    Output(String),
    #[error("cannot inspect `{path}`: {reason}")]
    Host { path: String, reason: String },
    #[error("no container engine found: install podman or docker, or set CONTAINER_ENGINE")]
    NoContainerEngine,
    #[error("`{package}` is not installed and `--no-install` was given")]
    ToolMissing { package: String },
    #[error(
        "`opam` is not installed: Creusot proves with the Why3 platform, which opam builds; install opam with the system package manager and run again"
    )]
    OpamMissing,

    #[error("cannot read `{path}`: {reason}")]
    ReadFile { path: String, reason: String },
    #[error("cannot write `{path}`: {reason}")]
    WriteFile { path: String, reason: String },
    #[error("cannot remove `{path}`: {reason}")]
    Remove { path: String, reason: String },
    #[error("no Markdown file in `{dir}`")]
    NoMarkdown { dir: String },
    #[error("missing README files:\n{}", .paths.join("\n"))]
    ReadmeMissing { paths: Vec<String> },
    #[error("no `version` under `[workspace.package]` in `{path}`")]
    VersionMissing { path: String },
    #[error("unsupported Markdown construct: {0}")]
    Markdown(String),
    #[error("cannot convert `{path}`: {reason}")]
    MarkdownFile { path: String, reason: String },
    #[error("banned words at {} places:\n{}", .hits.len(), .hits.join("\n"))]
    BannedWords { hits: Vec<String> },
}

impl From<std::io::Error> for XtaskError {
    fn from(error: std::io::Error) -> Self {
        Self::Output(error.to_string())
    }
}
