// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::fmt::Display;
use std::io;

use snoutwire_config::ConfigError;
use snoutwire_core::CoreError;
use snoutwire_cpu_cores::CoresError;
use snoutwire_lane::WorkerError;
use snoutwire_monitor::MonitorError;

use thiserror::Error;

// Errors are compared in tests and reported once at the entry point, so the
// sources that are neither `Clone` nor `PartialEq` are kept as their text.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum AppError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("core error: {0}")]
    Core(String),
    #[error("worker error: {0}")]
    Worker(#[from] WorkerError),

    #[error("cores error: {0}")]
    Cores(#[from] CoresError),
    #[error("function {function}: {reason}")]
    Function {
        function: &'static str,
        reason: String,
    },
    #[error("heartbeat error: {0}")]
    Heartbeat(String),
    #[error("vpn error: {0}")]
    Vpn(String),

    #[error("monitor error: {0}")]
    Monitor(String),
    #[error("log error: {0}")]
    Log(String),
    #[error("i/o error: {0}")]
    Io(String),
}

impl AppError {
    pub fn vpn(cause: impl Display) -> Self {
        Self::Vpn(cause.to_string())
    }
}

impl From<ConfigError> for AppError {
    fn from(error: ConfigError) -> Self {
        Self::Config(error.to_string())
    }
}

impl From<CoreError> for AppError {
    fn from(error: CoreError) -> Self {
        Self::Core(error.to_string())
    }
}

impl From<MonitorError> for AppError {
    fn from(error: MonitorError) -> Self {
        Self::Monitor(error.to_string())
    }
}

impl From<io::Error> for AppError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.to_string())
    }
}
