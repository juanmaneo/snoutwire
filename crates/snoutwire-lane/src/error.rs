// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use thiserror::Error;

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum WorkerError {
    #[error("cannot start a thread for worker {worker}: {message}")]
    ThreadSpawn {
        worker: &'static str,
        message: String,
    },
    #[error("worker {worker} panicked: {message}")]
    WorkerPanicked {
        worker: &'static str,
        message: String,
    },
}
