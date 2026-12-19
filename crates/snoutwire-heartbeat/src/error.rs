// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HeartbeatError {
    #[error("a control message is {expected} bytes, got {got}")]
    BadLength { expected: usize, got: usize },
    #[error("unsupported protocol version {0}")]
    BadVersion(u8),
    #[error("unknown control message kind {0}")]
    BadKind(u8),
}
