// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use crate::qcldpc;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProtectError {
    #[error("frame is too short to carry a trailer")]
    TooShort,
    #[error(
        "{len} bytes exceed the {max} byte quasi-cyclic LDPC data block",
        max = qcldpc::MAX_DATA_LEN
    )]
    QcldpcTooLong { len: usize },
    #[error("too many errors to correct")]
    Uncorrectable,
}

impl ProtectError {
    #[must_use]
    pub fn drop_metric(&self) -> &'static str {
        match self {
            Self::TooShort => "dropped_too_short",
            Self::QcldpcTooLong { .. } => "dropped_too_long",
            Self::Uncorrectable => "dropped_uncorrectable",
        }
    }
}
