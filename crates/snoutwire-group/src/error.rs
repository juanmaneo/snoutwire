// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use thiserror::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum GroupError {
    #[error("group secret is not 52 base32 characters in groups of four")]
    Secret,
    #[error("announcement has too many endpoints or a name that is too long")]
    TooLarge,
    #[error("announcement is malformed")]
    Malformed,
    #[error("announcement does not authenticate under the group secret")]
    Unauthenticated,
}
