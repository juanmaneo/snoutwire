// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CoresError {
    #[error("cannot read the topology of cpu {cpu}: {reason}")]
    Topology { cpu: usize, reason: String },
    #[error("cannot parse the cpu list {text:?}")]
    Parse { text: String },

    #[error("core {core} is not in the affinity mask of this process")]
    UnknownCore { core: usize },
    #[error("core {core} is listed more than once")]
    DuplicateCore { core: usize },
    #[error("a sample needs at least one round trip")]
    NoRounds,

    #[error("{wanted} cores are wanted but only {available} are available")]
    NotEnoughCores { wanted: usize, available: usize },
    #[error("{candidates} candidate cores exceed the search limit of {limit}")]
    TooManyCandidates { candidates: usize, limit: usize },
}
