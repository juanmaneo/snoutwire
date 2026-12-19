// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CoreError {
    #[error("buffer too short: need {need} bytes, got {got}")]
    TooShort { need: usize, got: usize },
    #[error("frame too large: {len} bytes exceeds the maximum of {max}")]
    TooLarge { len: usize, max: usize },

    #[error("a frame pool needs at least one buffer")]
    EmptyPool,
    #[error("frame pool exhausted")]
    PoolExhausted,
    #[error("a pool region of {len} bytes is not a whole number of {slot}-byte slots")]
    RegionNotSlotted { len: usize, slot: usize },
    #[error("a pool region at {address:#x} does not start on a {page}-byte page")]
    RegionMisaligned { address: usize, page: usize },
}
