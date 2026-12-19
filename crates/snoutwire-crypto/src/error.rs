// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use snoutwire_core::{CoreError, MAX_FRAME_LEN};

use crate::replay::{MAX_REPLAY_WINDOW, MIN_REPLAY_WINDOW};

// Both adapters register the complete error vocabulary, including failures
// returned by trusted custom ciphers. No error falls into dropped_unregistered.
pub(crate) const DROP_METRICS: &[&str] = &[
    "dropped_auth",
    "dropped_exhausted",
    "dropped_malformed",
    "dropped_randomness",
    "dropped_replayed",
    "dropped_too_large",
    "dropped_too_short",
    "dropped_unencrypted",
    "invalid_config",
];

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    #[error("authentication failed")]
    AuthFailed,
    #[error("OS randomness unavailable")]
    RandomnessFailed,
    #[error("encryption counter exhausted")]
    CounterExhausted,
    #[error("invalid cipher frame offsets")]
    InvalidLayout,
    #[error("counter {counter} was already accepted")]
    Replayed { counter: u64 },
    #[error("counter {counter} is older than the replay window")]
    Stale { counter: u64 },
    #[error(
        "replay window of {0} is not a power of two within {min}..={max}",
        min = MIN_REPLAY_WINDOW,
        max = MAX_REPLAY_WINDOW
    )]
    InvalidReplayWindow(usize),
    #[error("input is shorter than the cipher framing")]
    TooShort,
    #[error(
        "{len} bytes exceed the maximum frame length of {max}",
        max = MAX_FRAME_LEN
    )]
    TooLarge { len: usize },
    #[error("unsupported crypto framing version {0}")]
    UnsupportedVersion(u8),
    #[error("unknown cipher id {0}")]
    UnknownCipher(u8),
    #[error("frame buffer: {0}")]
    Frame(#[from] CoreError),
    #[error("frame is not encrypted")]
    Unencrypted,
    #[error("cipher backend refused to seal the frame")]
    SealRefused,
}

impl CryptoError {
    #[must_use]
    pub fn drop_metric(&self) -> &'static str {
        match self {
            Self::AuthFailed => "dropped_auth",
            Self::RandomnessFailed => "dropped_randomness",
            Self::CounterExhausted => "dropped_exhausted",
            Self::InvalidLayout | Self::SealRefused => "dropped_malformed",
            // A counter older than the window cannot be told from a replay.
            Self::Replayed { .. } | Self::Stale { .. } => "dropped_replayed",
            // Rejected by the constructor, never drops a frame; the name only
            // keeps the mapping total.
            Self::InvalidReplayWindow(_) => "invalid_config",
            Self::UnknownCipher(_) | Self::UnsupportedVersion(_) => "dropped_malformed",
            Self::TooLarge { .. } | Self::Frame(CoreError::TooLarge { .. }) => "dropped_too_large",
            Self::TooShort | Self::Frame(CoreError::TooShort { .. }) => "dropped_too_short",
            Self::Frame(_) => "dropped_malformed",
            Self::Unencrypted => "dropped_unencrypted",
        }
    }
}
