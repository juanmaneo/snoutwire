// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use snoutwire_core::{CoreError, RemoteClockError};

use crate::config::{
    MAX_DATAGRAM_SIZE, MAX_FRAGMENT_SIZE, MIN_DATAGRAM_SIZE, MIN_FRAGMENT_SIZE, PROTOCOL_VERSION,
};

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FragmenterError {
    #[error(
        "max frame {0} is outside {min}..={max}",
        min = MIN_DATAGRAM_SIZE,
        max = MAX_DATAGRAM_SIZE
    )]
    InvalidMaxDatagram(usize),
    #[error("frame identity sequence exhausted; create a new session")]
    IdentityExhausted,
    #[error("frame of {len} bytes exceeds the maximum of {max}")]
    TooLarge { len: usize, max: usize },
    #[error("frame of {len} bytes is below the minimum of {min}")]
    TooSmall { len: usize, min: usize },
    #[error("not a tunnel fragment (bad decode marker)")]
    NotFragment,

    #[error("invalid fragment index {0}")]
    BadIndex(usize),
    #[error("protocol version {0} is not {expected}", expected = PROTOCOL_VERSION)]
    BadVersion(u8),
    #[error(
        "fragment of {len} bytes is outside {min}..={max}",
        min = MIN_FRAGMENT_SIZE,
        max = MAX_FRAGMENT_SIZE
    )]
    BadSize { len: usize },
    #[error("fragment payload length {len} is outside 1..={capacity}")]
    BadLen { len: u8, capacity: usize },
    #[error("fairway tag mismatch")]
    BadCheck,
    #[error("frame pool exhausted")]
    PoolExhausted,
    #[error("hybrid logical clock exhausted")]
    ClockExhausted,
    #[error("remote clock rejected: {0}")]
    RemoteClock(#[source] RemoteClockError),
    #[error("{0}")]
    Core(#[source] CoreError),
}

impl FragmenterError {
    #[must_use]
    pub fn drop_metric(&self) -> &'static str {
        match self {
            // Configuration errors are rejected by constructors and never drop a
            // frame; the name only keeps the mapping total.
            Self::InvalidMaxDatagram(_) | Self::Core(_) => "invalid_config",
            Self::TooLarge { .. } => "dropped_too_large",
            Self::TooSmall { .. } => "dropped_too_small",
            Self::NotFragment => "dropped_bad_marker",
            Self::BadIndex(_) => "dropped_bad_size",
            Self::IdentityExhausted => "dropped_identity_exhausted",
            Self::ClockExhausted | Self::RemoteClock(RemoteClockError::Exhausted(_)) => {
                "dropped_clock_exhausted"
            }
            Self::RemoteClock(_) => "dropped_remote_clock",
            Self::BadVersion(_) => "dropped_bad_version",
            Self::BadSize { .. } => "dropped_bad_size",
            Self::BadLen { .. } => "dropped_bad_len",
            Self::BadCheck => "dropped_bad_check",
            Self::PoolExhausted => "dropped_pool_exhausted",
        }
    }
}

// The frame operations of snoutwire-core report what a frame cannot do; the
// failures a function can meet on the hot path keep their meaning so they are
// counted under the usual drop reason, the rest can only come from set-up code.
impl From<CoreError> for FragmenterError {
    fn from(error: CoreError) -> Self {
        match error {
            CoreError::TooLarge { len, max } => Self::TooLarge { len, max },
            CoreError::TooShort { need, got } => Self::TooSmall {
                len: got,
                min: need,
            },
            CoreError::PoolExhausted => Self::PoolExhausted,
            setup @ (CoreError::EmptyPool
            | CoreError::RegionNotSlotted { .. }
            | CoreError::RegionMisaligned { .. }) => Self::Core(setup),
        }
    }
}
