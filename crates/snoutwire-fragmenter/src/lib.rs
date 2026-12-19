// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]

pub mod config;
mod copy;
pub mod error;
pub mod fragment;
pub mod func;
pub mod layout;
pub mod reassemble;
pub mod sizes;
pub mod tag;

pub use config::{
    DEFAULT_DATAGRAM_SIZE, DEFAULT_PADDING, FAIRWAY_KEY, FAIRWAY_TAG_LEN, FragmentConfig,
    MAX_DATAGRAM_SIZE, MAX_FRAGMENT_SIZE, MIN_DATAGRAM_SIZE, MIN_FRAGMENT_SIZE, OVERHEAD,
    PROTOCOL_VERSION,
};
pub use error::FragmenterError;
pub use fragment::Fragmenter;
pub use func::{Fragment, Reassemble, fragment_pair};
pub use reassemble::{Evicted, Reassembler};
pub use sizes::Sizes;
pub use tag::{DAMAGED_PORT, INTACT_PORT, Inspect, Tag};
