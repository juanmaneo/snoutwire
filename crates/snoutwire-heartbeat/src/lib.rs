// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]

pub mod error;
pub mod message;
pub mod peer;

pub use error::HeartbeatError;
pub use message::{Kind, MESSAGE_LEN, Message, VERSION};
pub use peer::{Peer, PeerStatus};
