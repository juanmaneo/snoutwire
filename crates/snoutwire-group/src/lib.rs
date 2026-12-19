// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! The shared secret of a VPN group and everything derived from it. Nodes that
//! hold the same secret find each other, complete handshakes and get addresses in
//! the same subnet. The secret never leaves the nodes; the network sees only the
//! topic hash and sealed announcements.

pub mod announcement;
pub mod error;
pub mod group;
pub mod identity;
pub mod relay;
pub mod secret;

pub use announcement::{Announcement, KeyReference, MAX_ENDPOINTS, MAX_NAME_LEN};
pub use error::GroupError;
pub use group::Group;
pub use identity::Identity;
pub use secret::{SECRET_LEN, Secret};
