// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]

pub mod error;
pub mod measure;
pub mod pin;
pub mod place;
pub mod topology;

pub use error::CoresError;
pub use measure::{Matrix, measure};
pub use pin::pin_current;
pub use place::{MAX_CANDIDATES, place};
pub use topology::{Topology, parse_list};
