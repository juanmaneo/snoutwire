// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! Datagram endpoint boundary and bounded in-memory ports for tests. Bytes are
//! L3 packets: nothing here carries or expects a link-layer header.
pub mod memory;
pub mod port;
pub use memory::{MemoryHandle, MemoryPort};
pub use port::{AddressedEndpoint, DatagramEndpoint};
