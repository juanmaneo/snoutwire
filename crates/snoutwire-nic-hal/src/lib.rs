// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! Datagram endpoint boundary, operating-system adapters and bounded in-memory
//! ports for tests. Bytes are L3 packets: nothing here carries or expects a
//! link-layer header.
pub mod memory;
mod os;
pub mod port;
pub use memory::{MemoryHandle, MemoryPort};
pub use os::{
    CpuTopologyError, TunEndpoint, UdpEndpoint, UdpMesh, cpu_sibling_lists,
    default_resolver_program, ensure_easy_vpn_supported, host_name, register_resolver,
    restrict_runtime,
};
pub use port::{AddressedEndpoint, DatagramEndpoint};

#[cfg(target_os = "freebsd")]
pub const DEFAULT_TUN_NAME: &str = "tun0";
#[cfg(not(target_os = "freebsd"))]
pub const DEFAULT_TUN_NAME: &str = "snout0";
