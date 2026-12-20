// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]

#[derive(Debug)]
pub struct CpuTopologyError {
    pub cpu: usize,
    pub reason: String,
}

#[cfg(target_os = "linux")]
#[path = "system_linux.rs"]
mod platform;
#[cfg(target_os = "freebsd")]
#[path = "system_freebsd.rs"]
mod platform;
#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
#[path = "system_unsupported.rs"]
mod platform;

pub use platform::{
    cpu_sibling_lists, default_resolver_program, ensure_easy_vpn_supported, host_name,
    register_resolver, restrict_runtime,
};
