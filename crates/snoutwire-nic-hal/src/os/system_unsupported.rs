// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]

use super::CpuTopologyError;
use std::io;
use std::path::{Path, PathBuf};

pub fn host_name() -> io::Result<String> {
    Err(unsupported("reading the system host name"))
}

pub fn ensure_easy_vpn_supported() -> io::Result<()> {
    Err(unsupported("the easy VPN runtime"))
}

pub fn restrict_runtime() -> io::Result<()> {
    Err(unsupported("runtime privilege restriction"))
}

pub fn cpu_sibling_lists(usable: &[usize]) -> Result<Vec<(usize, String)>, CpuTopologyError> {
    Err(CpuTopologyError {
        cpu: usable.first().copied().unwrap_or(0),
        reason: "CPU topology is unsupported on this operating system".into(),
    })
}

pub fn default_resolver_program() -> io::Result<PathBuf> {
    Err(unsupported("automatic resolver registration"))
}

pub fn register_resolver(
    _program: &Path,
    _interface: &str,
    _server: std::net::Ipv4Addr,
) -> Result<(), String> {
    Err("resolver registration is unsupported on this operating system".into())
}

fn unsupported(feature: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("{feature} is unsupported on this operating system"),
    )
}
