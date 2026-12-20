// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]

use super::CpuTopologyError;
use std::io;
use std::path::{Path, PathBuf};

pub fn host_name() -> io::Result<String> {
    Ok(rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .into_owned())
}

pub fn ensure_easy_vpn_supported() -> io::Result<()> {
    Err(unsupported(
        "the easy VPN worker sandbox is not yet available on FreeBSD",
    ))
}

pub fn restrict_runtime() -> io::Result<()> {
    Err(unsupported(
        "runtime privilege restriction without a FreeBSD worker sandbox",
    ))
}

pub fn cpu_sibling_lists(usable: &[usize]) -> Result<Vec<(usize, String)>, CpuTopologyError> {
    Ok(usable.iter().map(|cpu| (*cpu, cpu.to_string())).collect())
}

pub fn default_resolver_program() -> io::Result<PathBuf> {
    Err(unsupported(
        "automatic resolver registration (systemd-resolved is Linux-only)",
    ))
}

pub fn register_resolver(
    _program: &Path,
    _interface: &str,
    _server: std::net::Ipv4Addr,
) -> Result<(), String> {
    Err("systemd-resolved integration is only supported on Linux".into())
}

fn unsupported(feature: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("{feature} is unsupported on this operating system"),
    )
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn freebsd_platform_features_report_their_support_state() {
        assert!(!host_name().expect("host name").is_empty());
        assert_eq!(
            ensure_easy_vpn_supported()
                .expect_err("worker sandbox is unavailable")
                .kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            restrict_runtime()
                .expect_err("runtime restriction is unavailable")
                .kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            cpu_sibling_lists(&[1, 3]).expect("conservative topology"),
            vec![(1, "1".into()), (3, "3".into())]
        );
        assert_eq!(
            default_resolver_program()
                .expect_err("systemd-resolved is Linux-only")
                .kind(),
            io::ErrorKind::Unsupported
        );
        assert!(
            register_resolver(
                Path::new("resolvectl"),
                "tun0",
                std::net::Ipv4Addr::LOCALHOST
            )
            .expect_err("systemd-resolved is Linux-only")
            .contains("only supported on Linux")
        );
    }
}
