// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! Operating-system endpoint adapters. Platform details stay in this module;
//! tunnel code depends only on the endpoint traits and these constructors.

mod system;
mod tun;
mod udp;

#[cfg(target_os = "freebsd")]
mod freebsd;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(not(any(target_os = "freebsd", target_os = "linux")))]
mod unsupported;

#[cfg(target_os = "freebsd")]
use freebsd as platform;
#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(not(any(target_os = "freebsd", target_os = "linux")))]
use unsupported as platform;

pub use system::{
    CpuTopologyError, cpu_sibling_lists, default_resolver_program, ensure_easy_vpn_supported,
    host_name, register_resolver, restrict_runtime,
};
pub use tun::TunEndpoint;
pub use udp::{UdpEndpoint, UdpMesh};

use std::io;
use std::net::IpAddr;

#[derive(Clone, Debug)]
pub(crate) struct Address {
    pub ip: IpAddr,
    pub prefix: u8,
}

pub(crate) fn configure_address(address: IpAddr, prefix: u8) -> io::Result<Address> {
    match address {
        IpAddr::V4(_) if prefix <= 32 => Ok(Address {
            ip: address,
            prefix,
        }),
        IpAddr::V6(_) if prefix <= 128 => Ok(Address {
            ip: address,
            prefix,
        }),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid TUN prefix length",
        )),
    }
}

pub(crate) fn complete(written: usize, expected: usize) -> io::Result<()> {
    if written != expected {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short datagram write",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn short_datagram_writes_are_reported() {
        let error = complete(3, 4).expect_err("short write must fail");
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
        assert!(complete(4, 4).is_ok());
    }

    #[test]
    fn addresses_have_checked_prefixes() {
        for prefix in [0, 24, 30, 31, 32, 33, 128, 255] {
            let result = configure_address(Ipv4Addr::new(10, 99, 0, 1).into(), prefix);
            if prefix > 32 {
                assert_eq!(
                    result.expect_err("invalid IPv4 prefix").kind(),
                    io::ErrorKind::InvalidInput
                );
                continue;
            }
            let request = result.expect("IPv4 request");
            assert_eq!(request.prefix, prefix);
            assert_eq!(request.ip, Ipv4Addr::new(10, 99, 0, 1));
        }
        for prefix in [0, 64, 128, 129, 255] {
            let result = configure_address(Ipv6Addr::LOCALHOST.into(), prefix);
            if prefix > 128 {
                assert_eq!(
                    result.expect_err("invalid IPv6 prefix").kind(),
                    io::ErrorKind::InvalidInput
                );
            } else {
                let request = result.expect("IPv6 request");
                assert_eq!(request.prefix, prefix);
                assert_eq!(request.ip, Ipv6Addr::LOCALHOST);
            }
        }
    }
}
