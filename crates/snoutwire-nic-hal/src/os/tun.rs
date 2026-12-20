// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]

use super::{Address, complete, configure_address, platform};
use crate::DatagramEndpoint;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub struct TunEndpoint {
    device: platform::Device,
}

impl TunEndpoint {
    pub fn open_dual(
        name: &str,
        address: Ipv4Addr,
        prefix: u8,
        address_v6: Ipv6Addr,
        prefix_v6: u8,
        mtu: u16,
    ) -> io::Result<Self> {
        Self::finish(
            name,
            mtu,
            &[
                configure_address(address.into(), prefix)?,
                configure_address(address_v6.into(), prefix_v6)?,
            ],
            false,
        )
    }

    /// IPv4 only, including suppressing automatic IPv6 link-local configuration.
    pub fn open_ipv4(name: &str, address: Ipv4Addr, prefix: u8, mtu: u16) -> io::Result<Self> {
        Self::finish(
            name,
            mtu,
            &[configure_address(address.into(), prefix)?],
            true,
        )
    }

    pub fn open(name: &str, address: IpAddr, prefix: u8, mtu: u16) -> io::Result<Self> {
        Self::finish(name, mtu, &[configure_address(address, prefix)?], false)
    }

    fn finish(name: &str, mtu: u16, addresses: &[Address], ipv4_only: bool) -> io::Result<Self> {
        if name.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty TUN name",
            ));
        }
        let device = platform::Device::create(name, mtu, addresses, ipv4_only)?;
        Ok(Self { device })
    }

    /// The operating-system interface name, which can differ from the requested name.
    pub fn name(&self) -> &str {
        self.device.name()
    }
}

impl DatagramEndpoint for TunEndpoint {
    fn receive(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.device.recv(bytes)
    }

    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an empty IP packet is invalid",
            ));
        }
        complete(self.device.send(bytes)?, bytes.len())
    }
}
