// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]

use super::Address;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use tappers::linux::Tun;
use tappers::{AddAddress, AddAddressV4, AddAddressV6, DeviceState, Interface};

pub(crate) struct Device {
    device: Tun,
    name: String,
}

impl Device {
    pub(crate) fn create(
        name: &str,
        mtu: u16,
        addresses: &[Address],
        ipv4_only: bool,
    ) -> io::Result<Self> {
        // Never attach to an existing interface or change another application's routes.
        let device = Tun::create_named(Interface::new(name)?)?;
        device.set_mtu(usize::from(mtu))?;
        for address in addresses {
            device.add_addr(configure(address))?;
        }
        device
            .set_nonblocking(true)
            .and_then(|()| device.set_state(DeviceState::Up))?;
        let name = device.name()?.name().to_string_lossy().into_owned();
        if ipv4_only {
            disable_ipv6(&name)?;
        }
        Ok(Self { device, name })
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn recv(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.device.recv(bytes)
    }

    pub(crate) fn send(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.device.send(bytes)
    }
}

fn configure(address: &Address) -> AddAddress {
    match address.ip {
        IpAddr::V4(ip) => {
            let mut request = AddAddressV4::new(ip);
            request.set_netmask(address.prefix);
            if address.prefix < 31 {
                request.set_broadcast(Ipv4Addr::from(u32::from(ip) | (u32::MAX >> address.prefix)));
            }
            request.into()
        }
        IpAddr::V6(ip) => {
            let mut request = AddAddressV6::new(ip);
            request.set_netmask(address.prefix);
            request.into()
        }
    }
}

fn disable_ipv6(name: &str) -> io::Result<()> {
    match std::fs::write(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6"), b"1") {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn address_requests_preserve_ipv4_broadcast_and_ipv6_prefixes() {
        let address = Ipv4Addr::new(10, 99, 0, 1);
        let request = configure(&Address {
            ip: address.into(),
            prefix: 24,
        });
        assert_eq!(request.addr(), IpAddr::V4(address));
        assert_eq!(
            request.brd(),
            Some(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 255)))
        );
        assert!(request.netmask().is_some());

        let point_to_point = configure(&Address {
            ip: address.into(),
            prefix: 31,
        });
        assert_eq!(point_to_point.brd(), None);

        let address_v6 = Ipv6Addr::LOCALHOST;
        let request = configure(&Address {
            ip: address_v6.into(),
            prefix: 64,
        });
        assert_eq!(request.addr(), IpAddr::V6(address_v6));
        assert_eq!(request.brd(), None);
        assert!(request.netmask().is_some());
    }
}
