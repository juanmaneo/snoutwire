// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! OS network facilities only. Privilege and platform setup failures are errors,
//! never an implicit switch to a fake or unencrypted endpoint.
use snoutwire_nic_hal::{AddressedEndpoint, DatagramEndpoint};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use tappers::linux::Tun;
use tappers::{AddAddress, AddAddressV4, AddAddressV6, DeviceState, Interface};

pub struct TunEndpoint {
    device: Tun,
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
        )
    }

    /// IPv4 only, including suppressing the kernel's automatic IPv6 link-local address.
    pub fn open_ipv4(name: &str, address: Ipv4Addr, prefix: u8, mtu: u16) -> io::Result<Self> {
        let endpoint = Self::open(name, address.into(), prefix, mtu)?;
        // Reading the name back is an ioctl on the descriptor of the device
        // created just above, which cannot fail.
        endpoint
            .device
            .name()
            .and_then(|interface| disable_ipv6(&interface.name().to_string_lossy()))
            .map(|()| endpoint)
    }

    pub fn open(name: &str, address: IpAddr, prefix: u8, mtu: u16) -> io::Result<Self> {
        Self::finish(name, mtu, &[configure_address(address, prefix)?])
    }

    fn finish(name: &str, mtu: u16, addresses: &[AddAddress]) -> io::Result<Self> {
        if name.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty TUN name",
            ));
        }
        // Never attach to an existing interface or change another application's routes.
        let device = Tun::create_named(Interface::new(name)?)?;
        device.set_mtu(usize::from(mtu))?;
        for address in addresses {
            device.add_addr(address.clone())?;
        }
        // Both are ioctls on the descriptor of the device created just above,
        // which cannot fail.
        device
            .set_nonblocking(true)
            .and_then(|()| device.set_state(DeviceState::Up))
            .map(|()| Self { device })
    }
}
impl DatagramEndpoint for TunEndpoint {
    fn receive(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.device.recv(bytes)
    }
    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        complete(self.device.send(bytes)?, bytes.len())
    }
}

pub struct UdpEndpoint {
    socket: UdpSocket,
}
impl UdpEndpoint {
    /// Connected UDP restricts the peer address; AEAD still authenticates every packet.
    #[allow(clippy::expect_used)]
    pub fn open(listen: SocketAddr, peer: SocketAddr) -> io::Result<Self> {
        let socket = UdpSocket::bind(listen)?;
        socket.connect(peer)?;
        // The flag is an ioctl on a socket that was just bound, which cannot fail.
        socket
            .set_nonblocking(true)
            .expect("a bound udp socket accepts O_NONBLOCK");
        Ok(Self { socket })
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}
impl DatagramEndpoint for UdpEndpoint {
    fn receive(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let mut packet = [0u8; 65536];
        let len = self.socket.recv(&mut packet)?;
        fit(&packet[..len], bytes)
    }
    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        complete(self.socket.send(bytes)?, bytes.len())
    }
}

/// A UDP socket that is not connected, so it receives from any address. Each
/// caller decides which peers to trust; the tunnel authenticates every datagram.
pub struct UdpMesh {
    socket: UdpSocket,
}
impl UdpMesh {
    #[allow(clippy::expect_used)]
    pub fn bind(listen: SocketAddr) -> io::Result<Self> {
        let socket = UdpSocket::bind(listen)?;
        // The flag is an ioctl on a socket that was just bound, which cannot fail.
        socket
            .set_nonblocking(true)
            .expect("a bound udp socket accepts O_NONBLOCK");
        Ok(Self { socket })
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}
impl AddressedEndpoint for UdpMesh {
    fn receive_from(&mut self, bytes: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut packet = [0u8; 65536];
        let (len, from) = self.socket.recv_from(&mut packet)?;
        Ok((fit(&packet[..len], bytes)?, from))
    }
    fn send_to(&mut self, bytes: &[u8], peer: SocketAddr) -> io::Result<()> {
        complete(self.socket.send_to(bytes, peer)?, bytes.len())
    }
}

// The receive paths read into a full-size scratch buffer, so UDP cannot truncate
// a datagram silently. An oversized datagram is refused here.
fn fit(packet: &[u8], bytes: &mut [u8]) -> io::Result<usize> {
    if packet.len() > bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized UDP datagram",
        ));
    }
    bytes[..packet.len()].copy_from_slice(packet);
    Ok(packet.len())
}

#[cfg(target_os = "linux")]
fn disable_ipv6(name: &str) -> io::Result<()> {
    match std::fs::write(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6"), b"1") {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()), // IPv6 disabled in the kernel.
        Err(error) => Err(error),
    }
}

fn configure_address(address: IpAddr, prefix: u8) -> io::Result<AddAddress> {
    match address {
        IpAddr::V4(ip) if prefix <= 32 => {
            let mut request = AddAddressV4::new(ip);
            request.set_netmask(prefix);
            if prefix < 31 {
                request.set_broadcast(Ipv4Addr::from(u32::from(ip) | (u32::MAX >> prefix)));
            }
            Ok(request.into())
        }
        IpAddr::V6(ip) if prefix <= 128 => {
            let mut request = AddAddressV6::new(ip);
            request.set_netmask(prefix);
            Ok(request.into())
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid TUN prefix length",
        )),
    }
}

fn complete(written: usize, expected: usize) -> io::Result<()> {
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

    #[test]
    fn short_datagram_writes_are_reported() {
        let error = complete(3, 4).expect_err("short write must fail");
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
        assert!(complete(4, 4).is_ok());
    }

    #[test]
    fn addresses_have_checked_prefixes_and_only_ipv4_subnets_have_broadcasts() {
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
            assert_eq!(request.netmask(), Some(prefix));
            if prefix < 31 {
                assert_eq!(
                    request.brd(),
                    Some(Ipv4Addr::from(0x0a63_0001 | (u32::MAX >> prefix)).into())
                );
            } else {
                assert_eq!(request.brd(), None);
            }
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
                assert_eq!(request.netmask(), Some(prefix));
                assert_eq!(request.brd(), None);
            }
        }
    }
}
