// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]

use super::complete;
use crate::{AddressedEndpoint, DatagramEndpoint};
use std::io;
use std::net::{SocketAddr, UdpSocket};

pub struct UdpEndpoint {
    socket: UdpSocket,
}

impl UdpEndpoint {
    /// Connected UDP restricts the peer address; AEAD still authenticates every packet.
    #[allow(clippy::expect_used)]
    pub fn open(listen: SocketAddr, peer: SocketAddr) -> io::Result<Self> {
        let socket = UdpSocket::bind(listen)?;
        socket.connect(peer)?;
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

// Read into a full-size scratch buffer so UDP cannot truncate a datagram silently.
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
