// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use snoutwire_nic_drivers::{UdpEndpoint, UdpMesh};
use snoutwire_nic_hal::{AddressedEndpoint, DatagramEndpoint};
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const LOOPBACK: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
const DEADLINE: Duration = Duration::from_secs(5);

fn pair() -> io::Result<(UdpEndpoint, UdpSocket)> {
    let peer = UdpSocket::bind(LOOPBACK)?;
    let endpoint = UdpEndpoint::open(LOOPBACK, peer.local_addr()?)?;
    peer.connect(endpoint.local_addr()?)?;
    peer.set_read_timeout(Some(DEADLINE))?;
    Ok((endpoint, peer))
}

fn receive_blocking(endpoint: &mut UdpEndpoint, buffer: &mut [u8]) -> io::Result<usize> {
    let start = Instant::now();
    loop {
        match endpoint.receive(buffer) {
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                if start.elapsed() > DEADLINE {
                    return Err(ErrorKind::TimedOut.into());
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            other => return other,
        }
    }
}

#[test]
fn sends_to_the_peer() -> io::Result<()> {
    let (mut endpoint, peer) = pair()?;
    endpoint.send(b"hello")?;
    let mut buffer = [0u8; 16];
    let len = peer.recv(&mut buffer)?;
    assert_eq!(&buffer[..len], b"hello");
    Ok(())
}

#[test]
fn receives_from_the_peer() -> io::Result<()> {
    let (mut endpoint, peer) = pair()?;
    peer.send(b"world")?;
    let mut buffer = [0u8; 16];
    let len = receive_blocking(&mut endpoint, &mut buffer)?;
    assert_eq!(&buffer[..len], b"world");
    Ok(())
}

#[test]
fn empty_receive_does_not_block() -> io::Result<()> {
    let (mut endpoint, _peer) = pair()?;
    let error = endpoint.receive(&mut [0u8; 8]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::WouldBlock);
    Ok(())
}

#[test]
fn oversized_datagram_is_rejected_not_truncated() -> io::Result<()> {
    let (mut endpoint, peer) = pair()?;
    peer.send(&[7u8; 32])?;
    let error = receive_blocking(&mut endpoint, &mut [0u8; 8]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    Ok(())
}

#[test]
fn bind_failure_is_reported() -> io::Result<()> {
    let taken = UdpSocket::bind(LOOPBACK)?;
    let address = taken.local_addr()?;
    let error = UdpEndpoint::open(address, address).err().map(|e| e.kind());
    assert_eq!(error, Some(ErrorKind::AddrInUse));
    Ok(())
}

#[test]
fn an_ipv6_peer_cannot_be_connected_from_an_ipv4_socket() -> io::Result<()> {
    let peer = SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 9);
    assert!(UdpEndpoint::open(LOOPBACK, peer).is_err());
    Ok(())
}

#[test]
fn sending_to_a_closed_port_reports_the_refusal() -> io::Result<()> {
    let closed = UdpSocket::bind(LOOPBACK)?.local_addr()?;
    let mut endpoint = UdpEndpoint::open(LOOPBACK, closed)?;
    // The first send provokes the ICMP refusal, which the next send reports.
    let _ = endpoint.send(b"probe");
    let error = endpoint.send(b"probe").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ConnectionRefused);
    Ok(())
}

fn bind_mesh() -> io::Result<UdpMesh> {
    UdpMesh::bind(LOOPBACK)
}

fn receive_from_blocking(mesh: &mut UdpMesh, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    let start = Instant::now();
    loop {
        match mesh.receive_from(buffer) {
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                if start.elapsed() > DEADLINE {
                    return Err(ErrorKind::TimedOut.into());
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            other => return other,
        }
    }
}

#[test]
fn mesh_receive_does_not_block() -> io::Result<()> {
    let mut mesh = bind_mesh()?;
    let error = mesh.receive_from(&mut [0u8; 8]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::WouldBlock);
    Ok(())
}

#[test]
fn mesh_delivers_each_datagram_with_its_sender() -> io::Result<()> {
    let mut sender = bind_mesh()?;
    let mut receiver = bind_mesh()?;
    sender.send_to(b"hello", receiver.local_addr()?)?;
    let mut buffer = [0u8; 16];
    let (len, from) = receive_from_blocking(&mut receiver, &mut buffer)?;
    assert_eq!(&buffer[..len], b"hello");
    assert_eq!(from, sender.local_addr()?);
    Ok(())
}

#[test]
fn mesh_rejects_an_oversized_datagram_not_truncated() -> io::Result<()> {
    let mut sender = bind_mesh()?;
    let mut receiver = bind_mesh()?;
    sender.send_to(&[7u8; 32], receiver.local_addr()?)?;
    let error = receive_from_blocking(&mut receiver, &mut [0u8; 8]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    Ok(())
}

#[test]
fn mesh_cannot_send_to_an_ipv6_peer_from_an_ipv4_socket() -> io::Result<()> {
    let mut mesh = bind_mesh()?;
    let peer = SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 9);
    assert!(mesh.send_to(b"probe", peer).is_err());
    Ok(())
}
