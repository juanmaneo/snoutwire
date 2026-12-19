// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::io;
use std::net::SocketAddr;

/// Nonblocking packet I/O. A successful send consumes exactly one datagram.
/// `WouldBlock` means "try again later"; every other error is fatal to the
/// caller. Implementations report short writes and oversized receives as errors.
pub trait DatagramEndpoint: Send {
    fn receive(&mut self, bytes: &mut [u8]) -> io::Result<usize>;
    fn send(&mut self, bytes: &[u8]) -> io::Result<()>;
}

/// Nonblocking packet I/O with many peers on one socket. The rules of
/// `DatagramEndpoint` apply; `receive_from` also reports the sender's address.
pub trait AddressedEndpoint: Send {
    fn receive_from(&mut self, bytes: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
    fn send_to(&mut self, bytes: &[u8], peer: SocketAddr) -> io::Result<()>;
}
