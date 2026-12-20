// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]

use super::Address;
use std::io;

pub(crate) struct Device;

impl Device {
    pub(crate) fn create(
        _name: &str,
        _mtu: u16,
        _addresses: &[Address],
        _ipv4_only: bool,
    ) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TUN endpoints are supported on Linux and FreeBSD",
        ))
    }

    pub(crate) fn name(&self) -> &str {
        ""
    }

    pub(crate) fn recv(&mut self, _bytes: &mut [u8]) -> io::Result<usize> {
        unsupported()
    }

    pub(crate) fn send(&mut self, _bytes: &[u8]) -> io::Result<usize> {
        unsupported()
    }
}

fn unsupported<T>() -> io::Result<T> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TUN endpoints are supported on Linux and FreeBSD",
    ))
}
