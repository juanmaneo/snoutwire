// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]

use super::Address;
use std::fs::{File, OpenOptions};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::OpenOptionsExt;
use std::process::Command;

const IFCONFIG: &str = "/sbin/ifconfig";
const ROUTE: &str = "/sbin/route";

pub(crate) struct Device {
    // The file closes before the interface guard destroys the device.
    file: File,
    interface: Interface,
}

struct Interface {
    name: String,
    routes: Vec<String>,
}

impl Device {
    pub(crate) fn create(
        name: &str,
        mtu: u16,
        addresses: &[Address],
        ipv4_only: bool,
    ) -> io::Result<Self> {
        validate_name(name)?;
        // Creation is atomic and fails rather than attaching to an existing interface.
        run(Command::new(IFCONFIG).args([name, "create"]))?;
        let mut interface = Interface {
            name: name.to_owned(),
            routes: Vec::new(),
        };
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(
                (rustix::fs::OFlags::CLOEXEC
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::NONBLOCK)
                    .bits() as i32,
            )
            .open(format!("/dev/{name}"))?;
        if ipv4_only {
            run(Command::new(IFCONFIG).args([name, "inet6", "ifdisabled"]))?;
        }
        run(Command::new(IFCONFIG).args([name, "mtu", &mtu.to_string()]))?;
        for address in addresses {
            configure(&mut interface, address)?;
        }
        run(Command::new(IFCONFIG).args([name, "up"]))?;
        Ok(Self { file, interface })
    }

    pub(crate) fn name(&self) -> &str {
        &self.interface.name
    }

    pub(crate) fn recv(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        io::Read::read(&mut self.file, bytes)
    }

    pub(crate) fn send(&mut self, bytes: &[u8]) -> io::Result<usize> {
        io::Write::write(&mut self.file, bytes)
    }
}

impl Interface {
    fn add_route(&mut self, network: Ipv4Addr, prefix: u8) -> io::Result<()> {
        let destination = format!("{network}/{prefix}");
        run(Command::new(ROUTE).args(["add", "-net", &destination, "-interface", &self.name]))?;
        self.routes.push(destination);
        Ok(())
    }
}

impl Drop for Interface {
    fn drop(&mut self) {
        // Drop cannot report cleanup errors. Destroying the interface also removes
        // any route that could not be deleted explicitly.
        for destination in &self.routes {
            let _ = run(Command::new(ROUTE).args(["delete", "-net", destination]));
        }
        let _ = run(Command::new(IFCONFIG).args([&self.name, "destroy"]));
    }
}

fn validate_name(name: &str) -> io::Result<()> {
    let valid = name
        .strip_prefix("tun")
        .filter(|unit| !unit.is_empty() && unit.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|unit| unit.parse::<u32>().ok())
        .is_some_and(|unit| name == format!("tun{unit}"));
    if valid {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a FreeBSD TUN name must be tun followed by a canonical unit number, such as tun0",
        ))
    }
}

fn configure(interface: &mut Interface, address: &Address) -> io::Result<()> {
    let name = interface.name.as_str();
    match address.ip {
        IpAddr::V4(ip) => {
            let mask = netmask(address.prefix);
            let destination = destination(ip, mask);
            run(Command::new(IFCONFIG).args([
                name,
                "inet",
                &ip.to_string(),
                &destination.to_string(),
                "netmask",
                &mask.to_string(),
            ]))?;
            if address.prefix < 32 {
                interface.add_route(ip & mask, address.prefix)?;
            }
        }
        IpAddr::V6(ip) => {
            run(Command::new(IFCONFIG).args([
                name,
                "inet6",
                &ip.to_string(),
                "prefixlen",
                &address.prefix.to_string(),
            ]))?;
        }
    }
    Ok(())
}

fn netmask(prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from(if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    })
}

// A point-to-point destination is required by ifconfig. The explicit subnet
// route above it carries every other peer, not just this placeholder destination.
fn destination(ip: Ipv4Addr, mask: Ipv4Addr) -> Ipv4Addr {
    let network = ip & mask;
    if network != ip { network } else { ip | !mask }
}

fn run(command: &mut Command) -> io::Result<()> {
    let output = command.output()?;
    if output.status.success() {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "`{command:?}` failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    )))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn names_are_canonical_tun_units() {
        for valid in ["tun0", "tun12", "tun4294967295"] {
            assert!(validate_name(valid).is_ok(), "{valid}");
        }
        for invalid in [
            "",
            "snout0",
            "tun",
            "tun01",
            "tun-1",
            "tun0/other",
            "tun4294967296",
        ] {
            assert_eq!(
                validate_name(invalid).expect_err("invalid name").kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[test]
    fn ipv4_masks_and_placeholder_destinations_cover_subnet_edges() {
        assert_eq!(netmask(0), Ipv4Addr::UNSPECIFIED);
        assert_eq!(netmask(16), Ipv4Addr::new(255, 255, 0, 0));
        assert_eq!(netmask(32), Ipv4Addr::new(255, 255, 255, 255));
        let ip = Ipv4Addr::new(10, 99, 0, 1);
        assert_eq!(destination(ip, netmask(16)), Ipv4Addr::new(10, 99, 0, 0));
        assert_eq!(
            destination(ip & netmask(16), netmask(16)),
            Ipv4Addr::new(10, 99, 255, 255)
        );
        assert_eq!(destination(ip, netmask(32)), ip);
    }
}
