// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![cfg(target_os = "freebsd")]
#![allow(clippy::expect_used)]

use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::time::{Duration, Instant};

use snoutwire_nic_hal::{DatagramEndpoint, TunEndpoint};

const DEADLINE: Duration = Duration::from_secs(5);

fn root() -> bool {
    if rustix::process::geteuid().is_root() {
        return true;
    }
    eprintln!("skipping FreeBSD TUN test: root is required");
    false
}

fn name(slot: u32) -> String {
    format!("tun{}", 20 + (std::process::id() % 100) * 8 + slot)
}

fn output(program: &str, args: &[&str]) -> String {
    let output = Command::new(program)
        .args(args)
        .output()
        .expect("run network inspection command");
    assert!(output.status.success(), "{program} {args:?}: {output:?}");
    String::from_utf8(output.stdout).expect("command output is UTF-8")
}

fn configuration(name: &str) -> String {
    output("/sbin/ifconfig", &[name])
}

fn route(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(_) => output("/sbin/route", &["-n", "get", &ip.to_string()]),
        IpAddr::V6(_) => output("/sbin/route", &["-n", "-6", "get", &ip.to_string()]),
    }
}

fn assert_destroyed(name: &str) {
    let status = Command::new("/sbin/ifconfig")
        .arg(name)
        .output()
        .expect("inspect destroyed interface")
        .status;
    assert!(!status.success(), "{name} still exists");
    let routes = output("/usr/bin/netstat", &["-rn", "-f", "inet"]);
    assert!(!routes.contains(name), "{name} left a route: {routes}");
}

fn header_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = header
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u32::from(u16::from_be_bytes(*pair)))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// An IPv4 packet carrying an empty UDP datagram. The UDP checksum is zero,
/// which IPv4 allows.
fn udp_probe(source: Ipv4Addr, destination: Ipv4Addr, port: u16) -> Vec<u8> {
    let mut packet = vec![0u8; 28];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&28u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    let checksum = header_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet[22..24].copy_from_slice(&port.to_be_bytes());
    packet[24..26].copy_from_slice(&8u16.to_be_bytes());
    packet
}

fn receive_blocking(endpoint: &mut TunEndpoint, buffer: &mut [u8]) -> io::Result<usize> {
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
fn exclusive_creation_configuration_routes_and_drop() {
    if !root() {
        return;
    }
    let name = name(0);
    let local = Ipv4Addr::new(10, 90, 0, 1);
    let mut tun = TunEndpoint::open(&name, local.into(), 16, 1400).expect("create FreeBSD TUN");
    assert_eq!(tun.name(), name);
    assert!(
        TunEndpoint::open(&name, Ipv4Addr::new(10, 90, 0, 2).into(), 16, 1500).is_err(),
        "an existing interface must not be attached or reconfigured"
    );
    let configured = configuration(&name);
    for expected in [
        "UP,POINTOPOINT",
        "mtu 1400",
        "inet 10.90.0.1 --> 10.90.0.0 netmask 0xffff0000",
    ] {
        assert!(configured.contains(expected), "{expected}: {configured}");
    }
    let route = route(Ipv4Addr::new(10, 90, 200, 33).into());
    assert!(route.contains(&format!("interface: {name}")), "{route}");
    assert!(tun.send(&[]).is_err(), "an empty write is refused");
    drop(tun);
    assert_destroyed(&name);
}

#[test]
fn packets_round_trip_through_the_kernel() {
    if !root() {
        return;
    }
    let name = name(1);
    let local = Ipv4Addr::new(10, 91, 0, 1);
    let peer = Ipv4Addr::new(10, 91, 0, 2);
    let mut tun = TunEndpoint::open(&name, local.into(), 16, 1500).expect("create FreeBSD TUN");
    // The kernel answers this probe to a closed port with ICMP port unreachable,
    // and the subnet route sends that reply back through the device.
    tun.send(&udp_probe(peer, local, 9))
        .expect("write probe to FreeBSD TUN");
    let start = Instant::now();
    let mut buffer = [0u8; 1500];
    let len = loop {
        let len = receive_blocking(&mut tun, &mut buffer).expect("read ICMP reply");
        if buffer[0] >> 4 == 4 && buffer[9] == 1 {
            break len;
        }
        assert!(start.elapsed() < DEADLINE, "no ICMP reply arrived");
    };
    assert_eq!(buffer[20], 3, "the reply is destination unreachable");
    assert_eq!(buffer[21], 3, "the reply is port unreachable");
    assert_eq!(len, 56);
}

#[test]
fn dual_stack_and_ipv4_only_configuration() {
    if !root() {
        return;
    }
    let dual_name = name(2);
    let dual = TunEndpoint::open_dual(
        &dual_name,
        Ipv4Addr::new(10, 92, 0, 1),
        16,
        Ipv6Addr::new(0xfd00, 0x92, 0, 0, 0, 0, 0, 1),
        64,
        1400,
    )
    .expect("create dual-stack FreeBSD TUN");
    let configured = configuration(&dual_name);
    assert!(configured.contains("inet 10.92.0.1"), "{configured}");
    assert!(
        configured.contains("inet6 fd00:92::1 prefixlen 64"),
        "{configured}"
    );
    let route = route(Ipv6Addr::new(0xfd00, 0x92, 0, 0, 0, 0, 0, 2).into());
    assert!(
        route.contains(&format!("interface: {dual_name}")),
        "{route}"
    );
    drop(dual);
    assert_destroyed(&dual_name);

    let ipv4_name = name(3);
    let ipv4 = TunEndpoint::open_ipv4(&ipv4_name, Ipv4Addr::new(10, 93, 0, 1), 16, 1500)
        .expect("create IPv4-only FreeBSD TUN");
    let configured = configuration(&ipv4_name);
    assert!(configured.contains("IFDISABLED"), "{configured}");
    assert!(!configured.contains("\n\tinet6 "), "{configured}");
    drop(ipv4);
    assert_destroyed(&ipv4_name);
}

#[test]
fn failed_configuration_destroys_the_new_interface() {
    if !root() {
        return;
    }
    for (slot, address, prefix, mtu) in [
        (4, IpAddr::V4(Ipv4Addr::new(10, 94, 0, 1)), 24, 1),
        (5, IpAddr::V6(Ipv6Addr::LOCALHOST), 64, 1500),
    ] {
        let name = name(slot);
        assert!(TunEndpoint::open(&name, address, prefix, mtu).is_err());
        assert_destroyed(&name);
    }
}

#[test]
fn invalid_names_and_prefixes_are_refused_before_creation() {
    let local = Ipv4Addr::new(10, 95, 0, 1);
    for name in ["", "snout0", "tun", "tun01", "tun-1", "tun0/other"] {
        assert_eq!(
            TunEndpoint::open(name, local.into(), 16, 1500)
                .err()
                .expect("invalid FreeBSD name")
                .kind(),
            ErrorKind::InvalidInput
        );
    }
    let name = name(6);
    assert_eq!(
        TunEndpoint::open(&name, local.into(), 33, 1500)
            .err()
            .expect("invalid IPv4 prefix")
            .kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        TunEndpoint::open(&name, Ipv6Addr::LOCALHOST.into(), 129, 1500)
            .err()
            .expect("invalid IPv6 prefix")
            .kind(),
        ErrorKind::InvalidInput
    );
    assert!(
        !Command::new("/sbin/ifconfig")
            .arg(&name)
            .output()
            .expect("inspect interface after invalid input")
            .status
            .success()
    );
    assert_eq!(snoutwire_nic_hal::DEFAULT_TUN_NAME, "tun0");
}
