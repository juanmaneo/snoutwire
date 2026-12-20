// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]
#![allow(clippy::expect_used)]
use std::env;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::time::{Duration, Instant};

use snoutwire_nic_hal::{DatagramEndpoint, TunEndpoint};

const MARKER: &str = "SNOUTWIRE_TUN_TEST_IN_NAMESPACE";
const NAME: &str = "snout0";
const LOCAL: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 1);
const PEER: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 2);
const DEADLINE: Duration = Duration::from_secs(5);

fn namespaces_available(flags: &str) -> bool {
    Command::new("unshare")
        .args([flags, "true"])
        .status()
        .is_ok_and(|status| status.success())
}

/// Runs `test` from this binary in fresh namespaces. Returns false when the
/// caller is already inside them, so the test body runs.
fn delegate_to_namespace(flags: &str, test: &str) -> bool {
    if env::var_os(MARKER).is_some() {
        return false;
    }
    if !namespaces_available(flags) {
        eprintln!("skipping {test}: unshare {flags} is unavailable");
        return true;
    }
    let status = Command::new("unshare")
        .arg(flags)
        .arg(env::current_exe().expect("test binary path"))
        .args([test, "--exact", "--nocapture"])
        .env(MARKER, "1")
        .status()
        .expect("run the test in a namespace");
    assert!(status.success(), "the namespaced run must pass: {status}");
    true
}

fn interface_configuration(name: &str) -> String {
    let configured = Command::new("ip")
        .args(["-j", "address", "show", "dev", name])
        .output()
        .expect("interface configuration");
    assert!(configured.status.success());
    String::from_utf8(configured.stdout).expect("configuration JSON")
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
fn tun_endpoint_round_trips_packets_in_a_namespace() {
    if delegate_to_namespace("-Urn", "tun_endpoint_round_trips_packets_in_a_namespace") {
        return;
    }

    let mut tun = TunEndpoint::open(NAME, IpAddr::V4(LOCAL), 24, 1500)
        .expect("a tun device in the namespace");
    assert_eq!(tun.name(), NAME);
    assert!(
        TunEndpoint::open(NAME, IpAddr::V4(PEER), 16, 1400).is_err(),
        "an existing interface must not be attached or reconfigured"
    );
    let configuration = interface_configuration(NAME);
    for expected in [
        "\"mtu\":1500",
        "\"local\":\"10.99.0.1\"",
        "\"prefixlen\":24",
        "\"broadcast\":\"10.99.0.255\"",
    ] {
        assert!(
            configuration.contains(expected),
            "{expected}: {configuration}"
        );
    }
    // The kernel answers a probe to a closed port with ICMP port unreachable,
    // and that reply leaves through the device.
    tun.send(&udp_probe(PEER, LOCAL, 9))
        .expect("the probe is written to the device");
    let start = Instant::now();
    let mut buffer = [0u8; 1500];
    // A new device also emits IPv6 neighbour traffic, which is skipped.
    let len = loop {
        let len = receive_blocking(&mut tun, &mut buffer).expect("a packet is read");
        if buffer[0] >> 4 == 4 && buffer[9] == 1 {
            break len;
        }
        assert!(start.elapsed() < DEADLINE, "no ICMP reply arrived");
    };
    assert_eq!(buffer[20], 3, "the reply is destination unreachable");
    assert_eq!(len, 56);
    assert!(tun.send(&[]).is_err(), "an empty write is refused");
}

#[test]
fn tun_configuration_failures_are_reported_in_a_namespace() {
    if delegate_to_namespace(
        "-Urn",
        "tun_configuration_failures_are_reported_in_a_namespace",
    ) {
        return;
    }

    assert!(
        TunEndpoint::open("snout1", IpAddr::V4(LOCAL), 24, 1).is_err(),
        "an MTU below the kernel minimum is refused"
    );
    assert!(
        TunEndpoint::open("snout2", IpAddr::V6(Ipv6Addr::LOCALHOST), 64, 1500).is_err(),
        "the loopback address cannot be assigned to a TUN device"
    );
    let _dual = TunEndpoint::open_dual(
        "snout3",
        Ipv4Addr::new(10, 99, 1, 1),
        24,
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
        64,
        1400,
    )
    .expect("a dual-stack tun device");
    let configuration = interface_configuration("snout3");
    for expected in [
        "\"mtu\":1400",
        "\"local\":\"10.99.1.1\"",
        "\"local\":\"fd00::1\"",
        "\"prefixlen\":64",
    ] {
        assert!(
            configuration.contains(expected),
            "{expected}: {configuration}"
        );
    }
    let _ipv4 = TunEndpoint::open_ipv4("snout4", Ipv4Addr::new(10, 99, 2, 1), 24, 1500)
        .expect("an IPv4-only tun device");
    assert_eq!(
        std::fs::read_to_string("/proc/sys/net/ipv6/conf/snout4/disable_ipv6")
            .expect("the IPv6 switch of the device")
            .trim(),
        "1"
    );
}

/// An empty tmpfs over `/proc/sys/net/ipv6` stands in for a kernel without
/// IPv6; a directory in the place of the switch is any other write failure.
#[test]
fn ipv4_only_tun_tolerates_only_a_missing_ipv6_switch() {
    if delegate_to_namespace(
        "-Urnm",
        "ipv4_only_tun_tolerates_only_a_missing_ipv6_switch",
    ) {
        return;
    }

    let mounted = Command::new("mount")
        .args(["-t", "tmpfs", "none", "/proc/sys/net/ipv6"])
        .status()
        .expect("mount in the namespace");
    assert!(
        mounted.success(),
        "the IPv6 sysctl tree is hidden: {mounted}"
    );
    let _missing = TunEndpoint::open_ipv4("snout5", Ipv4Addr::new(10, 99, 3, 1), 24, 1500)
        .expect("a missing IPv6 switch means IPv6 is disabled in the kernel");
    std::fs::create_dir_all("/proc/sys/net/ipv6/conf/snout6/disable_ipv6")
        .expect("a directory in the place of the switch");
    let error = TunEndpoint::open_ipv4("snout6", Ipv4Addr::new(10, 99, 4, 1), 24, 1500)
        .err()
        .expect("any other failure to disable IPv6 is reported");
    assert_eq!(error.raw_os_error(), Some(21), "EISDIR: {error}");
}

#[test]
fn invalid_device_names_and_prefixes_are_refused() {
    for name in ["", "a-device-name-beyond-the-kernel-limit", "invalid\0name"] {
        assert!(TunEndpoint::open(name, IpAddr::V4(LOCAL), 24, 1500).is_err());
    }
    assert!(TunEndpoint::open(NAME, IpAddr::V4(LOCAL), 33, 1500).is_err());
    assert!(TunEndpoint::open(NAME, Ipv6Addr::LOCALHOST.into(), 129, 1500).is_err());
    assert_eq!(
        TunEndpoint::open_ipv4(NAME, LOCAL, 33, 1500)
            .err()
            .expect("an invalid prefix is refused before any device is created")
            .kind(),
        ErrorKind::InvalidInput
    );
    for (prefix, prefix_v6) in [(33, 64), (24, 129)] {
        assert_eq!(
            TunEndpoint::open_dual(NAME, LOCAL, prefix, Ipv6Addr::LOCALHOST, prefix_v6, 1500)
                .err()
                .expect("an invalid prefix is refused before any device is created")
                .kind(),
            ErrorKind::InvalidInput
        );
    }
}
