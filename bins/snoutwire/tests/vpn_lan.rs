// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
#[allow(dead_code)]
#[path = "common/pq_pair.rs"]
mod pq_pair;
#[allow(dead_code)]
#[path = "common/remote.rs"]
mod remote;

use pq_pair::Pair;
use snoutwire::vpn::node::Node;
use snoutwire_core::NS_PER_SEC;
use std::net::{Ipv4Addr, SocketAddr};

fn packet(source: Ipv4Addr, destination: Ipv4Addr) -> Vec<u8> {
    let mut payload = vec![0x59; 800];
    payload[..2].copy_from_slice(&5353_u16.to_be_bytes());
    payload[2..4].copy_from_slice(&5353_u16.to_be_bytes());
    let len = payload.len() as u16;
    payload[4..6].copy_from_slice(&len.to_be_bytes());
    payload[6..8].fill(0); // IPv4 UDP checksum is optional.
    remote::ipv4(source, destination, &payload)
}

fn send(a: &mut Node, b: &mut Node, from: SocketAddr, bytes: &[u8], now: u64) {
    let frame = a.frame(bytes).expect("pool");
    a.from_tun(now, vec![frame]);
    let sent = a.take_outbound();
    assert!(
        sent.len() > 1,
        "discovery uses the ordinary fragment pipeline"
    );
    for (_, frame) in sent {
        assert!(!frame.as_slice().windows(32).any(|part| part == [0x59; 32]));
        let copy = b.frame(frame.as_slice()).expect("pool");
        b.from_udp(now, vec![(from, copy)]);
        // Replay every authenticated fragment; exactly one datagram must arrive.
        let copy = b.frame(frame.as_slice()).expect("pool");
        b.from_udp(now, vec![(from, copy)]);
    }
}

#[test]
fn pq_backed_discovery_is_bidirectional_encrypted_replay_safe_and_not_forwarded() {
    let mut pair = Pair::connected();
    let [a, b, _, _] = pair.group.subnet().octets();
    for destination in [
        Ipv4Addr::BROADCAST,
        Ipv4Addr::new(a, b, 255, 255),
        Ipv4Addr::new(224, 0, 0, 251),
        Ipv4Addr::new(239, 255, 255, 250),
    ] {
        let bytes = packet(pair.a.address(), destination);
        send(
            &mut pair.a,
            &mut pair.b,
            pair.endpoint_a,
            &bytes,
            2 * NS_PER_SEC,
        );
        let read = pair.b.take_tun();
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].as_slice(), bytes);
        assert!(pair.b.take_outbound().is_empty(), "no mesh flooding loops");
        let bytes = packet(pair.b.address(), destination);
        send(
            &mut pair.b,
            &mut pair.a,
            pair.endpoint_b,
            &bytes,
            2 * NS_PER_SEC,
        );
        assert_eq!(pair.a.take_tun()[0].as_slice(), bytes);
    }
}

#[test]
fn discovery_never_admits_spoofed_sources_or_nonlocal_multicast() {
    let mut pair = Pair::connected();
    for bytes in [
        packet(pair.b.address(), Ipv4Addr::BROADCAST),
        packet(pair.a.address(), Ipv4Addr::new(224, 1, 0, 1)),
    ] {
        let frame = pair.a.frame(&bytes).expect("pool");
        pair.a.from_tun(2 * NS_PER_SEC, vec![frame]);
        assert!(pair.a.take_outbound().is_empty());
    }
}

#[test]
fn discovery_budget_exhaustion_does_not_starve_unicast() {
    let mut pair = Pair::connected();
    let bytes = packet(pair.a.address(), Ipv4Addr::BROADCAST);
    for _ in 0..256 {
        let frame = pair.a.frame(&bytes).expect("pool");
        pair.a.from_tun(2 * NS_PER_SEC, vec![frame]);
        assert!(!pair.a.take_outbound().is_empty());
    }
    let frame = pair.a.frame(&bytes).expect("pool");
    pair.a.from_tun(2 * NS_PER_SEC, vec![frame]);
    assert!(pair.a.take_outbound().is_empty());
    let unicast = packet(pair.a.address(), pair.b.address());
    send(
        &mut pair.a,
        &mut pair.b,
        pair.endpoint_a,
        &unicast,
        2 * NS_PER_SEC,
    );
    assert_eq!(pair.b.take_tun()[0].as_slice(), unicast);
    send(
        &mut pair.a,
        &mut pair.b,
        pair.endpoint_a,
        &bytes,
        3 * NS_PER_SEC,
    );
    assert_eq!(pair.b.take_tun()[0].as_slice(), bytes);
}
