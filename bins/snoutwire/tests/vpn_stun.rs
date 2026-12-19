// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use snoutwire::vpn::node::Node;
use snoutwire::vpn::stun::{Mapping, Stun};
use snoutwire_core::{NS_PER_SEC, SharedClock};
use snoutwire_group::{Group, Secret};
use snoutwire_handshake::StaticKey;
use std::net::SocketAddr;

const SERVER: &str = "192.0.2.254:3478";
const PUBLIC: &str = "198.51.100.2:45678";

fn response(request: &[u8]) -> Vec<u8> {
    let mut reply = request.to_vec();
    reply[..4].copy_from_slice(&[1, 1, 0, 12]);
    reply.extend_from_slice(&[0, 0x20, 0, 8, 0, 1]);
    reply.extend_from_slice(&(45678u16 ^ 0x2112).to_be_bytes());
    reply.extend_from_slice(&[198 ^ 0x21, 51 ^ 0x12, 100 ^ 0xa4, 2 ^ 0x42]);
    reply
}

#[test]
#[allow(clippy::panic)]
fn poisoned_mapping_recovers_on_a_valid_response() {
    let server = SERVER.parse().expect("server");
    let mapping = Mapping::default();
    let shared = mapping.clone();
    assert!(
        std::thread::spawn(move || {
            let _guard = shared.lock().expect("mapping");
            panic!("poison the mapping lock for this test");
        })
        .join()
        .is_err()
    );
    let mut stun = Stun::new(server, mapping.clone());
    let (_, request) = stun.due(0).expect("request");
    stun.receive(0, server, &response(&request));
    assert_eq!(
        *mapping.lock().expect_err("still poisoned").into_inner(),
        Some(PUBLIC.parse().expect("endpoint"))
    );
}

#[test]
fn binding_is_correlated_and_refreshed() {
    let server: SocketAddr = SERVER.parse().expect("server");
    let mapping = Mapping::default();
    let mut stun = Stun::new(server, mapping.clone());
    assert!(!stun.receive(0, server, &[]));
    let mut unsolicited = vec![0; 20];
    unsolicited[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
    assert!(stun.receive(0, server, &unsolicited));
    let (destination, request) = stun.due(0).expect("request");
    assert_eq!(destination, server);
    assert_eq!(request[..8], [0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]);
    let reply = response(&request);
    assert!(!stun.receive(0, PUBLIC.parse().expect("other sender"), &reply));
    for offset in [0, 3, 4, 8] {
        let mut changed = reply.clone();
        changed[offset] ^= 1;
        stun.receive(0, server, &changed);
        assert!(mapping.lock().expect("mapping").is_none());
    }
    assert!(stun.receive(6 * NS_PER_SEC, server, &reply));
    assert!(mapping.lock().expect("mapping").is_none());
    assert!(stun.receive(NS_PER_SEC, server, &reply));
    assert_eq!(
        *mapping.lock().expect("mapping"),
        Some(PUBLIC.parse().expect("endpoint"))
    );
    assert!(stun.due(19 * NS_PER_SEC).is_none());
    let (_, next) = stun.due(20 * NS_PER_SEC).expect("refresh");
    assert_ne!(request[8..], next[8..]);
    *mapping.lock().expect("mapping") = None;
    stun.receive(20 * NS_PER_SEC, server, &reply);
    assert!(
        mapping.lock().expect("mapping").is_none(),
        "old transaction cannot change candidate"
    );
}

#[test]
fn attributes_are_bounded_and_unknown_ones_are_skipped() {
    let server = SERVER.parse().expect("server");
    let mapping = Mapping::default();
    let mut stun = Stun::new(server, mapping.clone());
    let (_, request) = stun.due(0).expect("request");
    let reply = response(&request);
    for len in 0..reply.len() {
        stun.receive(0, server, &reply[..len]);
        assert!(mapping.lock().expect("mapping").is_none());
    }
    for (at, value) in [(20, 1), (23, 255), (25, 2)] {
        let mut bad = reply.clone();
        bad[at] = value;
        stun.receive(0, server, &bad);
        assert!(mapping.lock().expect("mapping").is_none());
    }
    let mut unknown = reply[..20].to_vec();
    unknown.extend_from_slice(&[0x80, 0x22, 0, 1, 42, 0, 0, 0]);
    unknown.extend_from_slice(&reply[20..]);
    unknown[3] = 20;
    stun.receive(0, server, &unknown);
    assert_eq!(
        *mapping.lock().expect("mapping"),
        Some(PUBLIC.parse().expect("endpoint"))
    );
    for (ip, port) in [
        ([0, 0, 0, 0], 123),
        ([224, 0, 0, 1], 123),
        ([255; 4], 123),
        ([198, 51, 100, 1], 0),
    ] {
        *mapping.lock().expect("mapping") = None;
        let mut invalid = reply.clone();
        invalid[26..28].copy_from_slice(&(port as u16 ^ 0x2112).to_be_bytes());
        for (byte, (ip, mask)) in invalid[28..]
            .iter_mut()
            .zip(ip.into_iter().zip([0x21, 0x12, 0xa4, 0x42]))
        {
            *byte = ip ^ mask;
        }
        stun.receive(0, server, &invalid);
        assert!(mapping.lock().expect("mapping").is_none());
    }
}

#[test]
fn node_uses_the_mesh_socket_and_never_delivers_stun_to_tun() {
    let server = SERVER.parse().expect("server");
    let mapping = Mapping::default();
    let mut node = Node::new(
        Group::new(Secret::generate()),
        StaticKey::generate(),
        SharedClock::default(),
        4,
    )
    .expect("node");
    node.enable_stun(server, mapping.clone());
    node.tick(0);
    let outbound = node.take_outbound();
    assert_eq!(outbound.len(), 1);
    assert_eq!(outbound[0].0, server);
    let reply = response(outbound[0].1.as_slice());
    let frame = node.frame(&reply).expect("frame");
    node.from_udp(0, vec![(server, frame)]);
    assert_eq!(
        *mapping.lock().expect("mapping"),
        Some(PUBLIC.parse().expect("endpoint"))
    );
    assert!(node.take_tun().is_empty());
    assert!(node.take_events().is_empty());
    drop(outbound);
    let mut held = Vec::new();
    while let Some(frame) = node.frame(b"held") {
        held.push(frame);
    }
    node.tick(20 * NS_PER_SEC);
    assert!(
        node.take_outbound().is_empty(),
        "pool exhaustion drops discovery, not the node"
    );
}
