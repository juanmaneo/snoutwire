// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
#[allow(dead_code)]
#[path = "common/remote.rs"]
mod remote;

use std::net::{Ipv4Addr, SocketAddr};

use remote::{Link, Remote, Side, ipv4};
use snoutwire::AppError;
use snoutwire::vpn::node::{Event, MTU, Node};
use snoutwire_core::{Frame, NS_PER_SEC, SharedClock};
use snoutwire_group::{Announcement, Group, Secret};
use snoutwire_handshake::{Keys, StaticKey};

// Smaller than the production pool, which would hold 48 MB per node.
const POOL: usize = 256;
// The index that a remote gives its sessions. The node stores it only as the prefix of its packets.
const REMOTE_INDEX: u32 = 77;
const T0: u64 = 1_000 * NS_PER_SEC;

fn after(seconds: u64) -> u64 {
    T0 + seconds * NS_PER_SEC
}

fn endpoint(host: u8) -> SocketAddr {
    SocketAddr::from(([198, 51, 100, host], 7000))
}

fn new_group() -> Group {
    Group::new(Secret::generate())
}

fn node_in(group: &Group) -> (Node, [u8; 32]) {
    let identity = StaticKey::generate();
    let public = identity.public();
    let node = Node::new(group.clone(), identity, SharedClock::default(), POOL).expect("a node");
    (node, public)
}

fn announce(
    public: [u8; 32],
    name: &str,
    endpoints: Vec<SocketAddr>,
    stamp_ms: u64,
) -> Announcement {
    Announcement {
        public,
        name: name.to_owned(),
        endpoints,
        stamp_ms,
        rosenpass: None,
    }
}

// A key that `group` maps to `address`, other than `avoid`. The group maps about one key
// in 65534 to each address, so counted keys are tried until one lands on the address.
fn key_in_group(group: &Group, address: Ipv4Addr, avoid: [u8; 32]) -> [u8; 32] {
    (0u64..)
        .map(|counter| {
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&counter.to_le_bytes());
            key
        })
        .find(|key| *key != avoid && group.address(key) == address)
        .expect("a counted key maps to the address")
}

// The only packet that the node sends, which must go to `to`.
fn sent_to(node: &mut Node, to: SocketAddr) -> Vec<u8> {
    let mut sent = node.take_outbound();
    assert_eq!(sent.len(), 1, "one packet is sent");
    let (destination, frame) = sent.remove(0);
    assert_eq!(destination, to);
    frame.as_slice().to_vec()
}

fn destinations(sent: Vec<(SocketAddr, Frame)>) -> Vec<SocketAddr> {
    sent.into_iter().map(|(to, _)| to).collect()
}

// The node initiates a handshake with `remote`, which answers it. Returns the remote's
// side of the session and the index that the node chose for the session.
fn node_initiates(
    node: &mut Node,
    public: [u8; 32],
    remote: &mut Remote,
    at: SocketAddr,
    now: u64,
) -> (Link, u32) {
    node.learn(remote.announcement(vec![at], "remote", 1));
    node.tick(now);
    let initiation = sent_to(node, at);
    let index = u32::from_le_bytes(initiation[4..8].try_into().expect("four bytes"));
    remote.admit(public);
    let accepted = remote
        .accept(&initiation, REMOTE_INDEX)
        .expect("the remote accepts the initiation");
    let response = node.frame(&accepted.response).expect("a pool slot");
    node.from_udp(now, vec![(at, response)]);
    (remote.link(&accepted.keys, Side::Responder), index)
}

// The remote initiates a handshake, which the node answers. Returns the remote's side of the session.
fn remote_initiates(
    node: &mut Node,
    public: [u8; 32],
    remote: &mut Remote,
    at: SocketAddr,
    now: u64,
) -> Link {
    node.learn(remote.announcement(vec![at], "remote", 1));
    let (pending, initiation) = remote.initiate(&public, REMOTE_INDEX);
    let frame = node.frame(&initiation).expect("a pool slot");
    node.from_udp(now, vec![(at, frame)]);
    let response = sent_to(node, at);
    let keys = remote
        .complete(&pending, &response)
        .expect("the response completes the handshake");
    remote.link(&keys, Side::Initiator)
}

// Sends `datagram` into the TUN device of the node. Returns what the remote reads from the mesh.
fn send(
    node: &mut Node,
    at: SocketAddr,
    remote: &mut Remote,
    link: &mut Link,
    now: u64,
    datagram: &[u8],
) -> Vec<Vec<u8>> {
    let frame = node.frame(datagram).expect("a pool slot");
    node.from_tun(now, vec![frame]);
    let mut read = Vec::new();
    for (to, frame) in node.take_outbound() {
        assert_eq!(to, at);
        read.extend(remote.open(link, frame.as_slice()));
    }
    read
}

// Delivers `frames` to the node as packets from `at`. Returns what the TUN device receives.
fn deliver(node: &mut Node, at: SocketAddr, now: u64, frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let packets: Vec<(SocketAddr, Frame)> = frames
        .iter()
        .map(|bytes| (at, node.frame(bytes).expect("a pool slot")))
        .collect();
    node.from_udp(now, packets);
    node.take_tun()
        .iter()
        .map(|frame| frame.as_slice().to_vec())
        .collect()
}

// Sends `datagram` from the remote over `link` to the node. Returns what the TUN device receives.
fn receive(
    node: &mut Node,
    at: SocketAddr,
    remote: &mut Remote,
    link: &mut Link,
    now: u64,
    datagram: &[u8],
) -> Vec<Vec<u8>> {
    let frames = remote.seal(link, datagram);
    deliver(node, at, now, &frames)
}

#[test]
fn authenticated_discovery_still_requires_peer_owned_sources_and_a_receive_budget() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(41);
    let (mut link, _) = node_initiates(&mut node, public, &mut remote, at, T0);
    let mut udp = vec![0; 8];
    udp[2..4].copy_from_slice(&5353_u16.to_be_bytes());
    udp[4..6].copy_from_slice(&8_u16.to_be_bytes());
    let valid = ipv4(remote.address(), Ipv4Addr::BROADCAST, &udp);
    for source in [node.address(), Ipv4Addr::LOCALHOST] {
        let spoofed = ipv4(source, Ipv4Addr::BROADCAST, &udp);
        assert!(receive(&mut node, at, &mut remote, &mut link, T0, &spoofed).is_empty());
    }
    for _ in 0..256 {
        assert_eq!(
            receive(&mut node, at, &mut remote, &mut link, T0, &valid),
            std::slice::from_ref(&valid)
        );
    }
    assert!(receive(&mut node, at, &mut remote, &mut link, T0, &valid).is_empty());
    let unicast = ipv4(remote.address(), node.address(), &udp);
    assert_eq!(
        receive(&mut node, at, &mut remote, &mut link, T0, &unicast),
        [unicast]
    );
    assert_eq!(
        receive(&mut node, at, &mut remote, &mut link, after(1), &valid),
        [valid]
    );
    assert!(
        node.take_outbound().is_empty(),
        "received discovery is never forwarded"
    );
}

#[test]
fn idle_peers_exchange_encrypted_probes_and_echoes() {
    use snoutwire_heartbeat::{Kind, Message};

    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(40);
    let (mut link, _) = node_initiates(&mut node, public, &mut remote, at, T0);
    node.take_events();
    node.tick(after(9));
    assert!(node.take_outbound().is_empty());
    for second in [10, 20, 30, 40] {
        node.tick(after(second));
        let wire = sent_to(&mut node, at);
        let plain = remote.open(&mut link, &wire);
        assert_eq!(plain.len(), 1);
        assert!(!wire.windows(plain[0].len()).any(|bytes| bytes == plain[0]));
        let mut message = Message::decode(&plain[0]).expect("a heartbeat probe");
        assert_eq!(message.kind, Kind::Probe);
        message.kind = Kind::Echo;
        assert!(
            receive(
                &mut node,
                at,
                &mut remote,
                &mut link,
                after(second),
                &message.encode()
            )
            .is_empty()
        );
        assert!(node.take_events().is_empty());
        assert!(
            node.take_outbound().is_empty(),
            "echoes never elicit echoes"
        );
    }
    let message = Message {
        kind: Kind::Probe,
        sequence: 99,
        hlc: snoutwire_core::Hlc::new(1, 0),
    };
    receive(
        &mut node,
        at,
        &mut remote,
        &mut link,
        after(41),
        &message.encode(),
    );
    let wire = sent_to(&mut node, at);
    let plain = remote.open(&mut link, &wire);
    let echo = Message::decode(&plain[0]).expect("an echo");
    assert_eq!(echo.kind, Kind::Echo);
    assert_eq!(echo.sequence, 99);
}

#[test]
fn replay_cannot_keep_a_silent_peer_up() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(41);
    let (mut link, _) = node_initiates(&mut node, public, &mut remote, at, T0);
    let bytes = ipv4(remote.address(), node.address(), b"last activity");
    let packets = remote.seal(&mut link, &bytes);
    assert_eq!(deliver(&mut node, at, after(1), &packets), vec![bytes]);
    node.take_events();
    assert!(deliver(&mut node, at, after(29), &packets).is_empty());
    node.tick(after(30));
    node.take_outbound();
    assert!(node.take_events().is_empty());
    node.tick(after(31));
    assert_eq!(
        node.take_events(),
        vec![Event::Down {
            name: "remote".into(),
            address: remote.address()
        }]
    );
    assert!(matches!(
        remote.classify(&sent_to(&mut node, at)),
        Some(snoutwire_handshake::Kind::Initiation)
    ));
}

#[test]
fn keepalive_clock_errors_and_pool_exhaustion_are_drops() {
    use snoutwire_core::{Hlc, HybridClock};
    use snoutwire_heartbeat::{Kind, Message};
    let group = new_group();
    let identity = StaticKey::generate();
    let public = identity.public();
    let clock = SharedClock::default();
    let mut node = Node::new(group.clone(), identity, clock.clone(), POOL).expect("a node");
    let mut remote = Remote::new(&group);
    let at = endpoint(42);
    let (mut link, _) = node_initiates(&mut node, public, &mut remote, at, T0);
    node.take_events();
    let mut held = Vec::new();
    while let Some(frame) = node.frame(b"held") {
        held.push(frame);
    }
    node.tick(after(10));
    assert!(node.take_outbound().is_empty());
    drop(held);
    node.tick(after(11));
    assert!(node.take_outbound().is_empty());
    // All slots except the incoming fragment are held. Reassembly reuses that
    // fragment's slot, leaving no second slot in which to construct an echo.
    let message = Message {
        kind: Kind::Probe,
        sequence: 1,
        hlc: Hlc::new(1, 0),
    };
    let packets = remote.seal(&mut link, &message.encode());
    let incoming = node.frame(&packets[0]).expect("one incoming frame");
    let mut held = Vec::new();
    while let Some(frame) = node.frame(b"held") {
        held.push(frame);
    }
    node.from_udp(after(12), vec![(at, incoming)]);
    node.take_outbound();
    drop(held);
    // A malformed control message must not enter the host's IP stack.
    let mut bad = message.encode();
    bad[1] = 99;
    assert!(receive(&mut node, at, &mut remote, &mut link, after(13), &bad).is_empty());
    assert!(!node.take_events().is_empty());
    // Exhaustion is shared with the fragment clock, rather than replaced with
    // a second clock that could silently restart its ordering.
    let mut exhausted = HybridClock::default();
    exhausted
        .try_observe(Hlc::new(u64::MAX, u64::MAX - 1), 0)
        .expect("fill the clock");
    let exhausted = SharedClock::from(exhausted);
    let identity = StaticKey::generate();
    let public = identity.public();
    let mut node = Node::new(group.clone(), identity, exhausted, POOL).expect("a node");
    let mut remote = Remote::new(&group);
    node_initiates(&mut node, public, &mut remote, at, T0);
    node.take_events();
    node.tick(after(10));
    assert!(
        node.take_events()
            .iter()
            .any(|event| matches!(event, Event::Rejected(_)))
    );
}

#[test]
fn revocation_removes_sessions_routes_and_queued_traffic_and_blocks_readmission() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let mut other = Remote::new(&group);
    let at = endpoint(43);
    let (mut link, _) = node_initiates(&mut node, public, &mut remote, at, T0);
    node_initiates(&mut node, public, &mut other, endpoint(44), T0);
    node.take_events();
    let incoming = ipv4(remote.address(), node.address(), b"queued incoming");
    let packets = remote.seal(&mut link, &incoming);
    node.from_udp(
        T0,
        packets
            .iter()
            .map(|bytes| (at, node.frame(bytes).expect("frame")))
            .collect(),
    );
    let outgoing = ipv4(node.address(), remote.address(), b"queued outgoing");
    let frame = node.frame(&outgoing).expect("frame");
    node.from_tun(T0, vec![frame]);
    node.revoke(remote.public());
    assert!(node.take_tun().is_empty());
    assert!(node.take_outbound().is_empty());
    assert_eq!(
        node.take_events(),
        vec![Event::Down {
            name: "remote".into(),
            address: remote.address()
        }]
    );
    node.learn(remote.announcement(vec![at], "back", 999));
    node.tick(after(1));
    assert!(node.take_outbound().is_empty());
    assert!(receive(&mut node, at, &mut remote, &mut link, after(1), &incoming).is_empty());
    node.revoke(remote.public());
    let (_pending, initiation) = remote.initiate(&public, 100);
    let frame = node.frame(&initiation).expect("frame");
    node.from_udp(after(2), vec![(at, frame)]);
    assert!(node.take_outbound().is_empty());
}

#[test]
fn revocation_cancels_pending_handshakes_and_can_precede_discovery() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(45);
    node.learn(remote.announcement(vec![at], "remote", 1));
    node.tick(T0);
    let initiation = sent_to(&mut node, at);
    remote.admit(public);
    let accepted = remote.accept(&initiation, REMOTE_INDEX).expect("response");
    node.revoke(remote.public());
    let frame = node.frame(&accepted.response).expect("frame");
    node.from_udp(after(1), vec![(at, frame)]);
    assert!(node.take_events().iter().any(
        |event| matches!(event, Event::Rejected(text) if text.contains("answers no handshake"))
    ));
    let unseen = Remote::new(&group);
    node.revoke(unseen.public());
    node.learn(unseen.announcement(vec![endpoint(46)], "unseen", 1));
    node.tick(after(5));
    assert!(node.take_outbound().is_empty());
}

#[test]
fn handshake_work_is_bounded_and_budget_recovers() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(47);
    node.learn(remote.announcement(vec![at], "remote", 1));
    let mut accepted = 0;
    for index in 1..=65 {
        let (_pending, initiation) = remote.initiate(&public, index);
        let frame = node.frame(&initiation).expect("frame");
        node.from_udp(T0, vec![(at, frame)]);
        accepted += node
            .take_outbound()
            .iter()
            .filter(|(_, frame)| frame.len() == snoutwire_handshake::RESPONSE_LEN)
            .count();
    }
    assert_eq!(accepted, 64);
    let (_, initiation) = remote.initiate(&public, 90);
    let frame = node.frame(&initiation).expect("frame");
    let mut held = Vec::new();
    while let Some(frame) = node.frame(b"held") {
        held.push(frame);
    }
    node.from_udp(T0, vec![(at, frame)]);
    assert!(
        node.take_outbound().is_empty(),
        "challenge cannot allocate from an exhausted pool"
    );
    drop(held);
    let (_pending, initiation) = remote.initiate(&public, 100);
    let frame = node.frame(&initiation).expect("frame");
    node.from_udp(after(1), vec![(at, frame)]);
    assert_eq!(node.take_outbound().len(), 1);
}

#[test]
fn at_most_current_and_previous_session_survive_repeated_rekeys() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(48);
    let mut first = remote_initiates(&mut node, public, &mut remote, at, T0);
    let mut second = remote_initiates(&mut node, public, &mut remote, at, after(1));
    let mut third = remote_initiates(&mut node, public, &mut remote, at, after(2));
    let bytes = ipv4(remote.address(), node.address(), b"overlap");
    assert!(receive(&mut node, at, &mut remote, &mut first, after(3), &bytes).is_empty());
    assert_eq!(
        receive(&mut node, at, &mut remote, &mut second, after(3), &bytes),
        vec![bytes.clone()]
    );
    assert_eq!(
        receive(&mut node, at, &mut remote, &mut third, after(3), &bytes),
        vec![bytes]
    );
}

#[test]
fn discovery_admits_a_bounded_number_of_distinct_routes() {
    let group = new_group();
    let (mut node, _) = node_in(&group);
    let mut used = std::collections::HashSet::from([node.address()]);
    let mut count = 0;
    for i in 2u64.. {
        let mut key = [0; 32];
        key[..8].copy_from_slice(&i.to_le_bytes());
        if !used.insert(group.address(&key)) {
            continue;
        }
        node.learn(announce(key, "peer", vec![endpoint(49)], 1));
        count += 1;
        if count == 260 {
            break;
        }
    }
    node.tick(T0);
    assert_eq!(node.take_outbound().len(), 256);
}

#[test]
fn ipv6_uses_the_same_authenticated_fragment_path_and_rejects_foreign_sources() {
    fn ipv6(source: std::net::Ipv6Addr, destination: std::net::Ipv6Addr) -> Vec<u8> {
        let mut packet = vec![0x5a; 1500];
        packet[..40].fill(0);
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&1460u16.to_be_bytes());
        packet[6] = 59;
        packet[8..24].copy_from_slice(&source.octets());
        packet[24..40].copy_from_slice(&destination.octets());
        packet
    }
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(50);
    let (mut link, _) = node_initiates(&mut node, public, &mut remote, at, T0);
    let local = node.address_v6();
    let remote_v6 = group.address_v6(&remote.public());
    let packet = ipv6(local, remote_v6);
    assert_eq!(
        send(&mut node, at, &mut remote, &mut link, T0, &packet),
        vec![packet]
    );
    let packet = ipv6(remote_v6, local);
    assert_eq!(
        receive(&mut node, at, &mut remote, &mut link, T0, &packet),
        vec![packet]
    );
    assert!(
        receive(
            &mut node,
            at,
            &mut remote,
            &mut link,
            T0,
            &ipv6(std::net::Ipv6Addr::LOCALHOST, local)
        )
        .is_empty()
    );
    assert!(
        receive(
            &mut node,
            at,
            &mut remote,
            &mut link,
            T0,
            &ipv6(remote_v6, std::net::Ipv6Addr::LOCALHOST)
        )
        .is_empty()
    );
    let foreign = ipv6(std::net::Ipv6Addr::LOCALHOST, remote_v6);
    let frame = node.frame(&foreign).expect("frame");
    node.from_tun(T0, vec![frame]);
    assert!(node.take_outbound().is_empty());
    let packet = ipv6(remote_v6, local);
    let frames = remote.seal(&mut link, &packet);
    let incoming = frames
        .iter()
        .map(|bytes| (at, node.frame(bytes).expect("frame")))
        .collect();
    node.from_udp(T0, incoming);
    node.revoke(remote.public());
    assert!(node.take_tun().is_empty(), "revocation purges IPv6 too");
}

#[test]
fn cookie_challenge_allows_a_real_peer_to_complete_under_load() {
    use snoutwire_handshake::cookie;
    let group = new_group();
    let (mut a, public_a) = node_in(&group);
    let (mut b, public_b) = node_in(&group);
    let at_a = endpoint(51);
    let at_b = endpoint(52);
    a.learn(announce(public_b, "b", vec![at_b], 1));
    b.learn(announce(public_a, "a", vec![at_a], 1));
    let mut noise = Remote::new(&group);
    for index in 0..64 {
        let (_, message) = noise.initiate(&public_b, index);
        let frame = b.frame(&message).expect("frame");
        b.from_udp(T0, vec![(endpoint(99), frame)]);
    }
    b.take_events();
    a.tick(T0);
    let initiation = sent_to(&mut a, at_b);
    let frame = b.frame(&initiation).expect("frame");
    b.from_udp(T0, vec![(at_a, frame)]);
    let challenge = sent_to(&mut b, at_a);
    assert!(cookie::is_reply(&challenge));
    let frame = a.frame(&challenge).expect("frame");
    a.from_udp(T0, vec![(at_b, frame)]);
    let retried = sent_to(&mut a, at_b);
    assert_eq!(&retried[..132], &initiation[..132]);
    let frame = b.frame(&retried).expect("frame");
    b.from_udp(T0, vec![(at_a, frame)]);
    let response = sent_to(&mut b, at_a);
    let frame = a.frame(&response).expect("frame");
    a.from_udp(T0, vec![(at_b, frame)]);
    assert!(
        a.take_events()
            .iter()
            .any(|event| matches!(event, Event::Up { .. }))
    );
    assert!(
        b.take_events()
            .iter()
            .any(|event| matches!(event, Event::Up { .. }))
    );
    for _ in 0..65 {
        let frame = b.frame(&retried).expect("frame");
        b.from_udp(T0, vec![(at_a, frame)]);
    }
    assert!(
        b.take_outbound().is_empty(),
        "even valid cookies have a work ceiling"
    );
    let frame = a.frame(&challenge).expect("frame");
    a.from_udp(T0, vec![(at_b, frame)]);
    assert!(
        a.take_outbound().is_empty(),
        "completed attempts cannot be revived by cookies"
    );
}

#[test]
fn cookie_retries_are_target_bound_expiring_throttled_and_pool_bounded() {
    use snoutwire_handshake::cookie::Cookies;
    let group = new_group();
    let (mut node, _) = node_in(&group);
    let remote = Remote::new(&group);
    let at = endpoint(53);
    node.learn(remote.announcement(vec![at], "remote", 1));
    node.tick(T0);
    let initiation = sent_to(&mut node, at);
    let challenge = Cookies::new(remote.public())
        .reply(T0, endpoint(1), &initiation)
        .expect("cookie");
    let frame = node.frame(&challenge).expect("frame");
    node.from_udp(T0, vec![(endpoint(54), frame)]);
    assert!(node.take_outbound().is_empty());
    let mut changed = challenge;
    changed[32] ^= 1;
    let frame = node.frame(&changed).expect("frame");
    node.from_udp(T0, vec![(at, frame)]);
    assert!(node.take_outbound().is_empty());
    let frame = node.frame(&challenge).expect("frame");
    let mut held = Vec::new();
    while let Some(frame) = node.frame(b"held") {
        held.push(frame);
    }
    node.from_udp(T0, vec![(at, frame)]);
    assert!(node.take_outbound().is_empty());
    drop(held);
    for (second, count) in [(1, 1), (1, 0), (15, 0)] {
        let frame = node.frame(&challenge).expect("frame");
        node.from_udp(after(second), vec![(at, frame)]);
        assert_eq!(node.take_outbound().len(), count);
    }
}

#[test]
fn own_announcement_is_ignored() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    node.learn(announce(public, "self", vec![endpoint(1)], 1));
    node.tick(T0);
    assert!(node.take_events().is_empty());
    assert!(node.take_outbound().is_empty());
}

#[test]
fn key_that_maps_to_the_node_address_is_refused_once() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let twin = key_in_group(&group, node.address(), public);
    node.learn(announce(twin, "twin", vec![endpoint(2)], 1));
    node.learn(announce(twin, "twin", vec![endpoint(2)], 2));
    node.tick(T0);
    let refusal = format!("twin maps to the address of this node, {}", node.address());
    assert_eq!(node.take_events(), vec![Event::Refused(refusal)]);
    assert!(node.take_outbound().is_empty());
}

#[test]
fn second_key_for_one_address_is_refused_once() {
    let group = new_group();
    let (mut node, _) = node_in(&group);
    let first = Remote::new(&group);
    let address = first.address();
    let second = key_in_group(&group, address, first.public());
    node.learn(first.announcement(vec![], "first", 1));
    node.learn(announce(second, "second", vec![], 1));
    node.learn(announce(second, "second", vec![], 2));
    assert_eq!(
        node.take_events(),
        vec![
            Event::Found {
                name: "first".into(),
                address,
            },
            Event::Refused(format!("second and first both map to {address}")),
        ]
    );
}

#[test]
fn stale_announcement_is_ignored_and_the_newest_endpoints_are_used() {
    let group = new_group();
    let (mut node, _) = node_in(&group);
    let remote = Remote::new(&group);
    node.learn(remote.announcement(vec![endpoint(3)], "remote", 2));
    node.learn(remote.announcement(vec![endpoint(4)], "remote", 1));
    node.tick(T0);
    assert_eq!(destinations(node.take_outbound()), vec![endpoint(3)]);
    node.learn(remote.announcement(vec![endpoint(5)], "moved", 3));
    node.tick(after(5));
    assert_eq!(destinations(node.take_outbound()), vec![endpoint(5)]);
    assert_eq!(
        node.take_events(),
        vec![Event::Found {
            name: "remote".into(),
            address: remote.address(),
        }]
    );
}

#[test]
fn the_resolver_sees_admitted_peers_under_their_newest_name() {
    use snoutwire::vpn::names::{Entry, fingerprinted};
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let remote = Remote::new(&group);
    node.learn(remote.announcement(vec![], "nas", 1));
    node.learn(remote.announcement(vec![], "files", 2));
    let peer = Entry {
        name: "files".into(),
        public: remote.public(),
        ipv4: remote.address(),
        ipv6: Some(group.address_v6(&remote.public())),
    };
    assert_eq!(node.directory(), vec![peer.clone()]);
    assert_eq!(
        node.dns_name(remote.address()),
        Some(fingerprinted("files", &remote.public()))
    );
    assert_eq!(node.dns_name(Ipv4Addr::new(192, 0, 2, 1)), None);
    assert_eq!(
        node.entry("self"),
        Entry {
            name: "self".into(),
            public,
            ipv4: node.address(),
            ipv6: Some(node.address_v6()),
        }
    );
    node.enable_ipv6(false);
    assert_eq!(node.directory(), vec![Entry { ipv6: None, ..peer }]);
    assert_eq!(node.entry("self").ipv6, None);
}

#[test]
fn peer_without_an_address_is_not_contacted() {
    let group = new_group();
    let (mut node, _) = node_in(&group);
    let remote = Remote::new(&group);
    node.learn(remote.announcement(vec![], "remote", 1));
    node.tick(T0);
    assert!(node.take_outbound().is_empty());
}

#[test]
fn node_initiated_handshake_brings_the_tunnel_up() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(6);
    let (mut link, _) = node_initiates(&mut node, public, &mut remote, at, T0);
    assert_eq!(
        node.take_events(),
        vec![
            Event::Found {
                name: "remote".into(),
                address: remote.address(),
            },
            Event::Session {
                name: "remote".into(),
                via: at,
            },
            Event::Up {
                name: "remote".into(),
                address: remote.address(),
                via: at,
            },
        ]
    );
    let ping = ipv4(node.address(), remote.address(), b"ping");
    assert_eq!(
        send(&mut node, at, &mut remote, &mut link, T0, &ping),
        vec![ping.clone()]
    );
    let pong = ipv4(remote.address(), node.address(), b"pong");
    assert_eq!(
        receive(&mut node, at, &mut remote, &mut link, T0, &pong),
        vec![pong.clone()]
    );
}

#[test]
fn node_answers_a_handshake_started_by_the_remote() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(7);
    let mut link = remote_initiates(&mut node, public, &mut remote, at, T0);
    assert_eq!(
        node.take_events(),
        vec![
            Event::Found {
                name: "remote".into(),
                address: remote.address(),
            },
            Event::Session {
                name: "remote".into(),
                via: at,
            },
            Event::Up {
                name: "remote".into(),
                address: remote.address(),
                via: at,
            },
        ]
    );
    let ping = ipv4(node.address(), remote.address(), b"ping");
    assert_eq!(
        send(&mut node, at, &mut remote, &mut link, T0, &ping),
        vec![ping.clone()]
    );
    let pong = ipv4(remote.address(), node.address(), b"pong");
    assert_eq!(
        receive(&mut node, at, &mut remote, &mut link, T0, &pong),
        vec![pong.clone()]
    );
}

#[test]
fn initiation_from_an_unannounced_key_is_refused() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut stranger = Remote::new(&group);
    let at = endpoint(8);
    let (_, initiation) = stranger.initiate(&public, REMOTE_INDEX);
    let frame = node.frame(&initiation).expect("a pool slot");
    node.from_udp(T0, vec![(at, frame)]);
    assert_eq!(
        node.take_events(),
        vec![Event::Rejected(format!(
            "initiation from {at} refused: handshake initiator is not admitted"
        ))]
    );
    assert!(node.take_outbound().is_empty());
}

#[test]
fn replayed_initiation_is_refused() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(9);
    node.learn(remote.announcement(vec![at], "remote", 1));
    let (_, initiation) = remote.initiate(&public, REMOTE_INDEX);
    let first = node.frame(&initiation).expect("a pool slot");
    node.from_udp(T0, vec![(at, first)]);
    assert_eq!(sent_to(&mut node, at).len(), 92);
    let replay = node.frame(&initiation).expect("a pool slot");
    node.from_udp(T0, vec![(at, replay)]);
    assert_eq!(
        node.take_events(),
        vec![
            Event::Found {
                name: "remote".into(),
                address: remote.address(),
            },
            Event::Session {
                name: "remote".into(),
                via: at,
            },
            Event::Up {
                name: "remote".into(),
                address: remote.address(),
                via: at,
            },
            Event::Rejected(format!(
                "initiation from {at} refused: handshake timestamp is not newer than the last one from this peer"
            )),
        ]
    );
    assert!(node.take_outbound().is_empty());
}

#[test]
fn low_order_public_key_is_refused_when_the_handshake_starts() {
    let group = new_group();
    let (mut node, _) = node_in(&group);
    let at = endpoint(10);
    node.learn(announce([0; 32], "void", vec![at], 1));
    node.tick(T0);
    let refusal =
        Event::Rejected("handshake with void: peer public key is a low-order point".into());
    assert_eq!(
        node.take_events(),
        vec![
            Event::Found {
                name: "void".into(),
                address: group.address(&[0; 32]),
            },
            refusal.clone(),
        ]
    );
    assert!(node.take_outbound().is_empty());
    node.tick(after(5));
    assert_eq!(node.take_events(), vec![refusal]);
}

#[test]
fn unanswered_handshake_is_repeated_after_five_seconds() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(11);
    node.learn(remote.announcement(vec![at], "remote", 1));
    node.tick(T0);
    let first = sent_to(&mut node, at);
    node.tick(after(4));
    assert!(node.take_outbound().is_empty());
    node.tick(after(5));
    sent_to(&mut node, at);
    // The first handshake is still pending, so its response still completes the session.
    remote.admit(public);
    let accepted = remote
        .accept(&first, REMOTE_INDEX)
        .expect("the remote accepts the first initiation");
    let response = node.frame(&accepted.response).expect("a pool slot");
    node.from_udp(after(6), vec![(at, response)]);
    assert_eq!(
        node.take_events(),
        vec![
            Event::Found {
                name: "remote".into(),
                address: remote.address(),
            },
            Event::Session {
                name: "remote".into(),
                via: at,
            },
            Event::Up {
                name: "remote".into(),
                address: remote.address(),
                via: at,
            },
        ]
    );
}

#[test]
fn response_after_the_handshake_expired_is_refused() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(12);
    node.learn(remote.announcement(vec![at], "remote", 1));
    node.tick(T0);
    let initiation = sent_to(&mut node, at);
    remote.admit(public);
    let accepted = remote
        .accept(&initiation, REMOTE_INDEX)
        .expect("the remote accepts");
    // Fifteen seconds without an answer forget the handshake, and a new one starts.
    node.tick(after(16));
    sent_to(&mut node, at);
    let response = node.frame(&accepted.response).expect("a pool slot");
    node.from_udp(after(16), vec![(at, response)]);
    assert_eq!(
        node.take_events(),
        vec![
            Event::Found {
                name: "remote".into(),
                address: remote.address(),
            },
            Event::Rejected(format!("response from {at} answers no handshake")),
        ]
    );
}

#[test]
fn replayed_response_is_refused() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(13);
    node.learn(remote.announcement(vec![at], "remote", 1));
    node.tick(T0);
    let initiation = sent_to(&mut node, at);
    remote.admit(public);
    let accepted = remote
        .accept(&initiation, REMOTE_INDEX)
        .expect("the remote accepts");
    let response = node.frame(&accepted.response).expect("a pool slot");
    node.from_udp(T0, vec![(at, response)]);
    let replay = node.frame(&accepted.response).expect("a pool slot");
    node.from_udp(T0, vec![(at, replay)]);
    assert_eq!(
        node.take_events(),
        vec![
            Event::Found {
                name: "remote".into(),
                address: remote.address(),
            },
            Event::Session {
                name: "remote".into(),
                via: at,
            },
            Event::Up {
                name: "remote".into(),
                address: remote.address(),
                via: at,
            },
            Event::Rejected(format!("response from {at} answers no handshake")),
        ]
    );
}

#[test]
fn response_under_another_group_key_is_refused() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut impostor = Remote::new(&new_group());
    let at = endpoint(14);
    impostor.admit(public);
    node.learn(announce(impostor.public(), "impostor", vec![at], 1));
    node.tick(T0);
    let initiation = sent_to(&mut node, at);
    let accepted = impostor
        .accept(&initiation, REMOTE_INDEX)
        .expect("the impostor accepts the initiation");
    let response = node.frame(&accepted.response).expect("a pool slot");
    node.from_udp(T0, vec![(at, response)]);
    assert_eq!(
        node.take_events(),
        vec![
            Event::Found {
                name: "impostor".into(),
                address: group.address(&impostor.public()),
            },
            Event::Rejected(format!(
                "response from {at} refused: handshake message does not authenticate under the group key"
            )),
        ]
    );
}

#[test]
fn replayed_datagram_is_dropped() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(15);
    let (mut link, _) = node_initiates(&mut node, public, &mut remote, at, T0);
    node.take_events();
    let datagram = ipv4(remote.address(), node.address(), b"hello");
    let frames = remote.seal(&mut link, &datagram);
    assert_eq!(deliver(&mut node, at, T0, &frames), vec![datagram.clone()]);
    assert!(deliver(&mut node, at, T0, &frames).is_empty());
    assert!(node.take_events().is_empty());
}

#[test]
fn packet_naming_no_session_is_refused() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(16);
    node_initiates(&mut node, public, &mut remote, at, T0);
    node.take_events();
    let keys = Keys {
        remote_index: 0x1234_5678,
        send: [1; 32],
        recv: [2; 32],
    };
    let mut stray = remote.link(&keys, Side::Responder);
    let datagram = ipv4(remote.address(), node.address(), b"stray");
    assert!(receive(&mut node, at, &mut remote, &mut stray, T0, &datagram).is_empty());
    assert_eq!(
        node.take_events(),
        vec![Event::Rejected(format!(
            "packet from {at} names no session"
        ))]
    );
}

#[test]
fn datagram_with_foreign_addresses_is_refused() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(17);
    let (mut link, _) = node_initiates(&mut node, public, &mut remote, at, T0);
    node.take_events();
    let foreign = Ipv4Addr::new(10, 1, 1, 1);
    let datagrams = [
        ipv4(foreign, node.address(), b"wrong source"),
        ipv4(remote.address(), foreign, b"wrong destination"),
        vec![0x10; 40],
    ];
    for datagram in &datagrams {
        assert!(receive(&mut node, at, &mut remote, &mut link, T0, datagram).is_empty());
    }
    let refusal = format!(
        "datagram from {} has addresses outside its peer",
        remote.address()
    );
    assert_eq!(
        node.take_events(),
        vec![
            Event::Rejected(refusal.clone()),
            Event::Rejected(refusal.clone()),
            Event::Rejected(refusal),
        ]
    );
}

#[test]
fn single_flipped_bit_is_repaired() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(18);
    let (mut link, _) = node_initiates(&mut node, public, &mut remote, at, T0);
    node.take_events();
    let datagram = ipv4(remote.address(), node.address(), b"repair me");
    let mut frames = remote.seal(&mut link, &datagram);
    frames[0][10] ^= 0x04;
    assert_eq!(deliver(&mut node, at, T0, &frames), vec![datagram]);
    assert!(node.take_events().is_empty());
}

#[test]
fn damage_beyond_repair_is_dropped_silently() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(19);
    let (mut link, _) = node_initiates(&mut node, public, &mut remote, at, T0);
    node.take_events();
    let datagram = ipv4(remote.address(), node.address(), b"too damaged");
    let mut frames = remote.seal(&mut link, &datagram);
    for offset in [10, 40, 70, 100] {
        frames[0][offset] ^= 0x01;
    }
    assert!(deliver(&mut node, at, T0, &frames).is_empty());
    assert!(node.take_events().is_empty());
}

#[test]
fn tagged_payload_shorter_than_an_index_is_skipped() {
    let group = new_group();
    let (mut node, _) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(20);
    for length in 1..4 {
        let frame = remote.tagged(&vec![7u8; length]);
        assert!(deliver(&mut node, at, T0, &[frame]).is_empty());
    }
    assert!(node.take_events().is_empty());
}

#[test]
fn unrelated_packets_are_ignored() {
    let group = new_group();
    let (mut node, _) = node_in(&group);
    let at = endpoint(21);
    let packets: [Vec<u8>; 3] = [vec![0x42; 100], vec![1u8; 148], vec![2u8; 92]];
    for packet in packets {
        let frame = node.frame(&packet).expect("a pool slot");
        node.from_udp(T0, vec![(at, frame)]);
    }
    assert!(node.take_events().is_empty());
    assert!(node.take_outbound().is_empty());
    assert!(node.take_tun().is_empty());
}

#[test]
fn datagrams_wait_for_a_session() {
    let group = new_group();
    let (mut node, _) = node_in(&group);
    let remote = Remote::new(&group);
    node.learn(remote.announcement(vec![endpoint(22)], "remote", 1));
    let frame = node
        .frame(&ipv4(node.address(), remote.address(), b"early"))
        .expect("a pool slot");
    node.from_tun(T0, vec![frame]);
    assert!(node.take_outbound().is_empty());
}

#[test]
fn only_datagrams_from_this_node_to_a_known_peer_are_sent() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(23);
    let (mut link, _) = node_initiates(&mut node, public, &mut remote, at, T0);
    node.take_events();
    let mut ipv6 = vec![0u8; 40];
    ipv6[0] = 0x60;
    let refused = [
        ipv4(remote.address(), remote.address(), b"not from this node"),
        ipv4(
            node.address(),
            remote.address(),
            &vec![0u8; usize::from(MTU)],
        ),
        ipv4(node.address(), Ipv4Addr::new(10, 1, 1, 1), b"no route"),
        ipv6,
        vec![0x45; 10],
    ];
    for datagram in refused {
        let frame = node.frame(&datagram).expect("a pool slot");
        node.from_tun(T0, vec![frame]);
        assert!(node.take_outbound().is_empty());
    }
    let ping = ipv4(node.address(), remote.address(), b"ping");
    assert_eq!(
        send(&mut node, at, &mut remote, &mut link, T0, &ping),
        vec![ping.clone()]
    );
}

#[test]
fn session_is_renewed_after_two_minutes() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(24);
    let (mut first, _) = node_initiates(&mut node, public, &mut remote, at, T0);
    node.take_events();
    let activity = ipv4(remote.address(), node.address(), b"still here");
    receive(
        &mut node,
        at,
        &mut remote,
        &mut first,
        after(118),
        &activity,
    );
    node.tick(after(119));
    let probe = sent_to(&mut node, at);
    assert_eq!(remote.open(&mut first, &probe).len(), 1);
    node.tick(after(120));
    let initiation = sent_to(&mut node, at);
    let accepted = remote
        .accept(&initiation, REMOTE_INDEX + 1)
        .expect("the remote accepts the renewal");
    let response = node.frame(&accepted.response).expect("a pool slot");
    node.from_udp(after(120), vec![(at, response)]);
    assert_eq!(
        node.take_events(),
        vec![Event::Session {
            name: "remote".into(),
            via: at,
        }]
    );
    let mut second = remote.link(&accepted.keys, Side::Responder);
    let ping = ipv4(node.address(), remote.address(), b"renewed");
    assert_eq!(
        send(&mut node, at, &mut remote, &mut second, after(120), &ping),
        vec![ping.clone()]
    );
    let old = ipv4(remote.address(), node.address(), b"old session");
    assert_eq!(
        receive(&mut node, at, &mut remote, &mut first, after(120), &old),
        vec![old.clone()]
    );
}

#[test]
fn peer_goes_down_when_its_session_expires_and_comes_back_with_a_new_handshake() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(25);
    node_initiates(&mut node, public, &mut remote, at, T0);
    node.take_events();
    node.tick(after(180));
    assert_eq!(
        node.take_events(),
        vec![Event::Down {
            name: "remote".into(),
            address: remote.address(),
        }]
    );
    let initiation = sent_to(&mut node, at);
    let accepted = remote
        .accept(&initiation, REMOTE_INDEX + 2)
        .expect("the remote accepts the new initiation");
    let response = node.frame(&accepted.response).expect("a pool slot");
    node.from_udp(after(180), vec![(at, response)]);
    assert_eq!(
        node.take_events(),
        vec![
            Event::Session {
                name: "remote".into(),
                via: at,
            },
            Event::Up {
                name: "remote".into(),
                address: remote.address(),
                via: at,
            },
        ]
    );
}

#[test]
fn expiry_of_a_replaced_session_leaves_the_peer_up() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(26);
    let (mut first, _) = node_initiates(&mut node, public, &mut remote, at, T0);
    node.take_events();
    let activity = ipv4(remote.address(), node.address(), b"still here");
    receive(
        &mut node,
        at,
        &mut remote,
        &mut first,
        after(119),
        &activity,
    );
    node.tick(after(119));
    node.take_outbound();
    node.tick(after(120));
    let initiation = sent_to(&mut node, at);
    let accepted = remote
        .accept(&initiation, REMOTE_INDEX + 1)
        .expect("the remote accepts the renewal");
    let response = node.frame(&accepted.response).expect("a pool slot");
    node.from_udp(after(120), vec![(at, response)]);
    assert_eq!(
        node.take_events(),
        vec![Event::Session {
            name: "remote".into(),
            via: at,
        }]
    );
    let mut second = remote.link(&accepted.keys, Side::Responder);
    receive(
        &mut node,
        at,
        &mut remote,
        &mut second,
        after(179),
        &activity,
    );
    node.tick(after(180));
    assert!(node.take_events().is_empty());
    assert_eq!(node.take_outbound().len(), 1);
    let replaced = ipv4(remote.address(), node.address(), b"replaced");
    assert!(
        receive(
            &mut node,
            at,
            &mut remote,
            &mut first,
            after(180),
            &replaced
        )
        .is_empty()
    );
    assert_eq!(
        node.take_events(),
        vec![Event::Rejected(format!(
            "packet from {at} names no session"
        ))]
    );
    let current = ipv4(remote.address(), node.address(), b"current");
    assert_eq!(
        receive(
            &mut node,
            at,
            &mut remote,
            &mut second,
            after(180),
            &current
        ),
        vec![current.clone()]
    );
}

#[test]
fn address_is_learned_only_from_authenticated_packets() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let (at1, at2, at3) = (endpoint(27), endpoint(28), endpoint(29));
    let (mut link, index) = node_initiates(&mut node, public, &mut remote, at1, T0);
    node.take_events();
    let moved = ipv4(remote.address(), node.address(), b"from the new address");
    assert_eq!(
        receive(&mut node, at2, &mut remote, &mut link, T0, &moved),
        vec![moved.clone()]
    );
    let stray_keys = Keys {
        remote_index: index.wrapping_add(1),
        send: [3; 32],
        recv: [4; 32],
    };
    let mut stray = remote.link(&stray_keys, Side::Responder);
    assert!(receive(&mut node, at3, &mut remote, &mut stray, T0, &moved).is_empty());
    let forged_keys = Keys {
        remote_index: index,
        send: [5; 32],
        recv: [6; 32],
    };
    let mut forger = remote.link(&forged_keys, Side::Responder);
    assert!(receive(&mut node, at3, &mut remote, &mut forger, T0, &moved).is_empty());
    assert_eq!(
        node.take_events(),
        vec![Event::Rejected(format!(
            "packet from {at3} names no session"
        ))]
    );
    let ping = ipv4(node.address(), remote.address(), b"ping");
    assert_eq!(
        send(&mut node, at2, &mut remote, &mut link, T0, &ping),
        vec![ping.clone()]
    );
}

#[test]
fn datagram_is_dropped_when_the_pool_is_exhausted() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(30);
    let (mut link, _) = node_initiates(&mut node, public, &mut remote, at, T0);
    node.take_events();
    let input = node
        .frame(&ipv4(node.address(), remote.address(), b"dropped"))
        .expect("a pool slot");
    let mut held = Vec::new();
    while let Some(frame) = node.frame(&[0; 8]) {
        held.push(frame);
    }
    node.from_tun(T0, vec![input]);
    assert!(node.take_outbound().is_empty());
    drop(held);
    let next = ipv4(node.address(), remote.address(), b"sent again");
    assert_eq!(
        send(&mut node, at, &mut remote, &mut link, T0, &next),
        vec![next.clone()]
    );
}

#[test]
fn handshake_waits_for_a_free_frame() {
    let group = new_group();
    let (mut node, _) = node_in(&group);
    let remote = Remote::new(&group);
    let at = endpoint(32);
    node.learn(remote.announcement(vec![at], "remote", 1));
    let mut held = Vec::new();
    while let Some(frame) = node.frame(&[0; 8]) {
        held.push(frame);
    }
    node.tick(T0);
    assert!(node.take_outbound().is_empty());
    drop(held);
    node.tick(after(5));
    assert_eq!(destinations(node.take_outbound()), vec![at]);
}

#[test]
fn response_without_a_free_frame_still_brings_the_session_up() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(33);
    node.learn(remote.announcement(vec![at], "remote", 1));
    let (_, initiation) = remote.initiate(&public, REMOTE_INDEX);
    let input = node.frame(&initiation).expect("a pool slot");
    let mut held = Vec::new();
    while let Some(frame) = node.frame(&[0; 8]) {
        held.push(frame);
    }
    node.from_udp(T0, vec![(at, input)]);
    assert!(node.take_outbound().is_empty());
    assert_eq!(
        node.take_events(),
        vec![
            Event::Found {
                name: "remote".into(),
                address: remote.address(),
            },
            Event::Session {
                name: "remote".into(),
                via: at,
            },
            Event::Up {
                name: "remote".into(),
                address: remote.address(),
                via: at,
            },
        ]
    );
}

#[test]
fn node_needs_at_least_one_frame() {
    let error = Node::new(
        new_group(),
        StaticKey::generate(),
        SharedClock::default(),
        0,
    )
    .err()
    .expect("an empty pool is refused");
    assert!(matches!(error, AppError::Core(_)));
}

#[test]
fn events_describe_each_decision() {
    let address = Ipv4Addr::new(10, 128, 0, 1);
    let via = endpoint(31);
    let events = [
        Event::Found {
            name: "a".into(),
            address,
        },
        Event::Up {
            name: "a".into(),
            address,
            via,
        },
        Event::Session {
            name: "a".into(),
            via,
        },
        Event::Down {
            name: "a".into(),
            address,
        },
        Event::Refused("refused".into()),
        Event::Rejected("rejected".into()),
    ];
    for event in &events {
        assert_eq!(event.clone(), *event);
        assert!(!format!("{event:?}").is_empty());
    }
}

// The events that bring a peer up, which a refused handshake never produces.
fn ups(node: &mut Node) -> usize {
    node.take_events()
        .into_iter()
        .filter(|event| match event {
            Event::Up { .. } => true,
            Event::Found { .. }
            | Event::Session { .. }
            | Event::Down { .. }
            | Event::Refused(_)
            | Event::Rejected(_) => false,
        })
        .count()
}

#[test]
fn relay_and_post_quantum_control_are_inert_without_post_quantum_admission() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(51);
    let relayed = SocketAddr::new(remote.address().into(), 0);
    node.enable_relay();
    node.learn(remote.announcement(vec![at], "remote", 1));
    assert_eq!(node.relay_peer(relayed), None);
    // Only the control tag is checked before the node drops the packet.
    let control = node
        .frame(b"SRP\x01 is not a classical packet")
        .expect("a pool slot");
    node.from_udp(T0, vec![(at, control)]);
    assert!(node.take_outbound().is_empty());
    // A port-zero source is the internal relay, which no classical node has.
    let (_, initiation) = remote.initiate(&public, REMOTE_INDEX);
    let frame = node.frame(&initiation).expect("a pool slot");
    node.from_udp(T0, vec![(relayed, frame)]);
    assert!(node.take_outbound().is_empty());
    assert_eq!(ups(&mut node), 0);
    node.tick(T0);
    let initiation = sent_to(&mut node, at);
    remote.admit(public);
    let accepted = remote
        .accept(&initiation, REMOTE_INDEX)
        .expect("the remote accepts the initiation");
    let response = node.frame(&accepted.response).expect("a pool slot");
    node.from_udp(T0, vec![(relayed, response)]);
    assert_eq!(ups(&mut node), 0, "a relayed response needs a relay peer");
    let response = node.frame(&accepted.response).expect("a pool slot");
    node.from_udp(T0, vec![(at, response)]);
    assert_eq!(
        ups(&mut node),
        1,
        "the attempt outlives the refused response"
    );
}

#[test]
fn discovery_replication_stops_when_the_pool_is_exhausted() {
    let group = new_group();
    let (mut node, public) = node_in(&group);
    let mut remote = Remote::new(&group);
    let at = endpoint(52);
    let (mut link, _) = node_initiates(&mut node, public, &mut remote, at, T0);
    let mut udp = vec![0; 8];
    udp[2..4].copy_from_slice(&5353_u16.to_be_bytes());
    udp[4..6].copy_from_slice(&8_u16.to_be_bytes());
    let discovery = ipv4(node.address(), Ipv4Addr::BROADCAST, &udp);
    let datagram = node.frame(&discovery).expect("a pool slot");
    let mut held = Vec::new();
    while let Some(frame) = node.frame(b"held") {
        held.push(frame);
    }
    node.from_tun(after(1), vec![datagram]);
    assert!(
        node.take_outbound().is_empty(),
        "no slot is left for the replicated copy"
    );
    drop(held);
    assert_eq!(
        send(&mut node, at, &mut remote, &mut link, after(2), &discovery),
        [discovery]
    );
}
