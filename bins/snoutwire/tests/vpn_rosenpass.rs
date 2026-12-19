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

use chacha20poly1305::aead::{Aead, KeyInit, OsRng, Payload, rand_core::RngCore};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use snoutwire::vpn::node::{Event, Node};
use snoutwire_core::{NS_PER_SEC, SharedClock};
use snoutwire_group::{Announcement, Group, Identity, KeyReference, Secret, relay};
use snoutwire_handshake::StaticKey;
use snoutwire_rosenpass::{Keypair, fingerprint};
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;

const MAGIC: &[u8; 4] = b"SRP\x01";

struct Party {
    node: Node,
    public: [u8; 32],
    pq: Arc<[u8]>,
    endpoint: SocketAddr,
    identity: StaticKey,
    keypair: Keypair,
}

fn party(group: &Group, host: u8) -> Party {
    let identity = StaticKey::generate();
    let public = identity.public();
    let keypair = Keypair::generate().expect("PQ identity");
    let pq = Arc::from(keypair.public());
    let node = Node::new_post_quantum(
        group.clone(),
        identity.clone(),
        &keypair,
        SharedClock::default(),
        256,
    )
    .expect("node");
    Party {
        node,
        public,
        pq,
        endpoint: SocketAddr::from(([192, 0, 2, host], 51820)),
        identity,
        keypair,
    }
}

fn announcement(party: &Party, stamp_ms: u64) -> Announcement {
    Announcement {
        public: party.public,
        name: "peer".into(),
        endpoints: vec![party.endpoint],
        stamp_ms,
        rosenpass: Some(KeyReference {
            cid: "bafytest".into(),
            fingerprint: fingerprint(&party.pq),
        }),
    }
}

fn learn(a: &mut Party, b: &Party) {
    a.node
        .learn_post_quantum(announcement(b, 1), Arc::clone(&b.pq));
}

fn pump(a: &mut Party, b: &mut Party, now: u64) {
    for _ in 0..12 {
        a.node.tick(now);
        b.node.tick(now);
        let aa = a.node.take_outbound();
        let bb = b.node.take_outbound();
        if aa.is_empty() && bb.is_empty() {
            break;
        }
        for (to, frame) in aa {
            assert_eq!(to, b.endpoint);
            let frame = b.node.frame(frame.as_slice()).expect("pool");
            b.node.from_udp(now, vec![(a.endpoint, frame)]);
        }
        for (to, frame) in bb {
            assert_eq!(to, a.endpoint);
            let frame = a.node.frame(frame.as_slice()).expect("pool");
            a.node.from_udp(now, vec![(b.endpoint, frame)]);
        }
    }
}

fn traffic(a: &mut Party, b: &mut Party, now: u64) {
    let packet = remote::ipv4(a.node.address(), b.node.address(), &[0x59; 1000]);
    let frame = a.node.frame(&packet).expect("pool");
    a.node.from_tun(now, vec![frame]);
    let sent = a.node.take_outbound();
    assert!(sent.len() > 1, "tunnel datagrams are fragmented");
    for (_, frame) in sent {
        assert!(
            !frame.as_slice().windows(32).any(|part| part == [0x59; 32]),
            "no payload plaintext on wire"
        );
        let frame = b.node.frame(frame.as_slice()).expect("pool");
        b.node.from_udp(now, vec![(a.endpoint, frame)]);
    }
    let received = b.node.take_tun();
    assert_eq!(
        received.len(),
        1,
        "the PQ-backed tunnel delivers a datagram"
    );
    assert_eq!(received[0].as_slice(), packet);
}

#[test]
fn rosenpass_establishes_bidirectional_fragment_encrypted_traffic() {
    let group = Group::new(Secret::generate());
    let mut a = party(&group, 1);
    let mut b = party(&group, 2);
    learn(&mut a, &b);
    learn(&mut b, &a);
    pump(&mut a, &mut b, NS_PER_SEC);
    assert!(
        a.node
            .take_events()
            .iter()
            .any(|e| matches!(e, Event::Up { .. }))
    );
    assert!(
        b.node
            .take_events()
            .iter()
            .any(|e| matches!(e, Event::Up { .. }))
    );
    traffic(&mut a, &mut b, 2 * NS_PER_SEC);
    traffic(&mut b, &mut a, 2 * NS_PER_SEC);
}

#[test]
fn a_lost_pq_initiation_is_retried_without_admitting_classical_traffic() {
    let group = Group::new(Secret::generate());
    let mut a = party(&group, 1);
    let mut b = party(&group, 2);
    learn(&mut a, &b);
    learn(&mut b, &a);
    a.node.tick(NS_PER_SEC);
    b.node.tick(NS_PER_SEC);
    for (_, frame) in a
        .node
        .take_outbound()
        .into_iter()
        .chain(b.node.take_outbound())
    {
        assert!(
            frame.as_slice().starts_with(b"SRP\x01"),
            "only PQ control is emitted before completion"
        );
    }
    pump(&mut a, &mut b, 7 * NS_PER_SEC);
    traffic(&mut a, &mut b, 8 * NS_PER_SEC);
}

#[test]
fn either_peer_can_restart_with_persisted_keys_and_reconnect() {
    for restart_initiator in [false, true] {
        let group = Group::new(Secret::generate());
        let mut a = party(&group, 1);
        let mut b = party(&group, 2);
        if (a.public < b.public) != restart_initiator {
            std::mem::swap(&mut a, &mut b);
        }
        learn(&mut a, &b);
        learn(&mut b, &a);
        pump(&mut a, &mut b, NS_PER_SEC);
        a.node = Node::new_post_quantum(
            group.clone(),
            a.identity.clone(),
            &a.keypair,
            SharedClock::default(),
            256,
        )
        .expect("restarted node");
        learn(&mut a, &b);
        pump(&mut a, &mut b, 10 * NS_PER_SEC);
        traffic(&mut a, &mut b, 11 * NS_PER_SEC);
        traffic(&mut b, &mut a, 11 * NS_PER_SEC);
    }
}

#[test]
fn group_members_cannot_impersonate_a_peers_rosenpass_key() {
    let group = Group::new(Secret::generate());
    let mut a = party(&group, 1);
    let b = party(&group, 2);
    learn(&mut a, &b);
    let mut attacker = remote::Remote::new(&group);
    a.node
        .learn(attacker.announcement(vec![b.endpoint], "classical-only", 1));
    let (_, initiation) = attacker.initiate(&a.public, 77);
    let frame = a.node.frame(&initiation).expect("pool");
    a.node.from_udp(NS_PER_SEC, vec![(b.endpoint, frame)]);
    assert!(
        !a.node
            .take_events()
            .iter()
            .any(|event| matches!(event, Event::Up { .. }))
    );
    assert!(a.node.take_tun().is_empty());
}

#[test]
fn missing_or_substituted_pq_keys_never_fall_back_to_the_group_psk() {
    let group = Group::new(Secret::generate());
    let mut a = party(&group, 1);
    let b = party(&group, 2);
    a.node.learn(announcement(&b, 1));
    a.node.tick(NS_PER_SEC);
    assert!(a.node.take_outbound().is_empty());
    a.node
        .learn_post_quantum(announcement(&b, 1), Arc::clone(&a.pq));
    a.node.tick(2 * NS_PER_SEC);
    assert!(a.node.take_outbound().is_empty());
    assert!(
        !a.node
            .take_events()
            .iter()
            .any(|e| matches!(e, Event::Up { .. }))
    );
}

#[test]
fn replacing_a_peers_pq_identity_purges_queued_traffic_and_old_sessions() {
    let mut pair = pq_pair::Pair::connected_with_ipv6(true);
    let replacement = Keypair::generate().expect("replacement PQ key");
    let announce = |stamp_ms| Announcement {
        public: pair.signer_b.public(),
        name: "replacement".into(),
        endpoints: vec![pair.endpoint_b],
        stamp_ms,
        rosenpass: Some(KeyReference {
            cid: "bafyreplacement".into(),
            fingerprint: fingerprint(replacement.public()),
        }),
    };
    pair.a
        .learn_post_quantum(announce(0), Arc::from(replacement.public()));
    assert!(
        pair.a.take_events().is_empty(),
        "older announcements cannot replace keys"
    );

    let ipv4 = remote::ipv4(pair.b.address(), pair.a.address(), b"queued IPv4");
    let mut ipv6 = vec![0; 40];
    ipv6[0] = 0x60;
    ipv6[6] = 59;
    ipv6[7] = 64;
    ipv6[8..24].copy_from_slice(&pair.group.address_v6(&pair.signer_b.public()).octets());
    ipv6[24..40].copy_from_slice(&pair.group.address_v6(&pair.signer_a.public()).octets());
    for round in 0..2 {
        for bytes in [&ipv4, &ipv6] {
            let frame = pair.b.frame(bytes).expect("pool");
            pair.b.from_tun(2 * NS_PER_SEC, vec![frame]);
            let sent = pair.b.take_outbound();
            assert!(
                !sent.is_empty(),
                "older announcements keep the session alive"
            );
            for (_, frame) in sent {
                let frame = pair.a.frame(frame.as_slice()).expect("pool");
                pair.a
                    .from_udp(2 * NS_PER_SEC, vec![(pair.endpoint_b, frame)]);
            }
        }
        if round == 0 {
            let received = pair.a.take_tun();
            assert_eq!(
                received.len(),
                2,
                "both address families reach the TUN queue"
            );
            assert_eq!(received[0].as_slice(), ipv4);
            assert_eq!(received[1].as_slice(), ipv6);
        }
    }
    // Keep authenticated datagrams in the TUN output, and old-session packets in flight.
    let frame = pair.b.frame(&ipv4).expect("pool");
    pair.b.from_tun(2 * NS_PER_SEC, vec![frame]);
    let old_wire = pair.b.take_outbound();
    assert!(!old_wire.is_empty());
    let outbound = remote::ipv4(pair.a.address(), pair.b.address(), b"queued outbound");
    let frame = pair.a.frame(&outbound).expect("pool");
    pair.a.from_tun(2 * NS_PER_SEC, vec![frame]);
    assert!(
        !pair.a.take_outbound().is_empty(),
        "outbound traffic works before replacement"
    );
    let frame = pair.a.frame(&outbound).expect("pool");
    pair.a.from_tun(2 * NS_PER_SEC, vec![frame]);

    pair.a
        .learn_post_quantum(announce(2), Arc::from(replacement.public()));
    assert!(
        pair.a.take_tun().is_empty(),
        "queued IPv4 and IPv6 output is purged"
    );
    assert!(
        pair.a.take_outbound().is_empty(),
        "queued old-session output is purged"
    );
    assert!(
        pair.a
            .take_events()
            .iter()
            .any(|event| matches!(event, Event::Down { .. }))
    );
    for (_, frame) in old_wire {
        let frame = pair.a.frame(frame.as_slice()).expect("pool");
        pair.a
            .from_udp(2 * NS_PER_SEC, vec![(pair.endpoint_b, frame)]);
    }
    assert!(
        pair.a.take_tun().is_empty(),
        "old-session ciphertext cannot deliver"
    );
    let frame = pair.a.frame(&outbound).expect("pool");
    pair.a.from_tun(2 * NS_PER_SEC, vec![frame]);
    for (_, frame) in pair.a.take_outbound() {
        assert!(
            frame.as_slice().starts_with(b"SRP\x01"),
            "only fresh PQ control can leave before admission"
        );
    }
    assert!(
        !pair
            .a
            .take_events()
            .iter()
            .any(|event| matches!(event, Event::Up { .. }))
    );
}

#[test]
fn blocked_pq_rekey_expires_existing_transport_sessions() {
    let group = Group::new(Secret::generate());
    let mut a = party(&group, 1);
    let mut b = party(&group, 2);
    learn(&mut a, &b);
    learn(&mut b, &a);
    pump(&mut a, &mut b, NS_PER_SEC);
    traffic(&mut a, &mut b, 2 * NS_PER_SEC);
    a.node.tick(182 * NS_PER_SEC);
    a.node.take_outbound();
    let packet = remote::ipv4(a.node.address(), b.node.address(), b"must not pass");
    let frame = a.node.frame(&packet).expect("pool");
    a.node.from_tun(182 * NS_PER_SEC, vec![frame]);
    assert!(
        a.node.take_outbound().is_empty(),
        "expired PQ output cannot protect new data"
    );
    assert!(
        a.node
            .take_events()
            .iter()
            .any(|e| matches!(e, Event::Down { .. }))
    );
}

#[test]
fn an_old_transport_keeps_its_original_pq_deadline_after_a_successful_rekey() {
    let group = Group::new(Secret::generate());
    let mut a = party(&group, 1);
    let mut b = party(&group, 2);
    learn(&mut a, &b);
    learn(&mut b, &a);
    pump(&mut a, &mut b, NS_PER_SEC);
    let mut old_packets = Vec::new();
    for marker in [0x31, 0x32] {
        let packet = remote::ipv4(a.node.address(), b.node.address(), &[marker; 40]);
        let frame = a.node.frame(&packet).expect("pool");
        a.node.from_tun(2 * NS_PER_SEC, vec![frame]);
        let wire = a
            .node
            .take_outbound()
            .into_iter()
            .map(|(_, frame)| frame.as_slice().to_vec())
            .collect::<Vec<_>>();
        assert_eq!(wire.len(), 1, "small packet fits in one fragment");
        old_packets.push((packet, wire));
    }
    for second in (10..=170).step_by(10) {
        pump(&mut a, &mut b, second * NS_PER_SEC);
    }
    for (index, second) in [180, 181].into_iter().enumerate() {
        for bytes in &old_packets[index].1 {
            let frame = b.node.frame(bytes).expect("pool");
            b.node
                .from_udp(second * NS_PER_SEC, vec![(a.endpoint, frame)]);
        }
        let received = b.node.take_tun();
        if index == 0 {
            assert_eq!(
                received.len(),
                1,
                "overlap accepts the unexpired old session"
            );
            assert_eq!(received[0].as_slice(), old_packets[index].0);
        } else {
            assert!(
                received.is_empty(),
                "a newer PQ key must not extend the old session deadline"
            );
        }
    }
    traffic(&mut a, &mut b, 182 * NS_PER_SEC);
    traffic(&mut b, &mut a, 182 * NS_PER_SEC);
}

// What the node reported, by kind.
#[derive(Default)]
struct Report {
    found: usize,
    ups: usize,
    rejected: Vec<String>,
}

fn report(node: &mut Node) -> Report {
    let mut report = Report::default();
    for event in node.take_events() {
        match event {
            Event::Found { .. } => report.found += 1,
            Event::Up { .. } => report.ups += 1,
            Event::Rejected(reason) => report.rejected.push(reason),
            Event::Session { .. } | Event::Down { .. } | Event::Refused(_) => {}
        }
    }
    report
}

fn is_control(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

// Delivers post-quantum control only. Returns what else each side tried to send.
fn pump_control(a: &mut Party, b: &mut Party, now: u64) -> [Vec<Vec<u8>>; 2] {
    let mut held = [Vec::new(), Vec::new()];
    for _ in 0..12 {
        a.node.tick(now);
        b.node.tick(now);
        let aa = a.node.take_outbound();
        let bb = b.node.take_outbound();
        if aa.is_empty() && bb.is_empty() {
            break;
        }
        for (to, frame) in aa {
            assert_eq!(to, b.endpoint);
            if is_control(frame.as_slice()) {
                let frame = b.node.frame(frame.as_slice()).expect("pool");
                b.node.from_udp(now, vec![(a.endpoint, frame)]);
            } else {
                held[0].push(frame.as_slice().to_vec());
            }
        }
        for (to, frame) in bb {
            assert_eq!(to, a.endpoint);
            if is_control(frame.as_slice()) {
                let frame = a.node.frame(frame.as_slice()).expect("pool");
                a.node.from_udp(now, vec![(b.endpoint, frame)]);
            } else {
                held[1].push(frame.as_slice().to_vec());
            }
        }
    }
    held
}

// A control envelope as a group member can forge one: sealed under the group's
// control key, naming `from` as its sender.
fn envelope(group: &Group, from: [u8; 32], to: [u8; 32], body: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new((&group.control_key()).into());
    let mut message = MAGIC.to_vec();
    message.extend(from);
    message.extend(to);
    let mut nonce = [0; 24];
    OsRng.fill_bytes(&mut nonce);
    let sealed = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: body,
                aad: &message,
            },
        )
        .expect("seal");
    message.extend(nonce);
    message.extend(sealed);
    message
}

fn control_in(party: &mut Party, from: SocketAddr, now: u64, bytes: &[u8]) {
    let frame = party.node.frame(bytes).expect("pool");
    party.node.from_udp(now, vec![(from, frame)]);
    for (_, frame) in party.node.take_outbound() {
        assert!(is_control(frame.as_slice()), "nothing but control leaves");
    }
}

#[test]
fn post_quantum_nodes_refuse_missing_own_and_revoked_key_references() {
    let group = Group::new(Secret::generate());
    let mut a = party(&group, 1);
    let b = party(&group, 2);
    assert!(
        Node::new_post_quantum(
            group.clone(),
            a.identity.clone(),
            &a.keypair,
            SharedClock::default(),
            0
        )
        .is_err(),
        "a node needs at least one frame"
    );
    let mut unsigned = announcement(&b, 1);
    unsigned.rosenpass = None;
    a.node.learn_post_quantum(unsigned, Arc::clone(&b.pq));
    assert!(a.node.take_events().is_empty(), "no reference, no peer");
    // A member who announces this node's own Rosenpass key is not a peer of it.
    let mut forged = announcement(&b, 1);
    forged.rosenpass = Some(KeyReference {
        cid: "bafyforged".into(),
        fingerprint: fingerprint(&a.pq),
    });
    a.node.learn_post_quantum(forged, Arc::clone(&a.pq));
    let seen = report(&mut a.node);
    assert_eq!(seen.found, 1);
    assert_eq!(seen.rejected.len(), 1);
    assert!(seen.rejected[0].contains("own Rosenpass peer"));
    a.node.tick(NS_PER_SEC);
    assert!(a.node.take_outbound().is_empty());
    a.node.revoke(b.public);
    learn(&mut a, &b);
    assert!(a.node.take_events().is_empty(), "revocation is final");
    a.node.tick(2 * NS_PER_SEC);
    assert!(a.node.take_outbound().is_empty());
}

#[test]
fn replacing_a_pq_key_cancels_the_classical_handshakes_it_admitted() {
    let group = Group::new(Secret::generate());
    let mut a = party(&group, 1);
    let mut b = party(&group, 2);
    learn(&mut a, &b);
    learn(&mut b, &a);
    let held = pump_control(&mut a, &mut b, NS_PER_SEC);
    assert!(!held[0].is_empty() && !held[1].is_empty());
    learn(&mut a, &b);
    assert_eq!(
        report(&mut a.node).ups,
        0,
        "an unchanged key changes nothing"
    );
    assert!(a.node.take_outbound().is_empty());
    let replacement = Keypair::generate().expect("replacement PQ key");
    let mut announce = announcement(&b, 2);
    announce.rosenpass = Some(KeyReference {
        cid: "bafyreplacement".into(),
        fingerprint: fingerprint(replacement.public()),
    });
    a.node
        .learn_post_quantum(announce, Arc::from(replacement.public()));
    for bytes in &held[0] {
        let frame = b.node.frame(bytes).expect("pool");
        b.node.from_udp(2 * NS_PER_SEC, vec![(a.endpoint, frame)]);
    }
    for (to, frame) in b.node.take_outbound() {
        assert_eq!(to, a.endpoint);
        let frame = a.node.frame(frame.as_slice()).expect("pool");
        a.node.from_udp(2 * NS_PER_SEC, vec![(b.endpoint, frame)]);
    }
    let seen = report(&mut a.node);
    assert_eq!(seen.ups, 0);
    assert!(
        seen.rejected
            .iter()
            .any(|reason| reason.contains("answers no handshake")),
        "the attempt under the replaced key is gone"
    );
}

#[test]
fn control_envelopes_need_a_known_sender_a_fresh_nonce_and_a_budget() {
    let group = Group::new(Secret::generate());
    let mut a = party(&group, 1);
    let mut b = party(&group, 2);
    // The higher key only answers probes, so forged ones have nothing to trigger.
    if a.public > b.public {
        std::mem::swap(&mut a, &mut b);
    }
    learn(&mut a, &b);
    learn(&mut b, &a);
    let from = a.endpoint;
    let (sender, receiver) = (a.public, b.public);
    let now = 10 * NS_PER_SEC;
    control_in(
        &mut b,
        from,
        now,
        &envelope(&group, [0x77; 32], receiver, &[0]),
    );
    let probe = envelope(&group, sender, receiver, &[0]);
    control_in(&mut b, from, now, &probe);
    control_in(&mut b, from, now, &probe);
    let mut damaged = probe.clone();
    damaged[68] ^= 1;
    control_in(&mut b, from, now, &damaged);
    control_in(&mut b, from, now, &envelope(&group, sender, receiver, &[2]));
    control_in(
        &mut b,
        from,
        now,
        &envelope(&group, sender, receiver, &[1; 17]),
    );
    // Three envelopes were opened this second; the budget allows 64 per second.
    for _ in 0..62 {
        control_in(&mut b, from, now, &envelope(&group, sender, receiver, &[0]));
    }
    for second in 11..15 {
        for _ in 0..64 {
            let probe = envelope(&group, sender, receiver, &[0]);
            control_in(&mut b, from, second * NS_PER_SEC, &probe);
        }
    }
    assert_eq!(report(&mut b.node).ups, 0);
    assert!(b.node.take_tun().is_empty());
    // A probe that is due finds no slot while the pool is held.
    let held: Vec<_> = std::iter::from_fn(|| b.node.frame(b"held")).collect();
    b.node.tick(20 * NS_PER_SEC);
    assert!(b.node.take_outbound().is_empty());
    drop(held);
    pump(&mut a, &mut b, 25 * NS_PER_SEC);
    traffic(&mut a, &mut b, 26 * NS_PER_SEC);
}

#[test]
fn an_expired_pq_deadline_blocks_data_before_the_timer_notices() {
    let group = Group::new(Secret::generate());
    let mut a = party(&group, 1);
    let mut b = party(&group, 2);
    learn(&mut a, &b);
    learn(&mut b, &a);
    pump(&mut a, &mut b, NS_PER_SEC);
    for second in (10..=80).step_by(10) {
        pump(&mut a, &mut b, second * NS_PER_SEC);
    }
    // The rekey completes, but the classical handshakes under the new key are lost.
    pump_control(&mut a, &mut b, 91 * NS_PER_SEC);
    let packet = remote::ipv4(a.node.address(), b.node.address(), b"too late");
    let frame = a.node.frame(&packet).expect("pool");
    a.node.from_tun(182 * NS_PER_SEC, vec![frame]);
    for (_, frame) in a.node.take_outbound() {
        assert!(
            is_control(frame.as_slice()),
            "the session's own PQ deadline holds without a tick"
        );
    }
}

// Hands `bytes` to `to` as the relay would: signed by `from` and bound to `to`.
fn relayed(group: &Group, from: &Identity, to: &mut Node, own: [u8; 32], now: u64, bytes: &[u8]) {
    let stamp_ms = now / 1_000_000;
    let wire = relay::seal(group, from, own, stamp_ms, bytes).expect("relay envelope");
    let packet = relay::open(group, own, stamp_ms, &wire).expect("verified relay");
    to.from_relay(now, packet);
}

// Delivers only what each side addressed to the relay, and drops the direct copies.
fn pump_relay(group: &Group, a: (&mut Node, &Identity), b: (&mut Node, &Identity), now: u64) {
    for _ in 0..16 {
        a.0.tick(now);
        b.0.tick(now);
        let aa = a.0.take_outbound();
        let bb = b.0.take_outbound();
        if aa.is_empty() && bb.is_empty() {
            break;
        }
        for (to, frame) in aa {
            if to.port() == 0 {
                relayed(group, a.1, b.0, b.1.public(), now, frame.as_slice());
            }
        }
        for (to, frame) in bb {
            if to.port() == 0 {
                relayed(group, b.1, a.0, a.1.public(), now, frame.as_slice());
            }
        }
    }
}

// Delivers only what each side addressed to the other's direct endpoint.
fn pump_direct(a: (&mut Node, SocketAddr), b: (&mut Node, SocketAddr), now: u64) {
    for _ in 0..16 {
        a.0.tick(now);
        b.0.tick(now);
        let aa = a.0.take_outbound();
        let bb = b.0.take_outbound();
        if aa.is_empty() && bb.is_empty() {
            break;
        }
        for (to, frame) in aa {
            if to.port() != 0 {
                assert_eq!(to, b.1);
                let frame = b.0.frame(frame.as_slice()).expect("pool");
                b.0.from_udp(now, vec![(a.1, frame)]);
            }
        }
        for (to, frame) in bb {
            if to.port() != 0 {
                assert_eq!(to, a.1);
                let frame = a.0.frame(frame.as_slice()).expect("pool");
                a.0.from_udp(now, vec![(b.1, frame)]);
            }
        }
    }
}

fn relay_party(group: &Group, seed: u8) -> (Node, Identity, Announcement, Arc<[u8]>) {
    let signer = Identity::from_seed([seed; 32]);
    let keypair = Keypair::generate().expect("PQ identity");
    let mut node = Node::new_post_quantum(
        group.clone(),
        StaticKey::from_secret(signer.handshake_secret()),
        &keypair,
        SharedClock::default(),
        256,
    )
    .expect("node");
    node.enable_relay();
    let announcement = Announcement {
        public: signer.public(),
        name: format!("peer-{seed}"),
        endpoints: vec![
            SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 51820),
            ([192, 0, 2, seed], 51820).into(),
        ],
        stamp_ms: 1,
        rosenpass: Some(KeyReference {
            cid: "bafytest".into(),
            fingerprint: fingerprint(keypair.public()),
        }),
    };
    (node, signer, announcement, Arc::from(keypair.public()))
}

#[test]
fn relayed_pq_rekeys_and_sessions_keep_a_live_direct_path() {
    let pq_pair::Pair {
        mut a,
        mut b,
        group,
        signer_a,
        signer_b,
        endpoint_a,
        endpoint_b,
    } = pq_pair::Pair::connected();
    let (public_a, public_b) = (signer_a.public(), signer_b.public());
    for second in (10..=90).step_by(10) {
        pump_direct(
            (&mut a, endpoint_a),
            (&mut b, endpoint_b),
            second * NS_PER_SEC,
        );
    }
    assert_eq!(
        a.relay_peer(endpoint_b),
        None,
        "a direct endpoint is no relay"
    );
    pump_relay(
        &group,
        (&mut a, &signer_a),
        (&mut b, &signer_b),
        91 * NS_PER_SEC,
    );
    assert!(a.direct_live(&public_b, 91 * NS_PER_SEC));
    assert!(b.direct_live(&public_a, 91 * NS_PER_SEC));
    assert!(!a.relay_active(&public_b));
    assert!(!b.relay_active(&public_a));
    let packet = remote::ipv4(a.address(), b.address(), b"still direct");
    let frame = a.frame(&packet).expect("pool");
    a.from_tun(92 * NS_PER_SEC, vec![frame]);
    for (to, frame) in a.take_outbound() {
        assert_eq!(to, endpoint_b);
        let frame = b.frame(frame.as_slice()).expect("pool");
        b.from_udp(92 * NS_PER_SEC, vec![(endpoint_a, frame)]);
    }
    let received = b.take_tun();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].as_slice(), packet);
}

#[test]
fn relay_only_peers_probe_direct_endpoints_when_a_slot_is_free_and_drop_replays() {
    let group = Group::new(Secret::generate());
    let (mut a, signer_a, announce_a, key_a) = relay_party(&group, 1);
    let (mut b, signer_b, announce_b, key_b) = relay_party(&group, 2);
    let (public_a, public_b) = (signer_a.public(), signer_b.public());
    a.learn_post_quantum(announce_b, key_b);
    b.learn_post_quantum(announce_a, key_a);
    a.tick(NS_PER_SEC);
    for (to, _) in a.take_outbound() {
        assert!(!to.is_ipv6(), "announced IPv6 endpoints are not relay-safe");
    }
    // The dropped first attempt is retried after five seconds.
    pump_relay(
        &group,
        (&mut a, &signer_a),
        (&mut b, &signer_b),
        6 * NS_PER_SEC,
    );
    assert!(a.relay_active(&public_b));
    assert!(b.relay_active(&public_a));
    // Only the probe's own slot is free: the relay carries it, no direct copy exists.
    let mut held = Vec::new();
    while let Some(frame) = a.frame(b"held") {
        held.push(frame);
    }
    drop(held.pop());
    a.tick(16 * NS_PER_SEC);
    let sent = a.take_outbound();
    assert!(sent.iter().all(|(to, _)| to.port() == 0));
    // The dropped probe freed its slot; nothing relayed may take it either.
    held.extend(std::iter::from_fn(|| a.frame(b"held")));
    let stamp_ms = 16_000;
    let wire = relay::seal(&group, &signer_b, public_a, stamp_ms, b"relayed").expect("envelope");
    let packet = relay::open(&group, public_a, stamp_ms, &wire).expect("verified relay");
    a.from_relay(16 * NS_PER_SEC, packet);
    drop(held);
    a.tick(26 * NS_PER_SEC);
    let sent = a.take_outbound();
    assert!(sent.iter().any(|(to, _)| to.port() == 0));
    assert!(
        sent.iter()
            .any(|(to, _)| *to == SocketAddr::from(([192, 0, 2, 2], 51820))),
        "the direct endpoint is probed alongside the relay"
    );
    // The same envelope twice is one envelope; a sender cannot speak for another.
    let packet = relay::open(&group, public_a, stamp_ms, &wire).expect("verified relay");
    a.from_relay(26 * NS_PER_SEC, packet);
    let mut forged = MAGIC.to_vec();
    forged.extend([0x77; 32]);
    forged.extend(public_a);
    forged.extend([0; 41]);
    let wire = relay::seal(&group, &signer_b, public_a, stamp_ms, &forged).expect("envelope");
    let packet = relay::open(&group, public_a, stamp_ms, &wire).expect("verified relay");
    a.from_relay(26 * NS_PER_SEC, packet);
    for index in 0..257_u16 {
        let wire = relay::seal(&group, &signer_b, public_a, stamp_ms, &index.to_le_bytes())
            .expect("envelope");
        let packet = relay::open(&group, public_a, stamp_ms, &wire).expect("verified relay");
        a.from_relay(26 * NS_PER_SEC, packet);
    }
    assert!(a.take_tun().is_empty());
    assert_eq!(report(&mut a).ups, 1);
}

#[test]
fn pq_rekeys_keep_the_tunnel_working_past_the_original_key_expiry() {
    let group = Group::new(Secret::generate());
    let mut a = party(&group, 1);
    let mut b = party(&group, 2);
    learn(&mut a, &b);
    learn(&mut b, &a);
    pump(&mut a, &mut b, NS_PER_SEC);
    for second in (10..=200).step_by(10) {
        pump(&mut a, &mut b, second * NS_PER_SEC);
    }
    traffic(&mut a, &mut b, 201 * NS_PER_SEC);
    traffic(&mut b, &mut a, 201 * NS_PER_SEC);
}
