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
#[allow(dead_code)]
#[path = "common/worker.rs"]
mod worker;
use snoutwire::vpn::discovery::Feed;
use snoutwire::vpn::node::{Event, Node};
use snoutwire::vpn::relay::Relay;
use snoutwire_core::{Clock, NS_PER_MS, NS_PER_SEC, SharedClock, WallClock};
use snoutwire_group::{Announcement, Group, Identity, KeyReference, Secret, relay};
use snoutwire_handshake::StaticKey;
use snoutwire_ipfs::wire::Request;
use snoutwire_rosenpass::{Keypair, fingerprint};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;
use worker::{Answer, accept, failed};

const TIMEOUT: Duration = Duration::from_secs(10);

struct Party {
    node: Node,
    signer: Identity,
    announcement: Announcement,
    key: Arc<[u8]>,
}
fn party(group: &Group, seed: u8) -> Party {
    let signer = Identity::from_seed([seed; 32]);
    let keypair = Keypair::generate().expect("PQ identity");
    let key = Arc::from(keypair.public());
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
        endpoints: vec![([192, 0, 2, seed], 51820).into()],
        stamp_ms: 1,
        rosenpass: Some(KeyReference {
            cid: "bafytest".into(),
            fingerprint: fingerprint(keypair.public()),
        }),
    };
    Party {
        node,
        signer,
        announcement,
        key,
    }
}
fn deliver(group: &Group, from: &Identity, to: &mut Party, bytes: &[u8]) {
    let wire = relay::seal(group, from, to.signer.public(), 1000, bytes).expect("seal");
    let packet = relay::open(group, to.signer.public(), 1000, &wire).expect("verified relay");
    to.node.from_relay(NS_PER_SEC, packet);
}
fn pump(group: &Group, a: &mut Party, b: &mut Party) {
    for _ in 0..16 {
        a.node.tick(NS_PER_SEC);
        b.node.tick(NS_PER_SEC);
        let aa = a.node.take_outbound();
        let bb = b.node.take_outbound();
        if aa.is_empty() && bb.is_empty() {
            break;
        }
        for (to, frame) in aa {
            if to.port() == 0 {
                deliver(group, &a.signer, b, frame.as_slice());
            }
        }
        for (to, frame) in bb {
            if to.port() == 0 {
                deliver(group, &b.signer, a, frame.as_slice());
            }
        }
    }
    assert!(a.node.relay_active(&b.signer.public()));
    assert!(b.node.relay_active(&a.signer.public()));
}

#[test]
fn relay_requires_pq_and_binds_inner_packets_to_the_signed_sender() {
    let group = Group::new(Secret::generate());
    let mut a = party(&group, 1);
    let mut b = party(&group, 2);
    a.node
        .learn_post_quantum(b.announcement.clone(), Arc::clone(&b.key));
    b.node
        .learn_post_quantum(a.announcement.clone(), Arc::clone(&a.key));
    pump(&group, &mut a, &mut b);
    let intruder = Identity::from_seed([3; 32]);
    b.node.learn(Announcement {
        public: intruder.public(),
        name: "intruder".into(),
        endpoints: Vec::new(),
        stamp_ms: 1,
        rosenpass: None,
    });
    let packet = remote::ipv4(a.node.address(), b.node.address(), &[0x59; 1000]);
    let frame = a.node.frame(&packet).expect("pool");
    a.node.from_tun(NS_PER_SEC, vec![frame]);
    let fragments = a.node.take_outbound();
    assert!(fragments.len() > 1);
    for (to, frame) in &fragments {
        assert_eq!(to.port(), 0);
        assert!(
            !frame
                .as_slice()
                .windows(32)
                .any(|bytes| bytes == [0x59; 32])
        );
        deliver(&group, &intruder, &mut b, frame.as_slice());
    }
    assert!(
        b.node.take_tun().is_empty(),
        "an admitted member cannot redirect another peer's fragments"
    );
    for (_, frame) in &fragments {
        deliver(&group, &a.signer, &mut b, frame.as_slice());
    }
    let received = b.node.take_tun();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].as_slice(), packet);
    for (_, frame) in &fragments {
        deliver(&group, &a.signer, &mut b, frame.as_slice());
    }
    assert!(
        b.node.take_tun().is_empty(),
        "rewrapped replay is still rejected by fragment AEAD counters"
    );
    b.node.revoke(a.signer.public());
    for (_, frame) in &fragments {
        deliver(&group, &a.signer, &mut b, frame.as_slice());
    }
    assert!(b.node.take_tun().is_empty());
    assert!(b.node.relay_peer((a.node.address(), 0).into()).is_none());
}

#[test]
fn a_wrong_relay_signer_cannot_consume_another_peers_handshake_timestamp() {
    let mut pair = pq_pair::Pair::connected();
    let intruder = Identity::from_seed([3; 32]);
    pair.b.learn(Announcement {
        public: intruder.public(),
        name: "intruder".into(),
        endpoints: Vec::new(),
        stamp_ms: 1,
        rosenpass: None,
    });
    let now = 32 * NS_PER_SEC;
    pair.a.tick(now);
    let (_, initiation) = pair
        .a
        .take_outbound()
        .into_iter()
        .find(|(to, frame)| {
            to.port() == 0
                && frame.len() == snoutwire_handshake::INITIATION_LEN
                && frame.as_slice().starts_with(&[1, 0, 0, 0])
        })
        .expect("fresh relayed Noise initiation after direct silence");
    pair.b.take_events();
    pair.b.take_outbound();
    for (signer, accepted) in [(&intruder, false), (&pair.signer_a, true)] {
        let wire = relay::seal(
            &pair.group,
            signer,
            pair.signer_b.public(),
            32_000,
            initiation.as_slice(),
        )
        .expect("seal");
        pair.b.from_relay(
            now,
            relay::open(&pair.group, pair.signer_b.public(), 32_000, &wire)
                .expect("verified relay"),
        );
        assert_eq!(
            pair.b
                .take_events()
                .iter()
                .any(|event| matches!(event, Event::Session { .. })),
            accepted,
            "only the correct relay signer may install a session"
        );
        let responses = pair.b.take_outbound();
        assert_eq!(responses.len(), usize::from(accepted));
        if accepted {
            assert_eq!(responses[0].0.ip(), pair.a.address());
            assert_eq!(responses[0].0.port(), 0);
            assert_eq!(responses[0].1.len(), snoutwire_handshake::RESPONSE_LEN);
        }
    }
}

#[test]
fn a_relay_first_heartbeat_cannot_hide_a_restored_direct_path() {
    let mut pair = pq_pair::Pair::connected();
    let now = 32 * NS_PER_SEC;
    // Lose the direct path, then establish fresh sessions entirely through relay.
    for _ in 0..16 {
        pair.a.tick(now);
        pair.b.tick(now);
        let aa = pair.a.take_outbound();
        let bb = pair.b.take_outbound();
        for (to, frame) in aa.into_iter().filter(|(to, _)| to.port() == 0) {
            assert_eq!(to.ip(), pair.b.address());
            let wire = relay::seal(
                &pair.group,
                &pair.signer_a,
                pair.signer_b.public(),
                1000,
                frame.as_slice(),
            )
            .expect("seal");
            pair.b.from_relay(
                now,
                relay::open(&pair.group, pair.signer_b.public(), 1000, &wire)
                    .expect("verified relay"),
            );
        }
        for (_, frame) in bb.into_iter().filter(|(to, _)| to.port() == 0) {
            let wire = relay::seal(
                &pair.group,
                &pair.signer_b,
                pair.signer_a.public(),
                1000,
                frame.as_slice(),
            )
            .expect("seal");
            pair.a.from_relay(
                now,
                relay::open(&pair.group, pair.signer_a.public(), 1000, &wire)
                    .expect("verified relay"),
            );
        }
    }
    assert!(pair.a.relay_active(&pair.signer_b.public()));
    assert!(pair.b.relay_active(&pair.signer_a.public()));
    let now = 42 * NS_PER_SEC;
    pair.a.tick(now);
    let packets = pair.a.take_outbound();
    assert!(packets.iter().any(|(to, _)| to.port() == 0));
    assert!(packets.iter().any(|(to, _)| *to == pair.endpoint_b));
    for (_, frame) in packets.iter().filter(|(to, _)| to.port() == 0) {
        let wire = relay::seal(
            &pair.group,
            &pair.signer_a,
            pair.signer_b.public(),
            1000,
            frame.as_slice(),
        )
        .expect("seal");
        pair.b.from_relay(
            now,
            relay::open(&pair.group, pair.signer_b.public(), 1000, &wire).expect("verified relay"),
        );
    }
    assert!(!pair.b.direct_live(&pair.signer_a.public(), now));
    for (_, frame) in packets.iter().filter(|(to, _)| *to == pair.endpoint_b) {
        let frame = pair.b.frame(frame.as_slice()).expect("pool");
        pair.b.from_udp(now, vec![(pair.endpoint_a, frame)]);
    }
    assert!(
        pair.b.direct_live(&pair.signer_a.public(), now),
        "a slower but working direct path must be recoverable even when relay wins the race"
    );
}

#[test]
fn relay_without_a_valid_rosenpass_reference_never_admits_transport() {
    let group = Group::new(Secret::generate());
    let mut a = party(&group, 1);
    let mut b = party(&group, 2);
    a.node.learn(b.announcement.clone());
    b.node.learn(a.announcement.clone());
    for _ in 0..4 {
        a.node.tick(NS_PER_SEC);
        b.node.tick(NS_PER_SEC);
        assert!(a.node.take_outbound().is_empty());
        assert!(b.node.take_outbound().is_empty());
    }
    assert!(!a.node.relay_active(&b.signer.public()));
    assert!(!b.node.relay_active(&a.signer.public()));
}

// Two parties that reach each other through the relay, and the address `a`
// sends to for `b` over it.
fn relayed_pair(group: &Group) -> (Party, Party, SocketAddr) {
    let mut a = party(group, 1);
    let mut b = party(group, 2);
    a.node
        .learn_post_quantum(b.announcement.clone(), Arc::clone(&b.key));
    b.node
        .learn_post_quantum(a.announcement.clone(), Arc::clone(&a.key));
    pump(group, &mut a, &mut b);
    let target = SocketAddr::new(group.address(&b.signer.public()).into(), 0);
    (a, b, target)
}

fn describe(item: Feed) -> String {
    match item {
        Feed::Announcement(announcement) => format!("announcement {}", announcement.name),
        Feed::PostQuantum(announcement, _) => format!("post-quantum {}", announcement.name),
        Feed::Relayed(packet) => format!("relayed {} bytes", packet.payload.len()),
        Feed::Problem(text) => format!("problem: {text}"),
        Feed::Recovered(text) => format!("recovered: {text}"),
    }
}

fn next_item(feed: &mpsc::Receiver<Feed>) -> String {
    describe(feed.recv_timeout(TIMEOUT).expect("a feed item"))
}

// The data of the next publish; the other thread's requests are passed over.
fn next_publish(requests: &mpsc::Receiver<Request>) -> Vec<u8> {
    loop {
        let request = requests
            .recv_timeout(TIMEOUT)
            .expect("the worker sees the publish");
        if let Request::Publish { data, .. } = request {
            return data;
        }
    }
}

fn next_subscribe(requests: &mpsc::Receiver<Request>) {
    loop {
        let request = requests
            .recv_timeout(TIMEOUT)
            .expect("the worker sees the subscription");
        if let Request::Subscribe { .. } = request {
            return;
        }
    }
}

#[test]
fn relay_publish_failures_are_reported_once_and_so_is_their_recovery() {
    let publishes = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&publishes);
    let (fake, requests) = worker::worker(move |request| match request {
        // The first two publications fail, the third goes through.
        Request::Publish { .. } if counted.fetch_add(1, Ordering::SeqCst) < 2 => {
            failed("no pubsub")
        }
        request => accept(request),
    });
    let group = Group::new(Secret::generate());
    let (a, b, target) = relayed_pair(&group);
    let (sender, feed) = mpsc::sync_channel(256);
    let mut relay = Relay::start(fake.ipfs.clone(), group.clone(), a.signer.clone(), sender);
    // An empty payload cannot be sealed, so it never reaches the worker.
    relay.enqueue(&a.node, NS_PER_SEC, target, &[]);
    // Neither an oversized payload nor one for an address that is not a peer is queued.
    relay.enqueue(
        &a.node,
        NS_PER_SEC,
        target,
        &[1; relay::MAX_RELAY_PAYLOAD + 1],
    );
    relay.enqueue(
        &a.node,
        NS_PER_SEC,
        SocketAddr::from(([203, 0, 113, 9], 0)),
        &[1; 100],
    );
    relay.enqueue(&a.node, NS_PER_SEC, target, &[1; 100]);
    relay.flush(&a.node, NS_PER_SEC);
    assert_eq!(
        next_item(&feed),
        "problem: IPFS relay publish: IPFS refused: no pubsub"
    );
    next_publish(&requests);
    relay.enqueue(&a.node, NS_PER_SEC, target, &[2; 100]);
    relay.flush(&a.node, NS_PER_SEC);
    next_publish(&requests);
    relay.enqueue(&a.node, NS_PER_SEC, target, &[3; 100]);
    relay.flush(&a.node, NS_PER_SEC);
    let published = next_publish(&requests);
    let opened = relay::open(
        &group,
        b.signer.public(),
        WallClock.now_ns() / NS_PER_MS,
        &published,
    )
    .expect("the packet is sealed for b");
    assert_eq!(opened.payload, vec![3; 100]);
    assert_eq!(next_item(&feed), "recovered: IPFS relay publish recovered");
    // A publication that works while all is well is not news.
    relay.enqueue(&a.node, NS_PER_SEC, target, &[4; 100]);
    relay.flush(&a.node, NS_PER_SEC);
    next_publish(&requests);
    assert_eq!(publishes.load(Ordering::SeqCst), 4);
    assert!(feed.recv_timeout(Duration::from_secs(1)).is_err());
}

#[test]
fn relayed_packets_reach_the_node_until_it_is_gone() {
    let group = Group::new(Secret::generate());
    let (a, b, _) = relayed_pair(&group);
    let sealed = |payload: &[u8]| {
        let wire = relay::seal(
            &group,
            &b.signer,
            a.signer.public(),
            WallClock.now_ns() / NS_PER_MS,
            payload,
        )
        .expect("seal");
        ("peer-b".to_owned(), wire)
    };
    let subscriptions = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&subscriptions);
    let messages = vec![sealed(&[1; 10]), sealed(&[2; 20]), sealed(&[3; 30])];
    let (fake, requests) = worker::worker(move |request| match request {
        Request::Subscribe { .. } => match counted.fetch_add(1, Ordering::SeqCst) {
            // Three packets for a feed of one: the node takes the first and
            // the others are dropped, which does not end the subscription.
            0 => Answer::Messages(messages.clone()),
            1 => Answer::Messages(Vec::new()),
            _ => Answer::Messages(messages[..1].to_vec()),
        },
        request => accept(request),
    });
    let (sender, feed) = mpsc::sync_channel(1);
    let _relay = Relay::start(fake.ipfs.clone(), group.clone(), a.signer.clone(), sender);
    next_subscribe(&requests);
    // The whole stream is handled before the node reads, so the feed stays full.
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(next_item(&feed), "relayed 10 bytes");
    assert!(feed.recv_timeout(Duration::from_millis(500)).is_err());
    // A restarted worker ends the subscription, and the subscriber comes back.
    fake.restart();
    next_subscribe(&requests);
    drop(feed);
    fake.restart();
    // The next packet finds the node gone, and the subscriber stops.
    next_subscribe(&requests);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while let Some(left) = deadline.checked_duration_since(std::time::Instant::now()) {
        let Ok(request) = requests.recv_timeout(left) else {
            break;
        };
        assert!(
            !matches!(request, Request::Subscribe { .. }),
            "a subscriber without a node does not reconnect"
        );
    }
    assert_eq!(subscriptions.load(Ordering::SeqCst), 3);
}
