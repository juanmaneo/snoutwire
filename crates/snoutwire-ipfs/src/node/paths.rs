// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![allow(clippy::expect_used)]
//! The node driven directly: refusals, failures and timers that a run on the
//! network reaches rarely or never.
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::pin::Pin;
use std::sync::atomic::AtomicUsize;

use libp2p::request_response::{Codec as _, OutboundFailure};
use tokio::runtime::Runtime;

use super::*;

static NEXT: AtomicUsize = AtomicUsize::new(0);

fn repo(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "snout-node-{name}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .expect("repository");
    path
}

fn config(name: &str, hub: bool) -> Config {
    Config {
        repo: repo(name),
        bootstrap: Vec::new(),
        policy: Policy {
            excluded: vec!["10.77.0.0/16".parse().expect("net")],
            loopback: true,
        },
        hub,
        mdns: false,
        port: Some(0),
    }
}

fn private_file(path: &Path, bytes: &[u8]) {
    private::open(path, OpenOptions::new().write(true).create_new(true))
        .expect("file")
        .write_all(bytes)
        .expect("write");
}

fn public(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("mode");
}

fn address(text: &str) -> Multiaddr {
    text.parse().expect("address")
}

/// A started worker node and its replies. Call within a runtime context.
fn started(config: &Config) -> (Node<'static>, Receiver<Vec<u8>>) {
    let (replies, received) = channel::sync_channel(REPLY_QUEUE);
    let node = Node::start(config, Some(replies), None).expect("node");
    (node, received)
}

fn answers(received: &Receiver<Vec<u8>>) -> Vec<(u64, Reply)> {
    received
        .try_iter()
        .map(|frame| Reply::decode(&frame).expect("reply"))
        .collect()
}

fn last(received: &Receiver<Vec<u8>>) -> (u64, Reply) {
    answers(received).pop().expect("a reply")
}

fn pending(node: &Node<'_>, digest: [u8; 32]) -> OutboundRequestId {
    node.requests
        .iter()
        .find(|(_, pending)| **pending == digest)
        .map(|(request, _)| *request)
        .expect("a chunk request")
}

/// Starts fetching `data` from a stranger, up to 1000 bytes.
fn fetching(node: &mut Node<'_>, id: u64, data: &[u8]) -> ([u8; 32], OutboundRequestId) {
    node.cat(id, &policy::cid(data), 1000, &PeerId::random().to_string());
    let digest: [u8; 32] = Sha256::digest(data).into();
    (digest, pending(node, digest))
}

struct Broken;

impl AsyncRead for Broken {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
    }
}

impl Write for Broken {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::BrokenPipe.into())
    }
}

struct Unflushable;

impl Write for Unflushable {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::BrokenPipe.into())
    }
}

#[test]
fn malformed_blocks_and_failed_streams_are_refused() {
    assert!(BlockRequest::decode(&[0; 10]).is_err());
    runtime().expect("runtime").block_on(async {
        assert!(read_bounded(&mut &[0u8; 40][..], 36).await.is_err());
        assert_eq!(
            read_bounded(&mut &[0u8; 36][..], 36).await.expect("fits"),
            [0; 36]
        );
        assert!(read_bounded(&mut Broken, 36).await.is_err());
        let mut codec = BlockCodec;
        assert!(
            codec
                .read_request(&BLOCK_PROTOCOL, &mut Broken)
                .await
                .is_err()
        );
        assert!(
            codec
                .read_response(&BLOCK_PROTOCOL, &mut Broken)
                .await
                .is_err()
        );
    });
}

#[test]
fn identities_and_ports_stay_private() {
    let repo = repo("identity");
    let key = identity(&repo).expect("created");
    assert_eq!(identity(&repo).expect("kept").public(), key.public());
    let path = repo.join("identity");
    std::fs::write(&path, b"not a key").expect("corrupt");
    assert!(identity(&repo).is_err(), "corrupt");
    public(&path, 0o644);
    assert!(identity(&repo).is_err(), "public");
    assert!(store(&repo.join("other"), Err(io::Error::other("encoding"))).is_err());
    let read_only = repo.join("read-only");
    std::fs::DirBuilder::new()
        .mode(0o500)
        .create(&read_only)
        .expect("read-only repository");
    assert!(identity(&read_only).is_err(), "cannot be stored");
    let chosen = ports(&repo, None).expect("fresh");
    assert_eq!(ports(&repo, None).expect("stored"), chosen);
    assert_eq!(ports(&repo, Some(4001)).expect("fixed"), (4001, 4001));
    public(&repo.join("ports"), 0o644);
    assert!(ports(&repo, None).is_err(), "public ports file");
    std::fs::remove_dir_all(repo).expect("cleanup");
}

#[test]
fn requests_are_answered_or_refused() {
    let runtime = runtime().expect("runtime");
    let _context = runtime.enter();
    let (mut node, received) = started(&config("requests", false));
    node.request(1, Request::Find { cid: "bad".into() });
    assert!(matches!(last(&received), (1, Reply::Failed(_))));
    node.request(
        2,
        Request::Publish {
            topic: b"t".to_vec(),
            data: vec![2],
        },
    );
    assert_eq!(last(&received), (2, Reply::Done), "no peer hears it yet");
    assert!(matches!(
        published(Err(PublishError::AllQueuesFull(1))),
        Reply::Failed(_)
    ));
    let huge_message = Request::Publish {
        topic: b"t".to_vec(),
        data: vec![0; crate::MAX_MESSAGE + 1],
    };
    node.request(3, huge_message);
    assert!(matches!(last(&received), (3, Reply::Failed(_))));
    let huge_content = Request::Add {
        data: vec![0; crate::MAX_CONTENT + 1],
    };
    node.request(4, huge_content);
    assert!(matches!(last(&received), (4, Reply::Failed(_))));
    for byte in 0..=OWN_CONTENT as u8 {
        node.request(5, Request::Add { data: vec![byte] });
    }
    node.request(5, Request::Add { data: vec![1] });
    assert_eq!(node.content.len(), OWN_CONTENT);
    let _ = answers(&received);

    let cat = |cid: &str, limit, from: &str| Request::Cat {
        cid: cid.to_owned(),
        limit,
        from: from.to_owned(),
    };
    let kept = policy::cid(&[1]);
    node.request(6, cat(&kept, 0, ""));
    assert!(matches!(last(&received), (6, Reply::Failed(_))));
    node.request(7, cat(&kept, 1, ""));
    assert_eq!(last(&received), (7, Reply::Data(vec![1])));
    node.request(8, cat("bad", 1, ""));
    assert!(matches!(last(&received), (8, Reply::Failed(_))));
    let missing = policy::cid(b"missing");
    node.request(9, cat(&missing, 10, "not a peer"));
    assert!(matches!(last(&received), (9, Reply::Failed(_))));
    let local = node.swarm.local_peer_id().to_string();
    node.request(10, cat(&missing, 10, &local));
    assert!(matches!(last(&received), (10, Reply::Failed(_))));
    let stranger = PeerId::random().to_string();
    node.request(11, cat(&missing, 10, &stranger));
    node.request(12, cat(&missing, 10, &stranger));
    let waiters: Vec<Vec<u64>> = node
        .fetches
        .values()
        .map(|fetch| fetch.waiters.clone())
        .collect();
    assert_eq!(waiters, vec![vec![11, 12]]);
    assert!(answers(&received).is_empty());

    node.request(13, Request::Provide { cid: "bad".into() });
    assert!(matches!(last(&received), (13, Reply::Failed(_))));
    let full = (0..2000u32).find(|n| {
        let cid = policy::cid(&n.to_be_bytes());
        node.request(14, Request::Provide { cid });
        matches!(last(&received), (14, Reply::Failed(_)))
    });
    assert!(full.is_some(), "the provider store is bounded");

    node.unsubscribe(99);
    node.subscriptions.insert(98, topic(b"gone").hash());
    node.unsubscribe(98);
    let own = *node.swarm.local_peer_id();
    node.join(own);
    assert!(node.members.is_empty());
}

#[test]
fn fetches_end_on_bad_chunks_failures_and_their_deadline() {
    let runtime = runtime().expect("runtime");
    let _context = runtime.enter();
    let (mut node, received) = started(&config("fetches", false));
    let (_, missing) = fetching(&mut node, 1, b"one");
    node.chunk(missing, BlockResponse::Missing);
    assert!(matches!(last(&received), (1, Reply::Failed(_))));
    // Answers to a finished request are ignored.
    node.chunk(missing, BlockResponse::Missing);
    node.chunk_failed(missing, &OutboundFailure::Timeout);
    let (_, empty) = fetching(&mut node, 2, b"two");
    let found = |total, chunk: &[u8]| BlockResponse::Found {
        total,
        chunk: chunk.to_vec(),
    };
    node.chunk(empty, found(3, b""));
    assert!(matches!(last(&received), (2, Reply::Failed(_))));
    let (_, wrong) = fetching(&mut node, 3, b"three");
    node.chunk(wrong, found(5, b"tree!"));
    assert!(matches!(last(&received), (3, Reply::Failed(_))));
    let (_, large) = fetching(&mut node, 4, b"four");
    node.chunk(large, found(2000, b"f"));
    assert!(matches!(last(&received), (4, Reply::Failed(_))));

    let (digest, half) = fetching(&mut node, 5, b"halves");
    node.chunk(half, found(6, b"hal"));
    assert!(answers(&received).is_empty());
    node.blocks(request_response::Event::OutboundFailure {
        peer: PeerId::random(),
        connection_id: ConnectionId::new_unchecked(0),
        request_id: pending(&node, digest),
        error: OutboundFailure::Timeout,
    });
    node.chunk_failed(pending(&node, digest), &OutboundFailure::Timeout);
    assert!(answers(&received).is_empty(), "retried");
    let last_try = pending(&node, digest);
    node.chunk_failed(last_try, &OutboundFailure::Timeout);
    assert!(matches!(last(&received), (5, Reply::Failed(_))));

    // A request whose fetch is gone, and a fetch that is gone.
    node.requests.insert(last_try, [9; 32]);
    node.chunk(last_try, BlockResponse::Missing);
    node.requests.insert(last_try, [9; 32]);
    node.chunk_failed(last_try, &OutboundFailure::Timeout);
    node.next_chunk([9; 32]);
    node.finish([9; 32], &Ok(Vec::new()));

    let _ = fetching(&mut node, 6, b"late");
    node.tick(Instant::now() + FETCH_TIME + Duration::from_secs(1));
    assert!(matches!(last(&received), (6, Reply::Failed(_))));
    assert!(node.requests.is_empty());

    let (_, whole) = fetching(&mut node, 7, b"whole");
    node.chunk(whole, found(5, b"whole"));
    assert_eq!(last(&received), (7, Reply::Data(b"whole".to_vec())));

    let _ = node.add(b"served".to_vec());
    let served: [u8; 32] = Sha256::digest(b"served").into();
    let block = |digest, offset| BlockRequest { digest, offset };
    assert_eq!(node.serve_block(&block([0; 32], 0)), BlockResponse::Missing);
    assert_eq!(node.serve_block(&block(served, 6)), BlockResponse::Missing);
    assert_eq!(node.serve_block(&block(served, 2)), found(6, b"rved"));
}

#[test]
fn timers_settle_lookups_redial_and_forget_peers() {
    let runtime = runtime().expect("runtime");
    let _context = runtime.enter();
    let (mut node, received) = started(&config("timers", false));
    let now = Instant::now();
    let stranger = PeerId::random();
    node.settling.push(Find {
        id: 1,
        providers: HashSet::from([stranger]),
        until: now + Duration::from_secs(60),
    });
    node.tick(now);
    assert_eq!(node.settling.len(), 1, "still dialing");
    node.tick(now + Duration::from_secs(61));
    assert_eq!(answers(&received), vec![(1, Reply::Peers(Vec::new()))]);

    let (due, waiting) = (PeerId::random(), PeerId::random());
    let member = |retry| Member {
        seen: now,
        retry,
        backoff: MIN_BACKOFF,
    };
    node.members.insert(due, member(Some(now)));
    node.members.insert(waiting, member(None));
    node.tick(now + Duration::from_secs(1));
    assert!(node.members[&due].retry.is_none(), "redialed");
    node.tick(now + FORGET);
    assert!(node.members.is_empty(), "forgotten");

    node.reservations.insert(ListenerId::next(), stranger);
    node.reservations.insert(ListenerId::next(), due);
    node.reserve();
    assert_eq!(node.reservations.len(), RESERVATIONS);
    node.public = true;
    node.reserve();
    assert!(
        node.reservations.is_empty(),
        "a public node needs no circuit"
    );
}

#[test]
fn events_and_gossip_update_the_node() {
    let runtime = runtime().expect("runtime");
    let _context = runtime.enter();
    let (mut node, _received) = started(&config("events", false));
    let local = *node.swarm.local_peer_id();
    let relay = PeerId::random();
    let reserved = address(&format!("/ip4/192.0.2.1/tcp/4001/p2p/{relay}/p2p-circuit"));
    node.swarm.add_external_address(reserved.clone());
    node.event(SwarmEvent::ExpiredListenAddr {
        listener_id: ListenerId::next(),
        address: reserved.with(Protocol::P2p(local)),
    });
    assert_eq!(node.swarm.external_addresses().count(), 0);
    node.event(SwarmEvent::ExpiredListenAddr {
        listener_id: ListenerId::next(),
        address: address("/ip4/192.0.2.1/tcp/4001"),
    });
    node.event(SwarmEvent::ListenerClosed {
        listener_id: ListenerId::next(),
        addresses: Vec::new(),
        reason: Ok(()),
    });
    node.behaviour(PartsEvent::Mdns(mdns::Event::Discovered(vec![
        (relay, address("/ip4/192.0.2.1/tcp/4001")),
        (relay, address("/ip4/10.77.0.1/tcp/4001")),
    ])));

    // A group peer that subscribes again without leaving is disconnected.
    let _ = node.subscribe(1, b"group");
    let hash = topic(b"group").hash();
    let subscribed = || gossipsub::Event::Subscribed {
        peer_id: relay,
        topic: hash.clone(),
    };
    node.gossip(subscribed());
    assert!(node.greeted.contains_key(&relay));
    node.gossip(subscribed());
    assert!(!node.greeted.contains_key(&relay));
    node.gossip(gossipsub::Event::GossipsubNotSupported { peer_id: relay });

    let (mut hub, _) = started(&config("events-hub", true));
    hub.reply(1, &Reply::Done);
    let _ = hub.subscribe(1, b"group");
    hub.gossip(gossipsub::Event::Message {
        propagation_source: relay,
        message_id: gossipsub::MessageId::new(b"id"),
        message: gossipsub::Message {
            source: Some(relay),
            data: vec![1],
            sequence_number: None,
            topic: hash,
        },
    });
    hub.forward(topic(b"other").hash());
    assert_eq!(hub.forwarded.len(), 1);
    hub.unforward();
    assert!(hub.forwarded.is_empty(), "no peer wants it");
}

#[test]
fn every_request_kind_reaches_its_handler() {
    let runtime = runtime().expect("runtime");
    let _context = runtime.enter();
    let (mut node, received) = started(&config("kinds", false));
    let subscribe = |topic: &[u8]| Request::Subscribe {
        topic: topic.to_vec(),
    };
    node.request(1, subscribe(b"t"));
    node.request(2, subscribe(b"t"));
    assert_eq!(node.topics[&topic(b"t").hash()].1.len(), 2);
    node.request(1, Request::Unsubscribe);
    assert_eq!(node.topics[&topic(b"t").hash()].1.len(), 1, "one is left");
    node.request(2, Request::Unsubscribe);
    assert!(node.topics.is_empty());
    node.request(3, Request::Unsubscribe);
    node.subscriptions.insert(4, topic(b"gone").hash());
    node.request(4, Request::Unsubscribe);
    assert!(node.subscriptions.is_empty());
    node.request(
        5,
        Request::Find {
            cid: policy::cid(b"wanted"),
        },
    );
    assert_eq!(node.finds.len(), 1);
    assert_eq!(answers(&received), [(1, Reply::Done), (2, Reply::Done)]);

    let quiet = Node::start(&config("quiet", false), None, None).expect("node");
    quiet.reply(1, &Reply::Done);
}

#[test]
fn the_loop_handles_requests_events_and_ticks_until_stopped() {
    let runtime = runtime().expect("runtime");
    let _context = runtime.enter();
    let (mut node, received) = started(&config("loop", false));
    let stop = AtomicBool::new(false);
    runtime.block_on(async {
        let stopper = async {
            tokio::time::sleep(TICK * 2).await;
            stop.store(true, Ordering::SeqCst);
        };
        let (outcome, ()) = tokio::join!(node.run(None, Some(&stop)), stopper);
        outcome.expect("stopped");
    });
    assert!(loopback(&node).is_some(), "listening");
    let (sender, requests) = tokio::sync::mpsc::channel(1);
    let publish = Request::Publish {
        topic: b"t".to_vec(),
        data: vec![1],
    };
    sender.try_send(publish.encode(7)).expect("queued");
    drop(sender);
    runtime
        .block_on(node.run(Some(requests), None))
        .expect("input ended");
    assert_eq!(answers(&received), [(7, Reply::Done)]);
}

#[test]
fn swarm_and_behaviour_events_update_the_node() {
    let runtime = runtime().expect("runtime");
    let _context = runtime.enter();
    let (mut node, received) = started(&config("swarm-events", false));
    let now = Instant::now();
    let (relay, member) = (PeerId::random(), PeerId::random());
    let listener = ListenerId::next();
    node.reservations.insert(listener, relay);
    node.relays
        .insert(relay, address("/ip4/192.0.2.1/tcp/4001"));
    node.event(SwarmEvent::ListenerClosed {
        listener_id: listener,
        addresses: Vec::new(),
        reason: Ok(()),
    });
    assert!(node.relays.is_empty(), "a closed circuit drops its relay");
    node.event(SwarmEvent::ExternalAddrConfirmed {
        address: address("/ip4/192.0.2.9/tcp/4001"),
    });
    node.members.insert(
        member,
        Member {
            seen: now,
            retry: Some(now),
            backoff: FORGET,
        },
    );
    let endpoint = || libp2p::core::ConnectedPoint::Dialer {
        address: address("/ip4/192.0.2.1/tcp/4001"),
        role_override: Endpoint::Dialer,
        port_use: PortUse::New,
    };
    node.event(SwarmEvent::ConnectionEstablished {
        peer_id: member,
        connection_id: ConnectionId::new_unchecked(1),
        endpoint: endpoint(),
        num_established: std::num::NonZeroU32::MIN,
        concurrent_dial_errors: None,
        established_in: Duration::ZERO,
    });
    assert_eq!(node.members[&member].backoff, MIN_BACKOFF);
    assert!(node.members[&member].retry.is_none());
    node.event(SwarmEvent::ConnectionClosed {
        peer_id: member,
        connection_id: ConnectionId::new_unchecked(1),
        endpoint: endpoint(),
        num_established: 0,
        cause: None,
    });
    assert!(
        node.members[&member].retry.is_some(),
        "a lost member is redialed"
    );
    node.members.get_mut(&member).expect("member").retry = None;
    node.event(SwarmEvent::OutgoingConnectionError {
        connection_id: ConnectionId::new_unchecked(2),
        peer_id: Some(member),
        error: libp2p::swarm::DialError::Aborted,
    });
    assert!(
        node.members[&member].retry.is_some(),
        "a failed dial retries"
    );

    node.behaviour(PartsEvent::Kad(kad::Event::UnroutablePeer { peer: relay }));
    let public = autonat::NatStatus::Public(address("/ip4/192.0.2.9/tcp/4001"));
    node.behaviour(PartsEvent::Autonat(autonat::Event::StatusChanged {
        old: autonat::NatStatus::Unknown,
        new: public,
    }));
    assert!(node.public);
    let (digest, request) = fetching(&mut node, 9, b"lost");
    node.behaviour(PartsEvent::Blocks(
        request_response::Event::OutboundFailure {
            peer: PeerId::random(),
            connection_id: ConnectionId::new_unchecked(3),
            request_id: request,
            error: OutboundFailure::Timeout,
        },
    ));
    assert!(
        node.requests.values().any(|pending| *pending == digest),
        "retried"
    );
    let _ = answers(&received);
}

#[test]
fn gossip_reaches_only_subscribers_that_can_hear_it() {
    let runtime = runtime().expect("runtime");
    let _context = runtime.enter();
    let peer = PeerId::random();
    let message = |name: &[u8]| gossipsub::Event::Message {
        propagation_source: peer,
        message_id: gossipsub::MessageId::new(b"id"),
        message: gossipsub::Message {
            source: None,
            data: vec![1],
            sequence_number: None,
            topic: topic(name).hash(),
        },
    };
    let (mut node, received) = started(&config("gossip", false));
    node.gossip(message(b"unknown"));
    assert!(answers(&received).is_empty());
    let mut quiet = Node::start(&config("gossip-quiet", false), None, None).expect("node");
    let _ = quiet.subscribe(1, b"group");
    quiet.gossip(message(b"group"));

    let hash = topic(b"group").hash();
    let _ = node.subscribe(1, b"group");
    node.gossip(gossipsub::Event::Subscribed {
        peer_id: peer,
        topic: hash.clone(),
    });
    let unsubscribed = || gossipsub::Event::Unsubscribed {
        peer_id: peer,
        topic: hash.clone(),
    };
    node.gossip(unsubscribed());
    assert!(node.greeted[&peer].is_empty(), "the peer may greet again");
    node.greeted.clear();
    node.gossip(unsubscribed());

    let (mut hub, _) = started(&config("gossip-hub", true));
    hub.gossip(gossipsub::Event::Subscribed {
        peer_id: peer,
        topic: hash.clone(),
    });
    assert!(hub.forwarded.contains(&hash));
    hub.reserve();
    assert!(hub.reservations.is_empty(), "a hub reserves no circuit");
}

#[test]
fn the_guard_refuses_vpn_connections_and_untrusted_names() {
    let runtime = runtime().expect("runtime");
    let _context = runtime.enter();
    let (mut node, _) = started(&config("guard", false));
    let excluded = address("/ip4/10.77.0.1/tcp/4001");
    let remote = address("/ip4/192.0.2.1/tcp/4001");
    let guard = node.swarm.behaviour_mut();
    let inbound =
        guard.handle_pending_inbound_connection(ConnectionId::new_unchecked(1), &excluded, &remote);
    assert!(inbound.is_err());
    let outbound = guard.handle_established_outbound_connection(
        ConnectionId::new_unchecked(2),
        PeerId::random(),
        &excluded,
        Endpoint::Dialer,
        PortUse::New,
    );
    assert!(outbound.is_err());
    // Past the pending connection limit, the parts refuse what the guard lets through.
    let local = address("/ip4/192.0.2.2/tcp/4001");
    let refused = (10..80)
        .map(|id| {
            guard.handle_pending_inbound_connection(
                ConnectionId::new_unchecked(id),
                &local,
                &remote,
            )
        })
        .filter(Result::is_err)
        .count();
    assert_eq!(refused, 6);
    let trusted = PeerId::random();
    guard.trusted.insert(trusted);
    let name = address("/dnsaddr/bootstrap.libp2p.io");
    assert!(guard.allowed(Some(trusted), &name));
    assert!(!guard.allowed(Some(PeerId::random()), &name));
    assert!(!guard.allowed(None, &name));
}

#[test]
fn a_node_does_not_start_on_a_bad_identity_or_taken_ports() {
    let runtime = runtime().expect("runtime");
    let _context = runtime.enter();
    let corrupt = config("corrupt", false);
    private_file(&corrupt.repo.join("identity"), b"x");
    assert!(Node::start(&corrupt, None, None).is_err());
    let mut public_ports = config("public-ports", false);
    public_ports.port = None;
    std::fs::write(public_ports.repo.join("ports"), b"4001 4002\n").expect("ports");
    public(&public_ports.repo.join("ports"), 0o644);
    assert!(Node::start(&public_ports, None, None).is_err());
    let taken = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("tcp");
    let mut tcp = config("tcp", false);
    tcp.port = Some(taken.local_addr().expect("address").port());
    assert!(Node::start(&tcp, None, None).is_err());
    let port = |socket: &UdpSocket| socket.local_addr().expect("address").port();
    let udp = (0..100)
        .map(|_| UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("udp"))
        .find(|socket| TcpListener::bind((Ipv4Addr::UNSPECIFIED, port(socket))).is_ok())
        .expect("a UDP port whose TCP twin is free");
    let mut quic = config("quic", false);
    quic.port = Some(port(&udp));
    assert!(Node::start(&quic, None, None).is_err());
    let mut unnamed = config("unnamed", false);
    unnamed.bootstrap = vec![address("/ip4/127.0.0.1/tcp/9")];
    Node::start(&unnamed, None, None).expect("an address without a peer id is skipped");
    let mut named = config("named", false);
    named.bootstrap = vec![address(&format!(
        "/ip4/127.0.0.1/tcp/9/p2p/{}",
        PeerId::random()
    ))];
    let node = Node::start(&named, None, None).expect("a bootstrap peer is dialed");
    assert_eq!(node.swarm.behaviour().trusted.len(), 1);
}

fn channels() -> (SyncSender<Vec<u8>>, tokio::sync::mpsc::Receiver<Vec<u8>>) {
    let (replies, _) = channel::sync_channel(1);
    let (_, requests) = tokio::sync::mpsc::channel(1);
    (replies, requests)
}

#[test]
fn workers_report_their_setup_failures() {
    let config = config("setup", false);
    let failed = io::Error::other;
    let (replies, requests) = channels();
    let idle = || Ok(thread::spawn(|| ()));
    assert!(
        served(
            &config,
            Err(failed("runtime")),
            idle(),
            Ok(()),
            replies,
            requests
        )
        .is_err()
    );
    let (replies, requests) = channels();
    assert!(
        served(
            &config,
            runtime(),
            Err(failed("writer")),
            Ok(()),
            replies,
            requests
        )
        .is_err()
    );
    let (replies, requests) = channels();
    assert!(
        served(
            &config,
            runtime(),
            idle(),
            Err(failed("reader")),
            replies,
            requests
        )
        .is_err()
    );

    let mut open = config.clone();
    open.repo = repo("open");
    public(&open.repo, 0o755);
    assert!(serve(&open, io::empty(), io::sink()).is_err());
    let corrupt = self::config("serve-corrupt", false);
    private_file(&corrupt.repo.join("identity"), b"x");
    assert!(serve(&corrupt, io::empty(), io::sink()).is_err());
    let mut unknown = Vec::new();
    wire::write_frame(&mut unknown, &[99; 9]).expect("frame");
    assert!(serve(&config, io::Cursor::new(unknown), io::sink()).is_err());

    let (replies, outgoing) = channel::sync_channel(2);
    replies.send(vec![1]).expect("frame");
    replies.send(vec![2]).expect("frame");
    write_replies(&mut Broken, &outgoing);
    assert_eq!(
        outgoing.try_iter().count(),
        1,
        "stopped at the failed write"
    );
    assert!(Broken.flush().is_err());
}

#[test]
fn hubs_report_their_setup_failures() {
    let stop = AtomicBool::new(true);
    let file = repo("hub-file").join("file");
    std::fs::write(&file, b"").expect("file");
    assert!(hub_lock(&file.join("repo")).is_err(), "under a file");
    let open = repo("hub-open");
    public(&open, 0o755);
    assert!(hub_lock(&open).is_err(), "not private");
    let read_only = repo("hub-read-only");
    private_file(&read_only.join("hub.lock"), b"");
    public(&read_only.join("hub.lock"), 0o400);
    assert!(hub_lock(&read_only).is_err(), "read-only lock");
    let config = config("hub", true);
    let held = hub_lock(&config.repo).expect("first");
    assert!(hub_lock(&config.repo).is_err(), "in use");
    drop(held);

    let failed = Err(io::Error::other("runtime"));
    assert!(hub_on(failed, &config, &stop, &mut io::sink()).is_err());
    assert!(hub_on(runtime(), &config, &stop, &mut Broken).is_err());
    assert!(hub_on(runtime(), &config, &stop, &mut Unflushable).is_err());
    assert!(Unflushable.write(b"x").is_ok());
    let corrupt = self::config("hub-corrupt", true);
    private_file(&corrupt.repo.join("identity"), b"x");
    assert!(hub_on(runtime(), &corrupt, &stop, &mut io::sink()).is_err());
    let taken = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("tcp");
    let mut busy = self::config("hub-busy", true);
    busy.port = Some(taken.local_addr().expect("address").port());
    assert!(hub_on(runtime(), &busy, &stop, &mut io::sink()).is_err());
    hub(&config, &stop, &mut io::sink()).expect("a stopped hub returns");
    let mut under = self::config("hub-under", true);
    under.repo = file.join("repo");
    assert!(hub(&under, &stop, &mut io::sink()).is_err());
}

fn loopback(node: &Node<'_>) -> Option<Multiaddr> {
    node.swarm
        .listeners()
        .find(|address| address.to_string().starts_with("/ip4/127.0.0.1/tcp/"))
        .cloned()
}

/// Runs both swarms until `done` holds.
fn drive(
    runtime: &Runtime,
    a: &mut Node<'static>,
    b: &mut Node<'static>,
    mut done: impl FnMut(&mut Node<'static>, &mut Node<'static>) -> bool,
) {
    let deadline = Instant::now() + Duration::from_secs(30);
    let quiet = Duration::from_millis(10);
    runtime.block_on(async {
        while !done(a, b) {
            assert!(Instant::now() < deadline, "timed out");
            let event = tokio::time::timeout(quiet, a.swarm.select_next_some()).await;
            let _ = event.map(|event| a.event(event));
            let event = tokio::time::timeout(quiet, b.swarm.select_next_some()).await;
            let _ = event.map(|event| b.event(event));
        }
    });
}

#[test]
fn a_node_joins_peers_already_on_its_topic_and_drops_unusable_relays() {
    let runtime = runtime().expect("runtime");
    let _context = runtime.enter();
    let (mut a, from_a) = started(&config("joins-a", false));
    let (mut b, _) = started(&config("joins-b", false));
    let b_peer = *b.swarm.local_peer_id();
    let _ = b.subscribe(1, b"shared");
    let hash = topic(b"shared").hash();
    drive(&runtime, &mut a, &mut b, |_, b| loopback(b).is_some());
    let dialed = loopback(&b).expect("listening").with(Protocol::P2p(b_peer));
    a.swarm.dial(dialed).expect("dial");
    drive(&runtime, &mut a, &mut b, |a, _| {
        a.parts()
            .gossipsub
            .all_peers()
            .any(|(peer, topics)| *peer == b_peer && topics.contains(&&hash))
    });
    let _ = a.subscribe(2, b"shared");
    assert!(a.members.contains_key(&b_peer), "joined");
    let earlier = Instant::now();
    a.tick(earlier + Duration::from_secs(1));
    assert!(
        a.members[&b_peer].seen > earlier,
        "a connected member is seen"
    );
    // An address that already names the relay makes a malformed circuit.
    let relay = address(&format!("/ip4/127.0.0.1/tcp/1/p2p/{b_peer}"));
    a.relays.insert(b_peer, relay);
    a.reserve();
    assert!(a.relays.is_empty());
    a.relays.insert(b_peer, loopback(&b).expect("listening"));
    a.reserve();
    assert_eq!(a.reservations.len(), 1, "a circuit is requested");

    // Content moves in chunks from the peer that stores it.
    let data = vec![5; 100];
    let cid = policy::cid(&data);
    assert_eq!(b.add(data.clone()), Reply::Cid(cid.clone()));
    let _ = answers(&from_a);
    a.cat(9, &cid, 1000, &b_peer.to_string());
    let mut fetched = Vec::new();
    drive(&runtime, &mut a, &mut b, |_, _| {
        fetched.extend(answers(&from_a));
        !fetched.is_empty()
    });
    assert_eq!(fetched, [(9, Reply::Data(data))]);
}
