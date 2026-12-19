// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
#[allow(dead_code)]
#[path = "common/remote.rs"]
mod remote;

use std::collections::VecDeque;
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use remote::{Link, Remote, Side, ipv4};
use snoutwire::AppError;
use snoutwire::Signals;
use snoutwire::log::Logger;
use snoutwire::vpn::discovery::Feed;
use snoutwire::vpn::node::Node;
use snoutwire::vpn::run;
use snoutwire_config::LogLevel;
use snoutwire_core::SharedClock;
use snoutwire_group::{Group, Secret};
use snoutwire_handshake::{Kind, StaticKey};
use snoutwire_nic_hal::{AddressedEndpoint, DatagramEndpoint};

// The index that the remote gives its session. The node stores it only as a prefix.
const REMOTE_INDEX: u32 = 91;
// The run loop of a test must end well before the test runner gives up on it.
const DEADLINE: Duration = Duration::from_secs(20);

// A TUN device whose reads are scripted, and which keeps what the node writes to it.
// Once the script is spent, every read finds nothing.
struct Tun {
    reads: VecDeque<io::Result<Vec<u8>>>,
    written: Vec<Vec<u8>>,
    deadline: Instant,
    stop: Arc<AtomicBool>,
}

impl Tun {
    fn new(reads: Vec<io::Result<Vec<u8>>>, stop: Arc<AtomicBool>) -> Self {
        Self {
            reads: reads.into(),
            written: Vec::new(),
            deadline: Instant::now() + DEADLINE,
            stop,
        }
    }
}

impl DatagramEndpoint for Tun {
    fn receive(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if Instant::now() >= self.deadline {
            self.stop.store(true, Ordering::Relaxed);
        }
        match self.reads.pop_front() {
            Some(Ok(datagram)) => {
                bytes[..datagram.len()].copy_from_slice(&datagram);
                Ok(datagram.len())
            }
            Some(Err(error)) => Err(error),
            None => Err(ErrorKind::WouldBlock.into()),
        }
    }

    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.written.push(bytes.to_vec());
        Ok(())
    }
}

// The mesh of a remote node. It answers the node's handshake, sends one datagram
// back over the session, and records what the node sends to it. It asks the loop to
// stop once the node's datagram has arrived.
struct Mesh {
    remote: Remote,
    node_address: Ipv4Addr,
    endpoint: SocketAddr,
    link: Option<Link>,
    inbound: VecDeque<io::Result<(Vec<u8>, SocketAddr)>>,
    destinations: Vec<SocketAddr>,
    delivered: Vec<Vec<u8>>,
    stop: Arc<AtomicBool>,
}

impl AddressedEndpoint for Mesh {
    fn receive_from(&mut self, bytes: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self.inbound.pop_front() {
            Some(Ok((packet, from))) => {
                bytes[..packet.len()].copy_from_slice(&packet);
                Ok((packet.len(), from))
            }
            Some(Err(error)) => Err(error),
            None => Err(ErrorKind::WouldBlock.into()),
        }
    }

    fn send_to(&mut self, bytes: &[u8], peer: SocketAddr) -> io::Result<()> {
        self.destinations.push(peer);
        if self.remote.classify(bytes) == Some(Kind::Initiation) {
            let accepted = self
                .remote
                .accept(bytes, REMOTE_INDEX)
                .expect("the remote accepts the initiation");
            self.inbound
                .push_back(Ok((accepted.response.to_vec(), self.endpoint)));
            let mut link = self.remote.link(&accepted.keys, Side::Responder);
            let pong = ipv4(self.remote.address(), self.node_address, b"pong");
            for frame in self.remote.seal(&mut link, &pong) {
                self.inbound.push_back(Ok((frame, self.endpoint)));
            }
            self.link = Some(link);
        } else {
            let link = self.link.as_mut().expect("the session is open");
            let datagrams = self.remote.open(link, bytes);
            if !datagrams.is_empty() {
                self.delivered.extend(datagrams);
                self.stop.store(true, Ordering::Relaxed);
            }
        }
        Ok(())
    }
}

fn node_in(group: &Group) -> (Node, [u8; 32]) {
    let identity = StaticKey::generate();
    let public = identity.public();
    let node = Node::new(group.clone(), identity, SharedClock::default(), 256).expect("a node");
    (node, public)
}

fn stopped_signals() -> Signals {
    let signals = Signals::default();
    signals.stop.store(true, Ordering::Relaxed);
    signals
}

fn idle_tun(stop: &Arc<AtomicBool>) -> Tun {
    Tun::new(Vec::new(), Arc::clone(stop))
}

fn idle_mesh(
    remote: Remote,
    node_address: Ipv4Addr,
    endpoint: SocketAddr,
    stop: &Arc<AtomicBool>,
) -> Mesh {
    Mesh {
        remote,
        node_address,
        endpoint,
        link: None,
        inbound: VecDeque::new(),
        destinations: Vec::new(),
        delivered: Vec::new(),
        stop: Arc::clone(stop),
    }
}

#[test]
fn run_returns_at_once_when_the_stop_is_already_set() {
    let group = Group::new(Secret::generate());
    let (mut node, _) = node_in(&group);
    let signals = stopped_signals();
    let mut tun = idle_tun(&signals.stop);
    let mut mesh = idle_mesh(
        Remote::new(&group),
        node.address(),
        SocketAddr::from(([198, 51, 100, 1], 7000)),
        &signals.stop,
    );
    let (_sender, feed) = mpsc::channel::<Feed>();
    let mut out = Vec::new();
    let mut log = Logger::new(&mut out, LogLevel::Info, "node");
    run(&mut node, &mut tun, &mut mesh, &feed, &signals, &mut log).expect("the loop ends cleanly");
    assert!(String::from_utf8_lossy(&out).contains("stopped"));
    assert!(tun.written.is_empty());
    assert!(mesh.destinations.is_empty());
}

#[test]
fn a_failed_tun_read_ends_the_loop_with_its_error() {
    let group = Group::new(Secret::generate());
    let (mut node, _) = node_in(&group);
    let signals = Signals::default();
    let mut tun = Tun::new(
        vec![Err(ErrorKind::PermissionDenied.into())],
        Arc::clone(&signals.stop),
    );
    let mut mesh = idle_mesh(
        Remote::new(&group),
        node.address(),
        SocketAddr::from(([198, 51, 100, 2], 7000)),
        &signals.stop,
    );
    let (_sender, feed) = mpsc::channel::<Feed>();
    let mut out = Vec::new();
    let mut log = Logger::new(&mut out, LogLevel::Info, "node");
    let result = run(&mut node, &mut tun, &mut mesh, &feed, &signals, &mut log);
    assert!(matches!(&result, Err(AppError::Io(text)) if text.contains("permission denied")));
}

#[test]
fn a_failed_mesh_read_ends_the_loop_with_its_error() {
    let group = Group::new(Secret::generate());
    let (mut node, _) = node_in(&group);
    let signals = Signals::default();
    let mut tun = idle_tun(&signals.stop);
    let mut mesh = idle_mesh(
        Remote::new(&group),
        node.address(),
        SocketAddr::from(([198, 51, 100, 3], 7000)),
        &signals.stop,
    );
    // A datagram from port 0 cannot come from a peer and is passed over.
    mesh.inbound
        .push_back(Ok((vec![7; 64], SocketAddr::from(([198, 51, 100, 3], 0)))));
    mesh.inbound.push_back(Err(ErrorKind::BrokenPipe.into()));
    let (_sender, feed) = mpsc::channel::<Feed>();
    let mut out = Vec::new();
    let mut log = Logger::new(&mut out, LogLevel::Info, "node");
    let result = run(&mut node, &mut tun, &mut mesh, &feed, &signals, &mut log);
    assert!(matches!(&result, Err(AppError::Io(text)) if text.contains("broken pipe")));
}

#[test]
fn relay_frames_are_dropped_when_the_loop_runs_without_a_relay() {
    use snoutwire_group::{Announcement, Identity, KeyReference};
    use snoutwire_rosenpass::{Keypair, fingerprint};
    let group = Group::new(Secret::generate());
    let signer = Identity::from_seed([1; 32]);
    let peer = Identity::from_seed([2; 32]);
    let peer_key = Keypair::generate().expect("the peer's PQ key");
    let mut node = Node::new_post_quantum(
        group.clone(),
        StaticKey::from_secret(signer.handshake_secret()),
        &Keypair::generate().expect("a PQ key"),
        SharedClock::default(),
        256,
    )
    .expect("a node");
    node.enable_relay();
    // A peer without a direct endpoint is only reachable over the relay.
    node.learn_post_quantum(
        Announcement {
            public: peer.public(),
            name: "relayed".into(),
            endpoints: Vec::new(),
            stamp_ms: 1,
            rosenpass: Some(KeyReference {
                cid: "bafytest".into(),
                fingerprint: fingerprint(peer_key.public()),
            }),
        },
        Arc::from(peer_key.public()),
    );
    let signals = Signals::default();
    let mut tun = Tun {
        reads: VecDeque::new(),
        written: Vec::new(),
        deadline: Instant::now() + Duration::from_millis(500),
        stop: Arc::clone(&signals.stop),
    };
    let mut mesh = idle_mesh(
        Remote::new(&group),
        node.address(),
        SocketAddr::from(([198, 51, 100, 4], 7000)),
        &signals.stop,
    );
    let (_sender, feed) = mpsc::channel::<Feed>();
    let mut out = Vec::new();
    let mut log = Logger::new(&mut out, LogLevel::Info, "node");
    run(&mut node, &mut tun, &mut mesh, &feed, &signals, &mut log).expect("the loop ends cleanly");
    assert!(mesh.destinations.is_empty(), "nothing goes out directly");
    assert!(
        node.take_outbound().is_empty(),
        "the relay frames were taken"
    );
}

#[test]
fn node_finds_a_peer_connects_and_carries_datagrams_both_ways() {
    let group = Group::new(Secret::generate());
    let (mut node, public) = node_in(&group);
    let node_address = node.address();
    let endpoint = SocketAddr::from(([198, 51, 100, 40], 7000));
    let mut remote = Remote::new(&group);
    remote.admit(public);
    let remote_address = remote.address();
    let announcement = remote.announcement(vec![endpoint], "remote", 1);

    let signals = Signals::default();
    // The first two reads find nothing; the third finds the node's datagram.
    let ping = ipv4(node_address, remote_address, b"ping");
    let mut tun = Tun::new(
        vec![
            Err(ErrorKind::WouldBlock.into()),
            Err(ErrorKind::WouldBlock.into()),
            Ok(ping.clone()),
        ],
        Arc::clone(&signals.stop),
    );
    let mut mesh = idle_mesh(remote, node_address, endpoint, &signals.stop);
    mesh.inbound.push_back(Err(ErrorKind::InvalidData.into()));

    let (sender, feed) = mpsc::channel();
    sender
        .send(Feed::Announcement(announcement))
        .expect("the feed is open");
    sender
        .send(Feed::Problem("probe".into()))
        .expect("the feed is open");
    sender
        .send(Feed::Recovered("probe ok".into()))
        .expect("the feed is open");

    let mut out = Vec::new();
    let mut log = Logger::new(&mut out, LogLevel::Debug, "node");
    run(&mut node, &mut tun, &mut mesh, &feed, &signals, &mut log).expect("the loop ends cleanly");

    let text = String::from_utf8_lossy(&out).into_owned();
    for expected in [
        "found remote at",
        "is UP via 198.51.100.40:7000",
        "probe",
        "probe ok",
        "stopped",
    ] {
        assert!(text.contains(expected), "log lacks {expected:?}: {text}");
    }
    let pong = ipv4(remote_address, node_address, b"pong");
    assert_eq!(tun.written, vec![pong]);
    assert_eq!(mesh.delivered, vec![ping]);
    assert!(!mesh.destinations.is_empty());
    assert!(mesh.destinations.iter().all(|to| *to == endpoint));
}
