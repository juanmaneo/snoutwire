// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
//! Nodes on the loopback: a hub and workers that find each other through it.
use std::io::{BufRead, BufReader};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use snoutwire_ipfs::{Config, Ipfs, Multiaddr, Net, Policy};

fn repo(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "snout-nodes-{name}-{}-{}",
        std::process::id(),
        Instant::now().elapsed().as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&path)
        .expect("repository");
    path
}

fn config(name: &str, bootstrap: Vec<Multiaddr>, hub: bool) -> Config {
    Config {
        repo: repo(name),
        bootstrap,
        policy: Policy {
            excluded: vec!["10.77.0.0/16".parse().expect("net")],
            loopback: true,
        },
        hub,
        mdns: false,
        port: Some(0),
    }
}

struct Hub {
    stop: Arc<AtomicBool>,
    address: Multiaddr,
}

impl Drop for Hub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn hub() -> Hub {
    let (mut out, lines) = UnixStream::pair().expect("pipe");
    let stop = Arc::new(AtomicBool::new(false));
    let running = Arc::clone(&stop);
    let config = config("hub", Vec::new(), true);
    thread::spawn(move || snoutwire_ipfs::hub(&config, &running, &mut out).expect("hub"));
    let mut lines = BufReader::new(lines).lines();
    let peer = lines.next().expect("peer line").expect("peer");
    assert!(peer.starts_with("peer "), "{peer}");
    let address = lines
        .map(|line| line.expect("line"))
        .find_map(|line| {
            line.strip_prefix("listen /ip4/127.0.0.1/tcp/")
                .map(|rest| format!("/ip4/127.0.0.1/tcp/{rest}"))
        })
        .expect("loopback TCP address");
    Hub {
        stop,
        address: address.parse().expect("address"),
    }
}

fn worker(name: &str, hub: &Hub) -> (Ipfs, String) {
    start_worker(config(name, vec![hub.address.clone()], false))
}

fn start_worker(config: Config) -> (Ipfs, String) {
    let (ours, theirs) = UnixStream::pair().expect("pipe");
    let input = theirs.try_clone().expect("clone");
    thread::spawn(move || snoutwire_ipfs::serve(&config, input, theirs));
    let reader = ours.try_clone().expect("clone");
    let (ipfs, ready) = Ipfs::over(reader, ours);
    let peer = ready
        .recv_timeout(Duration::from_secs(20))
        .expect("worker ready");
    (ipfs, peer)
}

// Every IPv4 network but `kept`/32: its 32 sibling networks, one per prefix length.
fn all_but(kept: std::net::Ipv4Addr) -> Vec<Net> {
    let kept = u32::from(kept);
    (1..=32u32)
        .map(|prefix| {
            let sibling = (kept ^ (1 << (32 - prefix))) & (u32::MAX << (32 - prefix));
            format!("{}/{prefix}", std::net::Ipv4Addr::from(sibling))
                .parse()
                .expect("net")
        })
        .collect()
}

fn eventually<T>(what: &str, mut attempt: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(value) = attempt() {
            return value;
        }
        assert!(Instant::now() < deadline, "timed out: {what}");
        thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn workers_meet_through_a_hub_for_pubsub_content_and_providers() {
    let hub = hub();
    let (a, a_peer) = worker("a", &hub);
    let (b, b_peer) = worker("b", &hub);
    assert_ne!(a_peer, b_peer);

    let content: Vec<u8> = (0..200_000u32).map(|n| n as u8).collect();
    let cid = a.add(&content).expect("add");
    assert!(cid.starts_with("bafkrei"), "{cid}");
    assert_eq!(a.cat(&cid, content.len(), &a_peer).expect("own"), content);
    a.provide(&cid).expect("provide");
    let providers = eventually("B finds A as a provider", || {
        let found = b.find(&cid).expect("find");
        found.contains(&a_peer).then_some(found)
    });
    assert!(!providers.contains(&b_peer));
    assert_eq!(
        b.cat(&cid, content.len(), &a_peer)
            .expect("fetched in chunks"),
        content
    );
    assert!(b.cat(&cid, 10, &a_peer).is_err(), "over the limit");

    let topic = b"group topic";
    let messages = b.subscribe(topic).expect("subscribe B");
    let _own = a.subscribe(topic).expect("subscribe A");
    let (sender, received) = std::sync::mpsc::channel();
    thread::spawn(move || {
        for message in messages {
            if sender.send(message).is_err() {
                break;
            }
        }
    });
    let message = eventually("B receives A's message", || {
        a.publish(topic, b"hello").expect("publish");
        received.recv_timeout(Duration::from_millis(500)).ok()
    });
    assert_eq!(message.data, b"hello");
    assert_eq!(message.from, a_peer);
}

// The workers can dial nothing but the hub, at 127.0.0.2: their messages go
// through the hub, which joins their topic without being told its name.
#[test]
fn a_hub_forwards_pubsub_between_workers_that_reach_only_the_hub() {
    let hub = hub();
    let address: Multiaddr = hub
        .address
        .to_string()
        .replacen("/ip4/127.0.0.1/", "/ip4/127.0.0.2/", 1)
        .parse()
        .expect("hub address");
    let isolated = |name: &str| {
        let mut config = config(name, vec![address.clone()], false);
        config.policy.excluded = all_but([127, 0, 0, 2].into());
        start_worker(config)
    };
    let (a, a_peer) = isolated("lone-a");
    let (b, _) = isolated("lone-b");
    let topic = b"sealed topic";
    let messages = b.subscribe(topic).expect("subscribe B");
    let _own = a.subscribe(topic).expect("subscribe A");
    let (sender, received) = std::sync::mpsc::channel();
    thread::spawn(move || {
        for message in messages {
            if sender.send(message).is_err() {
                break;
            }
        }
    });
    let message = eventually("B receives A's message through the hub", || {
        a.publish(topic, b"via hub").expect("publish");
        received.recv_timeout(Duration::from_millis(500)).ok()
    });
    assert_eq!(message.data, b"via hub");
    assert_eq!(message.from, a_peer);
    // A worker that leaves takes its topic off the hub when no one else wants it.
    drop((a, b, received));
    thread::sleep(Duration::from_secs(2));
}
