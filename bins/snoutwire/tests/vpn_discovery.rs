// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
#[allow(dead_code)]
#[path = "common/worker.rs"]
mod worker;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use snoutwire::vpn::discovery::{Announce, Feed, start};
use snoutwire_group::{Announcement, Group, Identity, KeyReference, Secret};
use snoutwire_ipfs::wire::{Reply, Request};
use snoutwire_rosenpass::{PUBLIC_KEY_LEN, fingerprint};
use worker::{Answer, accept, failed, gone};

const TIMEOUT: Duration = Duration::from_secs(10);

#[test]
fn provider_lookup_continues_after_an_advertisement_failure() {
    let (fake, requests) = worker::worker(|request| match request {
        Request::Provide { .. } => failed("provider publication unavailable"),
        Request::Find { .. } => Answer::Reply(Reply::Peers(vec!["peer1".into()])),
        request => accept(request),
    });
    let (sender, feed) = mpsc::sync_channel(256);
    snoutwire::vpn::discovery::rendezvous(
        fake.ipfs.clone(),
        Group::new(Secret::generate()),
        sender,
    );
    let found = next_request(&requests, |request| matches!(request, Request::Find { .. }));
    assert_eq!(
        found,
        Request::Find {
            cid: "bafytest".into()
        }
    );
    assert!(next_item(&feed).contains("connected to a group provider"));
    assert_eq!(
        next_item(&feed),
        "problem: cannot rendezvous through IPFS provider routing: IPFS refused: provider publication unavailable"
    );
}

#[test]
fn a_rendezvous_object_that_cannot_be_added_is_reported() {
    let (fake, _requests) = worker::worker(|request| match request {
        Request::Add { .. } => failed("no room"),
        request => accept(request),
    });
    let (sender, feed) = mpsc::sync_channel(256);
    snoutwire::vpn::discovery::rendezvous(
        fake.ipfs.clone(),
        Group::new(Secret::generate()),
        sender,
    );
    assert_eq!(
        next_item(&feed),
        "problem: cannot rendezvous through IPFS provider routing: IPFS refused: no room"
    );
}

#[test]
fn a_failed_provider_lookup_is_reported() {
    let (fake, requests) = worker::worker(|request| match request {
        Request::Find { .. } => failed("routing offline"),
        request => accept(request),
    });
    let (sender, feed) = mpsc::sync_channel(256);
    snoutwire::vpn::discovery::rendezvous(
        fake.ipfs.clone(),
        Group::new(Secret::generate()),
        sender,
    );
    let advertised = next_request(&requests, |request| {
        matches!(request, Request::Provide { .. })
    });
    assert_eq!(
        advertised,
        Request::Provide {
            cid: "bafytest".into()
        }
    );
    assert_eq!(
        next_item(&feed),
        "problem: cannot rendezvous through IPFS provider routing: IPFS refused: routing offline"
    );
}

#[test]
#[allow(clippy::panic)]
fn published_candidates_include_the_observed_mapping_even_after_lock_poison() {
    let group = Group::new(Secret::generate());
    let (fake, requests) = worker::worker(accept);
    let (sender, _) = mpsc::sync_channel(256);
    let mut announce = announce(51820, Vec::new());
    let endpoint: SocketAddr = "198.51.100.4:40000".parse().expect("endpoint");
    announce.observed = Arc::new(std::sync::Mutex::new(Some(endpoint)));
    let mapping = Arc::clone(&announce.observed);
    assert!(
        std::thread::spawn(move || {
            let _guard = mapping.lock().expect("mapping");
            panic!("poison the mapping lock for this test");
        })
        .join()
        .is_err()
    );
    start(fake.ipfs.clone(), group.clone(), announce, sender);
    let announcement =
        Announcement::open_signed(&group, &published(&requests).1).expect("announcement");
    assert_eq!(announcement.endpoints[0], endpoint);
}

#[test]
fn a_mapping_learned_after_the_first_announcement_is_announced_at_once() {
    let group = Group::new(Secret::generate());
    let (fake, requests) = worker::worker(accept);
    let (sender, _) = mpsc::sync_channel(256);
    let announce = announce(51820, Vec::new());
    let mapping = Arc::clone(&announce.observed);
    start(fake.ipfs.clone(), group.clone(), announce, sender);
    let before = Announcement::open_signed(&group, &published(&requests).1).expect("announcement");
    let endpoint: SocketAddr = "198.51.100.4:40000".parse().expect("endpoint");
    *mapping.lock().expect("mapping") = Some(endpoint);
    let started = std::time::Instant::now();
    let after = Announcement::open_signed(&group, &published(&requests).1).expect("announcement");
    assert!(!before.endpoints.contains(&endpoint));
    assert_eq!(after.endpoints[0], endpoint);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "a new mapping must not wait for the next announcement period"
    );
}

fn announce(port: u16, extra: Vec<SocketAddr>) -> Announce {
    Announce {
        public: Identity::from_seed([7; 32]).public(),
        signer: Identity::from_seed([7; 32]),
        name: "node-a".into(),
        port,
        extra,
        observed: Default::default(),
        rosenpass: None,
    }
}

// The next request that `wanted` picks. The publisher and the listener run at
// the same time, so the requests of the other one are passed over.
fn next_request(requests: &Receiver<Request>, wanted: impl Fn(&Request) -> bool) -> Request {
    loop {
        let request = requests
            .recv_timeout(TIMEOUT)
            .expect("the worker sees the request");
        if wanted(&request) {
            return request;
        }
    }
}

// The topic and data of the next publish.
fn published(requests: &Receiver<Request>) -> (Vec<u8>, Vec<u8>) {
    loop {
        let request = requests
            .recv_timeout(TIMEOUT)
            .expect("the worker sees the publish");
        if let Request::Publish { topic, data } = request {
            return (topic, data);
        }
    }
}

fn sealed(group: &Group, name: &str) -> Vec<u8> {
    Announcement {
        public: Identity::from_seed([1; 32]).public(),
        name: name.into(),
        endpoints: Vec::new(),
        stamp_ms: 1,
        rosenpass: None,
    }
    .seal_signed(group, &Identity::from_seed([1; 32]))
    .expect("the announcement seals")
}

fn describe(item: Feed) -> String {
    match item {
        Feed::Announcement(announcement) => format!("announcement {}", announcement.name),
        Feed::PostQuantum(announcement, _) => format!("post-quantum {}", announcement.name),
        Feed::Relayed(_) => "relayed packet".into(),
        Feed::Problem(text) => format!("problem: {text}"),
        Feed::Recovered(text) => format!("recovered: {text}"),
    }
}

fn next_item(feed: &Receiver<Feed>) -> String {
    describe(feed.recv_timeout(TIMEOUT).expect("a feed item"))
}

#[test]
fn signed_pq_references_fetch_verified_keys_once_and_publish_only_the_reference() {
    let group = Group::new(Secret::generate());
    let key = vec![9; PUBLIC_KEY_LEN];
    let reference = KeyReference {
        cid: "bafytest".into(),
        fingerprint: fingerprint(&key),
    };
    let mut remote =
        Announcement::open_signed(&group, &sealed(&group, "pq-peer")).expect("announcement");
    remote.rosenpass = Some(reference.clone());
    let sealed = remote
        .seal_signed(&group, &Identity::from_seed([1; 32]))
        .expect("signature");
    // The same announcement twice: the replay must not fetch the key again.
    let messages = vec![
        ("peer".to_owned(), sealed.clone()),
        ("peer".to_owned(), sealed),
    ];
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    let expected_key = key.clone();
    let (fake, requests) = worker::worker(move |request| match request {
        Request::Subscribe { .. } => Answer::Messages(messages.clone()),
        Request::Cat { from, limit, .. } => {
            assert_eq!(from, "peer", "the key comes from the announcing peer");
            assert_eq!(*limit as usize, PUBLIC_KEY_LEN);
            counted.fetch_add(1, Ordering::SeqCst);
            Answer::Reply(Reply::Data(key.clone()))
        }
        request => accept(request),
    });
    let (sender, feed) = mpsc::sync_channel(256);
    let mut own = announce(51820, Vec::new());
    own.rosenpass = Some(reference.clone());
    start(fake.ipfs.clone(), group.clone(), own, sender);
    loop {
        if let Feed::PostQuantum(found, bytes) = feed.recv_timeout(TIMEOUT).expect("feed") {
            assert_eq!(found, remote);
            assert_eq!(&*bytes, expected_key);
            break;
        }
    }
    let (_, payload) = published(&requests);
    assert!(
        payload.len() < 8192,
        "the 512 KiB public key is not in pubsub"
    );
    assert_eq!(
        Announcement::open_signed(&group, &payload)
            .expect("own announcement")
            .rosenpass,
        Some(reference)
    );
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "replayed announcements do not refetch keys"
    );
}

#[test]
fn substituted_or_oversized_ipfs_keys_never_reach_the_node() {
    for supplied in [vec![8; PUBLIC_KEY_LEN], vec![9; PUBLIC_KEY_LEN + 1]] {
        let group = Group::new(Secret::generate());
        let mut remote =
            Announcement::open_signed(&group, &sealed(&group, "pq-peer")).expect("announcement");
        remote.rosenpass = Some(KeyReference {
            cid: "bafytest".into(),
            fingerprint: fingerprint(&vec![9; PUBLIC_KEY_LEN]),
        });
        let wire = remote
            .seal_signed(&group, &Identity::from_seed([1; 32]))
            .expect("signature");
        let messages = vec![("peer".to_owned(), wire)];
        let (fake, _) = worker::worker(move |request| match request {
            Request::Subscribe { .. } => Answer::Messages(messages.clone()),
            Request::Cat { .. } => Answer::Reply(Reply::Data(supplied.clone())),
            request => accept(request),
        });
        let (sender, feed) = mpsc::sync_channel(256);
        let mut own = announce(51820, Vec::new());
        own.rosenpass = remote.rosenpass;
        start(fake.ipfs.clone(), group, own, sender);
        let mut refused = false;
        for _ in 0..3 {
            let item = feed.recv_timeout(TIMEOUT).expect("feed");
            assert!(
                !matches!(item, Feed::PostQuantum(..) | Feed::Announcement(..)),
                "unverified keys must not be admitted"
            );
            if let Feed::Problem(text) = item
                && text.contains("Rosenpass public key")
            {
                refused = true;
                break;
            }
        }
        assert!(refused, "key retrieval failure is reported");
    }
}

#[test]
fn start_publishes_a_sealed_announcement_of_this_node() {
    let group = Group::new(Secret::generate());
    let (fake, requests) = worker::worker(accept);
    let extra: SocketAddr = "203.0.113.9:4242".parse().expect("an address");
    let (sender, _feed) = mpsc::sync_channel(256);
    start(
        fake.ipfs.clone(),
        group.clone(),
        announce(4242, vec![extra]),
        sender,
    );

    let (topic, data) = published(&requests);
    assert_eq!(topic, group.topic());
    let opened =
        Announcement::open_signed(&group, &data).expect("the group opens the announcement");
    assert_eq!(opened.public, Identity::from_seed([7; 32]).public());
    assert_eq!(opened.name, "node-a");
    assert_eq!(opened.endpoints.first(), Some(&extra));
    for endpoint in &opened.endpoints {
        assert_eq!(endpoint.port(), 4242);
        assert!(!endpoint.ip().is_loopback());
        assert!(!matches!(endpoint.ip(), IpAddr::V4(ip) if group.contains(ip)));
    }
}

// The feed items of the listener; the publisher's are passed over.
fn next_listen_item(feed: &Receiver<Feed>) -> String {
    loop {
        let item = next_item(feed);
        if !item.contains("publish announcements") {
            return item;
        }
    }
}

#[test]
fn listen_turns_the_group_announcements_into_feed_items_and_resubscribes() {
    let group = Group::new(Secret::generate());
    let other = Group::new(Secret::generate());
    let first = vec![
        ("peer-x".to_owned(), b"not sealed".to_vec()),
        ("peer-a".to_owned(), sealed(&group, "alpha")),
        ("peer-b".to_owned(), sealed(&other, "foreign")),
    ];
    let third = vec![("peer-c".to_owned(), sealed(&group, "beta"))];
    let mut calls = 0;
    let (fake, _requests) = worker::worker(move |request| {
        let Request::Subscribe { .. } = request else {
            return accept(request);
        };
        calls += 1;
        match calls {
            1 => Answer::Messages(first.clone()),
            2 => failed("Boom"),
            _ => Answer::Messages(third.clone()),
        }
    });
    let (sender, feed) = mpsc::sync_channel(256);
    start(fake.ipfs.clone(), group, announce(1, Vec::new()), sender);

    assert_eq!(next_listen_item(&feed), "announcement alpha");
    fake.restart();
    let items: Vec<String> = (0..4).map(|_| next_listen_item(&feed)).collect();
    assert_eq!(
        items,
        vec![
            "problem: cannot receive announcements: the IPFS worker closed the announcement stream"
                .to_owned(),
            "problem: cannot receive announcements: IPFS refused: Boom".to_owned(),
            "recovered: can receive announcements again after 2 failed attempts".to_owned(),
            "announcement beta".to_owned(),
        ]
    );
}

#[test]
fn a_stopped_worker_is_reported_once_and_retries_stay_silent() {
    let group = Group::new(Secret::generate());
    let (sender, feed) = mpsc::sync_channel(256);
    start(gone(), group, announce(1, Vec::new()), sender);

    let mut items = [next_item(&feed), next_item(&feed)];
    items.sort();
    assert_eq!(
        items,
        [
            "problem: cannot publish announcements: the IPFS worker is not running".to_owned(),
            "problem: cannot receive announcements: the IPFS worker is not running".to_owned(),
        ]
    );
    // The listener retries every two seconds with the same failure, which is not news.
    assert!(feed.recv_timeout(Duration::from_secs(3)).is_err());
}

#[test]
fn refused_publish_is_reported_with_the_worker_message() {
    let (fake, _requests) = worker::worker(|request| match request {
        Request::Publish { .. } => failed("no pubsub"),
        request => accept(request),
    });
    let group = Group::new(Secret::generate());
    let (sender, feed) = mpsc::sync_channel(256);
    start(fake.ipfs.clone(), group, announce(1, Vec::new()), sender);

    assert_eq!(
        next_item(&feed),
        "problem: cannot publish announcements: IPFS refused: no pubsub"
    );
}

// A signed post-quantum announcement of the peer with this seed, as a message.
fn pq_message(
    group: &Group,
    seed: [u8; 32],
    stamp_ms: u64,
    cid: &str,
    key: &[u8],
) -> (String, Vec<u8>) {
    let wire = Announcement {
        public: Identity::from_seed(seed).public(),
        name: "pq-peer".into(),
        endpoints: Vec::new(),
        stamp_ms,
        rosenpass: Some(KeyReference {
            cid: cid.into(),
            fingerprint: fingerprint(key),
        }),
    }
    .seal_signed(group, &Identity::from_seed(seed))
    .expect("the announcement seals");
    ("peer".to_owned(), wire)
}

// A node that requires post-quantum keys, fed the given messages by its worker,
// which serves `key` for every `cat` and reports the fetched content identifiers.
fn pq_node_hearing(
    group: &Group,
    messages: Vec<(String, Vec<u8>)>,
    key: Vec<u8>,
) -> (Receiver<Feed>, Receiver<String>, worker::Fake) {
    let (fetched, fetches) = mpsc::channel();
    let (fake, _requests) = worker::worker(move |request| match request {
        Request::Subscribe { .. } => Answer::Messages(messages.clone()),
        Request::Cat { cid, .. } => {
            let _ = fetched.send(cid.clone());
            Answer::Reply(Reply::Data(key.clone()))
        }
        request => accept(request),
    });
    let (sender, feed) = mpsc::sync_channel(1024);
    let mut own = announce(51820, Vec::new());
    own.rosenpass = Some(KeyReference {
        cid: "bafyown".into(),
        fingerprint: [0; 32],
    });
    start(fake.ipfs.clone(), group.clone(), own, sender);
    (feed, fetches, fake)
}

#[test]
fn peers_beyond_the_cache_limit_are_ignored_without_a_key_fetch() {
    let group = Group::new(Secret::generate());
    let key = vec![9; PUBLIC_KEY_LEN];
    // A stale stamp caches a peer without fetching its key, so 256 of them fill the
    // cache; the 257th is fresh and would be fetched if it were remembered.
    let mut messages = Vec::new();
    for index in 0..256u16 {
        let mut seed = [0; 32];
        seed[..2].copy_from_slice(&index.to_be_bytes());
        messages.push(pq_message(&group, seed, 0, "bafya", &key));
    }
    messages.push(pq_message(&group, [0xff; 32], 1, "bafya", &key));
    let (feed, fetches, _fake) = pq_node_hearing(&group, messages, key);
    assert!(
        fetches.recv_timeout(Duration::from_secs(3)).is_err(),
        "a peer beyond the cache limit costs no fetch"
    );
    assert!(
        feed.try_iter()
            .all(|item| !describe(item).starts_with("post-quantum"))
    );
}

#[test]
fn a_changed_key_reference_is_followed_only_once_the_retry_time_passed() {
    let group = Group::new(Secret::generate());
    let key = vec![9; PUBLIC_KEY_LEN];
    let messages = vec![
        // The first peer's key is fetched, which postpones the next fetch for it.
        pq_message(&group, [1; 32], 1, "bafya", &key),
        pq_message(&group, [1; 32], 2, "bafyb", &key),
        // The second peer is only cached, so nothing postpones its new reference.
        pq_message(&group, [2; 32], 0, "bafyc", &key),
        pq_message(&group, [2; 32], 1, "bafyd", &key),
    ];
    let (feed, fetches, _fake) = pq_node_hearing(&group, messages, key);
    let mut keys = 0;
    while keys < 2 {
        if describe(feed.recv_timeout(TIMEOUT).expect("a feed item")).starts_with("post-quantum") {
            keys += 1;
        }
    }
    let mut fetched = vec![
        fetches.recv_timeout(TIMEOUT).expect("a fetch"),
        fetches.recv_timeout(TIMEOUT).expect("a fetch"),
    ];
    fetched.sort();
    assert_eq!(fetched, ["bafya", "bafyd"]);
    assert!(
        fetches.recv_timeout(Duration::from_secs(1)).is_err(),
        "the first peer's new reference waits for its retry time"
    );
}
