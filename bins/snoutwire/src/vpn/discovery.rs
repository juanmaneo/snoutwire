// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! Finds the other nodes of the group through the IPFS worker. Each node
//! publishes a sealed announcement of its key and endpoints on the group's topic,
//! and listens to the announcements of the others. Only announcements that open
//! under the group secret reach the node.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::mpsc::SyncSender;
use std::thread;
use std::time::{Duration, Instant};

use getifaddrs::{InterfaceFlags, getifaddrs};
use snoutwire_core::{Clock, NS_PER_MS, WallClock};
use snoutwire_group::{Announcement, Group, Identity, KeyReference, MAX_ENDPOINTS};
use snoutwire_ipfs::{Ipfs, Message};
use snoutwire_rosenpass::{PUBLIC_KEY_LEN, fingerprint};

use super::stun::Mapping;
use crate::health::{Change, Health};

const ANNOUNCE_EVERY: Duration = Duration::from_secs(10);
const MAPPING_POLL: Duration = Duration::from_millis(100);
const RECONNECT_AFTER: Duration = Duration::from_secs(2);

/// What the discovery threads hand to the node loop.
pub enum Feed {
    Announcement(Announcement),
    PostQuantum(Announcement, Arc<[u8]>),
    Relayed(snoutwire_group::relay::Relayed),
    Problem(String),
    Recovered(String),
}

/// What this node announces about itself.
pub struct Announce {
    pub public: [u8; 32],
    pub signer: Identity,
    pub name: String,
    pub port: u16,
    pub extra: Vec<SocketAddr>,
    pub observed: Mapping,
    pub rosenpass: Option<KeyReference>,
}

/// Starts the publisher and the listener. Both run until the process exits.
#[allow(clippy::expect_used)] // A thread that cannot start is fatal, as with `thread::spawn`.
pub fn start(ipfs: Ipfs, group: Group, announce: Announce, feed: SyncSender<Feed>) {
    let resolver = Resolver::new(ipfs.clone(), announce.public, announce.rosenpass.is_some());
    let (publish_ipfs, publish_group, publish_feed) = (ipfs.clone(), group.clone(), feed.clone());
    thread::Builder::new()
        .name("snout-announce".into())
        .spawn(move || publish(&publish_ipfs, &publish_group, &announce, &publish_feed))
        .expect("cannot start the announce thread");
    thread::Builder::new()
        .name("snout-listen".into())
        .spawn(move || listen(&ipfs, &group, &feed, resolver))
        .expect("cannot start the listen thread");
}

/// Finds group peers through IPFS content-provider routing, independently of
/// mDNS and pubsub. The rendezvous object is a hash-derived topic, never a secret.
#[allow(clippy::expect_used)]
pub fn rendezvous(ipfs: Ipfs, group: Group, feed: SyncSender<Feed>) {
    thread::Builder::new()
        .name("snout-rendezvous".into())
        .spawn(move || {
            let mut health = Health::default();
            let mut cid: Option<String> = None;
            let mut provided = None;
            let mut connected = false;
            loop {
                let outcome = (|| {
                    let cid: &str = match &cid {
                        Some(cid) => cid,
                        None => cid.insert(
                            ipfs.add(&group.topic())
                                .map_err(|error| error.to_string())?,
                        ),
                    };
                    let mut outcome = Ok(());
                    if provided.is_none_or(|at: Instant| at.elapsed() >= Duration::from_secs(300)) {
                        match ipfs.provide(cid) {
                            Ok(()) => provided = Some(Instant::now()),
                            Err(error) => outcome = Err(error.to_string()),
                        }
                    }
                    // Publishing and finding providers are independent: a failed
                    // advertisement must not prevent joining an existing peer.
                    let providers = ipfs.find(cid).map_err(|error| error.to_string())?;
                    if !providers.is_empty() && !connected {
                        connected = true;
                        let _ = feed.try_send(Feed::Recovered(
                            "IPFS provider rendezvous connected to a group provider".into(),
                        ));
                    }
                    outcome
                })();
                report(
                    &feed,
                    &mut health,
                    "rendezvous through IPFS provider routing",
                    outcome,
                );
                thread::sleep(Duration::from_secs(30));
            }
        })
        .expect("cannot start IPFS rendezvous");
}

// The endpoints where this node can be reached: the extra ones first, then the
// address of every up interface at `port`. The loopback, the link-local and the
// group's own subnet, which is the tunnel itself, are left out.
fn local_endpoints(port: u16, group: &Group, extra: &[SocketAddr]) -> io::Result<Vec<SocketAddr>> {
    let listing = getifaddrs().map(|interfaces| interfaces.map(|i| (i.flags, i.address.ip_addr())));
    endpoints(port, group, extra, listing)
}

// The filter of `local_endpoints`, over the interfaces as their flags and IP address.
fn endpoints(
    port: u16,
    group: &Group,
    extra: &[SocketAddr],
    listing: io::Result<impl IntoIterator<Item = (InterfaceFlags, Option<IpAddr>)>>,
) -> io::Result<Vec<SocketAddr>> {
    let mut endpoints = extra.to_vec();
    for (flags, address) in listing? {
        if !flags.contains(InterfaceFlags::UP) || flags.contains(InterfaceFlags::LOOPBACK) {
            continue;
        }
        let Some(IpAddr::V4(ip)) = address else {
            continue;
        };
        let excluded =
            ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() || group.contains(ip);
        let endpoint = SocketAddr::new(IpAddr::V4(ip), port);
        if !excluded && !endpoints.contains(&endpoint) {
            endpoints.push(endpoint);
        }
    }
    Ok(endpoints)
}

fn publish(ipfs: &Ipfs, group: &Group, announce: &Announce, feed: &SyncSender<Feed>) {
    let topic = group.topic();
    let mut health = Health::default();
    loop {
        let observed = observed(announce);
        let outcome = announcement(group, announce, observed).and_then(|sealed| {
            ipfs.publish(&topic, &sealed)
                .map_err(|error| error.to_string())
        });
        report(feed, &mut health, "publish announcements", outcome);
        // The first announcement usually leaves before the STUN reply has been
        // processed. Two nodes behind NATs can only punch through once both know
        // the mapping, so a changed mapping is announced at once: waiting a whole
        // period hands the first session to the relay.
        let deadline = Instant::now() + ANNOUNCE_EVERY;
        while Instant::now() < deadline && self::observed(announce) == observed {
            thread::sleep(MAPPING_POLL);
        }
    }
}

fn observed(announce: &Announce) -> Option<SocketAddr> {
    *announce
        .observed
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn announcement(
    group: &Group,
    announce: &Announce,
    observed: Option<SocketAddr>,
) -> Result<Vec<u8>, String> {
    let mut extra = announce.extra.clone();
    if let Some(address) = observed {
        extra.insert(0, address);
    }
    let endpoints = local_endpoints(announce.port, group, &extra);
    seal_announcement(group, announce, endpoints)
}

// The endpoints beyond what an announcement carries are left out.
fn seal_announcement(
    group: &Group,
    announce: &Announce,
    endpoints: io::Result<Vec<SocketAddr>>,
) -> Result<Vec<u8>, String> {
    let mut endpoints =
        endpoints.map_err(|error| format!("cannot list the network interfaces: {error}"))?;
    endpoints.truncate(MAX_ENDPOINTS);
    Announcement {
        public: announce.public,
        name: announce.name.clone(),
        endpoints,
        stamp_ms: WallClock.now_ns() / NS_PER_MS,
        rosenpass: announce.rosenpass.clone(),
    }
    .seal_signed(group, &announce.signer)
    .map_err(|error| error.to_string())
}

fn listen(ipfs: &Ipfs, group: &Group, feed: &SyncSender<Feed>, mut resolver: Resolver) {
    let topic = group.topic();
    let mut health = Health::default();
    loop {
        let outcome = match ipfs.subscribe(&topic) {
            Ok(messages) => {
                report(feed, &mut health, "receive announcements", Ok(()));
                receive(messages, group, feed, &mut resolver)
            }
            Err(error) => Err(error.to_string()),
        };
        report(feed, &mut health, "receive announcements", outcome);
        thread::sleep(RECONNECT_AFTER);
    }
}

// Messages that do not open under the group secret are not from a member, and are
// ignored. The stream ends when the worker stops, and the caller resubscribes.
fn receive(
    messages: impl IntoIterator<Item = Message>,
    group: &Group,
    feed: &SyncSender<Feed>,
    resolver: &mut Resolver,
) -> Result<(), String> {
    for message in messages {
        let Ok(announcement) = Announcement::open_signed(group, &message.data) else {
            continue;
        };
        match resolver.resolve(&announcement, &message.from) {
            Ok(Some(key)) => {
                let _ = feed.try_send(Feed::PostQuantum(announcement, key));
            }
            Ok(None) => {
                if !resolver.required && announcement.rosenpass.is_none() {
                    let _ = feed.try_send(Feed::Announcement(announcement));
                }
            }
            Err(error) => {
                let _ = feed.try_send(Feed::Problem(error));
            }
        }
    }
    Err("the IPFS worker closed the announcement stream".to_owned())
}

struct Cached {
    reference: KeyReference,
    stamp_ms: u64,
    retry_at: Instant,
    key: Option<Arc<[u8]>>,
}

struct Resolver {
    ipfs: Ipfs,
    own: [u8; 32],
    required: bool,
    cache: HashMap<[u8; 32], Cached>,
}

impl Resolver {
    fn new(ipfs: Ipfs, own: [u8; 32], required: bool) -> Self {
        Self {
            ipfs,
            own,
            required,
            cache: HashMap::new(),
        }
    }

    // The key is fetched from `from`, the peer that published the announcement.
    fn resolve(
        &mut self,
        announcement: &Announcement,
        from: &str,
    ) -> Result<Option<Arc<[u8]>>, String> {
        let Some(reference) = announcement.rosenpass.as_ref() else {
            return Ok(None);
        };
        if announcement.public == self.own
            || announcement.stamp_ms > WallClock.now_ns() / NS_PER_MS + 60_000
        {
            return Ok(None);
        }
        if self.cache.len() >= 256 && !self.cache.contains_key(&announcement.public) {
            return Ok(None);
        }
        let cached = self
            .cache
            .entry(announcement.public)
            .or_insert_with(|| Cached {
                reference: reference.clone(),
                stamp_ms: 0,
                retry_at: Instant::now(),
                key: None,
            });
        if announcement.stamp_ms <= cached.stamp_ms {
            return Ok(None);
        }
        let now = Instant::now();
        if cached.reference != *reference {
            if now < cached.retry_at {
                return Ok(None);
            }
            cached.reference = reference.clone();
            cached.key = None;
        }
        if cached.key.is_none() {
            if now < cached.retry_at {
                return Ok(None);
            }
            cached.retry_at = now + ANNOUNCE_EVERY;
            let bytes = self
                .ipfs
                .cat(&reference.cid, PUBLIC_KEY_LEN, from)
                .map_err(|e| format!("Rosenpass public key retrieval failed: {e}"))?;
            if bytes.len() != PUBLIC_KEY_LEN || fingerprint(&bytes) != reference.fingerprint {
                return Err("Rosenpass public key does not match the signed announcement".into());
            }
            cached.key = Some(Arc::from(bytes));
        }
        cached.stamp_ms = announcement.stamp_ms;
        Ok(cached.key.clone())
    }
}

// Reports the first failure of a streak and its recovery, not every retry.
fn report(feed: &SyncSender<Feed>, health: &mut Health, what: &str, outcome: Result<(), String>) {
    let message = match health.record(outcome) {
        Some(Change::Failing(reason)) => Feed::Problem(format!("cannot {what}: {reason}")),
        Some(Change::Recovered { after }) => {
            Feed::Recovered(format!("can {what} again after {after} failed attempts"))
        }
        None => return,
    };
    let _ = feed.try_send(message);
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::mpsc;

    use snoutwire_group::{MAX_NAME_LEN, Secret};

    use super::*;

    const PORT: u16 = 7000;

    fn group() -> Group {
        Group::new(Secret::generate())
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> Option<IpAddr> {
        Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d)))
    }

    fn announce(name: &str) -> Announce {
        Announce {
            public: Identity::from_seed([3; 32]).public(),
            signer: Identity::from_seed([3; 32]),
            name: name.to_owned(),
            port: PORT,
            extra: Vec::new(),
            observed: Default::default(),
            rosenpass: None,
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

    #[test]
    fn endpoints_are_the_extra_ones_then_the_up_addresses_at_the_port() {
        let group = group();
        let inside = IpAddr::V4(group.address(&[9; 32]));
        let extra = SocketAddr::from(([198, 51, 100, 1], 4000));
        let listing = vec![
            (InterfaceFlags::UP, v4(10, 0, 0, 5)),
            (InterfaceFlags::UP, v4(10, 0, 0, 5)),
            (InterfaceFlags::empty(), v4(10, 0, 0, 6)),
            (
                InterfaceFlags::UP | InterfaceFlags::LOOPBACK,
                v4(10, 0, 0, 8),
            ),
            (InterfaceFlags::UP, v4(127, 0, 0, 2)),
            (InterfaceFlags::UP, v4(169, 254, 1, 1)),
            (InterfaceFlags::UP, v4(0, 0, 0, 0)),
            (InterfaceFlags::UP, Some(inside)),
            (InterfaceFlags::UP, Some(IpAddr::V6(Ipv6Addr::LOCALHOST))),
            (InterfaceFlags::UP, None),
            (InterfaceFlags::UP, v4(10, 0, 0, 7)),
        ];
        let found = endpoints(PORT, &group, &[extra], Ok(listing)).expect("listed");
        assert_eq!(
            found,
            vec![
                extra,
                SocketAddr::from(([10, 0, 0, 5], PORT)),
                SocketAddr::from(([10, 0, 0, 7], PORT)),
            ]
        );
    }

    #[test]
    fn endpoints_fail_when_the_interfaces_cannot_be_listed() {
        let listing: io::Result<Vec<(InterfaceFlags, Option<IpAddr>)>> =
            Err(io::Error::other("no netlink"));
        let error = endpoints(PORT, &group(), &[], listing).expect_err("the listing failed");
        assert_eq!(error.to_string(), "no netlink");
    }

    #[test]
    fn announcement_is_not_sealed_without_the_interfaces() {
        let error = seal_announcement(
            &group(),
            &announce("node"),
            Err(io::Error::other("no netlink")),
        )
        .expect_err("nothing is sealed");
        assert_eq!(error, "cannot list the network interfaces: no netlink");
    }

    #[test]
    fn announcement_with_a_name_over_the_limit_is_not_sealed() {
        let name = "n".repeat(MAX_NAME_LEN + 1);
        let error = seal_announcement(&group(), &announce(&name), Ok(Vec::new()))
            .expect_err("the name is over the limit");
        assert_eq!(
            error,
            "announcement has too many endpoints or a name that is too long"
        );
    }

    #[test]
    fn announcement_carries_at_most_the_endpoint_limit() {
        let group = group();
        let listed: Vec<SocketAddr> = (1000..1070u16)
            .map(|port| SocketAddr::from(([10, 0, 0, 1], port)))
            .collect();
        let wire = seal_announcement(&group, &announce("node"), Ok(listed.clone()))
            .expect("the announcement seals");
        let opened = Announcement::open_signed(&group, &wire).expect("the group opens it");
        assert_eq!(opened.endpoints, listed[..MAX_ENDPOINTS].to_vec());
    }

    #[test]
    fn receive_passes_on_only_the_group_announcements() {
        let group = group();
        let (feed, items) = mpsc::sync_channel(256);
        let messages = vec![
            Message {
                from: "peer-a".into(),
                data: b"not sealed".to_vec(),
            },
            Message {
                from: "peer-b".into(),
                data: sealed(&group, "alpha"),
            },
        ];
        let error = receive(messages, &group, &feed, &mut unreachable_resolver(false))
            .expect_err("the stream ends");
        assert_eq!(error, "the IPFS worker closed the announcement stream");
        assert!(matches!(
            items.try_recv(),
            Ok(Feed::Announcement(announcement)) if announcement.name == "alpha"
        ));
        assert!(items.try_recv().is_err());
    }

    #[test]
    fn a_full_feed_drops_excess_announcements_without_blocking_or_growing() {
        let group = group();
        let (feed, items) = mpsc::sync_channel(1);
        let messages = (0..100).map(|_| Message {
            from: "peer".into(),
            data: sealed(&group, "alpha"),
        });
        assert!(receive(messages, &group, &feed, &mut unreachable_resolver(false)).is_err());
        assert_eq!(items.try_iter().count(), 1);
    }

    // A worker that is already gone, so that no key is ever fetched.
    fn unreachable_resolver(required: bool) -> Resolver {
        let (ipfs, _ready) = Ipfs::over(io::empty(), io::sink());
        Resolver::new(ipfs, [0xaa; 32], required)
    }

    fn reference(cid: &str) -> KeyReference {
        KeyReference {
            cid: cid.into(),
            fingerprint: [1; 32],
        }
    }

    fn pq_announcement(public: [u8; 32], stamp_ms: u64, cid: &str) -> Announcement {
        Announcement {
            public,
            name: "node".into(),
            endpoints: Vec::new(),
            stamp_ms,
            rosenpass: Some(reference(cid)),
        }
    }

    #[test]
    fn the_resolver_ignores_its_own_key_and_announcements_from_the_future() {
        let mut resolver = unreachable_resolver(true);
        let own = resolver.resolve(&pq_announcement([0xaa; 32], 1, "bafy"), "peer");
        assert_eq!(own, Ok(None));
        let future = resolver.resolve(&pq_announcement([3; 32], u64::MAX, "bafy"), "peer");
        assert_eq!(future, Ok(None));
        assert!(resolver.cache.is_empty());
    }

    #[test]
    fn the_resolver_remembers_at_most_256_peers() {
        let mut resolver = unreachable_resolver(true);
        for index in 0..256u16 {
            let mut public = [0; 32];
            public[..2].copy_from_slice(&index.to_be_bytes());
            let error = resolver
                .resolve(&pq_announcement(public, 1, "bafy"), "peer")
                .expect_err("the key fetch fails");
            assert!(error.starts_with("Rosenpass public key retrieval failed"));
        }
        let outcome = resolver.resolve(&pq_announcement([9; 32], 1, "bafy"), "peer");
        assert_eq!(
            outcome,
            Ok(None),
            "a peer beyond the cache limit is ignored"
        );
        assert_eq!(resolver.cache.len(), 256);
    }

    #[test]
    fn a_changed_key_reference_waits_for_the_retry_time() {
        let mut resolver = unreachable_resolver(true);
        resolver
            .resolve(&pq_announcement([2; 32], 1, "bafya"), "peer")
            .expect_err("the key fetch fails");
        // The failed fetch postponed the next one, so the new reference waits too.
        let outcome = resolver.resolve(&pq_announcement([2; 32], 2, "bafyb"), "peer");
        assert_eq!(outcome, Ok(None), "the changed reference waits");
        assert_eq!(resolver.cache[&[2; 32]].reference, reference("bafya"));
    }

    // A worker that answers each request with the next of `replies`.
    fn answering(replies: Vec<snoutwire_ipfs::wire::Reply>) -> Ipfs {
        use snoutwire_ipfs::wire::{self, Reply, Request};
        let (ours, mut theirs) = std::os::unix::net::UnixStream::pair().expect("socket pair");
        let mut writer = theirs.try_clone().expect("socket");
        thread::spawn(move || {
            let ready = Reply::Ready {
                peer: "fake".into(),
            };
            wire::write_frame(&mut writer, &ready.encode(0)).expect("ready");
            for reply in replies {
                let frame = wire::read_frame(&mut theirs).expect("a frame");
                let (id, _) = Request::decode(&frame.expect("a request")).expect("a request");
                wire::write_frame(&mut writer, &reply.encode(id)).expect("a reply");
            }
        });
        Ipfs::over(ours.try_clone().expect("socket"), ours).0
    }

    #[test]
    fn a_fetched_key_must_match_its_fingerprint_and_is_then_cached() {
        use snoutwire_ipfs::wire::Reply;
        let key = vec![7; PUBLIC_KEY_LEN];
        let ipfs = answering(vec![
            Reply::Data(vec![8; PUBLIC_KEY_LEN]),
            Reply::Data(key.clone()),
        ]);
        let mut resolver = Resolver::new(ipfs, [0xaa; 32], true);
        let announce = |public, stamp_ms| Announcement {
            rosenpass: Some(KeyReference {
                cid: "bafy".into(),
                fingerprint: fingerprint(&key),
            }),
            ..pq_announcement(public, stamp_ms, "bafy")
        };

        let error = resolver.resolve(&announce([4; 32], 1), "peer");
        assert_eq!(
            error,
            Err("Rosenpass public key does not match the signed announcement".into())
        );
        assert_eq!(
            resolver.resolve(&announce([4; 32], 2), "peer"),
            Ok(None),
            "the next fetch waits for the retry time"
        );

        let fetched = resolver.resolve(&announce([5; 32], 1), "peer");
        assert_eq!(fetched.ok().flatten().as_deref(), Some(&key[..]));
        let cached = resolver.resolve(&announce([5; 32], 2), "peer");
        assert_eq!(cached.ok().flatten().as_deref(), Some(&key[..]));
    }

    #[test]
    fn a_changed_key_reference_replaces_the_cached_one_once_the_retry_time_passed() {
        let mut resolver = unreachable_resolver(true);
        // A stale stamp caches the peer without fetching, so no retry is pending.
        let outcome = resolver.resolve(&pq_announcement([2; 32], 0, "bafya"), "peer");
        assert_eq!(outcome, Ok(None), "a stale announcement is ignored");
        assert_eq!(resolver.cache[&[2; 32]].reference, reference("bafya"));
        resolver
            .resolve(&pq_announcement([2; 32], 1, "bafyb"), "peer")
            .expect_err("the key fetch of the new reference fails");
        assert_eq!(resolver.cache[&[2; 32]].reference, reference("bafyb"));
    }
}
