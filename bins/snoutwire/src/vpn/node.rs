// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! The state of the VPN: the peers that the group announced, their handshakes
//! and sessions, and the frame pipeline between the TUN device and the mesh.
//!
//! The node does no I/O. The loop in `vpn` moves frames and time in, and sends
//! what the node emits. Sending runs `fragment -> encrypt -> index -> qcldpc_protect
//! -> fairway_tag`; receiving runs the inverse. Decryption uses the session that
//! the index names, so a datagram is bound to the peer whose session carried it.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::SystemTime;

use super::lan::{self, Budget};
use super::names::{Entry, fingerprinted};
use super::pq::{MAGIC, Pq, Update};
use snoutwire_rosenpass::{Keypair, PUBLIC_KEY_LEN, fingerprint};

use snoutwire_config::Heartbeat;
use snoutwire_core::{
    Clock, Frame, FramePool, Func, NS_PER_SEC, SharedClock, VecEmitter, WallClock,
};
use snoutwire_crypto::{ChaCha20Poly1305Cipher, Decrypt, Encrypt, ReplayWindow};
use snoutwire_fragmenter::{
    DAMAGED_PORT, DEFAULT_PADDING, Fragment, FragmentConfig, INTACT_PORT, Inspect, Reassemble, Tag,
};
use snoutwire_group::{Announcement, Group};
use snoutwire_handshake::{
    Accepted, Handshake, Keys, Kind, Pending, StaticKey, cookie, random_index, receiver, timestamp,
};
use snoutwire_heartbeat::MESSAGE_LEN;
use snoutwire_protect::{QcldpcCheck, QcldpcProtect, QcldpcUnprotect};

use super::stun::{Mapping, Stun};
use crate::AppError;
use crate::build::{burst, valid_ip};
use crate::heartbeat::Heartbeats;
use crate::process_clock::ProcessClock;

/// The MTU of the TUN device, which is also the largest datagram the tunnel carries.
pub const MTU: u16 = 1500;
const INDEX_LEN: usize = 4;
/// Slots in the frame pool of the node, which bounds the packets in flight.
pub const FRAME_POOL: usize = 4096;
const REPLAY_WINDOW: usize = 2048;
// A peer gets a new session once its current one is this old, and an old session
// is dropped once it is this old, whether or not it was replaced.
const REKEY_AFTER: u64 = 120 * NS_PER_SEC;
const REJECT_AFTER: u64 = 180 * NS_PER_SEC;
// A handshake without an answer is repeated after `RETRY_AFTER` and forgotten after `PENDING_FOR`.
const RETRY_AFTER: u64 = 5 * NS_PER_SEC;
const PENDING_FOR: u64 = 15 * NS_PER_SEC;
const KEEPALIVE_AFTER: u64 = 10 * NS_PER_SEC;
const SILENT_FOR: u64 = 30 * NS_PER_SEC;
const MAX_PEERS: usize = 256;
const HANDSHAKES_PER_SECOND: u32 = 64;

/// What the node decided, for the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Found {
        name: String,
        address: Ipv4Addr,
    },
    Up {
        name: String,
        address: Ipv4Addr,
        via: SocketAddr,
    },
    Session {
        name: String,
        via: SocketAddr,
    },
    Down {
        name: String,
        address: Ipv4Addr,
    },
    Refused(String),
    Rejected(String),
}

/// One node of the mesh: this node's identity and the state of every peer it knows.
pub struct Node {
    group: Group,
    public: [u8; 32],
    address: Ipv4Addr,
    address_v6: Ipv6Addr,
    ipv6: bool,
    handshake: Handshake,
    clock: SharedClock,
    pool: &'static FramePool,
    fragment_config: FragmentConfig,
    fragment: Fragment,
    protect: QcldpcProtect,
    inspect: Inspect,
    unprotect: QcldpcUnprotect,
    check: QcldpcCheck,
    peers: HashMap<[u8; 32], Peer>,
    routes: HashMap<IpAddr, [u8; 32]>,
    refused: HashSet<[u8; 32]>,
    revoked: HashSet<[u8; 32]>,
    sessions: HashMap<u32, Session>,
    pending: HashMap<u32, Attempt>,
    outbound: Vec<(SocketAddr, Frame)>,
    tun: Vec<Frame>,
    events: Vec<Event>,
    stun: Option<Stun>,
    handshake_window: u64,
    handshake_count: u32,
    cookies: cookie::Cookies,
    pq: Option<Pq>,
    relay: bool,
    relay_seen: HashMap<[u8; 32], VecDeque<[u8; 24]>>,
    lan_send: Budget,
    lan_receive: Budget,
}

struct Peer {
    name: String,
    address: Ipv4Addr,
    endpoints: Vec<SocketAddr>,
    stamp_ms: u64,
    learned: Option<SocketAddr>,
    current: Option<u32>,
    attempted: Option<u64>,
    up: bool,
    heard: u64,
    direct_heard: u64,
    probe_at: u64,
    heartbeat: Heartbeats,
    pq_until: Option<u64>,
}

impl Peer {
    // The address the peer last reached this node from comes first, then the
    // endpoints that the peer announced.
    fn targets(&self) -> Vec<SocketAddr> {
        let mut targets = Vec::new();
        for address in self
            .learned
            .into_iter()
            .chain(self.endpoints.iter().copied())
        {
            if !targets.contains(&address) {
                targets.push(address);
            }
        }
        targets
    }
}

struct Attempt {
    peer: [u8; 32],
    pending: Pending,
    started: u64,
    message: [u8; snoutwire_handshake::INITIATION_LEN],
    targets: Vec<SocketAddr>,
    cookie_at: Option<u64>,
}

struct Session {
    peer: [u8; 32],
    remote: u32,
    born: u64,
    encrypt: Encrypt<ChaCha20Poly1305Cipher>,
    decrypt: Decrypt<ChaCha20Poly1305Cipher>,
    reassemble: Reassemble,
    pq_until: Option<u64>,
}

enum Role {
    Initiator,
    Responder,
}

impl Role {
    // The stream ids of the two directions. Each side sends on the stream that the
    // other side receives on, which binds the authentication context to the direction.
    fn streams(self) -> (u32, u32) {
        match self {
            Self::Initiator => (1, 2),
            Self::Responder => (2, 1),
        }
    }
}

impl Node {
    /// Low-level group-PSK transport engine; the pool holds `frames` frames.
    /// The application uses `new_post_quantum`, never this constructor directly.
    #[allow(clippy::expect_used)] // The fragment configuration is the constant MTU, which is valid.
    pub fn new(
        group: Group,
        identity: StaticKey,
        clock: SharedClock,
        frames: usize,
    ) -> Result<Self, AppError> {
        let public = identity.public();
        let address = group.address(&public);
        let address_v6 = group.address_v6(&public);
        let fragment_config = FragmentConfig {
            max_datagram: usize::from(MTU),
            padding: DEFAULT_PADDING,
        };
        let fragment = Fragment::new(fragment_config.clone(), clock.clone())
            .expect("the MTU is a valid datagram size");
        Ok(Self {
            handshake: Handshake::new(identity, group.handshake_key()),
            group,
            public,
            address,
            address_v6,
            ipv6: true,
            clock,
            pool: FramePool::allocate(frames)?,
            fragment_config,
            fragment,
            protect: QcldpcProtect::new(),
            inspect: Inspect::new(),
            unprotect: QcldpcUnprotect::new(),
            check: QcldpcCheck::new(),
            peers: HashMap::new(),
            routes: HashMap::new(),
            refused: HashSet::new(),
            revoked: HashSet::new(),
            sessions: HashMap::new(),
            pending: HashMap::new(),
            outbound: Vec::new(),
            tun: Vec::new(),
            events: Vec::new(),
            stun: None,
            handshake_window: 0,
            handshake_count: 0,
            cookies: cookie::Cookies::new(public),
            pq: None,
            relay: false,
            relay_seen: HashMap::new(),
            lan_send: Budget::default(),
            lan_receive: Budget::default(),
        })
    }

    /// Production VPN constructor. No Noise session is admitted before Rosenpass.
    pub fn new_post_quantum(
        group: Group,
        identity: StaticKey,
        keypair: &Keypair,
        clock: SharedClock,
        frames: usize,
    ) -> Result<Self, AppError> {
        let handshake = Handshake::with_peer_keys(identity.clone());
        let pq = Pq::new(keypair, identity.public(), group.clone());
        let mut node = Self::new(group, identity, clock, frames)?;
        node.handshake = handshake;
        node.pq = Some(pq);
        node.ipv6 = false;
        Ok(node)
    }

    /// The discovery layer must have authenticated the announcement signature.
    /// The public key bytes are checked against the signed fingerprint again here.
    pub fn learn_post_quantum(&mut self, announcement: Announcement, public_key: Arc<[u8]>) {
        let Some(reference) = announcement.rosenpass.as_ref() else {
            return;
        };
        if public_key.len() != PUBLIC_KEY_LEN || fingerprint(&public_key) != reference.fingerprint {
            self.events.push(Event::Rejected(
                "Rosenpass public key does not match its signed reference".into(),
            ));
            return;
        }
        let public = announcement.public;
        if self
            .peers
            .get(&public)
            .is_some_and(|peer| announcement.stamp_ms < peer.stamp_ms)
        {
            return;
        }
        let digest = reference.fingerprint;
        self.learn(announcement);
        if !self.peers.contains_key(&public) || self.revoked.contains(&public) {
            return;
        }
        let result = self.pq.as_mut().map(|pq| {
            let result = pq.register(public, &public_key, digest);
            // A refused key leaves no state of the old one behind either.
            if result.is_err() {
                pq.remove(&public);
            }
            result
        });
        match result {
            Some(Ok(true)) => self.expire_pq(public),
            Some(Err(error)) => {
                self.expire_pq(public);
                self.events.push(Event::Rejected(error.to_string()));
            }
            _ => {}
        }
    }

    fn expire_pq(&mut self, public: [u8; 32]) {
        self.handshake.revoke(&public);
        self.pending.retain(|_, attempt| attempt.peer != public);
        let indices: Vec<_> = self
            .sessions
            .iter()
            .filter(|(_, session)| session.peer == public)
            .map(|(index, _)| *index)
            .collect();
        for index in indices {
            self.sessions.remove(&index);
            self.forget(public, index);
        }
        // Every key registered with the exchange belongs to a known peer; an
        // unknown one has no targets, so there is nothing queued to drop.
        let targets = self
            .peers
            .get_mut(&public)
            .map(|peer| {
                peer.pq_until = None;
                peer.attempted = None;
                peer.targets()
            })
            .unwrap_or_default();
        self.outbound.retain(|(to, _)| !targets.contains(to));
        self.tun.retain(|frame| {
            addresses(frame.as_slice()).is_none_or(|(source, _)| {
                source != IpAddr::V4(self.group.address(&public))
                    && source != IpAddr::V6(self.group.address_v6(&public))
            })
        });
    }

    fn pq_updates(&mut self, updates: Vec<Update>, from: Option<SocketAddr>) {
        for update in updates {
            match update {
                Update::Send(public, bytes) => {
                    let targets = from.map(|endpoint| vec![endpoint]).unwrap_or_else(|| {
                        self.peers
                            .get(&public)
                            .map(Peer::targets)
                            .unwrap_or_default()
                    });
                    for target in targets {
                        if let Some(frame) = self.frame(&bytes) {
                            self.outbound.push((target, frame));
                        }
                    }
                }
                // The exchange only holds keys of known peers, so the iterator
                // always yields once; it states that without an untestable else.
                Update::Key(public, key, until) => {
                    self.peers.get_mut(&public).into_iter().for_each(|peer| {
                        peer.pq_until = Some(until);
                        peer.attempted = None;
                        if from.is_some_and(|from| from.port() != 0 || !peer.up) {
                            peer.learned = from;
                        }
                        self.pending.retain(|_, attempt| attempt.peer != public);
                        self.handshake.set_peer_key(public, *key);
                        self.handshake.admit(public);
                    });
                }
                Update::Expire(public) => self.expire_pq(public),
            }
        }
    }

    fn tick_pq(&mut self, now_ns: u64) {
        if let Some(pq) = self.pq.as_mut() {
            let updates = pq.tick(now_ns);
            self.pq_updates(updates, None);
        }
    }

    /// Internal port-zero targets are intercepted by the runtime, never sent as UDP.
    /// Set before discovery; relay cannot weaken mandatory post-quantum admission.
    pub fn enable_relay(&mut self) {
        self.relay = self.pq.is_some();
    }

    pub fn relay_peer(&self, endpoint: SocketAddr) -> Option<[u8; 32]> {
        if !self.relay || endpoint.port() != 0 {
            return None;
        }
        self.routes.get(&endpoint.ip()).copied()
    }

    pub fn relay_active(&self, public: &[u8; 32]) -> bool {
        self.peers.get(public).is_some_and(|peer| {
            peer.up && peer.learned.is_some_and(|endpoint| endpoint.port() == 0)
        })
    }

    pub fn direct_live(&self, public: &[u8; 32], now_ns: u64) -> bool {
        self.peers.get(public).is_some_and(|peer| {
            peer.up
                && peer.learned.is_some_and(|endpoint| endpoint.port() != 0)
                && now_ns.saturating_sub(peer.direct_heard) < SILENT_FOR
        })
    }

    pub fn from_relay(&mut self, now_ns: u64, packet: snoutwire_group::relay::Relayed) {
        if !self.relay
            || !self.peers.contains_key(&packet.public)
            || self.revoked.contains(&packet.public)
        {
            return;
        }
        let seen = self.relay_seen.entry(packet.public).or_default();
        if seen.contains(&packet.nonce) {
            return;
        }
        if seen.len() == 256 {
            seen.pop_front();
        }
        seen.push_back(packet.nonce);
        if packet.payload.starts_with(MAGIC)
            && packet.payload.get(4..36) != Some(packet.public.as_slice())
        {
            return;
        }
        let from = SocketAddr::new(self.group.address(&packet.public).into(), 0);
        if let Some(frame) = self.frame(&packet.payload) {
            self.from_udp(now_ns, vec![(from, frame)]);
        }
    }

    /// Set before discovery; IPv4 remains available regardless of this option.
    pub fn enable_ipv6(&mut self, enabled: bool) {
        self.ipv6 = enabled;
    }

    pub fn enable_stun(&mut self, server: SocketAddr, mapping: Mapping) {
        self.stun = Some(Stun::new(server, mapping));
    }

    #[must_use]
    pub fn address(&self) -> Ipv4Addr {
        self.address
    }

    #[must_use]
    pub fn address_v6(&self) -> Ipv6Addr {
        self.address_v6
    }

    /// This node under `name`, for the resolver.
    #[must_use]
    pub fn entry(&self, name: &str) -> Entry {
        Entry {
            name: name.to_owned(),
            public: self.public,
            ipv4: self.address,
            ipv6: self.ipv6.then_some(self.address_v6),
        }
    }

    /// The peers that the group announced and the node admitted, for the resolver.
    #[must_use]
    pub fn directory(&self) -> Vec<Entry> {
        self.peers
            .iter()
            .map(|(public, peer)| Entry {
                name: peer.name.clone(),
                public: *public,
                ipv4: peer.address,
                ipv6: self.ipv6.then_some(self.group.address_v6(public)),
            })
            .collect()
    }

    /// The name with the key prefix of the peer at `address`, such as `nas-3f9a.snout`.
    #[must_use]
    pub fn dns_name(&self, address: Ipv4Addr) -> Option<String> {
        self.routes
            .get(&IpAddr::V4(address))
            .and_then(|public| self.peers.get(public).map(|peer| (public, peer)))
            .map(|(public, peer)| fingerprinted(&peer.name, public))
    }

    /// Copies bytes into a pooled frame; `None` when the pool is exhausted, which
    /// is a drop.
    #[must_use]
    pub fn frame(&self, bytes: &[u8]) -> Option<Frame> {
        self.pool.take_from_slice(bytes).ok()
    }

    pub fn take_outbound(&mut self) -> Vec<(SocketAddr, Frame)> {
        std::mem::take(&mut self.outbound)
    }

    pub fn take_tun(&mut self) -> Vec<Frame> {
        std::mem::take(&mut self.tun)
    }

    pub fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    /// Local revocation removes routes, queued traffic and both pending and live
    /// sessions. Further announcements cannot readmit this identity.
    pub fn revoke(&mut self, key: [u8; 32]) {
        self.revoked.insert(key);
        self.relay_seen.remove(&key);
        if let Some(pq) = self.pq.as_mut() {
            pq.remove(&key);
        }
        self.handshake.revoke(&key);
        self.pending.retain(|_, attempt| attempt.peer != key);
        self.sessions.retain(|_, session| session.peer != key);
        if let Some(peer) = self.peers.remove(&key) {
            self.routes.remove(&IpAddr::V4(peer.address));
            self.routes.remove(&IpAddr::V6(self.group.address_v6(&key)));
            let targets = peer.targets();
            self.outbound.retain(|(to, _)| !targets.contains(to));
            self.tun.retain(|frame| {
                addresses(frame.as_slice()).is_none_or(|(source, _)| {
                    source != IpAddr::V4(peer.address)
                        && source != IpAddr::V6(self.group.address_v6(&key))
                })
            });
            if peer.up {
                self.events.push(Event::Down {
                    name: peer.name,
                    address: peer.address,
                });
            }
        }
    }

    /// Takes in an announcement. Only a node that holds the group secret can seal
    /// one, so the key it carries may be admitted to handshakes.
    pub fn learn(&mut self, announcement: Announcement) {
        let Announcement {
            public,
            name,
            mut endpoints,
            stamp_ms,
            rosenpass: _,
        } = announcement;
        if public == self.public || self.revoked.contains(&public) {
            return;
        }
        // Port zero is reserved for the internal relay. Never trust an announced
        // endpoint to manufacture one or route UDP back into the VPN itself.
        if self.relay {
            endpoints.retain(|endpoint| match endpoint.ip() {
                IpAddr::V4(ip) => {
                    endpoint.port() != 0
                        && !ip.is_loopback()
                        && !ip.is_unspecified()
                        && !ip.is_multicast()
                        && !ip.is_broadcast()
                        && !ip.is_link_local()
                        && !self.group.contains(ip)
                }
                IpAddr::V6(_) => false,
            });
            endpoints.push(SocketAddr::new(self.group.address(&public).into(), 0));
        }
        let address = self.group.address(&public);
        let clash = if address == self.address {
            Some(format!(
                "{name} maps to the address of this node, {address}"
            ))
        } else {
            self.routes
                .get(&IpAddr::V4(address))
                .filter(|owner| **owner != public)
                .map(|owner| {
                    let other = self
                        .peers
                        .get(owner)
                        .map_or("another node", |peer| peer.name.as_str());
                    format!("{name} and {other} both map to {address}")
                })
        };
        if let Some(reason) = clash {
            if self.refused.len() < MAX_PEERS && self.refused.insert(public) {
                self.events.push(Event::Refused(reason));
            }
            return;
        }
        if let Some(peer) = self.peers.get_mut(&public) {
            // Only a newer announcement changes what is known of the peer, so a
            // replayed one cannot move the peer back to old endpoints.
            if stamp_ms > peer.stamp_ms {
                peer.name = name;
                peer.endpoints = endpoints;
                peer.stamp_ms = stamp_ms;
            }
            return;
        }
        if self.peers.len() >= MAX_PEERS {
            return;
        }
        if self.pq.is_none() {
            self.handshake.admit(public);
        }
        self.routes.insert(IpAddr::V4(address), public);
        if self.ipv6 {
            self.routes
                .insert(IpAddr::V6(self.group.address_v6(&public)), public);
        }
        self.events.push(Event::Found {
            name: name.clone(),
            address,
        });
        self.peers.insert(
            public,
            Peer {
                name,
                address,
                endpoints,
                stamp_ms,
                learned: None,
                current: None,
                attempted: None,
                up: false,
                heard: 0,
                direct_heard: 0,
                probe_at: 0,
                pq_until: None,
                heartbeat: Heartbeats::new(
                    &Heartbeat {
                        period_ms: 10_000,
                        timeout_ms: 30_000,
                    },
                    ProcessClock::new(self.clock.clone()),
                ),
            },
        );
    }

    /// Expires what has run out and starts the handshakes that are due.
    pub fn tick(&mut self, now_ns: u64) {
        self.tick_pq(now_ns);
        if let Some((server, request)) = self.stun.as_mut().and_then(|stun| stun.due(now_ns))
            && let Some(frame) = self.frame(&request)
        {
            self.outbound.push((server, frame));
        }
        self.pending
            .retain(|_, attempt| now_ns.saturating_sub(attempt.started) < PENDING_FOR);
        let expired: Vec<(u32, [u8; 32])> = self
            .sessions
            .iter()
            .filter(|(_, session)| {
                session.pq_until.is_some_and(|until| now_ns >= until)
                    || now_ns.saturating_sub(session.born) >= REJECT_AFTER
                    || now_ns.saturating_sub(self.peers[&session.peer].heard) >= SILENT_FOR
            })
            .map(|(index, session)| (*index, session.peer))
            .collect();
        for (index, peer) in expired {
            self.sessions.remove(&index);
            self.forget(peer, index);
        }
        let due: Vec<[u8; 32]> = self
            .peers
            .iter()
            .filter(|(key, peer)| self.due(now_ns, key, peer))
            .map(|(key, _)| *key)
            .collect();
        for key in due {
            self.initiate(now_ns, key);
        }
        let mut probes = Vec::new();
        for (key, peer) in &mut self.peers {
            if peer.current.is_some() && now_ns >= peer.probe_at {
                match peer.heartbeat.due(now_ns) {
                    Ok(Some(probe)) => probes.push((*key, probe)),
                    Ok(None) => {}
                    Err(error) => self.events.push(Event::Rejected(error.to_string())),
                }
            }
        }
        for (key, probe) in probes {
            if let Some(frame) = self.frame(&probe) {
                self.send(now_ns, key, vec![frame], true);
            }
        }
    }

    /// Sends host datagrams to known peers. Local IPv4 UDP discovery is replicated
    /// over live sessions; all other traffic must name an individual peer.
    pub fn from_tun(&mut self, now_ns: u64, datagrams: Vec<Frame>) {
        self.tick_pq(now_ns);
        let mut batches: HashMap<[u8; 32], Vec<Frame>> = HashMap::new();
        for datagram in datagrams {
            let Some((source, destination)) = addresses(datagram.as_slice()) else {
                continue;
            };
            if (source != IpAddr::V4(self.address)
                && !(self.ipv6 && source == IpAddr::V6(self.address_v6)))
                || datagram.len() > usize::from(MTU)
            {
                continue;
            }
            if let Some(peer) = self.routes.get(&destination) {
                batches.entry(*peer).or_default().push(datagram);
            } else if source == IpAddr::V4(self.address)
                && lan::discovery(datagram.as_slice(), self.group.subnet())
            {
                let peers: Vec<_> = self
                    .peers
                    .iter()
                    .filter(|(_, state)| state.current.is_some() && state.learned.is_some())
                    .map(|(key, _)| *key)
                    .collect();
                for peer in peers {
                    if !self.lan_send.allow(now_ns, datagram.len()) {
                        break;
                    }
                    if let Some(copy) = self.frame(datagram.as_slice()) {
                        self.send(now_ns, peer, vec![copy], false);
                    }
                }
            }
        }
        for (peer, datagrams) in batches {
            self.send(now_ns, peer, datagrams, false);
        }
    }

    /// Takes in the packets that the mesh socket received, each with its source.
    pub fn from_udp(&mut self, now_ns: u64, packets: Vec<(SocketAddr, Frame)>) {
        self.tick_pq(now_ns);
        for (from, frame) in packets {
            if frame.as_slice().starts_with(MAGIC) {
                if let Some(pq) = self.pq.as_mut() {
                    let updates = pq.receive(now_ns, frame.as_slice());
                    self.pq_updates(updates, Some(from));
                }
                continue;
            }
            if let Some(index) = cookie::receiver(frame.as_slice()) {
                self.cookie_reply(now_ns, from, index, frame.as_slice());
                continue;
            }
            if self
                .stun
                .as_mut()
                .is_some_and(|stun| stun.receive(now_ns, from, frame.as_slice()))
            {
                continue;
            }
            match self.handshake.classify(frame.as_slice()) {
                Some(kind) => {
                    if now_ns.saturating_sub(self.handshake_window) >= NS_PER_SEC {
                        self.handshake_window = now_ns;
                        self.handshake_count = 0;
                    }
                    // MAC1 is keyed from public information: a valid MAC1 alone
                    // must not permit unlimited expensive DH operations.
                    if self.handshake_count >= HANDSHAKES_PER_SECOND {
                        if kind == Kind::Response
                            || self.handshake_count >= HANDSHAKES_PER_SECOND * 2
                        {
                            continue;
                        }
                        if !self.cookies.valid(now_ns, from, frame.as_slice()) {
                            if let Some(reply) = self.cookies.reply(now_ns, from, frame.as_slice())
                                && let Some(frame) = self.frame(&reply)
                            {
                                self.outbound.push((from, frame));
                            }
                            continue;
                        }
                    }
                    self.handshake_count += 1;
                    match kind {
                        Kind::Initiation => self.respond(now_ns, from, frame.as_slice()),
                        Kind::Response => self.complete(now_ns, from, frame.as_slice()),
                    }
                }
                None => self.data(now_ns, from, frame),
            }
        }
    }

    fn due(&self, now_ns: u64, key: &[u8; 32], peer: &Peer) -> bool {
        if self.pq.is_some() && peer.pq_until.is_none_or(|until| now_ns >= until) {
            return false;
        }
        let live = self.sessions.values().any(|session| {
            &session.peer == key
                && session.pq_until == peer.pq_until
                && now_ns.saturating_sub(session.born) < REKEY_AFTER
        });
        let retry = peer
            .attempted
            .is_none_or(|at| now_ns.saturating_sub(at) >= RETRY_AFTER);
        !live && retry && (peer.learned.is_some() || !peer.endpoints.is_empty())
    }

    fn initiate(&mut self, now_ns: u64, key: [u8; 32]) {
        let index = self.fresh_index();
        #[allow(clippy::expect_used)] // Only known peers are due, and a peer is never removed.
        let peer = self.peers.get_mut(&key).expect("only known peers are due");
        // Set before the handshake is built, so that a failure is retried on schedule.
        peer.attempted = Some(now_ns);
        let targets = peer.targets();
        let name = peer.name.clone();
        match self
            .handshake
            .initiate(&key, index, timestamp(SystemTime::now()))
        {
            Ok((pending, message)) => {
                self.pending.insert(
                    index,
                    Attempt {
                        peer: key,
                        pending,
                        started: now_ns,
                        message,
                        targets: targets.clone(),
                        cookie_at: None,
                    },
                );
                for target in targets {
                    if let Some(frame) = self.frame(&message) {
                        self.outbound.push((target, frame));
                    }
                }
            }
            Err(error) => self
                .events
                .push(Event::Rejected(format!("handshake with {name}: {error}"))),
        }
    }

    fn cookie_reply(&mut self, now_ns: u64, from: SocketAddr, index: u32, reply: &[u8]) {
        let Some(attempt) = self.pending.get_mut(&index) else {
            return;
        };
        if !attempt.targets.contains(&from)
            || now_ns.saturating_sub(attempt.started) >= PENDING_FOR
            || attempt
                .cookie_at
                .is_some_and(|at| now_ns.saturating_sub(at) < NS_PER_SEC)
        {
            return;
        }
        let Some(message) = cookie::attach(&attempt.peer, &attempt.message, reply) else {
            return;
        };
        attempt.cookie_at = Some(now_ns);
        if let Some(frame) = self.frame(&message) {
            self.outbound.push((from, frame));
        }
    }

    fn respond(&mut self, now_ns: u64, from: SocketAddr, initiation: &[u8]) {
        let index = self.fresh_index();
        let accepted = if from.port() == 0 {
            let Some(expected_peer) = self.relay_peer(from) else {
                return;
            };
            self.handshake
                .accept_from(initiation, index, &expected_peer)
        } else {
            self.handshake.accept(initiation, index)
        };
        let accepted = match accepted {
            Ok(accepted) => accepted,
            Err(error) => {
                self.events.push(Event::Rejected(format!(
                    "initiation from {from} refused: {error}"
                )));
                return;
            }
        };
        let Accepted {
            peer,
            response,
            keys,
        } = accepted;
        let session = self.session(keys, Role::Responder, peer, now_ns);
        if let Some(frame) = self.frame(&response) {
            self.outbound.push((from, frame));
        }
        self.install(peer, index, session, from);
    }

    // Only a response is handed to this function, and a response names the index it answers.
    #[allow(clippy::expect_used)]
    fn complete(&mut self, now_ns: u64, from: SocketAddr, response: &[u8]) {
        let index = receiver(response).expect("a classified response names its index");
        let Some(attempt) = self.pending.get(&index) else {
            self.events.push(Event::Rejected(format!(
                "response from {from} answers no handshake"
            )));
            return;
        };
        let peer = attempt.peer;
        if from.port() == 0 && self.relay_peer(from) != Some(peer) {
            return;
        }
        let keys = match self.handshake.complete(&attempt.pending, response) {
            Ok(keys) => keys,
            Err(error) => {
                self.events.push(Event::Rejected(format!(
                    "response from {from} refused: {error}"
                )));
                return;
            }
        };
        self.pending.remove(&index);
        let session = self.session(keys, Role::Initiator, peer, now_ns);
        self.install(peer, index, session, from);
    }

    // The window size and the fragment configuration are constants, which are valid.
    #[allow(clippy::expect_used)]
    fn session(&self, keys: Keys, role: Role, peer: [u8; 32], born: u64) -> Session {
        let (send, receive) = role.streams();
        let window = ReplayWindow::new(REPLAY_WINDOW).expect("the replay window is a power of two");
        Session {
            peer,
            pq_until: self.peers.get(&peer).and_then(|state| state.pq_until),
            remote: keys.remote_index,
            born,
            encrypt: Encrypt::new(ChaCha20Poly1305Cipher::new(keys.send, send)),
            decrypt: Decrypt::new(
                ChaCha20Poly1305Cipher::new(keys.recv, receive).with_replay_window(window),
            ),
            reassemble: Reassemble::new(self.fragment_config.clone(), self.clock.clone())
                .expect("the fragment configuration of the node is valid"),
        }
    }

    // A session becomes the current one of its peer, and the address it came from
    // becomes the address that data is sent to.
    fn install(&mut self, peer: [u8; 32], index: u32, session: Session, from: SocketAddr) {
        let keep_direct = from.port() == 0 && self.direct_live(&peer, session.born);
        #[allow(clippy::expect_used)] // Only admitted keys get sessions, and each one has a peer.
        let state = self
            .peers
            .get_mut(&peer)
            .expect("only admitted peers get sessions");
        if !keep_direct {
            state.learned = Some(from);
        }
        state.heard = session.born;
        if from.port() != 0 {
            state.direct_heard = session.born;
        }
        state.probe_at = session.born.saturating_add(KEEPALIVE_AFTER);
        let previous = state.current.replace(index);
        self.events.push(Event::Session {
            name: state.name.clone(),
            via: from,
        });
        if !state.up {
            state.up = true;
            self.events.push(Event::Up {
                name: state.name.clone(),
                address: state.address,
                via: from,
            });
        }
        // Retain at most the new session and its predecessor for overlap.
        // A member repeatedly rekeying must not grow the session table forever.
        self.sessions
            .retain(|old, session| session.peer != peer || Some(*old) == previous);
        self.sessions.insert(index, session);
    }

    // Each packet is handled alone, so that the address of the packet is known
    // when it authenticates and can be learned.
    fn data(&mut self, now_ns: u64, from: SocketAddr, frame: Frame) {
        let mut inspected = VecEmitter::new();
        self.inspect.apply(now_ns, frame, &mut inspected);
        let intact = inspected.drain_port(INTACT_PORT);
        let damaged = inspected.drain_port(DAMAGED_PORT);
        let mut wire = burst(&mut self.unprotect, now_ns, intact);
        wire.extend(burst(&mut self.check, now_ns, damaged));
        for mut frame in wire {
            let &[a, b, c, d, ..] = frame.as_slice() else {
                continue;
            };
            frame.remove_range(0, INDEX_LEN);
            self.open(now_ns, from, u32::from_le_bytes([a, b, c, d]), frame);
        }
    }

    fn open(&mut self, now_ns: u64, from: SocketAddr, index: u32, frame: Frame) {
        let relayed_peer = (from.port() == 0).then(|| self.relay_peer(from));
        let Some(session) = self.sessions.get_mut(&index) else {
            self.events.push(Event::Rejected(format!(
                "packet from {from} names no session"
            )));
            return;
        };
        if session.pq_until.is_some_and(|until| now_ns >= until)
            || relayed_peer.is_some_and(|public| public != Some(session.peer))
        {
            return;
        }
        let plain = burst(&mut session.decrypt, now_ns, vec![frame]);
        if plain.is_empty() {
            return;
        }
        let peer = session.peer;
        let datagrams = burst(&mut session.reassemble, WallClock.now_ns(), plain);
        let keep_direct = from.port() == 0 && self.direct_live(&peer, now_ns);
        // Only an authenticated packet moves the peer's address, so a replayed or
        // forged one cannot redirect the traffic.
        #[allow(clippy::expect_used)] // A session belongs to a peer, and a peer is never removed.
        let state = self
            .peers
            .get_mut(&peer)
            .expect("every session belongs to a known peer");
        if !keep_direct {
            state.learned = Some(from);
        }
        state.heard = now_ns;
        if from.port() != 0 {
            state.direct_heard = now_ns;
        }
        let expected = state.address;
        let mut echoes = Vec::new();
        for mut datagram in datagrams {
            // Heartbeats have their own version byte, distinct from an IP header,
            // and arrive only after fragment authentication and reassembly.
            if datagram.len() == MESSAGE_LEN && datagram.as_slice()[0] >> 4 == 0 {
                if let Err(error) = state.heartbeat.authenticated(datagram.as_slice(), now_ns) {
                    self.events.push(Event::Rejected(error.to_string()));
                }
                if let Some(echo) = state.heartbeat.take_echoes().pop() {
                    // The echo has the probe's size: reuse its slot even when
                    // no other pool slot is available.
                    datagram.as_mut_slice().copy_from_slice(&echo);
                    echoes.push(datagram);
                }
                continue;
            }
            match addresses(datagram.as_slice()) {
                Some((source, destination))
                    if (source == IpAddr::V4(expected)
                        && (destination == IpAddr::V4(self.address)
                            || (lan::discovery(datagram.as_slice(), self.group.subnet())
                                && self.lan_receive.allow(now_ns, datagram.len()))))
                        || (self.ipv6
                            && source == IpAddr::V6(self.group.address_v6(&peer))
                            && destination == IpAddr::V6(self.address_v6)) =>
                {
                    self.tun.push(datagram);
                }
                _ => self.events.push(Event::Rejected(format!(
                    "datagram from {expected} has addresses outside its peer"
                ))),
            }
        }
        if !echoes.is_empty() {
            self.send(now_ns, peer, echoes, false);
        }
    }

    fn send(&mut self, now_ns: u64, peer: [u8; 32], datagrams: Vec<Frame>, direct_probe: bool) {
        let Some((local, endpoint)) = self
            .peers
            .get(&peer)
            .and_then(|state| state.current.zip(state.learned))
        else {
            return;
        };
        if direct_probe && endpoint.port() == 0 {
            // Seal each path's heartbeat independently: a faster relay must not
            // consume the direct probe's replay counter before UDP can recover.
            let targets = self.peers[&peer].targets();
            for target in targets.into_iter().filter(|target| target.port() != 0) {
                let copies: Vec<_> = datagrams
                    .iter()
                    .filter_map(|frame| self.frame(frame.as_slice()))
                    .collect();
                if !copies.is_empty() {
                    self.send_session(now_ns, local, target, copies);
                }
            }
        }
        self.send_session(now_ns, local, endpoint, datagrams);
    }

    fn send_session(
        &mut self,
        now_ns: u64,
        local: u32,
        endpoint: SocketAddr,
        datagrams: Vec<Frame>,
    ) {
        let fragments = burst(&mut self.fragment, WallClock.now_ns(), datagrams);
        #[allow(clippy::expect_used)] // Removing a session clears the current index that names it.
        let session = self
            .sessions
            .get_mut(&local)
            .expect("the current index names a live session");
        if session.pq_until.is_some_and(|until| now_ns >= until) {
            return;
        }
        let remote = session.remote.to_le_bytes();
        let mut sealed = burst(&mut session.encrypt, now_ns, fragments);
        for frame in &mut sealed {
            frame.insert_slice(0, &remote);
        }
        let protected = burst(&mut self.protect, now_ns, sealed);
        let tagged = burst(&mut Tag, now_ns, protected);

        self.outbound
            .extend(tagged.into_iter().map(|frame| (endpoint, frame)));
    }

    // The current session is the newest of its peer, so the older ones expire no later
    // than it does. When the current one expires, the peer goes down.
    fn forget(&mut self, peer: [u8; 32], index: u32) {
        if let Some(state) = self
            .peers
            .get_mut(&peer)
            .filter(|state| state.current == Some(index))
        {
            state.current = None;
            state.up = false;
            self.events.push(Event::Down {
                name: state.name.clone(),
                address: state.address,
            });
        }
    }

    // A draw collides with a live index with probability about 2^-32, so the
    // draws are repeated until one is free.
    #[allow(clippy::expect_used)] // Repeated draws of a random index end in a free one.
    fn fresh_index(&self) -> u32 {
        std::iter::repeat_with(random_index)
            .find(|index| !self.sessions.contains_key(index) && !self.pending.contains_key(index))
            .expect("random indices repeat until one is free")
    }
}

// Source and destination of an IPv4 or IPv6 datagram that passes L3 checks.
fn addresses(bytes: &[u8]) -> Option<(IpAddr, IpAddr)> {
    if !valid_ip(bytes) {
        return None;
    }
    if bytes[0] >> 4 == 4 {
        Some((
            Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]).into(),
            Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]).into(),
        ))
    } else {
        let mut source = [0; 16];
        let mut destination = [0; 16];
        source.copy_from_slice(&bytes[8..24]);
        destination.copy_from_slice(&bytes[24..40]);
        Some((
            Ipv6Addr::from(source).into(),
            Ipv6Addr::from(destination).into(),
        ))
    }
}
