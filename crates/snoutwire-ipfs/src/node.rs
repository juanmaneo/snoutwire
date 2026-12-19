// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! The IPFS node: gossipsub, the Kademlia DHT, relays and hole punching. As a
//! worker it serves the VPN over the framed protocol of [`crate::wire`]; as a hub
//! it only routes, relays and answers reachability probes for other nodes.
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self as channel, Receiver, SyncSender};
use std::task::{Context, Poll};
use std::thread;
use std::time::{Duration, Instant};

use data_encoding::BASE64URL_NOPAD;
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, StreamExt};
use libp2p::core::Endpoint;
use libp2p::core::transport::{ListenerId, PortUse};
use libp2p::gossipsub::{self, IdentTopic, PublishError, TopicHash};
use libp2p::identity::Keypair;
use libp2p::kad::{self, store::MemoryStore};
use libp2p::multiaddr::Protocol;
use libp2p::request_response::{self, OutboundRequestId, ProtocolSupport};
use libp2p::swarm::behaviour::toggle::Toggle;
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
use libp2p::swarm::{
    ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, SwarmEvent, THandler,
    THandlerInEvent, THandlerOutEvent, ToSwarm,
};
use libp2p::{
    Multiaddr, PeerId, StreamProtocol, Swarm, autonat, connection_limits, dcutr, identify, mdns,
    noise, relay, tcp, yamux,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::policy::{self, Policy};
use crate::private;
use crate::wire::{self, Reply, Request};

/// The public IPFS bootstrap nodes, the default entry into the DHT.
pub const DEFAULT_BOOTSTRAP: [&str; 6] = [
    "/dnsaddr/bootstrap.libp2p.io/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN",
    "/dnsaddr/bootstrap.libp2p.io/p2p/QmQCU2EcMqAqQPR2i9bChDtGNJchTbq5TbXJJ16u19uLTa",
    "/dnsaddr/bootstrap.libp2p.io/p2p/QmbLHAnMoJPWSCR5Zhtx6BHJX9KiKNN6tpvbUcqanj75Nb",
    "/dnsaddr/bootstrap.libp2p.io/p2p/QmcZf59bWwK5XFi76CZX8cbJ4BhTzzA3gU1ZjYZcYW3dwt",
    "/ip4/104.131.131.82/tcp/4001/p2p/QmaCpDMGvV2BGHeYERUEnRQAwe3N8SzbUtfsmvsqQLuvuJ",
    "/ip4/104.131.131.82/udp/4001/quic-v1/p2p/QmaCpDMGvV2BGHeYERUEnRQAwe3N8SzbUtfsmvsqQLuvuJ",
];

const BLOCK_PROTOCOL: StreamProtocol = StreamProtocol::new("/snoutwire/block/1");
/// The bytes of content one block request returns.
const CHUNK: usize = 32 * 1024;
const BLOCK_REQUEST_LEN: usize = 36;
const BLOCK_RESPONSE_LIMIT: usize = 9 + CHUNK;
/// Content this node serves, newest first out: the VPN adds one key.
const OWN_CONTENT: usize = 8;
/// Failed chunk requests in a row that end a fetch. Progress resets the count,
/// so a fetch can outlast relay circuits capped at a few hundred kilobytes.
const FETCH_FAILURES: u32 = 3;
const FETCH_TIME: Duration = Duration::from_secs(50);
/// How long a finished provider lookup waits for its dials.
const SETTLE: Duration = Duration::from_secs(5);
const TICK: Duration = Duration::from_millis(250);
const IDLE: Duration = Duration::from_secs(60);
const QUERY_TIMEOUT: Duration = Duration::from_secs(20);
const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// Group peers not connected for this long are no longer redialed.
const FORGET: Duration = Duration::from_secs(600);
/// Relays a node behind a NAT keeps reservations with.
const RESERVATIONS: usize = 2;
const MAX_TRANSMIT: usize = 64 * 1024;
/// Topics a hub forwards for its peers at most.
const HUB_TOPICS: usize = 1024;
/// The traffic one circuit through a hub carries: a few Rosenpass keys (half a
/// megabyte each) and the gossip around them. Hubs serve their own groups, so
/// the caps are far above the 128 KiB public relays allow, but still bounded.
const CIRCUIT_BYTES: u64 = 8 << 20;
const CIRCUIT_TIME: Duration = Duration::from_secs(10 * 60);
const REPLY_QUEUE: usize = 1024;
const REQUEST_QUEUE: usize = 64;
const IDENTITY_LIMIT: u64 = 4096;

/// How to run a node.
#[derive(Clone, Debug)]
pub struct Config {
    /// The node's private directory: its identity and swarm ports.
    pub repo: PathBuf,
    pub bootstrap: Vec<Multiaddr>,
    pub policy: Policy,
    /// Routes, relays and probes for others, and serves the DHT.
    pub hub: bool,
    /// Finds peers on the local network.
    pub mdns: bool,
    /// The TCP and UDP port; `None` keeps the ports stored in the repository,
    /// so cached addresses stay valid across restarts.
    pub port: Option<u16>,
}

/// The default bootstrap addresses, parsed.
#[must_use]
pub fn default_bootstrap() -> Vec<Multiaddr> {
    DEFAULT_BOOTSTRAP
        .iter()
        .flat_map(|address| address.parse())
        .collect()
}

mod parts {
    // Connection limits never emit an event, which the derived code matches on.
    #![allow(unreachable_code)]
    use super::{
        BlockCodec, MemoryStore, NetworkBehaviour, Toggle, autonat, connection_limits, dcutr,
        gossipsub, identify, kad, mdns, relay, request_response,
    };

    #[derive(NetworkBehaviour)]
    #[behaviour(prelude = "libp2p::swarm::derive_prelude")]
    pub(super) struct Parts {
        pub(super) relay_client: relay::client::Behaviour,
        pub(super) relay: Toggle<relay::Behaviour>,
        pub(super) autonat: autonat::Behaviour,
        pub(super) dcutr: dcutr::Behaviour,
        pub(super) identify: identify::Behaviour,
        pub(super) kad: kad::Behaviour<MemoryStore>,
        pub(super) gossipsub: gossipsub::Behaviour,
        pub(super) mdns: Toggle<mdns::tokio::Behaviour>,
        pub(super) blocks: request_response::Behaviour<BlockCodec>,
        pub(super) limits: connection_limits::Behaviour,
    }
}
use parts::{Parts, PartsEvent};

/// Keeps IPFS off the VPN: no connection over an excluded network, no dial of an
/// address outside the policy, and no excluded address announced to anyone.
struct Guard {
    inner: Parts,
    policy: Policy,
    /// Bootstrap peers, which may be reached through DNS names.
    trusted: HashSet<PeerId>,
}

fn refused(what: &str) -> ConnectionDenied {
    ConnectionDenied::new(io::Error::other(what.to_owned()))
}

fn named(address: &Multiaddr) -> bool {
    matches!(
        address.iter().next(),
        Some(Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_) | Protocol::Dnsaddr(_))
    )
}

impl Guard {
    fn allowed(&self, peer: Option<PeerId>, address: &Multiaddr) -> bool {
        self.policy.dialable(address)
            || (named(address) && peer.is_some_and(|peer| self.trusted.contains(&peer)))
    }

    fn hidden(&self, event: &FromSwarm<'_>) -> bool {
        match event {
            FromSwarm::NewListenAddr(event) => self.policy.excluded(event.addr),
            FromSwarm::ExpiredListenAddr(event) => self.policy.excluded(event.addr),
            FromSwarm::NewExternalAddrCandidate(event) => self.policy.excluded(event.addr),
            FromSwarm::ExternalAddrConfirmed(event) => self.policy.excluded(event.addr),
            FromSwarm::ExternalAddrExpired(event) => self.policy.excluded(event.addr),
            FromSwarm::NewExternalAddrOfPeer(event) => !self.policy.dialable(event.addr),
            _ => false,
        }
    }
}

impl NetworkBehaviour for Guard {
    type ConnectionHandler = <Parts as NetworkBehaviour>::ConnectionHandler;
    type ToSwarm = <Parts as NetworkBehaviour>::ToSwarm;

    fn handle_pending_inbound_connection(
        &mut self,
        connection: ConnectionId,
        local: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        if self.policy.excluded(local) || self.policy.excluded(remote) {
            return Err(refused("a connection over the VPN"));
        }
        self.inner
            .handle_pending_inbound_connection(connection, local, remote)
    }

    fn handle_established_inbound_connection(
        &mut self,
        connection: ConnectionId,
        peer: PeerId,
        local: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.inner
            .handle_established_inbound_connection(connection, peer, local, remote)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        connection: ConnectionId,
        peer: Option<PeerId>,
        addresses: &[Multiaddr],
        role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        self.inner
            .handle_pending_outbound_connection(connection, peer, addresses, role)
            .map(|found| {
                found
                    .into_iter()
                    .filter(|address| self.allowed(peer, address))
                    .collect()
            })
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection: ConnectionId,
        peer: PeerId,
        address: &Multiaddr,
        role: Endpoint,
        port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        if self.policy.excluded(address) {
            return Err(refused("a connection over the VPN"));
        }
        self.inner
            .handle_established_outbound_connection(connection, peer, address, role, port_use)
    }

    fn on_swarm_event(&mut self, event: FromSwarm<'_>) {
        if !self.hidden(&event) {
            self.inner.on_swarm_event(event);
        }
    }

    fn on_connection_handler_event(
        &mut self,
        peer: PeerId,
        connection: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        self.inner
            .on_connection_handler_event(peer, connection, event);
    }

    fn poll(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        self.inner.poll(context)
    }
}

/// A request for one chunk of content: its SHA-256 digest and an offset.
#[derive(Clone, Debug, PartialEq, Eq)]
struct BlockRequest {
    digest: [u8; 32],
    offset: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum BlockResponse {
    Missing,
    Found { total: u32, chunk: Vec<u8> },
}

impl BlockRequest {
    fn encode(&self) -> Vec<u8> {
        let mut bytes = self.digest.to_vec();
        bytes.extend_from_slice(&self.offset.to_be_bytes());
        bytes
    }

    fn decode(bytes: &[u8]) -> io::Result<Self> {
        let (digest, offset) = bytes
            .split_first_chunk::<32>()
            .ok_or_else(|| short("a block request"))?;
        let offset: [u8; 4] = offset.try_into().map_err(|_| short("a block request"))?;
        Ok(Self {
            digest: *digest,
            offset: u32::from_be_bytes(offset),
        })
    }
}

impl BlockResponse {
    fn encode(&self) -> Vec<u8> {
        match self {
            Self::Missing => vec![0],
            Self::Found { total, chunk } => {
                let mut bytes = vec![1];
                bytes.extend_from_slice(&total.to_be_bytes());
                bytes.extend_from_slice(chunk);
                bytes
            }
        }
    }

    fn decode(bytes: &[u8]) -> io::Result<Self> {
        match bytes.split_first() {
            Some((0, [])) => Ok(Self::Missing),
            Some((1, rest)) => {
                let (total, chunk) = rest
                    .split_first_chunk::<4>()
                    .ok_or_else(|| short("a block response"))?;
                Ok(Self::Found {
                    total: u32::from_be_bytes(*total),
                    chunk: chunk.to_vec(),
                })
            }
            _ => Err(short("a block response")),
        }
    }
}

fn short(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{what} is malformed"))
}

async fn read_bounded(
    io: &mut (dyn AsyncRead + Unpin + Send),
    limit: usize,
) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    io.take(limit as u64 + 1).read_to_end(&mut bytes).await?;
    if bytes.len() > limit {
        return Err(short("an oversized block message"));
    }
    Ok(bytes)
}

#[derive(Clone, Default)]
struct BlockCodec;

impl request_response::Codec for BlockCodec {
    type Protocol = StreamProtocol;
    type Request = BlockRequest;
    type Response = BlockResponse;

    async fn read_request<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<BlockRequest> {
        BlockRequest::decode(&read_bounded(io, BLOCK_REQUEST_LEN).await?)
    }

    async fn read_response<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<BlockResponse> {
        BlockResponse::decode(&read_bounded(io, BLOCK_RESPONSE_LIMIT).await?)
    }

    async fn write_request<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        request: BlockRequest,
    ) -> io::Result<()> {
        io.write_all(&request.encode()).await
    }

    async fn write_response<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        response: BlockResponse,
    ) -> io::Result<()> {
        io.write_all(&response.encode()).await
    }
}

/// The node's key, created on first use and kept private in the repository.
fn identity(repo: &Path) -> io::Result<Keypair> {
    let path = repo.join("identity");
    match private::read(&path, IDENTITY_LIMIT) {
        Ok(bytes) => Keypair::from_protobuf_encoding(&bytes)
            .map_err(|_| short(&format!("{}", path.display()))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let key = Keypair::generate_ed25519();
            store(&path, key.to_protobuf_encoding().map_err(io::Error::other)).map(|()| key)
        }
        Err(error) => Err(error),
    }
}

fn store(path: &Path, encoded: io::Result<Vec<u8>>) -> io::Result<()> {
    let bytes = Zeroizing::new(encoded?);
    private::open(path, OpenOptions::new().write(true).create_new(true))
        .and_then(|mut file| file.write_all(&bytes))
}

/// The TCP and UDP ports: fixed, or stored in the repository and chosen once.
fn ports(repo: &Path, fixed: Option<u16>) -> io::Result<(u16, u16)> {
    if let Some(port) = fixed {
        return Ok((port, port));
    }
    let path = repo.join("ports");
    if let Some(ports) = private::read(&path, 64)
        .ok()
        .and_then(|bytes| stored_ports(&bytes))
    {
        return Ok(ports);
    }
    fresh_ports(
        TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)),
        UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)),
    )
    .and_then(|ports| keep_ports(&path, ports))
}

fn keep_ports(path: &Path, (tcp, udp): (u16, u16)) -> io::Result<(u16, u16)> {
    private::open(path, OpenOptions::new().write(true).create(true))
        .and_then(|mut file| {
            file.set_len(0)
                .and_then(|()| file.write_all(format!("{tcp} {udp}\n").as_bytes()))
        })
        .map(|()| (tcp, udp))
}

fn stored_ports(bytes: &[u8]) -> Option<(u16, u16)> {
    let mut words = std::str::from_utf8(bytes).ok()?.split_ascii_whitespace();
    let mut port = || {
        let word = words.next()?;
        if !word.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        word.parse::<u16>().ok().filter(|port| *port >= 1024)
    };
    let ports = (port()?, port()?);
    words.next().is_none().then_some(ports)
}

// The ports of two ephemeral sockets, free again once they are dropped.
fn fresh_ports(tcp: io::Result<TcpListener>, udp: io::Result<UdpSocket>) -> io::Result<(u16, u16)> {
    let tcp = tcp.and_then(|socket| socket.local_addr())?;
    let udp = udp.and_then(|socket| socket.local_addr())?;
    Ok((tcp.port(), udp.port()))
}

/// The peer an address names in its last component.
fn peer_of(address: &Multiaddr) -> Option<PeerId> {
    match address.iter().last()? {
        Protocol::P2p(peer) => Some(peer),
        _ => None,
    }
}

/// A circuit listen address without this node's own id: the form announced.
fn announced(address: &Multiaddr) -> Multiaddr {
    let mut address = address.clone();
    if matches!(address.iter().last(), Some(Protocol::P2p(_))) {
        address.pop();
    }
    address
}

fn circuit(address: &Multiaddr) -> bool {
    address.iter().any(|part| part == Protocol::P2pCircuit)
}

fn topic(name: &[u8]) -> IdentTopic {
    IdentTopic::new(format!("u{}", BASE64URL_NOPAD.encode(name)))
}

fn parts(
    key: &Keypair,
    relay_client: relay::client::Behaviour,
    config: &Config,
) -> io::Result<Parts> {
    let peer = key.public().to_peer_id();
    let mut kad_config = kad::Config::new(kad::PROTOCOL_NAME);
    kad_config.set_query_timeout(QUERY_TIMEOUT);
    let mut kad = kad::Behaviour::with_config(peer, MemoryStore::new(peer), kad_config);
    if config.hub {
        kad.set_mode(Some(kad::Mode::Server));
    }
    let limits = connection_limits::ConnectionLimits::default()
        .with_max_established(Some(256))
        .with_max_established_per_peer(Some(4))
        .with_max_pending_incoming(Some(64))
        .with_max_pending_outgoing(Some(64));
    let hub = config.hub;
    gossip(key).and_then(|gossipsub| {
        local(config.mdns, peer).map(|mdns| Parts {
            limits: connection_limits::Behaviour::new(limits),
            relay_client,
            relay: hub.then(|| relay::Behaviour::new(peer, hub_relay())).into(),
            autonat: autonat::Behaviour::new(peer, autonat::Config::default()),
            dcutr: dcutr::Behaviour::new(peer),
            identify: identify::Behaviour::new(identify::Config::new(
                "/ipfs/0.1.0".to_owned(),
                key.public(),
            )),
            kad,
            gossipsub,
            mdns: mdns.into(),
            blocks: request_response::Behaviour::with_codec(
                BlockCodec,
                [(BLOCK_PROTOCOL, ProtocolSupport::Full)],
                request_response::Config::default().with_request_timeout(Duration::from_secs(10)),
            ),
        })
    })
}

fn gossip(key: &Keypair) -> io::Result<gossipsub::Behaviour> {
    gossipsub::ConfigBuilder::default()
        .validation_mode(gossipsub::ValidationMode::Strict)
        .max_transmit_size(MAX_TRANSMIT)
        .build()
        .map_err(io::Error::other)
        .and_then(|config| {
            gossipsub::Behaviour::new(gossipsub::MessageAuthenticity::Signed(key.clone()), config)
                .map_err(io::Error::other)
        })
}

fn local(enabled: bool, peer: PeerId) -> io::Result<Option<mdns::tokio::Behaviour>> {
    if enabled {
        mdns::tokio::Behaviour::new(mdns::Config::default(), peer).map(Some)
    } else {
        Ok(None)
    }
}

fn hub_relay() -> relay::Config {
    relay::Config {
        max_circuit_bytes: CIRCUIT_BYTES,
        max_circuit_duration: CIRCUIT_TIME,
        ..relay::Config::default()
    }
}

fn swarm(key: Keypair, config: &Config) -> io::Result<Swarm<Guard>> {
    let policy = config.policy.clone();
    let trusted = config.bootstrap.iter().filter_map(peer_of).collect();
    libp2p::SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_tcp(
            tcp::Config::default().nodelay(true),
            noise::Config::new,
            yamux::Config::default,
        )
        .map_err(io::Error::other)
        .and_then(|builder| builder.with_quic().with_dns())
        .and_then(|builder| {
            builder
                .with_relay_client(noise::Config::new, yamux::Config::default)
                .map_err(io::Error::other)
        })
        .and_then(|builder| {
            builder
                .with_behaviour(|key, relay_client| {
                    parts(key, relay_client, config)
                        .map(|inner| Guard {
                            inner,
                            policy,
                            trusted,
                        })
                        .map_err(Box::<dyn std::error::Error + Send + Sync>::from)
                })
                .map_err(io::Error::other)
        })
        .map(|builder| {
            builder
                .with_swarm_config(|swarm| swarm.with_idle_connection_timeout(IDLE))
                .build()
        })
}

/// Listens on TCP and QUIC on every interface.
fn listening(mut swarm: Swarm<Guard>, tcp: u16, udp: u16) -> io::Result<Swarm<Guard>> {
    let any = Multiaddr::empty().with(Protocol::Ip4(Ipv4Addr::UNSPECIFIED));
    swarm
        .listen_on(any.clone().with(Protocol::Tcp(tcp)))
        .map_err(io::Error::other)?;
    swarm
        .listen_on(any.with(Protocol::Udp(udp)).with(Protocol::QuicV1))
        .map_err(io::Error::other)?;
    Ok(swarm)
}

struct Fetch {
    peer: PeerId,
    limit: u32,
    data: Vec<u8>,
    failures: u32,
    waiters: Vec<u64>,
    deadline: Instant,
}

struct Find {
    id: u64,
    providers: HashSet<PeerId>,
    until: Instant,
}

/// A peer of the VPN's group: a provider found or a subscriber of its topics.
struct Member {
    seen: Instant,
    retry: Option<Instant>,
    backoff: Duration,
}

struct Node<'a> {
    swarm: Swarm<Guard>,
    hub: bool,
    replies: Option<SyncSender<Vec<u8>>>,
    /// Where a hub prints its addresses.
    out: Option<&'a mut dyn Write>,
    topics: HashMap<TopicHash, (IdentTopic, HashSet<u64>)>,
    subscriptions: HashMap<u64, TopicHash>,
    content: VecDeque<([u8; 32], Arc<[u8]>)>,
    fetches: HashMap<[u8; 32], Fetch>,
    requests: HashMap<OutboundRequestId, [u8; 32]>,
    finds: HashMap<kad::QueryId, Find>,
    settling: Vec<Find>,
    provided: HashSet<kad::RecordKey>,
    members: HashMap<PeerId, Member>,
    relays: HashMap<PeerId, Multiaddr>,
    reservations: HashMap<ListenerId, PeerId>,
    public: bool,
    /// The topics a hub joined because its peers did.
    forwarded: HashSet<TopicHash>,
    /// The topics each connected peer told this node it joined.
    greeted: HashMap<PeerId, HashSet<TopicHash>>,
}

type Event = <Parts as NetworkBehaviour>::ToSwarm;

impl<'a> Node<'a> {
    fn start(
        config: &Config,
        replies: Option<SyncSender<Vec<u8>>>,
        out: Option<&'a mut dyn Write>,
    ) -> io::Result<Self> {
        let key = identity(&config.repo)?;
        let (tcp, udp) = ports(&config.repo, config.port)?;
        let mut swarm = swarm(key, config).and_then(|swarm| listening(swarm, tcp, udp))?;
        for address in &config.bootstrap {
            let Some(peer) = peer_of(address) else {
                eprintln!("ignoring bootstrap address {address} without a /p2p/ peer id");
                continue;
            };
            swarm
                .behaviour_mut()
                .inner
                .kad
                .add_address(&peer, address.clone());
            let _ = swarm.dial(
                DialOpts::peer_id(peer)
                    .addresses(vec![address.clone()])
                    .build(),
            );
        }
        let _ = swarm.behaviour_mut().inner.kad.bootstrap();
        Ok(Self {
            swarm,
            hub: config.hub,
            replies,
            out,
            topics: HashMap::new(),
            subscriptions: HashMap::new(),
            content: VecDeque::new(),
            fetches: HashMap::new(),
            requests: HashMap::new(),
            finds: HashMap::new(),
            settling: Vec::new(),
            provided: HashSet::new(),
            members: HashMap::new(),
            relays: HashMap::new(),
            reservations: HashMap::new(),
            public: false,
            forwarded: HashSet::new(),
            greeted: HashMap::new(),
        })
    }

    async fn run(
        &mut self,
        mut requests: Option<tokio::sync::mpsc::Receiver<Vec<u8>>>,
        stop: Option<&AtomicBool>,
    ) -> io::Result<()> {
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                frame = next(&mut requests) => match frame {
                    Some(frame) => {
                        let (id, request) = Request::decode(&frame)?;
                        self.request(id, request);
                    }
                    None => return Ok(()),
                },
                event = self.swarm.select_next_some() => self.event(event),
                _ = tick.tick() => {
                    if stop.is_some_and(|stop| stop.load(Ordering::SeqCst)) {
                        return Ok(());
                    }
                    self.tick(Instant::now());
                }
            }
        }
    }

    fn parts(&mut self) -> &mut Parts {
        &mut self.swarm.behaviour_mut().inner
    }

    fn reply(&self, id: u64, reply: &Reply) {
        if let Some(replies) = &self.replies {
            let _ = replies.send(reply.encode(id));
        }
    }

    fn request(&mut self, id: u64, request: Request) {
        match request {
            Request::Publish { topic, data } => {
                let reply = self.publish(&topic, data);
                self.reply(id, &reply);
            }
            Request::Subscribe { topic } => {
                let reply = self.subscribe(id, &topic);
                self.reply(id, &reply);
            }
            Request::Unsubscribe => self.unsubscribe(id),
            Request::Add { data } => {
                let reply = self.add(data);
                self.reply(id, &reply);
            }
            Request::Cat { cid, limit, from } => self.cat(id, &cid, limit, &from),
            Request::Provide { cid } => {
                let reply = self.provide(&cid);
                self.reply(id, &reply);
            }
            Request::Find { cid } => match policy::digest(&cid) {
                Some(digest) => {
                    let query = self
                        .parts()
                        .kad
                        .get_providers(kad::RecordKey::new(&policy::key(&digest)));
                    self.finds.insert(
                        query,
                        Find {
                            id,
                            providers: HashSet::new(),
                            until: Instant::now(),
                        },
                    );
                }
                None => self.reply(id, &Reply::Failed(format!("{cid} is not a raw CID"))),
            },
        }
    }

    fn publish(&mut self, name: &[u8], data: Vec<u8>) -> Reply {
        if data.len() > crate::MAX_MESSAGE {
            return Reply::Failed(format!(
                "a message is larger than {} bytes",
                crate::MAX_MESSAGE
            ));
        }
        published(self.parts().gossipsub.publish(topic(name), data))
    }

    fn subscribe(&mut self, id: u64, name: &[u8]) -> Reply {
        let topic = topic(name);
        let hash = topic.hash();
        if !self.topics.contains_key(&hash) {
            // The node allows every topic, so subscribing cannot be refused.
            let _ = self.parts().gossipsub.subscribe(&topic);
            let subscribed: Vec<PeerId> = self
                .parts()
                .gossipsub
                .all_peers()
                .filter(|(_, topics)| topics.contains(&&hash))
                .map(|(peer, _)| *peer)
                .collect();
            for peer in subscribed {
                self.join(peer);
            }
        }
        self.topics
            .entry(hash.clone())
            .or_insert_with(|| (topic, HashSet::new()))
            .1
            .insert(id);
        self.subscriptions.insert(id, hash);
        Reply::Done
    }

    fn unsubscribe(&mut self, id: u64) {
        let Some(hash) = self.subscriptions.remove(&id) else {
            return;
        };
        let Some((topic, ids)) = self.topics.get_mut(&hash) else {
            return;
        };
        ids.remove(&id);
        if ids.is_empty() {
            let topic = topic.clone();
            self.topics.remove(&hash);
            self.parts().gossipsub.unsubscribe(&topic);
        }
    }

    fn add(&mut self, data: Vec<u8>) -> Reply {
        if data.len() > crate::MAX_CONTENT {
            return Reply::Failed(format!(
                "content is larger than {} bytes",
                crate::MAX_CONTENT
            ));
        }
        let cid = policy::cid(&data);
        let digest: [u8; 32] = Sha256::digest(&data).into();
        if !self.content.iter().any(|(own, _)| *own == digest) {
            self.content.push_back((digest, Arc::from(data)));
            if self.content.len() > OWN_CONTENT {
                self.content.pop_front();
            }
        }
        Reply::Cid(cid)
    }

    fn own(&self, digest: &[u8; 32]) -> Option<Arc<[u8]>> {
        self.content
            .iter()
            .find(|(own, _)| own == digest)
            .map(|(_, data)| Arc::clone(data))
    }

    fn cat(&mut self, id: u64, cid: &str, limit: u32, from: &str) {
        let Some(digest) = policy::digest(cid) else {
            return self.reply(id, &Reply::Failed(format!("{cid} is not a raw CID")));
        };
        if let Some(data) = self.own(&digest) {
            let reply = if data.len() > limit as usize {
                Reply::Failed(format!("content is larger than {limit} bytes"))
            } else {
                Reply::Data(data.to_vec())
            };
            return self.reply(id, &reply);
        }
        let Ok(peer) = from.parse::<PeerId>() else {
            return self.reply(id, &Reply::Failed(format!("{from:?} is not a peer id")));
        };
        if peer == *self.swarm.local_peer_id() {
            return self.reply(id, &Reply::Failed("this node does not store it".into()));
        }
        if let Some(fetch) = self.fetches.get_mut(&digest) {
            fetch.waiters.push(id);
            return;
        }
        self.fetches.insert(
            digest,
            Fetch {
                peer,
                limit: limit.min(crate::MAX_CONTENT as u32),
                data: Vec::new(),
                failures: 0,
                waiters: vec![id],
                deadline: Instant::now() + FETCH_TIME,
            },
        );
        self.next_chunk(digest);
    }

    fn next_chunk(&mut self, digest: [u8; 32]) {
        let Some(fetch) = self.fetches.get(&digest) else {
            return;
        };
        let request = BlockRequest {
            digest,
            offset: fetch.data.len() as u32,
        };
        let peer = fetch.peer;
        let request = self.parts().blocks.send_request(&peer, request);
        self.requests.insert(request, digest);
    }

    fn chunk(&mut self, request: OutboundRequestId, response: BlockResponse) {
        let Some(digest) = self.requests.remove(&request) else {
            return;
        };
        let Some(fetch) = self.fetches.get_mut(&digest) else {
            return;
        };
        let outcome = match response {
            BlockResponse::Missing => Some(Err("the peer does not have the content".to_owned())),
            BlockResponse::Found { total, .. } if total > fetch.limit => {
                Some(Err(format!("content is larger than {} bytes", fetch.limit)))
            }
            BlockResponse::Found { total, chunk }
                if chunk.is_empty() || fetch.data.len() + chunk.len() > total as usize =>
            {
                Some(Err("the peer sent a malformed chunk".to_owned()))
            }
            BlockResponse::Found { total, chunk } => {
                fetch.data.extend_from_slice(&chunk);
                fetch.failures = 0;
                if fetch.data.len() < total as usize {
                    None
                } else if <[u8; 32]>::from(Sha256::digest(&fetch.data)) == digest {
                    Some(Ok(std::mem::take(&mut fetch.data)))
                } else {
                    Some(Err("content does not match its CID".to_owned()))
                }
            }
        };
        match outcome {
            None => self.next_chunk(digest),
            Some(outcome) => self.finish(digest, &outcome),
        }
    }

    fn chunk_failed(
        &mut self,
        request: OutboundRequestId,
        error: &request_response::OutboundFailure,
    ) {
        let Some(digest) = self.requests.remove(&request) else {
            return;
        };
        let Some(fetch) = self.fetches.get_mut(&digest) else {
            return;
        };
        fetch.failures += 1;
        if fetch.failures < FETCH_FAILURES {
            self.next_chunk(digest);
        } else {
            self.finish(digest, &Err(format!("cannot fetch the content: {error}")));
        }
    }

    fn finish(&mut self, digest: [u8; 32], outcome: &Result<Vec<u8>, String>) {
        let Some(fetch) = self.fetches.remove(&digest) else {
            return;
        };
        self.requests.retain(|_, pending| *pending != digest);
        let reply = match outcome {
            Ok(data) => Reply::Data(data.clone()),
            Err(reason) => Reply::Failed(reason.clone()),
        };
        for waiter in fetch.waiters {
            self.reply(waiter, &reply);
        }
    }

    fn serve_block(&mut self, request: &BlockRequest) -> BlockResponse {
        let Some(data) = self.own(&request.digest) else {
            return BlockResponse::Missing;
        };
        let start = request.offset as usize;
        if start >= data.len() {
            return BlockResponse::Missing;
        }
        let end = data.len().min(start + CHUNK);
        BlockResponse::Found {
            total: data.len() as u32,
            chunk: data[start..end].to_vec(),
        }
    }

    fn provide(&mut self, cid: &str) -> Reply {
        let Some(digest) = policy::digest(cid) else {
            return Reply::Failed(format!("{cid} is not a raw CID"));
        };
        let key = kad::RecordKey::new(&policy::key(&digest));
        match self.parts().kad.start_providing(key.clone()) {
            Ok(_) => {
                self.provided.insert(key);
                Reply::Done
            }
            Err(error) => Reply::Failed(error.to_string()),
        }
    }

    fn reprovide(&mut self) {
        for key in self.provided.clone() {
            let _ = self.parts().kad.start_providing(key);
        }
    }

    fn join(&mut self, peer: PeerId) {
        if peer == *self.swarm.local_peer_id() {
            return;
        }
        self.members
            .entry(peer)
            .or_insert(Member {
                seen: Instant::now(),
                retry: None,
                backoff: MIN_BACKOFF,
            })
            .seen = Instant::now();
    }

    fn dial(&mut self, peer: PeerId) {
        let _ = self.swarm.dial(
            DialOpts::peer_id(peer)
                .condition(PeerCondition::DisconnectedAndNotDialing)
                .build(),
        );
    }

    /// Schedules the next redial of a group peer, backing off up to a limit.
    fn lost(&mut self, peer: PeerId, now: Instant) {
        if self.swarm.is_connected(&peer) {
            return;
        }
        if let Some(member) = self.members.get_mut(&peer)
            && member.retry.is_none()
        {
            member.retry = Some(now + member.backoff);
            member.backoff = (member.backoff * 2).min(MAX_BACKOFF);
        }
    }

    fn tick(&mut self, now: Instant) {
        let expired: Vec<[u8; 32]> = self
            .fetches
            .iter()
            .filter(|(_, fetch)| now >= fetch.deadline)
            .map(|(digest, _)| *digest)
            .collect();
        for digest in expired {
            self.finish(digest, &Err("fetching the content timed out".to_owned()));
        }
        for find in std::mem::take(&mut self.settling) {
            let connected: Vec<String> = find
                .providers
                .iter()
                .filter(|peer| self.swarm.is_connected(peer))
                .map(PeerId::to_string)
                .collect();
            if connected.len() == find.providers.len() || now >= find.until {
                self.reply(find.id, &Reply::Peers(connected));
            } else {
                self.settling.push(find);
            }
        }
        let mut redial = Vec::new();
        self.members.retain(|peer, member| {
            if self.swarm.is_connected(peer) {
                member.seen = now;
            } else if now.duration_since(member.seen) >= FORGET {
                return false;
            } else if member.retry.is_some_and(|retry| now >= retry) {
                member.retry = None;
                redial.push(*peer);
            }
            true
        });
        for peer in redial {
            self.dial(peer);
        }
        self.unforward();
        self.reserve();
    }

    /// Keeps circuit reservations while this node may be behind a NAT.
    fn reserve(&mut self) {
        if self.hub {
            return;
        }
        if self.public {
            for (listener, _) in self.reservations.drain() {
                self.swarm.remove_listener(listener);
            }
            return;
        }
        if self.reservations.len() >= RESERVATIONS {
            return;
        }
        let reserved: HashSet<PeerId> = self.reservations.values().copied().collect();
        let Some((relay, address)) = self
            .relays
            .iter()
            .find(|(relay, _)| !reserved.contains(relay) && self.swarm.is_connected(relay))
            .map(|(relay, address)| (*relay, address.clone()))
        else {
            return;
        };
        let circuit = address
            .with(Protocol::P2p(relay))
            .with(Protocol::P2pCircuit);
        match self.swarm.listen_on(circuit) {
            Ok(listener) => {
                self.reservations.insert(listener, relay);
            }
            Err(error) => {
                eprintln!("cannot reserve a circuit through {relay}: {error}");
                self.relays.remove(&relay);
            }
        }
    }

    fn print(&mut self, line: &str) {
        eprintln!("{line}");
        if let Some(out) = self.out.as_mut() {
            let _ = writeln!(out, "{line}").and_then(|()| out.flush());
        }
    }

    fn event(&mut self, event: SwarmEvent<Event>) {
        let now = Instant::now();
        match event {
            SwarmEvent::Behaviour(event) => self.behaviour(event),
            SwarmEvent::NewListenAddr { address, .. } => self.listening(&address),
            SwarmEvent::ExpiredListenAddr { address, .. } => {
                if circuit(&address) {
                    self.swarm.remove_external_address(&announced(&address));
                }
            }
            SwarmEvent::ListenerClosed { listener_id, .. } => {
                if let Some(relay) = self.reservations.remove(&listener_id) {
                    self.relays.remove(&relay);
                }
            }
            SwarmEvent::ExternalAddrConfirmed { .. } => self.reprovide(),
            SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                if let Some(member) = self.members.get_mut(&peer_id) {
                    member.seen = now;
                    member.retry = None;
                    member.backoff = MIN_BACKOFF;
                }
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                num_established: 0,
                ..
            } => {
                self.greeted.remove(&peer_id);
                self.lost(peer_id, now);
            }
            SwarmEvent::OutgoingConnectionError {
                peer_id: Some(peer),
                ..
            } => self.lost(peer, now),
            _ => {}
        }
    }

    fn listening(&mut self, address: &Multiaddr) {
        let policy = &self.swarm.behaviour().policy;
        if policy.excluded(address) {
            return;
        }
        let local = *self.swarm.local_peer_id();
        if circuit(address) {
            let address = announced(address);
            self.print(&format!("reserved {address}"));
            self.swarm.add_external_address(address);
        } else {
            let public = policy.dialable(address);
            self.print(&format!("listen {address}/p2p/{local}"));
            // A relay hands its external addresses to the nodes that reserve.
            if self.hub && public {
                self.swarm.add_external_address(address.clone());
            }
        }
    }

    fn behaviour(&mut self, event: Event) {
        match event {
            PartsEvent::Gossipsub(event) => self.gossip(event),
            PartsEvent::Kad(event) => self.dht(event),
            PartsEvent::Identify(identify::Event::Received { peer_id, info, .. }) => {
                self.identified(peer_id, &info);
            }
            PartsEvent::Mdns(mdns::Event::Discovered(found)) => {
                let policy = &self.swarm.behaviour().policy;
                let mut peers: HashMap<PeerId, Vec<Multiaddr>> = HashMap::new();
                for (peer, address) in found {
                    if policy.dialable(&address) {
                        peers.entry(peer).or_default().push(address);
                    }
                }
                for (peer, addresses) in peers {
                    let _ = self.swarm.dial(
                        DialOpts::peer_id(peer)
                            .addresses(addresses)
                            .condition(PeerCondition::DisconnectedAndNotDialing)
                            .build(),
                    );
                }
            }
            PartsEvent::Autonat(autonat::Event::StatusChanged { new, .. }) => {
                self.public = matches!(new, autonat::NatStatus::Public(_));
                eprintln!("reachability: {new:?}");
            }
            PartsEvent::Blocks(event) => self.blocks(event),
            _ => {}
        }
    }

    fn gossip(&mut self, event: gossipsub::Event) {
        if let gossipsub::Event::Subscribed { peer_id, topic, .. } = &event
            && self.topics.contains_key(topic)
            && !self
                .greeted
                .entry(*peer_id)
                .or_default()
                .insert(topic.clone())
        {
            // Gossipsub tells a peer its subscriptions on its first connection
            // only. A group peer that subscribes again without leaving has
            // restarted while an old connection lingers (a killed QUIC peer sends
            // no close): it would never hear ours, so all its connections go and
            // the member redial connects it afresh.
            self.greeted.remove(peer_id);
            let _ = self.swarm.disconnect_peer_id(*peer_id);
        }
        match event {
            gossipsub::Event::Message { message, .. } => {
                let Some(ids) = self.topics.get(&message.topic).map(|(_, ids)| ids) else {
                    return;
                };
                let from = message
                    .source
                    .map(|peer| peer.to_string())
                    .unwrap_or_default();
                let reply = Reply::Message {
                    from,
                    data: message.data,
                };
                if let Some(replies) = &self.replies {
                    for id in ids {
                        // A slow reader loses messages rather than stalling the node.
                        let _ = replies.try_send(reply.encode(*id));
                    }
                }
            }
            gossipsub::Event::Unsubscribed { peer_id, topic } => {
                if let Some(topics) = self.greeted.get_mut(&peer_id) {
                    topics.remove(&topic);
                }
            }
            gossipsub::Event::Subscribed { topic, .. } if self.hub => self.forward(topic),
            gossipsub::Event::Subscribed { peer_id, topic, .. }
                if self.topics.contains_key(&topic) =>
            {
                self.join(peer_id);
                self.dial(peer_id);
            }
            _ => {}
        }
    }

    // A hub joins the topics of its peers, so that peers that reach only the hub
    // still hear each other. It cannot read what it forwards: the VPN seals it.
    fn forward(&mut self, topic: TopicHash) {
        if self.forwarded.len() < HUB_TOPICS && self.forwarded.insert(topic.clone()) {
            let _ = self
                .parts()
                .gossipsub
                .subscribe(&IdentTopic::new(topic.into_string()));
        }
    }

    // A hub leaves the topics that no connected peer is subscribed to any more.
    fn unforward(&mut self) {
        let wanted: HashSet<TopicHash> = self
            .swarm
            .behaviour()
            .inner
            .gossipsub
            .all_peers()
            .flat_map(|(_, topics)| topics.into_iter().cloned())
            .collect();
        let unwanted: Vec<TopicHash> = self
            .forwarded
            .iter()
            .filter(|topic| !wanted.contains(*topic))
            .cloned()
            .collect();
        for topic in unwanted {
            self.forwarded.remove(&topic);
            self.parts()
                .gossipsub
                .unsubscribe(&IdentTopic::new(topic.into_string()));
        }
    }

    fn dht(&mut self, event: kad::Event) {
        let kad::Event::OutboundQueryProgressed {
            id, result, step, ..
        } = event
        else {
            return;
        };
        match result {
            kad::QueryResult::GetProviders(result) => {
                if let Ok(kad::GetProvidersOk::FoundProviders { providers, .. }) = result {
                    let local = *self.swarm.local_peer_id();
                    for peer in providers.into_iter().filter(|peer| *peer != local) {
                        // Only lookups for the VPN run, and each stays until its last step.
                        self.finds
                            .entry(id)
                            .and_modify(|find| _ = find.providers.insert(peer));
                        self.join(peer);
                        // The query holds the provider's addresses only while it runs.
                        self.dial(peer);
                    }
                }
                if step.last
                    && let Some(mut find) = self.finds.remove(&id)
                {
                    find.until = Instant::now() + SETTLE;
                    self.settling.push(find);
                }
            }
            kad::QueryResult::Bootstrap(_) if step.last => self.reprovide(),
            _ => {}
        }
    }

    fn identified(&mut self, peer: PeerId, info: &identify::Info) {
        let policy = self.swarm.behaviour().policy.clone();
        let addresses: Vec<Multiaddr> = info
            .listen_addrs
            .iter()
            .filter(|address| policy.dialable(address) && !circuit(address))
            .cloned()
            .collect();
        if info.protocols.contains(&kad::PROTOCOL_NAME) {
            for address in &addresses {
                self.parts().kad.add_address(&peer, address.clone());
            }
        }
        if !self.hub
            && info.protocols.contains(&relay::HOP_PROTOCOL_NAME)
            && let Some(address) = addresses.first()
        {
            self.relays.insert(peer, address.clone());
        }
    }

    fn blocks(&mut self, event: request_response::Event<BlockRequest, BlockResponse>) {
        match event {
            request_response::Event::Message {
                message:
                    request_response::Message::Request {
                        request, channel, ..
                    },
                ..
            } => {
                let response = self.serve_block(&request);
                let _ = self.parts().blocks.send_response(channel, response);
            }
            request_response::Event::Message {
                message:
                    request_response::Message::Response {
                        request_id,
                        response,
                    },
                ..
            } => self.chunk(request_id, response),
            request_response::Event::OutboundFailure {
                request_id, error, ..
            } => self.chunk_failed(request_id, &error),
            _ => {}
        }
    }
}

/// A message nobody hears yet, or heard already, is published all the same.
fn published(outcome: Result<gossipsub::MessageId, PublishError>) -> Reply {
    match outcome {
        Ok(_) | Err(PublishError::NoPeersSubscribedToTopic | PublishError::Duplicate) => {
            Reply::Done
        }
        Err(error) => Reply::Failed(error.to_string()),
    }
}

async fn next(requests: &mut Option<tokio::sync::mpsc::Receiver<Vec<u8>>>) -> Option<Vec<u8>> {
    match requests {
        Some(requests) => requests.recv().await,
        None => std::future::pending().await,
    }
}

fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

fn write_replies(output: &mut dyn Write, replies: &Receiver<Vec<u8>>) {
    for frame in replies {
        if wire::write_frame(output, &frame).is_err() {
            break;
        }
    }
}

fn read_requests(mut input: impl Read, requests: &tokio::sync::mpsc::Sender<Vec<u8>>) {
    while let Ok(Some(frame)) = wire::read_frame(&mut input) {
        if requests.blocking_send(frame).is_err() {
            break;
        }
    }
}

/// Runs a worker for the VPN until `input` ends. Requests come from `input`;
/// replies and messages go to `output`, after a first `Ready`.
///
/// # Errors
/// Fails when the repository is not private, when the sockets or the runtime
/// cannot be set up, or when a request is malformed.
pub fn serve(
    config: &Config,
    input: impl Read + Send + 'static,
    mut output: impl Write + Send + 'static,
) -> io::Result<()> {
    private::directory(&config.repo)?;
    let (replies, outgoing) = channel::sync_channel(REPLY_QUEUE);
    let writer = thread::Builder::new()
        .name("snout-ipfs-out".into())
        .spawn(move || write_replies(&mut output, &outgoing));
    let (sender, requests) = tokio::sync::mpsc::channel(REQUEST_QUEUE);
    let reader = thread::Builder::new()
        .name("snout-ipfs-in".into())
        .spawn(move || read_requests(input, &sender))
        .map(drop);
    served(config, runtime(), writer, reader, replies, requests)
}

// The threads end once the node is gone: the writer when the replies close, the
// reader at its next request.
fn served(
    config: &Config,
    runtime: io::Result<tokio::runtime::Runtime>,
    writer: io::Result<thread::JoinHandle<()>>,
    reader: io::Result<()>,
    replies: SyncSender<Vec<u8>>,
    requests: tokio::sync::mpsc::Receiver<Vec<u8>>,
) -> io::Result<()> {
    let (runtime, writer) = (runtime?, writer?);
    reader?;
    let outcome = runtime.block_on(async {
        let mut node = Node::start(config, Some(replies), None)?;
        let peer = node.swarm.local_peer_id().to_string();
        node.reply(0, &Reply::Ready { peer });
        node.run(Some(requests), None).await
    });
    drop(runtime);
    let _ = writer.join();
    outcome
}

/// Runs a hub until `stop` is set. It prints `peer ID`, then `listen ADDRESS`
/// for each address it listens on, to `out`. The repository is created private,
/// and locked for this process.
///
/// # Errors
/// Fails when the repository is not private or is in use, or when the sockets
/// or the runtime cannot be set up.
pub fn hub(config: &Config, stop: &AtomicBool, out: &mut dyn Write) -> io::Result<()> {
    let _lock = hub_lock(&config.repo)?;
    hub_on(runtime(), config, stop, out)
}

fn hub_lock(repo: &Path) -> io::Result<std::fs::File> {
    std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o700)
        .create(repo)?;
    private::directory(repo)?;
    let lock = private::open(
        &repo.join("hub.lock"),
        OpenOptions::new().create(true).read(true).write(true),
    )?;
    lock.try_lock().map_err(hub_in_use)?;
    Ok(lock)
}

fn hub_in_use(_: std::fs::TryLockError) -> io::Error {
    io::Error::other("another hub uses this repository")
}

fn hub_on(
    runtime: io::Result<tokio::runtime::Runtime>,
    config: &Config,
    stop: &AtomicBool,
    out: &mut dyn Write,
) -> io::Result<()> {
    runtime?.block_on(async {
        writeln!(
            out,
            "peer {}",
            identity(&config.repo)?.public().to_peer_id()
        )?;
        out.flush()?;
        let mut node = Node::start(config, None, Some(out))?;
        node.run(None, Some(stop)).await
    })
}

#[cfg(test)]
mod paths;

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn block_messages_round_trip_and_refuse_malformed_bytes() {
        let request = BlockRequest {
            digest: [7; 32],
            offset: 70_000,
        };
        assert_eq!(
            BlockRequest::decode(&request.encode()).expect("request"),
            request
        );
        assert!(BlockRequest::decode(&[0; 35]).is_err());
        assert!(BlockRequest::decode(&[0; 37]).is_err());
        for response in [
            BlockResponse::Missing,
            BlockResponse::Found {
                total: 9,
                chunk: vec![1, 2, 3],
            },
        ] {
            assert_eq!(
                BlockResponse::decode(&response.encode()).expect("response"),
                response
            );
        }
        for bad in [&[][..], &[0, 0], &[1, 0, 0], &[2]] {
            assert!(BlockResponse::decode(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn stored_ports_are_two_unprivileged_numbers() {
        assert_eq!(stored_ports(b"4001 4002\n"), Some((4001, 4002)));
        for bad in [
            &b"4001"[..],
            b"4001 4002 4003",
            b"80 4002",
            b"4001 +4002",
            b"4001 70000",
            b"\xff",
        ] {
            assert_eq!(stored_ports(bad), None, "{bad:?}");
        }
        assert!(fresh_ports(Err(io::Error::other("tcp")), UdpSocket::bind("127.0.0.1:0")).is_err());
        assert!(
            fresh_ports(
                TcpListener::bind("127.0.0.1:0"),
                Err(io::Error::other("udp"))
            )
            .is_err()
        );
    }

    #[test]
    fn addresses_name_their_peer_and_circuits_drop_the_own_id() {
        let peer = PeerId::random();
        let relay = PeerId::random();
        let plain: Multiaddr = "/ip4/192.0.2.1/tcp/4001".parse().expect("address");
        assert_eq!(peer_of(&plain), None);
        assert_eq!(peer_of(&Multiaddr::empty()), None);
        let full = plain.clone().with(Protocol::P2p(peer));
        assert_eq!(peer_of(&full), Some(peer));
        assert!(!circuit(&full));
        let listen = plain
            .clone()
            .with(Protocol::P2p(relay))
            .with(Protocol::P2pCircuit)
            .with(Protocol::P2p(peer));
        assert!(circuit(&listen));
        assert_eq!(
            announced(&listen),
            plain.with(Protocol::P2p(relay)).with(Protocol::P2pCircuit)
        );
        assert_eq!(announced(&announced(&listen)), announced(&listen));
        assert!(named(
            &"/dnsaddr/bootstrap.libp2p.io".parse().expect("name")
        ));
        assert!(!named(&full));
        assert_eq!(default_bootstrap().len(), DEFAULT_BOOTSTRAP.len());
    }
}
