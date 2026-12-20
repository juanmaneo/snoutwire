// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! The easy VPN. `init` makes the identity of a node and a group secret, and `up`
//! runs the node. Nodes that hold the same secret find each other over IPFS, through
//! a sandboxed worker process, run a WireGuard-style handshake and carry the traffic of their TUN
//! devices over a UDP mesh. Each datagram is fragmented, and each fragment is
//! encrypted and protected.

pub mod discovery;
mod lan;
pub mod names;
pub mod node;
mod pq;
mod privileges;
pub mod relay;
pub mod state;
pub mod stun;

use std::collections::VecDeque;

use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use snoutwire_config::LogLevel;
use snoutwire_core::{Clock, MAX_FRAME_LEN, MonotonicClock, SharedClock};
use snoutwire_group::MAX_NAME_LEN;
use snoutwire_ipfs::{Managed, Multiaddr};
use snoutwire_nic_hal::{AddressedEndpoint, DatagramEndpoint, TunEndpoint, UdpMesh};

use crate::build::transient;
use crate::error::AppError;
use crate::health::{Change, Health};
use crate::log::Logger;
use crate::runtime::SUPERVISOR_TICK;
use crate::signals::Signals;
use discovery::{Announce, Feed};
use node::{Event, FRAME_POOL, MTU, Node};

pub use state::init;

pub const DEFAULT_DIR: &str = "/etc/snoutwire";
const POLL_BUDGET: usize = 32;
// The subnet of a group is a /16, see `Group::subnet`.
const NETWORK_PREFIX: u8 = 16;

/// The options of `snout up`.
pub struct Up {
    pub dir: PathBuf,
    pub tun: String,
    pub port: u16,
    /// IPFS bootstrap peers; empty means the public IPFS bootstrap nodes.
    pub bootstrap: Vec<Multiaddr>,
    /// The executable that runs `__ipfs-worker`; `None` is the current one.
    pub worker: Option<PathBuf>,
    pub endpoints: Vec<SocketAddr>,
    pub stun: Option<SocketAddr>,
    pub ipv6: bool,
    pub name: Option<String>,
    pub debug: bool,
    /// The `resolvectl` that routes `.snout` lookups to this node; `None` leaves
    /// systemd-resolved alone.
    pub resolved: Option<PathBuf>,
}

/// Runs the node until SIGINT or SIGTERM. After device setup, irreversibly drops
/// the calling thread's Linux capabilities; future workers/children inherit this.
/// Embedders must not start it from a thread that needs further privileged setup.
pub fn up(options: &Up, signals: &Signals, out: &mut dyn Write) -> Result<(), AppError> {
    up_with_host(options, signals, out, host_name)
}

/// `up`, with the host name read by `host` when the options give no name. The reader
/// is a parameter so that its failure can be driven, as `run_command` does for signals.
pub fn up_with_host(
    options: &Up,
    signals: &Signals,
    out: &mut dyn Write,
    host: fn() -> Result<String, AppError>,
) -> Result<(), AppError> {
    privileges::ensure_supported().map_err(|error| {
        AppError::vpn(format!("cannot run the easy VPN on this platform: {error}"))
    })?;
    let name = match &options.name {
        Some(name) => name.clone(),
        None => host()?,
    };
    if name.len() > MAX_NAME_LEN {
        return Err(AppError::vpn(format!(
            "the name is longer than {MAX_NAME_LEN} bytes"
        )));
    }
    let (identity, group, signer) = state::load_with_signer(&options.dir)?;
    let _identity_lock = state::lock(&options.dir)?;
    let revocations = state::revocations(&options.dir)?;
    let keypair = state::load_rosenpass(&options.dir)?;
    let public = identity.public();
    #[allow(clippy::expect_used)] // Only a pool of zero frames fails, and the constant is not zero.
    let mut node = Node::new_post_quantum(
        group.clone(),
        identity,
        &keypair,
        SharedClock::default(),
        FRAME_POOL,
    )
    .expect("the frame pool is not empty");
    for key in revocations {
        node.revoke(key);
    }
    node.enable_ipv6(options.ipv6);
    node.enable_relay();
    let address = node.address();
    let tun = if options.ipv6 {
        TunEndpoint::open_dual(
            &options.tun,
            address,
            NETWORK_PREFIX,
            node.address_v6(),
            64,
            MTU,
        )
    } else {
        TunEndpoint::open_ipv4(&options.tun, address, NETWORK_PREFIX, MTU)
    };
    let mut tun = tun.map_err(|error| {
        AppError::vpn(format!(
            "cannot create the TUN device {}: {error} (this needs root)",
            options.tun
        ))
    })?;
    let mut udp =
        UdpMesh::bind(SocketAddr::from(([0, 0, 0, 0], options.port))).map_err(|error| {
            AppError::vpn(format!("cannot bind UDP port {}: {error}", options.port))
        })?;
    // Port 53 and systemd-resolved need the setup privileges; names are optional,
    // so their failures are logged rather than fatal.
    let resolver =
        names::Resolver::bind(SocketAddr::from((address, names::PORT)), node.entry(&name));
    let registered = resolver
        .as_ref()
        .ok()
        .zip(options.resolved.as_ref())
        .map(|(_, program)| names::register(program, tun.name(), address));
    privileges::restrict()
        .map_err(|error| AppError::vpn(format!("cannot drop VPN setup privileges: {error}")))?;
    // The worker starts only after the setup capabilities have been dropped.
    let repo = options.dir.join("ipfs");
    let args = worker_args(
        &repo,
        &format!("{}/{NETWORK_PREFIX}", group.subnet()),
        &format!(
            "{}/64",
            std::net::Ipv6Addr::from(u128::from(node.address_v6()) & (u128::MAX << 64))
        ),
        &options.bootstrap,
    );
    let program = match &options.worker {
        Some(program) => program.clone(),
        None => std::env::current_exe()?,
    };
    let managed = Managed::start(&repo, &program, &args).map_err(AppError::vpn)?;
    let ipfs = managed.client();
    let reference = key_reference(ipfs.add(keypair.public()), keypair.public())?;
    // Port 0 asks the system for a port, and the announcement needs the one it got.
    let port = udp.local_addr().map_or(options.port, |local| local.port());
    let level = if options.debug {
        LogLevel::Debug
    } else {
        LogLevel::Info
    };
    let mut log = Logger::new(out, level, &name);
    log.info(format_args!(
        "group {}; address {address} on {}; UDP {port}",
        state::fingerprint(&group),
        tun.name(),
    ));
    if options.ipv6 {
        log.info(format_args!("IPv6 {} on {}", node.address_v6(), tun.name()));
    }
    let resolver = names::started(&mut log, resolver, registered);
    let observed = std::sync::Arc::default();
    if let Some(server) = options.stun {
        node.enable_stun(server, std::sync::Arc::clone(&observed));
    }
    let (sender, feed) = mpsc::sync_channel(256);
    let relay = relay::Relay::start(ipfs.clone(), group.clone(), signer.clone(), sender.clone());
    let announce = Announce {
        public,
        signer,
        name: name.clone(),
        port,
        extra: options.endpoints.clone(),
        observed,
        rosenpass: Some(reference),
    };
    discovery::rendezvous(ipfs.clone(), group.clone(), sender.clone());
    discovery::start(ipfs, group, announce, sender);
    run_supervised(
        &mut node,
        &mut tun,
        &mut udp,
        &feed,
        signals,
        &mut log,
        &mut Services {
            managed: Some(managed),
            relay: Some(relay),
            resolver,
            ..Services::default()
        },
    )
}

// Where peers fetch the Rosenpass public key, once the worker has stored it.
fn key_reference(
    cid: Result<String, snoutwire_ipfs::IpfsError>,
    public: &[u8],
) -> Result<snoutwire_group::KeyReference, AppError> {
    cid.map_err(AppError::vpn)
        .map(|cid| snoutwire_group::KeyReference {
            cid,
            fingerprint: snoutwire_rosenpass::fingerprint(public),
        })
}

// The command line of the IPFS worker: this process as its parent, its repository,
// the tunnel's networks that it must neither use nor reveal, and its bootstrap peers.
fn worker_args(
    repo: &std::path::Path,
    ipv4: &str,
    ipv6: &str,
    bootstrap: &[Multiaddr],
) -> Vec<std::ffi::OsString> {
    let mut args: Vec<std::ffi::OsString> = vec![
        "__ipfs-worker".into(),
        "--parent".into(),
        std::process::id().to_string().into(),
        "--repo".into(),
        repo.into(),
        "--exclude".into(),
        ipv4.into(),
        "--exclude".into(),
        ipv6.into(),
    ];
    for peer in bootstrap {
        args.extend(["--bootstrap".into(), peer.to_string().into()]);
    }
    args
}

/// Runs the node loop until `signals.stop` is raised. It takes in the discovery
/// feed, the TUN device and the mesh socket, and sends what the node emits. A read
/// that fails for good ends the loop; a send that fails is logged, and the loop goes on.
pub fn run(
    node: &mut Node,
    tun: &mut dyn DatagramEndpoint,
    udp: &mut dyn AddressedEndpoint,
    feed: &Receiver<Feed>,
    signals: &Signals,
    log: &mut Logger<'_>,
) -> Result<(), AppError> {
    run_supervised(node, tun, udp, feed, signals, log, &mut Services::default())
}

#[derive(Default)]
struct Services {
    managed: Option<Managed>,
    relay: Option<relay::Relay>,
    resolver: Option<names::Resolver>,
    restart: RestartBudget,
}

#[derive(Default)]
struct RestartBudget {
    attempts: VecDeque<Instant>,
    next: Option<Instant>,
}

impl RestartBudget {
    fn due(&mut self, now: Instant) -> Result<bool, AppError> {
        while self
            .attempts
            .front()
            .is_some_and(|at| now.duration_since(*at) >= Duration::from_secs(60))
        {
            self.attempts.pop_front();
        }
        if self.next.is_some_and(|next| now < next) {
            return Ok(false);
        }
        if self.attempts.len() >= 5 {
            return Err(AppError::vpn(
                "managed IPFS crashed repeatedly (five restart attempts in 60 seconds); inspect ipfs/snoutwire.log",
            ));
        }
        self.attempts.push_back(now);
        self.next = Some(now + Duration::from_secs(2));
        Ok(true)
    }
}

impl Services {
    fn supervise(&mut self, log: &mut Logger<'_>) -> Result<(), AppError> {
        if let Some(managed) = self.managed.as_mut()
            && let Err(error) = managed.check_running()
            && self.restart.due(Instant::now())?
        {
            log.warn(format_args!("{error}; restarting managed IPFS"));
            restarted(log, managed.restart());
        }
        Ok(())
    }
}

fn restarted(log: &mut Logger<'_>, outcome: io::Result<()>) {
    match outcome {
        Ok(()) => log.info(format_args!(
            "managed IPFS restarted; discovery and relay are reconnecting"
        )),
        Err(error) => log.warn(format_args!("managed IPFS restart failed: {error}")),
    }
}

fn run_supervised(
    node: &mut Node,
    tun: &mut dyn DatagramEndpoint,
    udp: &mut dyn AddressedEndpoint,
    feed: &Receiver<Feed>,
    signals: &Signals,
    log: &mut Logger<'_>,
    services: &mut Services,
) -> Result<(), AppError> {
    let clock = MonotonicClock::new();
    let mut buffer = vec![0u8; MAX_FRAME_LEN];
    let mut udp_send = Health::default();
    let mut tun_write = Health::default();
    while !signals.stop.load(Ordering::Relaxed) {
        services.supervise(log)?;
        let now = clock.now_ns();
        for item in feed.try_iter().take(POLL_BUDGET) {
            match item {
                Feed::Announcement(announcement) => node.learn(announcement),
                Feed::PostQuantum(announcement, key) => node.learn_post_quantum(announcement, key),
                Feed::Relayed(packet) => node.from_relay(now, packet),
                Feed::Problem(text) => log.warn(format_args!("{text}")),
                Feed::Recovered(text) => log.info(format_args!("{text}")),
            }
        }
        node.tick(now);
        read_tun(node, tun, &mut buffer, now)?;
        read_udp(node, udp, &mut buffer, now)?;
        for (to, frame) in node.take_outbound() {
            if to.port() == 0 {
                if let Some(relay) = services.relay.as_mut() {
                    relay.enqueue(node, now, to, frame.as_slice());
                }
                continue;
            }
            let outcome = udp.send_to(frame.as_slice(), to);
            settle(log, &mut udp_send, "UDP send", outcome);
        }
        if let Some(relay) = services.relay.as_mut() {
            relay.flush(node, now);
        }
        for frame in node.take_tun() {
            let outcome = tun.send(frame.as_slice());
            settle(log, &mut tun_write, "TUN write", outcome);
        }
        if let Some(resolver) = &services.resolver {
            resolver.serve(&|| node.directory());
        }
        let events = node.take_events();
        report(log, events, &|address| node.dns_name(address));
        thread::sleep(SUPERVISOR_TICK);
    }
    log.info(format_args!("stopped"));
    Ok(())
}

// A read that finds nothing ends the turn. Any other failure of the device ends the node.
fn read_tun(
    node: &mut Node,
    tun: &mut dyn DatagramEndpoint,
    buffer: &mut [u8],
    now_ns: u64,
) -> Result<(), AppError> {
    let mut datagrams = Vec::new();
    for _ in 0..POLL_BUDGET {
        match tun.receive(buffer) {
            Ok(len) => datagrams.extend(node.frame(&buffer[..len])),
            Err(error) if transient(&error) => break,
            Err(error) => return Err(error.into()),
        }
    }
    node.from_tun(now_ns, datagrams);
    Ok(())
}

// A packet that is too large for the buffer cannot be a tunnel packet, so it is skipped.
fn read_udp(
    node: &mut Node,
    udp: &mut dyn AddressedEndpoint,
    buffer: &mut [u8],
    now_ns: u64,
) -> Result<(), AppError> {
    let mut packets = Vec::new();
    for _ in 0..POLL_BUDGET {
        match udp.receive_from(buffer) {
            Ok((_, from)) if from.port() == 0 => {}
            Ok((len, from)) => {
                packets.extend(node.frame(&buffer[..len]).map(|frame| (from, frame)));
            }
            Err(error) if transient(&error) => break,
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {}
            Err(error) => return Err(error.into()),
        }
    }
    node.from_udp(now_ns, packets);
    Ok(())
}

// A full buffer is a drop, not a failure, so only the first failure of a streak
// and its recovery are logged.
fn settle(log: &mut Logger<'_>, health: &mut Health, what: &str, outcome: io::Result<()>) {
    if matches!(&outcome, Err(error) if transient(error)) {
        return;
    }
    match health.record(outcome) {
        Some(Change::Failing(reason)) => log.warn(format_args!("{what} failed: {reason}")),
        Some(Change::Recovered { after }) => {
            log.info(format_args!("{what} works again after {after} failures"));
        }
        None => {}
    }
}

// `dns` gives the name with the key prefix of a peer.
fn report(
    log: &mut Logger<'_>,
    events: Vec<Event>,
    dns: &dyn Fn(std::net::Ipv4Addr) -> Option<String>,
) {
    for event in events {
        match event {
            Event::Found { name, address } => match dns(address) {
                Some(dns) => log.info(format_args!("found {name} at {address} ({dns})")),
                None => log.info(format_args!("found {name} at {address}")),
            },
            Event::Up { name, address, via } => {
                log.info(format_args!("peer {name} ({address}) is UP via {via}"));
            }
            Event::Session { name, via } => {
                log.debug(format_args!("session with {name} installed via {via}"));
            }
            Event::Down { name, address } => {
                log.warn(format_args!(
                    "peer {name} ({address}) is DOWN: no live authenticated session"
                ));
            }
            Event::Refused(reason) => log.warn(format_args!("refused: {reason}")),
            Event::Rejected(reason) => log.debug(format_args!("rejected: {reason}")),
        }
    }
}

fn host_name() -> Result<String, AppError> {
    host_name_from(snoutwire_nic_hal::host_name())
}

// The name is taken from the kernel's text, which must not be empty.
fn host_name_from(text: io::Result<String>) -> Result<String, AppError> {
    let name =
        text.map_err(|error| AppError::vpn(format!("cannot read the host name: {error}")))?;
    let name = name.trim();
    if name.is_empty() {
        return Err(AppError::vpn("the host name is empty; pass --name"));
    }
    Ok(name.to_owned())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn managed_restart_budget_backs_off_caps_crash_loops_and_recovers_after_a_quiet_window() {
        let start = Instant::now();
        let mut budget = RestartBudget::default();
        for second in [0, 2, 4, 6, 8] {
            let now = start + Duration::from_secs(second);
            assert!(budget.due(now).expect("restart permitted"));
            assert!(
                !budget
                    .due(now + Duration::from_millis(1999))
                    .expect("backoff")
            );
        }
        assert!(
            budget
                .due(start + Duration::from_secs(10))
                .expect_err("crash loop")
                .to_string()
                .contains("five restart attempts")
        );
        assert!(
            budget
                .due(start + Duration::from_secs(60))
                .expect("quiet-window recovery")
        );
        assert_eq!(budget.attempts.len(), 5);
    }

    // The lines that the logger wrote, without their timestamps.
    fn messages(out: &[u8]) -> Vec<String> {
        String::from_utf8_lossy(out)
            .lines()
            .map(|line| {
                line.split_once(' ')
                    .map_or(line, |(_, rest)| rest)
                    .to_owned()
            })
            .collect()
    }

    #[test]
    fn settle_logs_the_first_failure_of_a_streak_and_its_recovery() {
        let mut out = Vec::new();
        {
            let mut log = Logger::new(&mut out, LogLevel::Debug, "test");
            let mut health = Health::default();
            let would_block = io::Error::from(io::ErrorKind::WouldBlock);
            settle(&mut log, &mut health, "UDP send", Err(would_block));
            settle(
                &mut log,
                &mut health,
                "UDP send",
                Err(io::Error::other("boom")),
            );
            settle(
                &mut log,
                &mut health,
                "UDP send",
                Err(io::Error::other("boom")),
            );
            settle(&mut log, &mut health, "UDP send", Ok(()));
        }
        assert_eq!(
            messages(&out),
            [
                "WARN test: UDP send failed: boom",
                "INFO test: UDP send works again after 2 failures",
            ]
        );
    }

    #[test]
    fn report_logs_each_event_at_its_level() {
        let address = Ipv4Addr::new(10, 128, 0, 1);
        let via = SocketAddr::from(([198, 51, 100, 31], 7000));
        let mut out = Vec::new();
        {
            let mut log = Logger::new(&mut out, LogLevel::Debug, "test");
            report(
                &mut log,
                vec![
                    Event::Found {
                        name: "a".into(),
                        address,
                    },
                    Event::Found {
                        name: "b".into(),
                        address: Ipv4Addr::new(10, 128, 0, 2),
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
                    Event::Refused("a and b both map to 10.128.0.1".into()),
                    Event::Rejected("packet from 198.51.100.31:7000 names no session".into()),
                ],
                &|found| (found == address).then_some("a-1234.snout".to_owned()),
            );
        }
        assert_eq!(
            messages(&out),
            [
                "INFO test: found a at 10.128.0.1 (a-1234.snout)",
                "INFO test: found b at 10.128.0.2",
                "INFO test: peer a (10.128.0.1) is UP via 198.51.100.31:7000",
                "DEBUG test: session with a installed via 198.51.100.31:7000",
                "WARN test: peer a (10.128.0.1) is DOWN: no live authenticated session",
                "WARN test: refused: a and b both map to 10.128.0.1",
                "DEBUG test: rejected: packet from 198.51.100.31:7000 names no session",
            ]
        );
    }

    #[test]
    fn each_restart_outcome_is_logged_and_supervision_goes_on() {
        let mut out = Vec::new();
        {
            let mut log = Logger::new(&mut out, LogLevel::Debug, "test");
            restarted(&mut log, Ok(()));
            restarted(&mut log, Err(io::Error::other("no worker")));
        }
        assert_eq!(
            messages(&out),
            [
                "INFO test: managed IPFS restarted; discovery and relay are reconnecting",
                "WARN test: managed IPFS restart failed: no worker",
            ]
        );
    }

    #[test]
    fn a_key_the_worker_cannot_store_stops_the_start() {
        let error = key_reference(Err(snoutwire_ipfs::IpfsError::Closed), b"key")
            .expect_err("no reference");
        assert!(matches!(error, AppError::Vpn(_)));
    }

    #[test]
    fn host_name_is_trimmed() {
        assert_eq!(
            host_name_from(Ok(" pc-one\n".into())),
            Ok("pc-one".to_owned())
        );
    }

    #[test]
    fn host_name_must_be_readable_and_not_empty() {
        assert_eq!(
            host_name_from(Ok(" \n".into())),
            Err(AppError::Vpn("the host name is empty; pass --name".into()))
        );
        assert_eq!(
            host_name_from(Err(io::Error::other("no proc"))),
            Err(AppError::Vpn("cannot read the host name: no proc".into()))
        );
    }
}
