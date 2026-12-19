// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

#[path = "common/config.rs"]
mod config;
#[path = "common/paths.rs"]
mod paths;

use snoutwire::build::Tunnel;
use snoutwire_config::Config;
use snoutwire_core::{
    Frame, FramePool, Func, Hlc, HybridClock, MAX_FRAME_LEN, NS_PER_MS, SharedClock, VecEmitter,
};
use snoutwire_crypto::{
    CHACHA20_POLY1305_OVERHEAD, CRYPTO_HEADER_LEN, ChaCha20Poly1305Cipher, Encrypt,
};
use snoutwire_fragmenter::config::FAIRWAY_TAG_LEN;
use snoutwire_fragmenter::layout::{MAX_DATAGRAM_SIZE, MAX_FRAGMENT_SIZE};
use snoutwire_fragmenter::{Fragment, FragmentConfig, Tag};
use snoutwire_heartbeat::{Kind, Message, VERSION};
use snoutwire_nic_hal::{DatagramEndpoint, MemoryHandle, MemoryPort};
use snoutwire_protect::{QcldpcProtect, qcldpc::TRAILER_LEN};
use std::io::{self, ErrorKind};

type TestTunnel = Tunnel<Scripted, Scripted>;

// Largest fragment on the wire: the fragment, then the AEAD header and tag,
// then the QC-LDPC trailer, then the fairway tag.
const MAX_WIRE_LEN: usize = MAX_FRAGMENT_SIZE
    + CRYPTO_HEADER_LEN
    + CHACHA20_POLY1305_OVERHEAD
    + TRAILER_LEN
    + FAIRWAY_TAG_LEN;

// A port whose receive or send always fails with the chosen kind.
struct Scripted {
    port: MemoryPort,
    receive: Option<ErrorKind>,
    send: Option<ErrorKind>,
}

impl DatagramEndpoint for Scripted {
    fn receive(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        match self.receive {
            Some(kind) => Err(kind.into()),
            None => self.port.receive(bytes),
        }
    }

    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        match self.send {
            Some(kind) => Err(kind.into()),
            None => self.port.send(bytes),
        }
    }
}

// Returns the scripted port and the test-side handle of its link.
fn scripted(receive: Option<ErrorKind>, send: Option<ErrorKind>) -> (Scripted, MemoryHandle) {
    let (port, _far) = MemoryPort::pair(2048);
    let handle = port.handle();
    (
        Scripted {
            port,
            receive,
            send,
        },
        handle,
    )
}

fn build_with<I: DatagramEndpoint, O: DatagramEndpoint>(
    config: &Config,
    inner: I,
    outer: O,
) -> Tunnel<I, O> {
    Tunnel::with_endpoints(config, inner, outer, SharedClock::default()).expect("tunnel")
}

// The two ends use mirrored stream ids, so each one can open what the other seals.
fn swapped(config: &Config) -> Config {
    let mut config = config.clone();
    std::mem::swap(
        &mut config.encrypt.stream_id,
        &mut config.encrypt.peer_stream_id,
    );
    config
}

fn tunnel(config: &Config, reverse: bool) -> (TestTunnel, MemoryHandle, MemoryHandle, SharedClock) {
    let config = if reverse {
        swapped(config)
    } else {
        config.clone()
    };
    let (inner, client) = scripted(None, None);
    let (outer, wire) = scripted(None, None);
    let clock = SharedClock::default();
    let tunnel = Tunnel::with_endpoints(&config, inner, outer, clock.clone()).expect("tunnel");
    (tunnel, client, wire, clock)
}

fn config_with_max(max_datagram: usize) -> Config {
    let mut config = config::memory_config().expect("config");
    config.fragmenter.max_datagram = max_datagram;
    config
}

fn packet(len: usize) -> Vec<u8> {
    let mut bytes = vec![0x5a; len];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    bytes
}

fn transfer(source: &MemoryHandle, dest: &MemoryHandle) -> Vec<Vec<u8>> {
    let packets = source.drain();
    for bytes in &packets {
        dest.inject(bytes).expect("wire queue");
    }
    packets
}

fn metric<I: DatagramEndpoint, O: DatagramEndpoint>(
    tunnel: &Tunnel<I, O>,
    node: &str,
    name: &str,
) -> u64 {
    tunnel
        .stats()
        .iter()
        .filter(|snapshot| snapshot.name == node)
        .flat_map(|snapshot| snapshot.metrics.iter())
        .filter(|(metric, _)| metric == name)
        .map(|(_, value)| value)
        .sum()
}

fn dropped<I: DatagramEndpoint, O: DatagramEndpoint>(tunnel: &Tunnel<I, O>) -> u64 {
    tunnel
        .stats()
        .iter()
        .flat_map(|node| node.metrics.iter())
        .filter(|(name, _)| name.starts_with("dropped"))
        .map(|(_, value)| value)
        .sum()
}

fn stage<F: Func>(func: &mut F, frames: Vec<Frame>) -> Vec<Frame> {
    let mut out = VecEmitter::new();
    for frame in frames {
        func.apply(0, frame, &mut out);
    }
    func.tick(0, &mut out);
    out.drain()
}

// Seals a plaintext the way a peer does, so the receiver authenticates it and
// the bytes reach the heartbeat parser.
fn seal(config: &Config, plain: &[u8]) -> Vec<Vec<u8>> {
    let fragment_config = FragmentConfig {
        max_datagram: config.fragmenter.max_datagram,
        padding: config.fragmenter.padding,
    };
    let mut fragment = Fragment::new(fragment_config, SharedClock::default()).expect("fragment");
    let key = config.encrypt.key_bytes().expect("key");
    let mut encrypt = Encrypt::new(ChaCha20Poly1305Cipher::new(key, config.encrypt.stream_id));
    let mut protect = QcldpcProtect::new();
    let frame = FramePool::allocate(16)
        .expect("pool")
        .take_from_slice(plain)
        .expect("frame");
    let frames = stage(&mut fragment, vec![frame]);
    let frames = stage(&mut encrypt, frames);
    let frames = stage(&mut protect, frames);
    stage(&mut Tag, frames)
        .iter()
        .map(|frame| frame.as_slice().to_vec())
        .collect()
}

#[test]
fn encrypted_roundtrip_up_to_the_maximum_datagram() {
    for len in [1500, 4000, MAX_DATAGRAM_SIZE] {
        let config = config_with_max(len);
        let (mut a, inner_a, wire_a, _) = tunnel(&config, false);
        let (mut b, inner_b, wire_b, _) = tunnel(&config, true);
        let input = packet(len);
        inner_a.inject(&input).expect("inject");
        a.step(0).expect("send");
        let wire = transfer(&wire_a, &wire_b);
        assert!(wire.len() > 1);
        assert!(wire.iter().all(|bytes| bytes.len() <= MAX_WIRE_LEN));
        assert!(!wire.iter().any(|bytes| bytes == &input));
        for _ in 0..64 {
            b.step(0).expect("receive");
        }
        assert_eq!(inner_b.drain(), vec![input.clone()]);
        assert_eq!(b.peer(0), "up");

        inner_b.inject(&input).expect("return IP");
        b.step(0).expect("send back");
        transfer(&wire_b, &wire_a);
        for _ in 0..64 {
            a.step(0).expect("receive back");
        }
        assert_eq!(inner_a.drain(), vec![input]);
    }
}

#[test]
fn single_flipped_bits_on_the_wire_are_repaired_before_decryption() {
    let config = config_with_max(1500);
    let input = packet(300);
    for bit in [0, 13, 250] {
        let (mut a, inner_a, wire_a, _) = tunnel(&config, false);
        let (mut b, inner_b, wire_b, _) = tunnel(&config, true);
        inner_a.inject(&input).expect("inject");
        a.step(0).expect("send");
        for mut bytes in wire_a.drain() {
            bytes[bit / 8] ^= 1 << (bit % 8);
            wire_b.inject(bytes).expect("damaged wire");
        }
        for _ in 0..64 {
            b.step(0).expect("receive");
        }
        assert_eq!(inner_b.drain(), vec![input.clone()], "bit {bit}");
        assert!(metric(&b, "fairway_inspect", "damaged") > 0, "bit {bit}");
        assert_eq!(metric(&b, "decrypt", "dropped_auth"), 0, "bit {bit}");
    }
}

#[test]
fn unauthenticated_and_replayed_traffic_cannot_refresh_clock_or_liveness() {
    let config = config_with_max(1500);
    let (mut a, _, wire_a, _) = tunnel(&config, false);
    let (mut b, inner_b, wire_b, clock) = tunnel(&config, true);
    a.step(0).expect("heartbeat");
    b.step(0).expect("initial local heartbeat");
    let _ = wire_b.drain();

    let before = clock.last();
    let dropped_before = dropped(&b);
    let plain = Message {
        kind: Kind::Probe,
        sequence: 9,
        hlc: Hlc::new(1, 0),
    }
    .encode();
    wire_b.inject(plain).expect("plain heartbeat");
    b.step(1).expect("drop plaintext");
    assert_eq!(clock.last(), before);
    assert_eq!(b.peer(1), "down");
    assert!(dropped(&b) > dropped_before);

    let packets = transfer(&wire_a, &wire_b);
    b.step(2).expect("authenticated heartbeat");
    assert_eq!(b.peer(2), "up");
    assert!(clock.last() > before);

    let before = clock.last();
    let dropped_before = dropped(&b);
    for bytes in &packets {
        wire_b.inject(bytes).expect("replay");
    }
    b.step(3).expect("drop replay");
    assert_eq!(clock.last(), before);
    assert_eq!(b.peer(3_000_000_002), "down");
    assert!(dropped(&b) > dropped_before);
    assert!(inner_b.drain().is_empty());
}

#[test]
fn heartbeat_sealed_under_another_key_is_dropped_as_unauthenticated() {
    let config = config_with_max(1500);
    let mut other = config.clone();
    other.encrypt.key_file = paths::temp_dir("other-key").expect("dir").join("key");
    std::fs::write(&other.encrypt.key_file, [0x72; 32]).expect("key");
    let (mut a, _, wire_a, _) = tunnel(&other, false);
    let (mut b, _, wire_b, clock) = tunnel(&config, true);
    a.step(0).expect("heartbeat under another key");
    b.step(0).expect("initial local heartbeat");
    let _ = wire_b.drain();
    let before = clock.last();
    transfer(&wire_a, &wire_b);
    b.step(1).expect("drop unkeyed heartbeat");
    assert!(metric(&b, "decrypt", "dropped_auth") > 0);
    assert_eq!(metric(&b, "decrypt", "decrypted"), 0);
    assert_eq!(clock.last(), before);
    assert_eq!(b.peer(1), "down");
}

#[test]
fn reflected_ciphertexts_are_not_accepted() {
    let config = config_with_max(1500);
    let (mut a, _, wire, clock) = tunnel(&config, false);
    a.step(0).expect("heartbeat");
    let before = clock.last();
    for bytes in wire.drain() {
        wire.inject(bytes).expect("reflect");
    }
    a.step(1).expect("reject");
    assert_eq!(clock.last(), before);
    assert_eq!(a.peer(1), "down");
}

#[test]
fn an_authenticated_heartbeat_that_does_not_decode_is_dropped() {
    let config = config_with_max(1500);
    let (mut b, _, wire_b, _) = tunnel(&config, true);
    let dropped_before = dropped(&b);
    // The version byte is right, so the frame is authenticated, but the kind is not.
    // Authentication lets the frame advance the clock, but not liveness.
    let mut undecodable = [VERSION; 22];
    undecodable[1] = 0;
    for bytes in seal(&config, &undecodable) {
        wire_b.inject(bytes).expect("wire");
    }
    b.step(1).expect("drop undecodable heartbeat");
    assert_eq!(b.peer(1), "down");
    assert!(dropped(&b) > dropped_before);
}

#[test]
fn an_authenticated_datagram_that_is_not_ip_is_dropped() {
    let config = config_with_max(1500);
    let (mut b, inner_b, wire_b, _) = tunnel(&config, true);
    for bytes in seal(&config, &[0u8; 22]) {
        wire_b.inject(bytes).expect("wire");
    }
    b.step(0).expect("drop non-IP datagram");
    assert_eq!(dropped(&b), 1);
    assert!(inner_b.drain().is_empty());
}

fn packet6(len: usize) -> Vec<u8> {
    let mut bytes = vec![0x5a; len];
    bytes[0] = 0x60;
    bytes[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
    bytes
}

#[test]
fn ipv6_datagrams_are_tunnelled_and_inconsistent_ones_are_dropped() {
    let config = config_with_max(1500);
    let (mut a, inner_a, wire_a, _) = tunnel(&config, false);
    let (mut b, inner_b, wire_b, _) = tunnel(&config, true);
    let input = packet6(1200);
    inner_a.inject(&input).expect("inject");
    let mut short = packet6(1200);
    short[4..6].copy_from_slice(&7u16.to_be_bytes());
    inner_a.inject(short).expect("inject inconsistent");
    inner_a.inject(vec![0x60; 39]).expect("inject truncated");
    a.step(0).expect("send");
    assert_eq!(dropped(&a), 2);
    transfer(&wire_a, &wire_b);
    for _ in 0..64 {
        b.step(0).expect("receive");
    }
    assert_eq!(inner_b.drain(), vec![input]);
}

#[test]
fn round_trip_time_is_measured_on_the_local_clock() {
    let config = config_with_max(1500);
    let (mut a, _, wire_a, _) = tunnel(&config, false);
    let (mut b, _, wire_b, _) = tunnel(&config, true);
    a.step(0).expect("probe");
    transfer(&wire_a, &wire_b);
    b.step(0).expect("echo");
    transfer(&wire_b, &wire_a);
    a.step(500 * NS_PER_MS).expect("echo received");
    assert_eq!(a.rtt_ns(), Some(500 * NS_PER_MS));
    assert_eq!(metric(&a, "tunnel", "echoes_received"), 1);
    assert_eq!(metric(&a, "tunnel", "probes_lost"), 0);
}

#[test]
fn a_probe_without_an_echo_is_lost_and_its_late_echo_is_ignored() {
    let config = config_with_max(1500);
    let (mut a, _, wire_a, _) = tunnel(&config, false);
    let (mut b, _, wire_b, _) = tunnel(&config, true);
    a.step(0).expect("probe");
    transfer(&wire_a, &wire_b);
    b.step(0).expect("echo held back");
    let held = wire_b.drain();
    for at in [1000, 2000, 3000] {
        a.step(at * NS_PER_MS).expect("timeout");
    }
    assert_eq!(metric(&a, "tunnel", "probes_lost"), 1);
    for bytes in &held {
        wire_a.inject(bytes).expect("late echo");
    }
    a.step(3001 * NS_PER_MS).expect("late echo");
    assert_eq!(a.rtt_ns(), None);
    assert_eq!(metric(&a, "tunnel", "echoes_received"), 0);
}

#[test]
fn malformed_datagrams_are_dropped_and_counted() {
    let config = config_with_max(1500);
    let (mut a, inner_a, _, _) = tunnel(&config, false);
    inner_a.inject(vec![0u8; 20]).expect("not IP");
    inner_a
        .inject(packet(1501))
        .expect("over the datagram limit");
    a.step(0).expect("drop both");
    assert_eq!(dropped(&a), 2);

    let (mut b, _, wire_b, _) = tunnel(&config, true);
    wire_b
        .inject(vec![0x45; MAX_FRAME_LEN + 1])
        .expect("oversized frame");
    b.step(0).expect("drop oversized frame");
    assert_eq!(dropped(&b), 1);
}

#[test]
fn outer_receive_errors_are_dropped_when_invalid_and_fatal_otherwise() {
    let config = config_with_max(1500);
    for (kind, fatal) in [
        (ErrorKind::InvalidData, false),
        (ErrorKind::PermissionDenied, true),
    ] {
        let (inner, _) = scripted(None, None);
        let (outer, _) = scripted(Some(kind), None);
        let mut a = build_with(&config, inner, outer);
        let result = a.step(0);
        assert_eq!(result.is_err(), fatal, "{kind:?}");
        if !fatal {
            assert!(dropped(&a) > 0);
        }
    }
}

#[test]
fn inner_receive_errors_are_fatal() {
    let config = config_with_max(1500);
    let (inner, _) = scripted(Some(ErrorKind::PermissionDenied), None);
    let (outer, _) = scripted(None, None);
    let mut a = build_with(&config, inner, outer);
    assert!(a.step(0).is_err());
}

#[test]
fn outer_send_errors_are_dropped_when_transient_and_fatal_otherwise() {
    let config = config_with_max(1500);
    for (kind, fatal) in [
        (ErrorKind::WouldBlock, false),
        (ErrorKind::PermissionDenied, true),
    ] {
        let (inner, _) = scripted(None, None);
        let (outer, _) = scripted(None, Some(kind));
        let mut a = build_with(&config, inner, outer);
        let result = a.step(0);
        assert_eq!(result.is_err(), fatal, "{kind:?}");
        if !fatal {
            assert!(dropped(&a) > 0);
        }
    }
}

#[test]
fn inner_send_errors_are_dropped_when_transient_and_fatal_otherwise() {
    let config = config_with_max(1500);
    for (kind, fatal) in [
        (ErrorKind::WouldBlock, false),
        (ErrorKind::PermissionDenied, true),
    ] {
        let (mut a, inner_a, wire_a, _) = tunnel(&config, false);
        inner_a.inject(packet(1500)).expect("inject");
        a.step(0).expect("send");

        let (inner, _) = scripted(None, Some(kind));
        let (outer, wire_b) = scripted(None, None);
        let mut b = build_with(&swapped(&config), inner, outer);
        transfer(&wire_a, &wire_b);
        let mut result = Ok(());
        for _ in 0..64 {
            result = b.step(0);
            if result.is_err() || dropped(&b) > 0 {
                break;
            }
        }
        assert_eq!(result.is_err(), fatal, "{kind:?}");
        if !fatal {
            assert_eq!(metric(&b, "tunnel", "datagrams_delivered"), 0);
            assert!(dropped(&b) > 0);
        }
    }
}

#[test]
fn missing_key_fails_before_opening_tun() {
    let mut config = config_with_max(1500);
    config.encrypt.key_file = paths::temp_dir("missing").expect("dir").join("absent");
    config.tunnel.name = "must-not-be-opened".into();
    let error = snoutwire::build::build(&config).err().expect("fail closed");
    assert!(matches!(error, snoutwire::AppError::Config(_)));
}

#[test]
fn build_rejects_invalid_config_before_opening_transport() {
    let mut config = config_with_max(1500);
    config.general.frame_pool = 0;
    let error = snoutwire::build::build(&config)
        .err()
        .expect("invalid config");
    assert!(matches!(error, snoutwire::AppError::Config(_)));
}

#[test]
fn build_propagates_tun_open_errors() {
    let mut config = config_with_max(1500);
    config.tunnel.name = "1234567890123456".into();
    config.tunnel.listen = "127.0.0.1:0".parse().expect("ephemeral listen address");

    let error = snoutwire::build::build(&config)
        .err()
        .expect("invalid TUN name");
    assert!(matches!(error, snoutwire::AppError::Io(_)));
}

#[test]
fn with_endpoints_validates_config_and_loads_key() {
    let config = config_with_max(1500);
    let mut invalid = config.clone();
    invalid.fragmenter.max_datagram = 0;
    let (inner, _) = scripted(None, None);
    let (outer, _) = scripted(None, None);
    let error = Tunnel::with_endpoints(&invalid, inner, outer, SharedClock::default())
        .err()
        .expect("invalid config");
    assert!(matches!(error, snoutwire::AppError::Config(_)));

    let mut missing_key = config;
    missing_key.encrypt.key_file = paths::temp_dir("missing-endpoint-key")
        .expect("dir")
        .join("absent");
    let (inner, _) = scripted(None, None);
    let (outer, _) = scripted(None, None);
    let error = Tunnel::with_endpoints(&missing_key, inner, outer, SharedClock::default())
        .err()
        .expect("missing key");
    assert!(matches!(error, snoutwire::AppError::Config(_)));
}

#[test]
fn turn_propagates_heartbeat_clock_exhaustion() {
    let mut exhausted = HybridClock::default();
    exhausted
        .try_observe(Hlc::new(u64::MAX, u64::MAX - 1), 0)
        .expect("advance to terminal stamp");
    let clock = SharedClock::from(exhausted);
    let config = config_with_max(1500);
    let (inner, _) = scripted(None, None);
    let (outer, _) = scripted(None, None);
    let mut tunnel = Tunnel::with_endpoints(&config, inner, outer, clock)
        .expect("construct tunnel around exhausted clock");

    assert!(matches!(
        tunnel.step(0),
        Err(snoutwire::AppError::Heartbeat(_))
    ));
}
