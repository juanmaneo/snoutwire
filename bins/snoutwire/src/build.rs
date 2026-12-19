// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use crate::{
    AppError,
    heartbeat::{Heartbeats, peer_name},
    process_clock::ProcessClock,
};
use snoutwire_config::Config;
use snoutwire_core::{
    Clock, Frame, FramePool, Func, MAX_FRAME_LEN, Metrics, SharedClock, VecEmitter, WallClock,
};
use snoutwire_crypto::{ChaCha20Poly1305Cipher, Decrypt, Encrypt, ReplayWindow};
use snoutwire_fragmenter::{
    DAMAGED_PORT, Fragment, FragmentConfig, INTACT_PORT, Inspect, Reassemble, Tag, fragment_pair,
};
use snoutwire_monitor::NodeSnapshot;
use snoutwire_nic_drivers::{TunEndpoint, UdpEndpoint};
use snoutwire_nic_hal::DatagramEndpoint;
use snoutwire_protect::{QcldpcCheck, QcldpcProtect, QcldpcUnprotect};
use std::io;

const POLL_BUDGET: usize = 32;
const RECEIVE_CAPACITY: usize = 65536;
const _: () = assert!(snoutwire_fragmenter::MAX_DATAGRAM_SIZE <= u16::MAX as usize);

/// One bounded, nonblocking, bidirectional L3 tunnel.
///
/// Send: `fragment -> encrypt -> qcldpc_protect -> fairway_tag -> outer`.
/// Receive: `outer -> fairway_inspect -> (intact: qcldpc_unprotect | damaged: qcldpc_check)
/// -> decrypt -> reassemble -> inner`. Repair runs only on frames the tag rejected,
/// and nothing after `decrypt` is reachable by an unauthenticated frame.
pub struct Tunnel<I, O> {
    inner: I,
    outer: O,
    fragment: Fragment,
    encrypt: Encrypt<ChaCha20Poly1305Cipher>,
    protect: QcldpcProtect,
    inspect: Inspect,
    unprotect: QcldpcUnprotect,
    check: QcldpcCheck,
    decrypt: Decrypt<ChaCha20Poly1305Cipher>,
    reassemble: Reassemble,
    heartbeats: Heartbeats,
    pub process_clock: ProcessClock,
    pool: &'static FramePool,
    max_datagram: usize,
    received: u64,
    delivered: u64,
    sent: u64,
    dropped: u64,
    buffer: Vec<u8>,
}

pub fn build(config: &Config) -> Result<Tunnel<TunEndpoint, UdpEndpoint>, AppError> {
    crate::runtime::validate_config(config)?;
    // Check the key before opening or altering any OS interface.
    let key = config.encrypt.key_bytes()?;
    let outer = UdpEndpoint::open(config.tunnel.listen, config.tunnel.peer)?;
    let mtu = config.fragmenter.max_datagram as u16;
    let inner = TunEndpoint::open(
        &config.tunnel.name,
        config.tunnel.address,
        config.tunnel.prefix,
        mtu,
    )?;
    Tunnel::with_key(config, inner, outer, SharedClock::default(), key)
}

impl<I: DatagramEndpoint, O: DatagramEndpoint> Tunnel<I, O> {
    /// Memory tests use the same key provisioning and full transport pipeline.
    pub fn with_endpoints(
        config: &Config,
        inner: I,
        outer: O,
        clock: SharedClock,
    ) -> Result<Self, AppError> {
        crate::runtime::validate_config(config)?;
        Self::with_key(config, inner, outer, clock, config.encrypt.key_bytes()?)
    }

    fn with_key(
        config: &Config,
        inner: I,
        outer: O,
        clock: SharedClock,
        mut key: [u8; 32],
    ) -> Result<Self, AppError> {
        let fragment_config = FragmentConfig {
            max_datagram: config.fragmenter.max_datagram,
            padding: config.fragmenter.padding,
        };
        let replay =
            ReplayWindow::new(config.encrypt.replay_window as usize).map_err(crypto_error)?;
        let encrypt = Encrypt::new(ChaCha20Poly1305Cipher::new(key, config.encrypt.stream_id));
        let decrypt = Decrypt::new(
            ChaCha20Poly1305Cipher::new(key, config.encrypt.peer_stream_id)
                .with_replay_window(replay),
        );
        key.fill(0);
        let (fragment, reassemble) =
            fragment_pair(fragment_config, clock.clone()).map_err(fragment_error)?;
        let process_clock = ProcessClock::new(clock);
        Ok(Self {
            inner,
            outer,
            fragment,
            encrypt,
            protect: QcldpcProtect::new(),
            inspect: Inspect::new(),
            unprotect: QcldpcUnprotect::new(),
            check: QcldpcCheck::new(),
            decrypt,
            reassemble,
            heartbeats: Heartbeats::new(&config.heartbeat, process_clock.clone()),
            process_clock,
            pool: FramePool::allocate(config.general.frame_pool as usize)?,
            max_datagram: config.fragmenter.max_datagram,
            received: 0,
            delivered: 0,
            sent: 0,
            dropped: 0,
            buffer: vec![0; RECEIVE_CAPACITY],
        })
    }

    /// Bounded work per turn keeps signals, heartbeats and live stats responsive.
    /// `now_ns` drives scheduling and liveness only. HLC stamps always take wall
    /// time, because the two hosts must share one physical time domain.
    pub fn step(&mut self, now_ns: u64) -> Result<(), AppError> {
        let mut buffer = std::mem::take(&mut self.buffer);
        let result = self.turn(&mut buffer, now_ns);
        self.buffer = buffer;
        result
    }

    fn turn(&mut self, buffer: &mut [u8], now_ns: u64) -> Result<(), AppError> {
        let mut outbound = Vec::new();
        if let Some(heartbeat) = self.heartbeats.due(now_ns)? {
            outbound.extend(self.admit(&heartbeat));
        }
        for _ in 0..POLL_BUDGET {
            match self.inner.receive(buffer) {
                Ok(len) if len <= self.max_datagram && valid_ip(&buffer[..len]) => {
                    outbound.extend(self.admit(&buffer[..len]))
                }
                Ok(_) => self.dropped = self.dropped.saturating_add(1),
                Err(e) if transient(&e) => break,
                Err(e) => return Err(e.into()),
            }
        }
        self.send(outbound, now_ns)?;

        let mut inbound = Vec::new();
        for _ in 0..POLL_BUDGET {
            match self.outer.receive(buffer) {
                Ok(len) => {
                    self.received = self.received.saturating_add(1);
                    if len <= MAX_FRAME_LEN {
                        inbound.extend(self.admit(&buffer[..len]));
                    } else {
                        self.dropped = self.dropped.saturating_add(1);
                    }
                }
                Err(e) if transient(&e) => break,
                Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                    self.dropped = self.dropped.saturating_add(1)
                }
                Err(e) => return Err(e.into()),
            }
        }
        self.receive(inbound, now_ns)?;
        // Echoes leave in the turn that received their probe, so the round trip
        // is not padded by a turn of delay.
        let echoes = self.heartbeats.take_echoes();
        let replies = echoes.iter().filter_map(|echo| self.admit(echo)).collect();
        self.send(replies, now_ns)
    }

    // Pool exhaustion is a drop, not a failure of the tunnel.
    fn admit(&mut self, bytes: &[u8]) -> Option<Frame> {
        match self.pool.take_from_slice(bytes) {
            Ok(frame) => Some(frame),
            Err(_) => {
                self.dropped = self.dropped.saturating_add(1);
                None
            }
        }
    }

    fn send(&mut self, datagrams: Vec<Frame>, now_ns: u64) -> Result<(), AppError> {
        let fragments = burst(&mut self.fragment, WallClock.now_ns(), datagrams);
        let sealed = burst(&mut self.encrypt, now_ns, fragments);
        let protected = burst(&mut self.protect, now_ns, sealed);
        let tagged = burst(&mut Tag, now_ns, protected);
        for frame in tagged {
            match self.outer.send(frame.as_slice()) {
                Ok(()) => self.sent = self.sent.saturating_add(1),
                Err(e) if transient(&e) => self.dropped = self.dropped.saturating_add(1),
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    fn receive(&mut self, wire: Vec<Frame>, now_ns: u64) -> Result<(), AppError> {
        let mut inspected = VecEmitter::new();
        for frame in wire {
            self.inspect.apply(now_ns, frame, &mut inspected);
        }
        let intact = inspected.drain_port(INTACT_PORT);
        let damaged = inspected.drain_port(DAMAGED_PORT);
        let mut fragments = burst(&mut self.unprotect, now_ns, intact);
        fragments.extend(burst(&mut self.check, now_ns, damaged));
        let plain = burst(&mut self.decrypt, now_ns, fragments);
        // This is the authentication boundary: neither reassembly's HLC
        // observation nor heartbeat parsing/liveness is reachable before it.
        let datagrams = burst(&mut self.reassemble, WallClock.now_ns(), plain);
        for datagram in datagrams {
            self.deliver(datagram.as_slice(), now_ns)?;
        }
        Ok(())
    }

    fn deliver(&mut self, bytes: &[u8], now_ns: u64) -> Result<(), AppError> {
        if bytes.first() == Some(&snoutwire_heartbeat::VERSION) {
            if self.heartbeats.authenticated(bytes, now_ns).is_err() {
                self.dropped = self.dropped.saturating_add(1);
            }
        } else if bytes.len() <= self.max_datagram && valid_ip(bytes) {
            match self.inner.send(bytes) {
                Ok(()) => self.delivered = self.delivered.saturating_add(1),
                Err(e) if transient(&e) => self.dropped = self.dropped.saturating_add(1),
                Err(e) => return Err(e.into()),
            }
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
        Ok(())
    }

    #[must_use]
    pub fn peer(&self, now_ns: u64) -> &'static str {
        peer_name(self.heartbeats.status(now_ns))
    }

    #[must_use]
    pub fn rtt_ns(&self) -> Option<u64> {
        self.heartbeats.rtt_ns()
    }

    #[must_use]
    pub fn stats(&self) -> Vec<NodeSnapshot> {
        let mut metrics = vec![
            ("datagrams_delivered".into(), self.delivered),
            ("dropped".into(), self.dropped),
            ("pool_available".into(), self.pool.available() as u64),
            ("pool_misses".into(), self.pool.misses()),
        ];
        metrics.extend(self.heartbeats.metrics());
        let mut nodes = vec![NodeSnapshot {
            name: "tunnel".into(),
            received: self.received,
            emitted: self.sent,
            metrics,
        }];
        nodes.push(function_stats("fragment", &self.fragment));
        nodes.push(function_stats("encrypt", &self.encrypt));
        nodes.push(function_stats("qcldpc_protect", &self.protect));
        nodes.push(function_stats("fairway_inspect", &self.inspect));
        nodes.push(function_stats("qcldpc_unprotect", &self.unprotect));
        nodes.push(function_stats("qcldpc_check", &self.check));
        nodes.push(function_stats("decrypt", &self.decrypt));
        nodes.push(function_stats("reassemble", &self.reassemble));
        nodes
    }
}

// Runs one burst through a function: every frame is applied, then the
// function is ticked so that buffered work (QC-LDPC) is released, and the
// frames it emitted are returned in order.
pub(crate) fn burst<F: Func>(func: &mut F, now_ns: u64, frames: Vec<Frame>) -> Vec<Frame> {
    let mut out = VecEmitter::new();
    for frame in frames {
        func.apply(now_ns, frame, &mut out);
    }
    func.tick(now_ns, &mut out);
    out.drain()
}

fn function_stats(name: &str, func: &impl Func) -> NodeSnapshot {
    let mut metrics = Metrics::default();
    func.report(&mut metrics);
    NodeSnapshot {
        name: name.into(),
        received: 0,
        emitted: 0,
        metrics: metrics
            .entries()
            .iter()
            .map(|(name, value)| ((*name).into(), *value))
            .collect(),
    }
}

pub(crate) fn fragment_error(error: snoutwire_fragmenter::FragmenterError) -> AppError {
    AppError::Function {
        function: "fragment",
        reason: error.to_string(),
    }
}

pub(crate) fn crypto_error(error: snoutwire_crypto::CryptoError) -> AppError {
    AppError::Function {
        function: "crypto",
        reason: error.to_string(),
    }
}

pub(crate) fn transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

/// Reject truncation, padding and non-IP input at the L3 boundary.
pub(crate) fn valid_ip(bytes: &[u8]) -> bool {
    match bytes.first().map(|b| b >> 4) {
        Some(4) if bytes.len() >= 20 => {
            let header = usize::from(bytes[0] & 15) * 4;
            header >= 20
                && header <= bytes.len()
                && usize::from(u16::from_be_bytes([bytes[2], bytes[3]])) == bytes.len()
        }
        Some(6) if bytes.len() >= 40 => {
            usize::from(u16::from_be_bytes([bytes[4], bytes[5]])) + 40 == bytes.len()
        }
        _ => false,
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use snoutwire_config::Config;
    use snoutwire_fragmenter::{FragmentConfig, Reassemble};
    use snoutwire_nic_hal::DatagramEndpoint;

    struct IdleEndpoint;

    impl DatagramEndpoint for IdleEndpoint {
        fn receive(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::WouldBlock.into())
        }

        fn send(&mut self, _: &[u8]) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn with_key_reports_replay_fragment_and_pool_construction_failures() {
        let mut config = Config::default();
        config.encrypt.replay_window = 0;
        let error = Tunnel::with_key(
            &config,
            IdleEndpoint,
            IdleEndpoint,
            SharedClock::default(),
            [0; 32],
        )
        .err()
        .expect("invalid replay window");
        assert!(matches!(
            error,
            AppError::Function {
                function: "crypto",
                ..
            }
        ));

        let mut config = Config::default();
        config.fragmenter.max_datagram = 0;
        let error = Tunnel::with_key(
            &config,
            IdleEndpoint,
            IdleEndpoint,
            SharedClock::default(),
            [0; 32],
        )
        .err()
        .expect("invalid fragment config");
        assert!(matches!(
            error,
            AppError::Function {
                function: "fragment",
                ..
            }
        ));

        let invalid_fragment_config = FragmentConfig {
            max_datagram: 0,
            padding: 0,
        };
        let reassembly_error = Reassemble::new(invalid_fragment_config, SharedClock::default())
            .err()
            .expect("invalid reassembly config");
        assert!(matches!(
            fragment_error(reassembly_error),
            AppError::Function {
                function: "fragment",
                ..
            }
        ));

        let mut config = Config::default();
        config.general.frame_pool = 0;
        let error = Tunnel::with_key(
            &config,
            IdleEndpoint,
            IdleEndpoint,
            SharedClock::default(),
            [0; 32],
        )
        .err()
        .expect("empty frame pool");
        assert!(matches!(error, AppError::Core(_)));
    }

    #[test]
    fn idle_endpoint_is_nonblocking_and_accepts_sends() {
        let mut endpoint = IdleEndpoint;
        let error = endpoint
            .receive(&mut [0; 1])
            .expect_err("idle endpoint has no datagram");
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        endpoint
            .send(&[1, 2, 3])
            .expect("idle endpoint accepts sends");
    }

    #[test]
    fn admit_returns_a_frame_when_the_pool_has_capacity() {
        let mut tunnel = Tunnel::with_key(
            &Config::default(),
            IdleEndpoint,
            IdleEndpoint,
            SharedClock::default(),
            [0; 32],
        )
        .expect("tunnel");
        let available = tunnel.pool.available();

        let frame = tunnel.admit(&[1, 2, 3]).expect("pool has capacity");
        assert_eq!(frame.as_slice(), &[1, 2, 3]);
        assert_eq!(tunnel.pool.available(), available - 1);
        assert_eq!(tunnel.dropped, 0);
        drop(frame);
        assert_eq!(tunnel.pool.available(), available);
    }

    #[test]
    fn admit_drops_when_the_frame_pool_is_exhausted() {
        let mut config = Config::default();
        config.general.frame_pool = 1024;
        let mut tunnel = Tunnel::with_key(
            &config,
            IdleEndpoint,
            IdleEndpoint,
            SharedClock::default(),
            [0; 32],
        )
        .expect("tunnel");
        let mut held = Vec::with_capacity(config.general.frame_pool as usize);
        for _ in 0..config.general.frame_pool {
            held.push(tunnel.pool.take_from_slice(&[0]).expect("pool slot"));
        }

        assert!(tunnel.admit(&[1]).is_none());
        assert_eq!(tunnel.dropped, 1);
        drop(held);
    }
}
