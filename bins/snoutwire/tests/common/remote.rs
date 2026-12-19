// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
// A peer of the mesh, built from the crates that the node uses, so that a test
// can play the far end of a handshake and of a session without a second node.
// Its pipeline mirrors the node's: fragment, encrypt, index, protect and tag on
// the way out; the inverse on the way in.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, UNIX_EPOCH};

use snoutwire_core::{Clock, Frame, FramePool, Func, SharedClock, VecEmitter, WallClock};
use snoutwire_crypto::{ChaCha20Poly1305Cipher, Decrypt, Encrypt, ReplayWindow};
use snoutwire_fragmenter::{
    DAMAGED_PORT, DEFAULT_PADDING, Fragment, FragmentConfig, INTACT_PORT, Inspect, Reassemble, Tag,
};
use snoutwire_group::{Announcement, Group};
use snoutwire_handshake::{
    Accepted, Handshake, HandshakeError, Keys, Kind, Pending, StaticKey, timestamp,
};
use snoutwire_protect::{QcldpcCheck, QcldpcProtect, QcldpcUnprotect};

const REPLAY_WINDOW: usize = 2048;
const POOL_FRAMES: usize = 64;

// The stream that each direction of a session uses, as the node assigns them: the
// initiator sends on stream 1 and receives on stream 2, the responder does the reverse.
#[derive(Clone, Copy)]
pub enum Side {
    Initiator,
    Responder,
}

impl Side {
    fn streams(self) -> (u32, u32) {
        match self {
            Self::Initiator => (1, 2),
            Self::Responder => (2, 1),
        }
    }
}

// One session as the remote sees it: the index that its messages carry for the
// node, and the ciphers and reassembly of its two directions.
pub struct Link {
    index: u32,
    encrypt: Encrypt<ChaCha20Poly1305Cipher>,
    decrypt: Decrypt<ChaCha20Poly1305Cipher>,
    reassemble: Reassemble,
}

pub struct Remote {
    group: Group,
    identity: StaticKey,
    handshake: Handshake,
    config: FragmentConfig,
    clock: SharedClock,
    pool: &'static FramePool,
    fragment: Fragment,
    protect: QcldpcProtect,
    unprotect: QcldpcUnprotect,
    check: QcldpcCheck,
    inspect: Inspect,
    stamps: u64,
}

impl Remote {
    /// A peer with a new identity, in `group`.
    pub fn new(group: &Group) -> Self {
        let identity = StaticKey::generate();
        let config = FragmentConfig {
            max_datagram: 1500,
            padding: DEFAULT_PADDING,
        };
        let clock = SharedClock::default();
        Self {
            group: group.clone(),
            handshake: Handshake::new(identity.clone(), group.handshake_key()),
            identity,
            fragment: Fragment::new(config.clone(), clock.clone()).expect("valid fragment config"),
            config,
            clock,
            pool: FramePool::allocate(POOL_FRAMES).expect("a non-empty pool"),
            protect: QcldpcProtect::new(),
            unprotect: QcldpcUnprotect::new(),
            check: QcldpcCheck::new(),
            inspect: Inspect::new(),
            stamps: 0,
        }
    }

    pub fn public(&self) -> [u8; 32] {
        self.identity.public()
    }

    /// The virtual address that the group gives this peer.
    pub fn address(&self) -> Ipv4Addr {
        self.group.address(&self.public())
    }

    /// Admits `public` to start sessions with this peer.
    pub fn admit(&mut self, public: [u8; 32]) {
        self.handshake.admit(public);
    }

    pub fn announcement(
        &self,
        endpoints: Vec<SocketAddr>,
        name: &str,
        stamp_ms: u64,
    ) -> Announcement {
        Announcement {
            public: self.public(),
            name: name.to_owned(),
            endpoints,
            stamp_ms,
            rosenpass: None,
        }
    }

    pub fn classify(&self, bytes: &[u8]) -> Option<Kind> {
        self.handshake.classify(bytes)
    }

    /// Starts a session with `peer`. Each call carries a newer timestamp than the last.
    pub fn initiate(&mut self, peer: &[u8; 32], index: u32) -> (Pending, Vec<u8>) {
        self.stamps += 1;
        let stamp = timestamp(UNIX_EPOCH + Duration::from_secs(self.stamps));
        let (pending, message) = self
            .handshake
            .initiate(peer, index, stamp)
            .expect("the peer key is not a low-order point");
        (pending, message.to_vec())
    }

    pub fn accept(&mut self, initiation: &[u8], index: u32) -> Result<Accepted, HandshakeError> {
        self.handshake.accept(initiation, index)
    }

    pub fn complete(&self, pending: &Pending, response: &[u8]) -> Result<Keys, HandshakeError> {
        self.handshake.complete(pending, response)
    }

    /// The link of a session with the keys that the handshake gave this side.
    pub fn link(&self, keys: &Keys, side: Side) -> Link {
        let (send, receive) = side.streams();
        let window = ReplayWindow::new(REPLAY_WINDOW).expect("a power of two");
        Link {
            index: keys.remote_index,
            encrypt: Encrypt::new(ChaCha20Poly1305Cipher::new(keys.send, send)),
            decrypt: Decrypt::new(
                ChaCha20Poly1305Cipher::new(keys.recv, receive).with_replay_window(window),
            ),
            reassemble: Reassemble::new(self.config.clone(), self.clock.clone())
                .expect("valid fragment config"),
        }
    }

    /// The frames that carry `datagram` to the node over `link`.
    pub fn seal(&mut self, link: &mut Link, datagram: &[u8]) -> Vec<Vec<u8>> {
        let now = WallClock.now_ns();
        let frame = self.pool.take_from_slice(datagram).expect("a pool slot");
        let fragments = burst(&mut self.fragment, now, vec![frame]);
        let mut sealed = burst(&mut link.encrypt, now, fragments);
        for frame in &mut sealed {
            frame.insert_slice(0, &link.index.to_le_bytes());
        }
        let protected = burst(&mut self.protect, now, sealed);
        bytes_of(burst(&mut Tag, now, protected))
    }

    /// A frame of `payload` with the protection and the tag, and no session.
    pub fn tagged(&mut self, payload: &[u8]) -> Vec<u8> {
        let now = WallClock.now_ns();
        let frame = self.pool.take_from_slice(payload).expect("a pool slot");
        let protected = burst(&mut self.protect, now, vec![frame]);
        bytes_of(burst(&mut Tag, now, protected))
            .pop()
            .expect("one frame")
    }

    /// The datagrams that `frame` completes for this side of `link`, as the peer
    /// reads them: the tag, the protection and the index are checked before decryption.
    pub fn open(&mut self, link: &mut Link, frame: &[u8]) -> Vec<Vec<u8>> {
        let now = WallClock.now_ns();
        let frame = self.pool.take_from_slice(frame).expect("a pool slot");
        let mut inspected = VecEmitter::new();
        self.inspect.apply(now, frame, &mut inspected);
        let mut wire = burst(&mut self.unprotect, now, inspected.drain_port(INTACT_PORT));
        wire.extend(burst(
            &mut self.check,
            now,
            inspected.drain_port(DAMAGED_PORT),
        ));
        let mut datagrams = Vec::new();
        for mut frame in wire {
            if frame.len() < 4 {
                continue;
            }
            frame.remove_range(0, 4);
            let plain = burst(&mut link.decrypt, now, vec![frame]);
            datagrams.extend(bytes_of(burst(&mut link.reassemble, now, plain)));
        }
        datagrams
    }
}

/// An IPv4 packet from `source` to `destination` with `payload`.
pub fn ipv4(source: Ipv4Addr, destination: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total = 20 + payload.len();
    let mut packet = vec![0u8; total];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    packet[20..].copy_from_slice(payload);
    packet
}

// Applies every frame, then ticks, so that the buffered work of QC-LDPC is released.
fn burst<F: Func>(func: &mut F, now_ns: u64, frames: Vec<Frame>) -> Vec<Frame> {
    let mut out = VecEmitter::new();
    for frame in frames {
        func.apply(now_ns, frame, &mut out);
    }
    func.tick(now_ns, &mut out);
    out.drain()
}

fn bytes_of(frames: Vec<Frame>) -> Vec<Vec<u8>> {
    frames
        .iter()
        .map(|frame| frame.as_slice().to_vec())
        .collect()
}
