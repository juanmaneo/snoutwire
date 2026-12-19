// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! WireGuard's handshake, `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`, with a
//! pre-shared key. The two messages are the WireGuard ones, so a stock
//! WireGuard peer that holds the same key can complete the exchange. The
//! transport keys go to the caller: the tunnel seals every fragment with them
//! instead of using WireGuard's data plane.

pub mod cookie;

use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use blake2::digest::consts::U16;
use blake2::digest::{Digest, Mac};
use blake2::{Blake2s256, Blake2sMac};
use chacha20poly1305::aead::rand_core::RngCore;
use chacha20poly1305::aead::{Aead, OsRng, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hmac::SimpleHmac;
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const KEY_LEN: usize = 32;
pub const INITIATION_LEN: usize = 148;
pub const RESPONSE_LEN: usize = 92;
/// Initiator to responder timestamp: TAI64N, so byte-wise order is time order.
pub type Timestamp = [u8; 12];

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8] = b"mac1----";
const TAI64N_BASE: u64 = 0x4000_0000_0000_000a;
const INITIATION_TYPE: u8 = 1;
const RESPONSE_TYPE: u8 = 2;
const MAC_LEN: usize = 16;
// The first MAC covers everything before it, so a message is checked before any
// Diffie-Hellman runs. The second MAC is a cookie field this tunnel never fills.
const INITIATION_MAC1_AT: usize = 116;
const RESPONSE_MAC1_AT: usize = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum HandshakeError {
    #[error("handshake message has the wrong size, type or layout")]
    Malformed,
    #[error("handshake message fails its first MAC")]
    BadMac,
    #[error("handshake message does not authenticate under the group key")]
    Authentication,
    #[error("handshake initiator is not admitted")]
    NotAdmitted,
    #[error("handshake initiator does not match the authenticated sender")]
    SenderMismatch,
    #[error("peer has no pre-shared key")]
    MissingPeerKey,
    #[error("handshake timestamp is not newer than the last one from this peer")]
    Replayed,
    #[error("handshake response does not answer the pending initiation")]
    UnknownIndex,
    #[error("peer public key is a low-order point")]
    LowOrder,
}

/// The static X25519 identity of a node.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct StaticKey {
    secret: [u8; KEY_LEN],
    public: [u8; KEY_LEN],
}

impl StaticKey {
    #[must_use]
    pub fn generate() -> Self {
        Self::from_secret(random_secret())
    }

    #[must_use]
    pub fn from_secret(secret: [u8; KEY_LEN]) -> Self {
        let public = PublicKey::from(&StaticSecret::from(secret)).to_bytes();
        Self { secret, public }
    }

    #[must_use]
    pub fn secret(&self) -> [u8; KEY_LEN] {
        self.secret
    }

    #[must_use]
    pub fn public(&self) -> [u8; KEY_LEN] {
        self.public
    }
}

/// The transport keys of one session as seen by one side.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Keys {
    /// The index the peer puts in front of its messages to this side.
    pub remote_index: u32,
    pub send: [u8; KEY_LEN],
    pub recv: [u8; KEY_LEN],
}

/// An initiation awaiting its response.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Pending {
    sender: u32,
    chain: [u8; KEY_LEN],
    hash: [u8; KEY_LEN],
    ephemeral: [u8; KEY_LEN],
    psk: [u8; KEY_LEN],
}

impl Pending {
    #[must_use]
    pub fn sender(&self) -> u32 {
        self.sender
    }
}

/// The responder's result: the response to send back and the session it opened.
pub struct Accepted {
    pub peer: [u8; KEY_LEN],
    pub response: [u8; RESPONSE_LEN],
    pub keys: Keys,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Initiation,
    Response,
}

/// The handshake state of one node: its identity, the group's pre-shared key,
/// the admitted initiators and the newest timestamp accepted from each of them.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Handshake {
    local: StaticKey,
    psk: [u8; KEY_LEN],
    require_peer_key: bool,
    // Each value zeroizes itself when replaced, removed, or dropped.
    #[zeroize(skip)]
    peer_keys: HashMap<[u8; KEY_LEN], Zeroizing<[u8; KEY_LEN]>>,
    #[zeroize(skip)]
    admitted: HashSet<[u8; KEY_LEN]>,
    #[zeroize(skip)]
    newest: HashMap<[u8; KEY_LEN], Timestamp>,
}

impl Handshake {
    #[must_use]
    pub fn new(local: StaticKey, psk: [u8; KEY_LEN]) -> Self {
        Self {
            local,
            psk,
            require_peer_key: false,
            peer_keys: HashMap::new(),
            admitted: HashSet::new(),
            newest: HashMap::new(),
        }
    }

    /// Requires an explicitly installed PSK for each peer, with no group-key fallback.
    #[must_use]
    pub fn with_peer_keys(local: StaticKey) -> Self {
        let mut handshake = Self::new(local, [0; KEY_LEN]);
        handshake.require_peer_key = true;
        handshake
    }

    /// Installs or replaces a peer PSK, for example an authenticated Rosenpass
    /// output. This does not admit the peer or reset its replay history.
    pub fn set_peer_key(&mut self, public: [u8; KEY_LEN], psk: [u8; KEY_LEN]) {
        self.peer_keys.insert(public, Zeroizing::new(psk));
    }

    fn peer_key(&self, public: &[u8; KEY_LEN]) -> Result<&[u8; KEY_LEN], HandshakeError> {
        match self.peer_keys.get(public) {
            Some(key) => Ok(key),
            None if self.require_peer_key => Err(HandshakeError::MissingPeerKey),
            None => Ok(&self.psk),
        }
    }

    #[must_use]
    pub fn public(&self) -> [u8; KEY_LEN] {
        self.local.public
    }

    /// Admits `public` as an initiator. Initiations from other keys are refused,
    /// even with a valid MAC and a valid payload.
    pub fn admit(&mut self, public: [u8; KEY_LEN]) {
        self.admitted.insert(public);
    }

    /// Removes admission without resetting replay history if later readmitted.
    pub fn revoke(&mut self, public: &[u8; KEY_LEN]) {
        self.admitted.remove(public);
        self.peer_keys.remove(public);
    }

    /// Recognizes a handshake message to this node by its size, type and first
    /// MAC. Any other datagram is not a handshake message.
    #[must_use]
    pub fn classify(&self, bytes: &[u8]) -> Option<Kind> {
        let (kind, covered) = match (bytes.len(), bytes.first()) {
            (INITIATION_LEN, Some(&INITIATION_TYPE)) => (Kind::Initiation, INITIATION_MAC1_AT),
            (RESPONSE_LEN, Some(&RESPONSE_TYPE)) => (Kind::Response, RESPONSE_MAC1_AT),
            _ => return None,
        };
        let mac = mac1(&self.local.public, &bytes[..covered]);
        (mac[..] == bytes[covered..covered + MAC_LEN]).then_some(kind)
    }

    /// Starts a session with `peer`. `sender` is this side's index for the session;
    /// `timestamp` must be newer than any earlier initiation to the same peer.
    pub fn initiate(
        &self,
        peer: &[u8; KEY_LEN],
        sender: u32,
        timestamp: Timestamp,
    ) -> Result<(Pending, [u8; INITIATION_LEN]), HandshakeError> {
        let psk = *self.peer_key(peer)?;
        let ephemeral = random_secret();
        let ephemeral_public = PublicKey::from(&StaticSecret::from(ephemeral)).to_bytes();
        let chain = kdf1(&initial_chain(), &ephemeral_public);
        let mut hash = digest(&[&initial_hash(peer), &ephemeral_public]);
        let (Some(ephemeral_shared), Some(static_shared)) =
            (dh(&ephemeral, peer), dh(&self.local.secret, peer))
        else {
            return Err(HandshakeError::LowOrder);
        };
        let (chain, key) = kdf2(&chain, &ephemeral_shared);
        let encrypted_static = seal(&key, &hash, &self.local.public);
        hash = digest(&[&hash, &encrypted_static]);
        let (chain, key) = kdf2(&chain, &static_shared);
        let encrypted_timestamp = seal(&key, &hash, &timestamp);
        hash = digest(&[&hash, &encrypted_timestamp]);

        let mut message = [0u8; INITIATION_LEN];
        message[0] = INITIATION_TYPE;
        message[4..8].copy_from_slice(&sender.to_le_bytes());
        message[8..40].copy_from_slice(&ephemeral_public);
        message[40..88].copy_from_slice(&encrypted_static);
        message[88..116].copy_from_slice(&encrypted_timestamp);
        let mac = mac1(peer, &message[..INITIATION_MAC1_AT]);
        message[INITIATION_MAC1_AT..INITIATION_MAC1_AT + MAC_LEN].copy_from_slice(&mac);
        Ok((
            Pending {
                sender,
                chain,
                hash,
                ephemeral,
                psk,
            },
            message,
        ))
    }

    /// Finishes the session of `pending` with the response from the peer.
    pub fn complete(&self, pending: &Pending, response: &[u8]) -> Result<Keys, HandshakeError> {
        if response.len() != RESPONSE_LEN || response[0] != RESPONSE_TYPE {
            return Err(HandshakeError::Malformed);
        }
        if receiver(response) != Some(pending.sender) {
            return Err(HandshakeError::UnknownIndex);
        }
        if mac1(&self.local.public, &response[..RESPONSE_MAC1_AT])[..]
            != response[RESPONSE_MAC1_AT..RESPONSE_MAC1_AT + MAC_LEN]
        {
            return Err(HandshakeError::BadMac);
        }
        let ephemeral_peer: [u8; KEY_LEN] = array(&response[12..44]);
        let (Some(ephemeral_shared), Some(static_shared)) = (
            dh(&pending.ephemeral, &ephemeral_peer),
            dh(&self.local.secret, &ephemeral_peer),
        ) else {
            return Err(HandshakeError::LowOrder);
        };
        let chain = kdf1(&pending.chain, &ephemeral_peer);
        let hash = digest(&[&pending.hash, &ephemeral_peer]);
        let chain = kdf1(&chain, &ephemeral_shared);
        let chain = kdf1(&chain, &static_shared);
        let (chain, tau, key) = kdf3(&chain, &pending.psk);
        let hash = digest(&[&hash, &tau]);
        // The response carries no payload, so the tag alone authenticates it.
        open(&key, &hash, &response[44..60])?;
        let (send, recv) = kdf2(&chain, &[]);
        Ok(Keys {
            remote_index: u32_le(&response[4..8]),
            send,
            recv,
        })
    }

    /// Answers an initiation, checking it against the group key and the newest
    /// timestamp of its sender. `sender` is this side's index for the session.
    pub fn accept(&mut self, initiation: &[u8], sender: u32) -> Result<Accepted, HandshakeError> {
        self.accept_inner(initiation, sender, None)
    }

    /// Answers an initiation only from `expected_peer`, for example the signer
    /// of an authenticated relay envelope. A mismatch never consumes replay state.
    pub fn accept_from(
        &mut self,
        initiation: &[u8],
        sender: u32,
        expected_peer: &[u8; KEY_LEN],
    ) -> Result<Accepted, HandshakeError> {
        self.accept_inner(initiation, sender, Some(expected_peer))
    }

    fn accept_inner(
        &mut self,
        initiation: &[u8],
        sender: u32,
        expected_peer: Option<&[u8; KEY_LEN]>,
    ) -> Result<Accepted, HandshakeError> {
        if initiation.len() != INITIATION_LEN || initiation[0] != INITIATION_TYPE {
            return Err(HandshakeError::Malformed);
        }
        if mac1(&self.local.public, &initiation[..INITIATION_MAC1_AT])[..]
            != initiation[INITIATION_MAC1_AT..INITIATION_MAC1_AT + MAC_LEN]
        {
            return Err(HandshakeError::BadMac);
        }
        let peer_index = u32_le(&initiation[4..8]);
        let ephemeral_peer: [u8; KEY_LEN] = array(&initiation[8..40]);
        let Some(ephemeral_shared) = dh(&self.local.secret, &ephemeral_peer) else {
            return Err(HandshakeError::LowOrder);
        };
        let chain = kdf1(&initial_chain(), &ephemeral_peer);
        let hash = digest(&[&initial_hash(&self.local.public), &ephemeral_peer]);
        let (chain, key) = kdf2(&chain, &ephemeral_shared);
        let peer: [u8; KEY_LEN] = array(&open(&key, &hash, &initiation[40..88])?);
        let hash = digest(&[&hash, &initiation[40..88]]);
        let Some(static_shared) = dh(&self.local.secret, &peer) else {
            return Err(HandshakeError::LowOrder);
        };
        let (chain, key) = kdf2(&chain, &static_shared);
        let stamp: Timestamp = array(&open(&key, &hash, &initiation[88..116])?);
        let hash = digest(&[&hash, &initiation[88..116]]);
        if expected_peer.is_some_and(|expected| expected != &peer) {
            return Err(HandshakeError::SenderMismatch);
        }
        if !self.admitted.contains(&peer) {
            return Err(HandshakeError::NotAdmitted);
        }
        if self
            .newest
            .get(&peer)
            .is_some_and(|newest| stamp <= *newest)
        {
            return Err(HandshakeError::Replayed);
        }
        let psk = self.peer_key(&peer)?;

        // Do not consume the timestamp until the peer has a usable PSK.
        let psk = Zeroizing::new(*psk);
        self.newest.insert(peer, stamp);

        let responder = random_secret();
        let responder_public = PublicKey::from(&StaticSecret::from(responder)).to_bytes();
        let chain = kdf1(&chain, &responder_public);
        let hash = digest(&[&hash, &responder_public]);
        // Both peer keys were checked as they arrived. A fresh responder secret
        // gives an all-zero product with either of them only with a chance of about
        // 2^-252, so the products are not checked a second time.
        let chain = kdf1(&chain, &dh_unchecked(&responder, &ephemeral_peer));
        let chain = kdf1(&chain, &dh_unchecked(&responder, &peer));
        let (chain, tau, key) = kdf3(&chain, psk.as_slice());
        let hash = digest(&[&hash, &tau]);
        let empty = seal(&key, &hash, &[]);
        let (recv, send) = kdf2(&chain, &[]);

        let mut response = [0u8; RESPONSE_LEN];
        response[0] = RESPONSE_TYPE;
        response[4..8].copy_from_slice(&sender.to_le_bytes());
        response[8..12].copy_from_slice(&peer_index.to_le_bytes());
        response[12..44].copy_from_slice(&responder_public);
        response[44..60].copy_from_slice(&empty);
        let mac = mac1(&peer, &response[..RESPONSE_MAC1_AT]);
        response[RESPONSE_MAC1_AT..RESPONSE_MAC1_AT + MAC_LEN].copy_from_slice(&mac);
        Ok(Accepted {
            peer,
            response,
            keys: Keys {
                remote_index: peer_index,
                send,
                recv,
            },
        })
    }
}

/// The index a response answers, if `bytes` has the size and type of a response.
#[must_use]
pub fn receiver(bytes: &[u8]) -> Option<u32> {
    (bytes.len() == RESPONSE_LEN && bytes[0] == RESPONSE_TYPE).then(|| u32_le(&bytes[8..12]))
}

fn random_secret() -> [u8; KEY_LEN] {
    let mut secret = [0; KEY_LEN];
    OsRng.fill_bytes(&mut secret);
    secret
}

/// A session index drawn from the OS random source. The caller checks that the
/// index is not already in use by one of its sessions.
#[must_use]
pub fn random_index() -> u32 {
    OsRng.next_u32()
}

/// The TAI64N timestamp of `now`, as WireGuard writes it.
#[must_use]
pub fn timestamp(now: SystemTime) -> Timestamp {
    let since = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let mut out = [0u8; 12];
    out[..8].copy_from_slice(&(TAI64N_BASE + since.as_secs()).to_be_bytes());
    out[8..].copy_from_slice(&since.subsec_nanos().to_be_bytes());
    out
}

fn initial_chain() -> [u8; KEY_LEN] {
    digest(&[CONSTRUCTION])
}

fn initial_hash(responder: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    let identified = digest(&[&initial_chain(), IDENTIFIER]);
    digest(&[&identified, responder])
}

fn digest(parts: &[&[u8]]) -> [u8; KEY_LEN] {
    let mut hasher = Blake2s256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

// HMAC-BLAKE2s, the PRF of the Noise chaining key. `SimpleHmac` is the variant
// that accepts a digest with lazy buffering, as BLAKE2 has.
#[allow(clippy::expect_used)] // HMAC accepts keys of every length, so this cannot fail.
fn hmac(key: &[u8], input: &[u8]) -> [u8; KEY_LEN] {
    let mut mac = <SimpleHmac<Blake2s256> as blake2::digest::KeyInit>::new_from_slice(key)
        .expect("HMAC takes keys of any length");
    mac.update(input);
    mac.finalize().into_bytes().into()
}

fn kdf1(key: &[u8; KEY_LEN], input: &[u8]) -> [u8; KEY_LEN] {
    let temp = hmac(key, input);
    hmac(&temp, &[1])
}

fn kdf2(key: &[u8; KEY_LEN], input: &[u8]) -> ([u8; KEY_LEN], [u8; KEY_LEN]) {
    let temp = hmac(key, input);
    let first = hmac(&temp, &[1]);
    let second = hmac(&temp, &[first.as_slice(), &[2u8]].concat());
    (first, second)
}

fn kdf3(key: &[u8; KEY_LEN], input: &[u8]) -> ([u8; KEY_LEN], [u8; KEY_LEN], [u8; KEY_LEN]) {
    let temp = hmac(key, input);
    let first = hmac(&temp, &[1]);
    let second = hmac(&temp, &[first.as_slice(), &[2u8]].concat());
    let third = hmac(&temp, &[second.as_slice(), &[3u8]].concat());
    (first, second, third)
}

// The first MAC of WireGuard: keyed BLAKE2s with a 128-bit output, keyed by the
// hash of the label and the receiver's public key.
#[allow(clippy::expect_used)] // A 32-byte key is within the range of keyed BLAKE2s.
fn mac1(public: &[u8; KEY_LEN], message: &[u8]) -> [u8; MAC_LEN] {
    let key = digest(&[LABEL_MAC1, public]);
    let mut mac = <Blake2sMac<U16> as blake2::digest::KeyInit>::new_from_slice(&key)
        .expect("a 32-byte key is valid for BLAKE2s");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

// Every key derived in the handshake seals or opens exactly one message, so the
// all-zero nonce is never reused under the same key. The messages sealed here are
// far below the length limit of ChaCha20-Poly1305, so sealing cannot fail.
#[allow(clippy::expect_used)]
fn seal(key: &[u8; KEY_LEN], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    cipher(key)
        .encrypt(
            &Nonce::default(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("ChaCha20-Poly1305 seals messages below its length limit")
}

fn open(key: &[u8; KEY_LEN], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, HandshakeError> {
    cipher(key)
        .decrypt(
            &Nonce::default(),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| HandshakeError::Authentication)
}

fn cipher(key: &[u8; KEY_LEN]) -> ChaCha20Poly1305 {
    <ChaCha20Poly1305 as chacha20poly1305::aead::KeyInit>::new(&Key::from(*key))
}

// The shared secret of a key pair, or `None` when the public key has a small
// order, which makes the shared secret all zero.
fn dh(secret: &[u8; KEY_LEN], public: &[u8; KEY_LEN]) -> Option<[u8; KEY_LEN]> {
    let shared = StaticSecret::from(*secret).diffie_hellman(&PublicKey::from(*public));
    shared.was_contributory().then_some(shared.to_bytes())
}

fn dh_unchecked(secret: &[u8; KEY_LEN], public: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    StaticSecret::from(*secret)
        .diffie_hellman(&PublicKey::from(*public))
        .to_bytes()
}

// The callers pass slices of the fixed lengths of the message fields.
fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(bytes);
    out
}

fn u32_le(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}
