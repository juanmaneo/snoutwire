// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! Bounded Rosenpass sessions. No transport key is available before completion.
use std::collections::{HashMap, VecDeque};

use chacha20poly1305::aead::{Aead, KeyInit, OsRng, Payload, rand_core::RngCore};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use snoutwire_core::NS_PER_SEC;
use snoutwire_group::Group;
use snoutwire_rosenpass::{Action, Exchange, ExchangeError, Keypair, MAX_MESSAGE_LEN, Peer};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::AppError;

pub(super) const MAGIC: &[u8; 4] = b"SRP\x01";
pub(super) const LIFETIME: u64 = 180 * NS_PER_SEC;
const REKEY: u64 = 90 * NS_PER_SEC;
const RETRY: u64 = 5 * NS_PER_SEC;
const HEADER: usize = 4 + 32 + 32;
const NONCE: usize = 24;
const MAX_PEERS: usize = 256;
const WORK_PER_SECOND: u32 = 64;

pub(super) enum Update {
    Send([u8; 32], Vec<u8>),
    Key([u8; 32], Zeroizing<[u8; 32]>, u64),
    Expire([u8; 32]),
}

struct State {
    exchange: Exchange,
    peer: Peer,
    fingerprint: [u8; 32],
    ready_at: Option<u64>,
    attempted: Option<u64>,
    probe_at: Option<u64>,
    poll_at: u64,
    last_key: Option<Zeroizing<[u8; 32]>>,
    seen: VecDeque<[u8; NONCE]>,
}

// Expensive handshake steps per second, for initiations and received messages alike.
#[derive(Default)]
struct Work {
    window: u64,
    count: u32,
}

impl Work {
    fn allow(&mut self, now: u64) -> bool {
        if now.saturating_sub(self.window) >= NS_PER_SEC {
            self.window = now;
            self.count = 0;
        }
        if self.count >= WORK_PER_SECOND {
            return false;
        }
        self.count += 1;
        true
    }
}

pub(super) struct Pq {
    own: Keypair,
    public: [u8; 32],
    group: Group,
    cipher: XChaCha20Poly1305,
    peers: HashMap<[u8; 32], State>,
    work: Work,
}

// A handshake message on the wire carries the control tag ahead of it.
fn control(public: [u8; 32], message: Vec<u8>) -> Update {
    let mut body = vec![1];
    body.extend(message);
    Update::Send(public, body)
}

// A handshake step that fails upstream sends nothing; the clock retries it.
fn handshake(public: [u8; 32], message: Result<Vec<u8>, ExchangeError>) -> Option<Update> {
    Some(control(public, message.ok()?))
}

// Acts on one result of the protocol clock; `false` once nothing more is due now.
fn drain(
    state: &mut State,
    public: [u8; 32],
    now: u64,
    action: Result<Action, ExchangeError>,
    updates: &mut Vec<Update>,
) -> bool {
    match action {
        Ok(Action::Sleep(delay)) => {
            state.poll_at = now.saturating_add(u64::try_from(delay.as_nanos()).unwrap_or(u64::MAX));
            false
        }
        Ok(Action::Retransmit(peer)) => {
            // Sealed by the caller, outside the mutable state borrow.
            updates.extend(handshake(public, state.exchange.retransmit(&peer)));
            true
        }
        Ok(Action::Expire(_)) => {
            state.ready_at = None;
            updates.push(Update::Expire(public));
            true
        }
        Ok(Action::Initiate(_)) => true, // The deterministic initiator is driven by `tick`.
        _ => false,
    }
}

// The key of a completed handshake. A retransmitted confirmation completes the
// same handshake again, and its key must not extend the lifetime it already has.
fn completed_key(state: &State, peer: &Peer) -> Option<Zeroizing<[u8; 32]>> {
    if *peer != state.peer {
        return None;
    }
    let key = state.exchange.osk(peer).ok()?;
    state
        .last_key
        .as_ref()
        .is_none_or(|last| !bool::from(last[..].ct_eq(&key[..])))
        .then_some(key)
}

impl Pq {
    pub fn new(own: &Keypair, public: [u8; 32], group: Group) -> Self {
        Self {
            own: own.clone(),
            public,
            cipher: XChaCha20Poly1305::new((&group.control_key()).into()),
            group,
            peers: HashMap::new(),
            work: Work::default(),
        }
    }

    /// A new static identity replaces all state of the old one, never its keys.
    pub fn register(
        &mut self,
        public: [u8; 32],
        key: &[u8],
        fingerprint: [u8; 32],
    ) -> Result<bool, AppError> {
        if self
            .peers
            .get(&public)
            .is_some_and(|state| state.fingerprint == fingerprint)
        {
            return Ok(false);
        }
        if self.peers.len() >= MAX_PEERS && !self.peers.contains_key(&public) {
            return Err(AppError::vpn("Rosenpass peer limit reached"));
        }
        let psk = Zeroizing::new(self.group.rosenpass_key(&self.public, &public));
        let (exchange, peer) = Exchange::new(&self.own)
            .and_then(|mut exchange| exchange.add_peer(key, &psk).map(|peer| (exchange, peer)))
            .map_err(AppError::vpn)?;
        self.peers.insert(
            public,
            State {
                exchange,
                peer,
                fingerprint,
                ready_at: None,
                attempted: None,
                probe_at: None,
                poll_at: 0,
                last_key: None,
                seen: VecDeque::new(),
            },
        );
        Ok(true)
    }

    pub fn remove(&mut self, public: &[u8; 32]) {
        self.peers.remove(public);
    }

    pub fn tick(&mut self, now: u64) -> Vec<Update> {
        let mut updates = Vec::new();
        for (&public, state) in &mut self.peers {
            if state
                .ready_at
                .is_some_and(|at| now.saturating_sub(at) >= LIFETIME)
            {
                state.ready_at = None;
                updates.push(Update::Expire(public));
            }
            let initiate = self.public < public
                && state
                    .ready_at
                    .is_none_or(|at| now.saturating_sub(at) >= REKEY)
                && state
                    .attempted
                    .is_none_or(|at| now.saturating_sub(at) >= RETRY);
            let probe = self.public > public
                && state.ready_at.is_none()
                && state
                    .probe_at
                    .is_none_or(|at| now.saturating_sub(at) >= RETRY);
            if probe {
                state.probe_at = Some(now);
                updates.push(Update::Send(public, vec![0]));
            }
            if initiate && self.work.allow(now) {
                state.attempted = Some(now);
                state.poll_at = now;
                updates.extend(handshake(public, state.exchange.initiate(&state.peer)));
            }
            if now < state.poll_at {
                continue;
            }
            // Poll actions are bounded; the next tick resumes draining them.
            for _ in 0..4 {
                let action = state.exchange.poll();
                if !drain(state, public, now, action, &mut updates) {
                    break;
                }
            }
        }
        self.sealed(updates)
    }

    // Seals control messages after all mutable exchange borrows are released.
    fn sealed(&self, updates: Vec<Update>) -> Vec<Update> {
        updates
            .into_iter()
            .filter_map(|update| match update {
                Update::Send(public, body) => self
                    .seal(public, &body)
                    .map(|message| Update::Send(public, message)),
                other => Some(other),
            })
            .collect()
    }

    pub fn receive(&mut self, now: u64, message: &[u8]) -> Vec<Update> {
        if message.len() < HEADER + NONCE + 17
            || message.len() > HEADER + NONCE + 17 + MAX_MESSAGE_LEN
            || !message.starts_with(MAGIC)
            || message[36..68] != self.public
        {
            return Vec::new();
        }
        let mut public = [0; 32];
        public.copy_from_slice(&message[4..36]);
        let Some(state) = self.peers.get_mut(&public) else {
            return Vec::new();
        };
        let mut nonce = [0; NONCE];
        nonce.copy_from_slice(&message[HEADER..HEADER + NONCE]);
        if state.seen.contains(&nonce) {
            return Vec::new();
        }
        let Ok(body) = self.cipher.decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &message[HEADER + NONCE..],
                aad: &message[..HEADER],
            },
        ) else {
            return Vec::new();
        };
        if !self.work.allow(now) {
            return Vec::new();
        }
        if state.seen.len() == 256 {
            state.seen.pop_front();
        }
        state.seen.push_back(nonce);
        state.poll_at = now;
        if body == [0] {
            // A restarted responder needs a fresh exchange even if we still hold an old key.
            if self.public < public
                && state
                    .attempted
                    .is_none_or(|at| now.saturating_sub(at) >= RETRY)
            {
                state.attempted = Some(now);
                let update = handshake(public, state.exchange.initiate(&state.peer));
                return self.sealed(update.into_iter().collect());
            }
            return Vec::new();
        }
        if body.first() != Some(&1) {
            return Vec::new();
        }
        let Ok(step) = state.exchange.handle(&body[1..]) else {
            return Vec::new();
        };
        let mut updates = Vec::new();
        if let Some(key) = step.completed.and_then(|peer| completed_key(state, &peer)) {
            state.last_key = Some(key.clone());
            state.ready_at = Some(now);
            updates.push(Update::Key(public, key, now.saturating_add(LIFETIME)));
        }
        updates.extend(step.reply.map(|reply| control(public, reply)));
        self.sealed(updates)
    }

    fn seal(&self, public: [u8; 32], body: &[u8]) -> Option<Vec<u8>> {
        let mut message = MAGIC.to_vec();
        message.extend(self.public);
        message.extend(public);
        let mut nonce = [0; NONCE];
        OsRng.fill_bytes(&mut nonce);
        let sealed = self
            .cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: body,
                    aad: &message,
                },
            )
            .ok();
        sealed.map(|sealed| {
            message.extend(nonce);
            message.extend(sealed);
            message
        })
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use snoutwire_group::Secret;
    use snoutwire_rosenpass::fingerprint;

    // Updates by kind, so that a test inspects each kind the same way.
    #[derive(Default)]
    struct Sorted {
        sends: Vec<Vec<u8>>,
        keys: usize,
        expiries: Vec<[u8; 32]>,
    }

    fn sort(updates: Vec<Update>) -> Sorted {
        let mut sorted = Sorted::default();
        for update in updates {
            match update {
                Update::Send(_, wire) => sorted.sends.push(wire),
                Update::Key(_, _, _) => sorted.keys += 1,
                Update::Expire(peer) => sorted.expiries.push(peer),
            }
        }
        sorted
    }

    fn counted(index: usize) -> [u8; 32] {
        let mut public = [0; 32];
        public[..8].copy_from_slice(&(index as u64).to_le_bytes());
        public
    }

    #[test]
    fn rewrapped_completion_replays_cannot_extend_or_revive_a_pq_output() {
        let group = Group::new(Secret::generate());
        let keys = [
            Keypair::generate().expect("key A"),
            Keypair::generate().expect("key B"),
        ];
        let publics = [[1; 32], [2; 32]];
        let mut nodes = [
            Pq::new(&keys[0], publics[0], group.clone()),
            Pq::new(&keys[1], publics[1], group),
        ];
        for (index, node) in nodes.iter_mut().enumerate() {
            let other = 1 - index;
            node.register(
                publics[other],
                keys[other].public(),
                fingerprint(keys[other].public()),
            )
            .expect("register");
        }
        let fresh = &nodes[0].peers[&publics[1]];
        assert!(
            completed_key(fresh, &fresh.peer).is_none(),
            "no key before a handshake completes"
        );
        let mut pending = VecDeque::new();
        let mut completions = [0; 2];
        let mut confirmations = Vec::new();
        for (index, node) in nodes.iter_mut().enumerate() {
            let sorted = sort(node.tick(NS_PER_SEC));
            assert_eq!(sorted.keys, 0);
            pending.extend(sorted.sends.into_iter().map(|wire| (index, wire)));
        }
        let mut messages = 0;
        while let Some((from, wire)) = pending.pop_front() {
            messages += 1;
            assert!(messages <= 32, "exchange must finish with bounded work");
            let body = nodes[from]
                .cipher
                .decrypt(
                    XNonce::from_slice(&wire[HEADER..HEADER + NONCE]),
                    Payload {
                        msg: &wire[HEADER + NONCE..],
                        aad: &wire[..HEADER],
                    },
                )
                .expect("group control");
            if body.len() == 177 || body.len() == 65 {
                confirmations.push((from, body));
            }
            let to = 1 - from;
            let sorted = sort(nodes[to].receive(NS_PER_SEC, &wire));
            assert!(sorted.expiries.is_empty(), "fresh exchange cannot expire");
            completions[to] += sorted.keys;
            pending.extend(sorted.sends.into_iter().map(|wire| (to, wire)));
        }
        assert_eq!(completions, [1, 1]);
        assert_eq!(confirmations.len(), 2);
        let foreign = nodes[1].peers[&publics[0]].peer.clone();
        let completed = &nodes[0].peers[&publics[1]];
        assert!(
            completed_key(completed, &completed.peer).is_none(),
            "the current key is never delivered twice"
        );
        assert!(
            completed_key(completed, &foreign).is_none(),
            "another exchange's peer has no key here"
        );
        for now in [170 * NS_PER_SEC, 182 * NS_PER_SEC] {
            if now > LIFETIME {
                for (index, node) in nodes.iter_mut().enumerate() {
                    let sorted = sort(node.tick(181 * NS_PER_SEC));
                    assert_eq!(sorted.expiries, [publics[1 - index]]);
                }
            }
            for (from, body) in &confirmations {
                let to = 1 - from;
                // Fresh outer nonces bypass the envelope replay cache; the key
                // lifetime must still be protected against an insider's replay.
                let wire = nodes[*from].seal(publics[to], body).expect("rewrap");
                assert_eq!(sort(nodes[to].receive(now, &wire)).keys, 0);
            }
            for (index, node) in nodes.iter().enumerate() {
                assert_eq!(
                    node.peers[&publics[1 - index]].ready_at,
                    if now > LIFETIME {
                        None
                    } else {
                        Some(NS_PER_SEC)
                    }
                );
            }
        }
    }

    #[test]
    fn clock_results_expire_keys_skip_failed_retransmissions_and_stop_on_errors() {
        let group = Group::new(Secret::generate());
        let own = Keypair::generate().expect("own key");
        let other = Keypair::generate().expect("peer key");
        let public = counted(2);
        let mut node = Pq::new(&own, counted(1), group);
        node.register(public, other.public(), fingerprint(other.public()))
            .expect("register");
        let state = node.peers.get_mut(&public).expect("registered");
        state.ready_at = Some(NS_PER_SEC);
        let peer = state.peer.clone();
        let mut updates = Vec::new();
        assert!(drain(
            state,
            public,
            NS_PER_SEC,
            Ok(Action::Expire(peer.clone())),
            &mut updates
        ));
        assert_eq!(state.ready_at, None);
        // Nothing is outstanding, so the retransmission has nothing to send.
        assert!(drain(
            state,
            public,
            NS_PER_SEC,
            Ok(Action::Retransmit(peer.clone())),
            &mut updates
        ));
        assert!(drain(
            state,
            public,
            NS_PER_SEC,
            Ok(Action::Initiate(peer)),
            &mut updates
        ));
        assert!(!drain(
            state,
            public,
            NS_PER_SEC,
            Err(ExchangeError::UnknownPeer),
            &mut updates
        ));
        let sorted = sort(updates);
        assert_eq!(sorted.expiries, [public]);
        assert!(sorted.sends.is_empty());
        assert_eq!(sorted.keys, 0);
    }

    #[test]
    fn registration_is_bounded_and_refuses_the_nodes_own_key() {
        let group = Group::new(Secret::generate());
        let own = Keypair::generate().expect("own key");
        let other = Keypair::generate().expect("peer key");
        let digest = fingerprint(other.public());
        let mut node = Pq::new(&own, counted(0), group);
        assert!(
            node.register(counted(1), own.public(), fingerprint(own.public()))
                .is_err(),
            "a member cannot register this node's own key"
        );
        for index in 1..=MAX_PEERS {
            assert!(
                node.register(counted(index), other.public(), digest)
                    .expect("within the limit")
            );
        }
        assert!(
            !node
                .register(counted(1), other.public(), digest)
                .expect("known"),
            "an unchanged key keeps its state"
        );
        assert!(
            node.register(counted(1), other.public(), [9; 32])
                .expect("known peers may change keys at the limit")
        );
        assert!(
            node.register(counted(MAX_PEERS + 1), other.public(), digest)
                .is_err()
        );
        assert_eq!(node.peers.len(), MAX_PEERS);
    }
}
