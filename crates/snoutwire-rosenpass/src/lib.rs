// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! A typed adapter around the upstream Rosenpass protocol (`CryptoServer`). It
//! moves bytes: the caller sends the messages that `initiate` and `handle`
//! return, and takes the output key of a peer with `osk` after a handshake
//! completes. The adapter does no I/O, holds no clock and does no discovery.

use std::sync::Arc;
use std::time::Duration;

use blake2::{Blake2s256, Digest};
use rosenpass::pqkem::{KEM, StaticKEM};
use rosenpass::protocol::{CryptoServer, MsgBuf, PeerPtr, PollResult, SPk, SSk, SymKey, UNENDING};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

pub use rosenpass::msgs::MAX_MESSAGE_LEN;

/// Length of a Rosenpass static public key (Classic McEliece 460896).
pub const PUBLIC_KEY_LEN: usize = StaticKEM::PK_LEN;
/// Length of a Rosenpass static secret key.
pub const SECRET_KEY_LEN: usize = StaticKEM::SK_LEN;
/// Length of a pre-shared key and of an output key.
pub const KEY_LEN: usize = 32;
// Classic McEliece keeps large arrays on the stack, which the 2 MiB default of a
// thread does not hold. Upstream grows the stack the same way for its own calls.
const STACK_GROWTH: usize = 16 * 1024 * 1024;

/// What the adapter refuses or what the upstream protocol reports.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ExchangeError {
    #[error("Rosenpass public key has {found} bytes, expected {PUBLIC_KEY_LEN}")]
    PublicKeyLength { found: usize },
    #[error("Rosenpass secret key has {found} bytes, expected {SECRET_KEY_LEN}")]
    SecretKeyLength { found: usize },
    #[error("Rosenpass secret and public key do not form a valid pair")]
    KeyMismatch,
    #[error("a node cannot be its own Rosenpass peer")]
    OwnKey,
    #[error("the peer is not registered with this exchange")]
    UnknownPeer,
    #[error("message of {found} bytes exceeds the {MAX_MESSAGE_LEN} byte limit")]
    MessageLength { found: usize },
    #[error("Rosenpass key generation failed")]
    Kem(#[source] rosenpass::RosenpassError),
    // Upstream reports its protocol failures as `anyhow::Error`; keeping it as
    // the source preserves the cause chain.
    #[error("Rosenpass protocol error")]
    Protocol(#[source] anyhow::Error),
}

fn init() -> Result<(), ExchangeError> {
    rosenpass::sodium::sodium_init().map_err(ExchangeError::Protocol)
}

/// The long-term post-quantum identity of a node. Both keys are large; the
/// public key is about 512 KiB.
#[derive(Clone, Debug)]
pub struct Keypair {
    secret: SSk,
    public: SPk,
}

impl Keypair {
    /// Generates a new key pair. This takes a few hundred milliseconds.
    ///
    /// # Errors
    /// Fails when the cryptographic libraries cannot initialise or generate.
    pub fn generate() -> Result<Self, ExchangeError> {
        // The key buffers come from sodium's guarded allocator, so they are
        // only made after `init`. liboqs cannot fail for buffers of the right
        // size, so the error paths stay in the combinators.
        init().and_then(|()| {
            let (mut secret, mut public) = (SSk::zero(), SPk::zero());
            stacker::grow(STACK_GROWTH, || {
                StaticKEM::keygen(secret.secret_mut(), public.secret_mut())
            })
            .map_err(ExchangeError::Kem)
            .map(|()| Self { secret, public })
        })
    }

    /// Rebuilds a stored key pair and validates it with a fresh encapsulation /
    /// decapsulation self-test, so same-length corruption fails during startup.
    ///
    /// # Errors
    /// Fails when a key has the wrong length or the crypto library cannot initialize.
    pub fn from_parts(secret: &[u8], public: &[u8]) -> Result<Self, ExchangeError> {
        if secret.len() != SECRET_KEY_LEN {
            return Err(ExchangeError::SecretKeyLength {
                found: secret.len(),
            });
        }
        if public.len() != PUBLIC_KEY_LEN {
            return Err(ExchangeError::PublicKeyLength {
                found: public.len(),
            });
        }
        // Decapsulation of a corrupt key yields a different secret rather than
        // an error, so the mismatch check is the only path that can fail here.
        init()
            .map(|()| Self {
                secret: SSk::from_slice(secret),
                public: SPk::from_slice(public),
            })
            .and_then(|pair| {
                stacker::grow(STACK_GROWTH, || {
                    let mut expected = Zeroizing::new([0; StaticKEM::SHK_LEN]);
                    let mut found = Zeroizing::new([0; StaticKEM::SHK_LEN]);
                    let mut ciphertext = [0; StaticKEM::CT_LEN];
                    StaticKEM::encaps(&mut expected[..], &mut ciphertext, pair.public())
                        .and_then(|()| {
                            StaticKEM::decaps(&mut found[..], pair.secret(), &ciphertext)
                        })
                        .map_err(ExchangeError::Kem)
                        .and_then(|()| {
                            if bool::from(expected[..].ct_eq(&found[..])) {
                                Ok(())
                            } else {
                                Err(ExchangeError::KeyMismatch)
                            }
                        })
                })
                .map(|()| pair)
            })
    }

    #[must_use]
    pub fn public(&self) -> &[u8] {
        &self.public.secret()[..]
    }

    #[must_use]
    pub fn secret(&self) -> &[u8] {
        &self.secret.secret()[..]
    }
}

/// A short digest that names a public key, so that two keys can be compared
/// without sending 512 KiB.
#[must_use]
pub fn fingerprint(public: &[u8]) -> [u8; KEY_LEN] {
    Blake2s256::digest(public).into()
}

/// A peer registered with one `Exchange`. It is meaningful only to the
/// exchange that returned it.
#[derive(Clone, Debug)]
pub struct Peer {
    index: PeerPtr,
    owner: Arc<()>,
}

impl PartialEq for Peer {
    fn eq(&self, other: &Self) -> bool {
        self.index == other.index && Arc::ptr_eq(&self.owner, &other.owner)
    }
}

impl Eq for Peer {}

/// The outcome of one received message.
#[derive(Debug)]
pub struct Step {
    /// The message to send back, if the protocol has one.
    pub reply: Option<Vec<u8>>,
    /// The peer whose handshake this message completed, so that `osk` has a new key.
    pub completed: Option<Peer>,
}

/// What the protocol clock asks of the caller. Upstream also asks for a key to
/// be deleted when its session expires; the caller must then stop using the
/// output key of that peer.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Action {
    /// Nothing is due for this long.
    Sleep(Duration),
    /// Start a handshake with the peer with `Exchange::initiate`.
    Initiate(Peer),
    /// Send the outstanding handshake message again with `Exchange::retransmit`.
    Retransmit(Peer),
    /// The session with the peer expired; its output key must no longer be used.
    Expire(Peer),
}

/// The Rosenpass state of one node: its key pair, its peers and their handshakes.
#[derive(Debug)]
pub struct Exchange {
    server: CryptoServer,
    owner: Arc<()>,
}

impl Exchange {
    /// # Errors
    /// Fails when the cryptographic libraries cannot initialise.
    pub fn new(own: &Keypair) -> Result<Self, ExchangeError> {
        init().map(|()| Self {
            server: CryptoServer::new(own.secret.clone(), own.public.clone()),
            owner: Arc::new(()),
        })
    }

    /// Registers `public` with the pre-shared key `psk`, which both sides must hold.
    ///
    /// # Errors
    /// Fails for a key of the wrong length, the node's own key, or a key that is
    /// already registered.
    pub fn add_peer(&mut self, public: &[u8], psk: &[u8; KEY_LEN]) -> Result<Peer, ExchangeError> {
        if public.len() != PUBLIC_KEY_LEN {
            return Err(ExchangeError::PublicKeyLength {
                found: public.len(),
            });
        }
        if public == &self.server.spkm.secret()[..] {
            return Err(ExchangeError::OwnKey);
        }
        self.server
            .add_peer(Some(SymKey::from_slice(psk)), SPk::from_slice(public))
            .map(|index| self.peer(index))
            .map_err(ExchangeError::Protocol)
    }

    /// Starts a handshake with `peer` and returns its first message.
    ///
    /// # Errors
    /// Fails for an unknown peer or a protocol failure.
    pub fn initiate(&mut self, peer: &Peer) -> Result<Vec<u8>, ExchangeError> {
        let known = self.known(peer)?;
        let mut buffer = MsgBuf::zero();
        // Upstream only fails for an unregistered peer, which `known` rules out.
        stacker::grow(STACK_GROWTH, || {
            self.server.initiate_handshake(known, &mut buffer[..])
        })
        .map_err(ExchangeError::Protocol)
        .map(|len| buffer[..len].to_vec())
    }

    /// Takes in a message from the network.
    ///
    /// # Errors
    /// Fails for a message that is too long, does not authenticate, or comes
    /// from a peer that is not registered.
    pub fn handle(&mut self, message: &[u8]) -> Result<Step, ExchangeError> {
        if message.len() > MAX_MESSAGE_LEN {
            return Err(ExchangeError::MessageLength {
                found: message.len(),
            });
        }
        let mut buffer = MsgBuf::zero();
        let result = stacker::grow(STACK_GROWTH, || {
            self.server.handle_msg(message, &mut buffer[..])
        })
        .map_err(ExchangeError::Protocol)?;
        Ok(Step {
            reply: result.resp.map(|len| buffer[..len].to_vec()),
            completed: result.exchanged_with.map(|index| self.peer(index)),
        })
    }

    /// The output key of the current session with `peer`, which both sides
    /// derive alike.
    ///
    /// # Errors
    /// Fails for an unknown peer, or when no handshake has completed.
    pub fn osk(&self, peer: &Peer) -> Result<Zeroizing<[u8; KEY_LEN]>, ExchangeError> {
        let key = self
            .server
            .osk(self.known(peer)?)
            .map_err(ExchangeError::Protocol)?;
        Ok(Zeroizing::new(*key.secret()))
    }

    /// Runs the protocol clock and returns the next thing the caller must do.
    /// Call it again after acting, and after the returned sleep.
    ///
    /// # Errors
    /// Fails when the upstream protocol state is inconsistent.
    pub fn poll(&mut self) -> Result<Action, ExchangeError> {
        // Upstream's poll only fails on an internal invariant violation.
        self.server
            .poll()
            .map_err(ExchangeError::Protocol)
            .map(|result| self.action(result))
    }

    // Separate from `poll` because a session only expires after three minutes
    // of real time, which the tests cannot wait for.
    fn action(&self, result: PollResult) -> Action {
        match result {
            // The upstream float is clamped first; the conversion then only
            // rejects NaN, for which no sleep is the safe answer.
            PollResult::Sleep(seconds) => Action::Sleep(
                Duration::try_from_secs_f64(seconds.clamp(0.0, UNENDING)).unwrap_or_default(),
            ),
            PollResult::SendInitiation(index) => Action::Initiate(self.peer(index)),
            PollResult::SendRetransmission(index) => Action::Retransmit(self.peer(index)),
            PollResult::DeleteKey(index) => Action::Expire(self.peer(index)),
        }
    }

    /// The outstanding handshake message of `peer`, to send again.
    ///
    /// # Errors
    /// Fails for an unknown peer, or when no handshake is outstanding.
    pub fn retransmit(&mut self, peer: &Peer) -> Result<Vec<u8>, ExchangeError> {
        let known = self.known(peer)?;
        let mut buffer = MsgBuf::zero();
        let len = self
            .server
            .retransmit_handshake(known, &mut buffer[..])
            .map_err(ExchangeError::Protocol)?;
        Ok(buffer[..len].to_vec())
    }

    fn peer(&self, index: PeerPtr) -> Peer {
        Peer {
            index,
            owner: Arc::clone(&self.owner),
        }
    }

    fn known(&self, peer: &Peer) -> Result<PeerPtr, ExchangeError> {
        if Arc::ptr_eq(&peer.owner, &self.owner) && peer.index.0 < self.server.peers.len() {
            Ok(peer.index)
        } else {
            Err(ExchangeError::UnknownPeer)
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn an_expired_session_asks_the_caller_to_drop_its_key() {
        let exchange =
            Exchange::new(&Keypair::generate().expect("a keypair")).expect("an exchange");
        let expected = exchange.peer(PeerPtr(0));
        assert_eq!(
            exchange.action(PollResult::DeleteKey(PeerPtr(0))),
            Action::Expire(expected)
        );
    }

    #[test]
    fn handshake_messages_that_are_due_name_the_peer_they_are_for() {
        let exchange =
            Exchange::new(&Keypair::generate().expect("a keypair")).expect("an exchange");
        let peer = exchange.peer(PeerPtr(0));
        assert_eq!(
            exchange.action(PollResult::SendInitiation(PeerPtr(0))),
            Action::Initiate(peer.clone())
        );
        assert_eq!(
            exchange.action(PollResult::SendRetransmission(PeerPtr(0))),
            Action::Retransmit(peer)
        );
    }

    #[test]
    fn a_sleep_that_is_not_a_number_does_not_sleep() {
        let exchange =
            Exchange::new(&Keypair::generate().expect("a keypair")).expect("an exchange");
        assert_eq!(
            exchange.action(PollResult::Sleep(f64::NAN)),
            Action::Sleep(Duration::ZERO)
        );
        assert_eq!(
            exchange.action(PollResult::Sleep(-1.0)),
            Action::Sleep(Duration::ZERO)
        );
    }
}
