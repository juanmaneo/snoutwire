// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use snoutwire_rosenpass::{
    Action, Exchange, ExchangeError, Keypair, MAX_MESSAGE_LEN, PUBLIC_KEY_LEN, Peer,
    SECRET_KEY_LEN, fingerprint,
};

const PSK: [u8; 32] = [7; 32];
const OTHER_PSK: [u8; 32] = [8; 32];

// A node that knows `other` and shares `psk` with it.
fn node(own: &Keypair, other: &Keypair, psk: &[u8; 32]) -> (Exchange, Peer) {
    let mut exchange = Exchange::new(own).expect("an exchange");
    let peer = exchange.add_peer(other.public(), psk).expect("the peer");
    (exchange, peer)
}

// Runs the four messages of a handshake from `a` to `b` and returns the first error.
fn run(a: &mut Exchange, peer_a: &Peer, b: &mut Exchange) -> Result<(), ExchangeError> {
    let initiation = a.initiate(peer_a)?;
    let response = b.handle(&initiation)?.reply.expect("b answers");
    let step = a.handle(&response)?;
    assert_eq!(step.completed, Some(peer_a.clone()), "a completes with b");
    let confirm = step.reply.expect("a confirms");
    let done = b.handle(&confirm)?;
    assert!(done.completed.is_some(), "b completes with a");
    let empty = done.reply.expect("b acknowledges");
    let last = a.handle(&empty)?;
    assert!(last.reply.is_none(), "the last message has no answer");
    Ok(())
}

#[test]
fn a_keypair_has_the_upstream_key_sizes() {
    let keypair = Keypair::generate().expect("a keypair");
    assert_eq!(keypair.public().len(), PUBLIC_KEY_LEN);
    assert_eq!(keypair.secret().len(), SECRET_KEY_LEN);
    assert_eq!(PUBLIC_KEY_LEN, 524_160);
    assert_eq!(SECRET_KEY_LEN, 13_568);
}

#[test]
fn a_keypair_survives_a_round_trip_through_its_bytes() {
    let keypair = Keypair::generate().expect("a keypair");
    let copy = Keypair::from_parts(keypair.secret(), keypair.public()).expect("the same keypair");
    assert_eq!(copy.public(), keypair.public());
    assert_eq!(copy.secret(), keypair.secret());
    assert!(matches!(
        Keypair::from_parts(&[0; 3], keypair.public()),
        Err(ExchangeError::SecretKeyLength { found: 3 })
    ));
    assert!(matches!(
        Keypair::from_parts(keypair.secret(), &[0; 5]),
        Err(ExchangeError::PublicKeyLength { found: 5 })
    ));
}

#[test]
fn a_fingerprint_names_one_public_key() {
    let alice = Keypair::generate().expect("alice");
    let bob = Keypair::generate().expect("bob");
    assert_eq!(fingerprint(alice.public()), fingerprint(alice.public()));
    assert_ne!(fingerprint(alice.public()), fingerprint(bob.public()));
}

#[test]
fn a_handshake_gives_both_sides_the_same_key_for_their_peer() {
    let alice = Keypair::generate().expect("alice");
    let bob = Keypair::generate().expect("bob");
    let (mut a, pa) = node(&alice, &bob, &PSK);
    let (mut b, pb) = node(&bob, &alice, &PSK);
    run(&mut a, &pa, &mut b).expect("the handshake completes");
    let key_a = a.osk(&pa).expect("a key on a");
    let key_b = b.osk(&pb).expect("a key on b");
    assert_eq!(key_a.len(), 32);
    assert_eq!(*key_a, *key_b, "both sides derive the same key");
}

#[test]
fn a_second_handshake_gives_a_different_key() {
    let alice = Keypair::generate().expect("alice");
    let bob = Keypair::generate().expect("bob");
    let (mut a, pa) = node(&alice, &bob, &PSK);
    let (mut b, pb) = node(&bob, &alice, &PSK);
    run(&mut a, &pa, &mut b).expect("the first handshake completes");
    let first = a.osk(&pa).expect("first key");
    run(&mut a, &pa, &mut b).expect("the second handshake completes");
    let second = a.osk(&pa).expect("second key");
    assert_ne!(*first, *second);
    assert_eq!(*second, *b.osk(&pb).expect("key on b"));
}

#[test]
fn a_different_pre_shared_key_breaks_the_handshake() {
    let alice = Keypair::generate().expect("alice");
    let bob = Keypair::generate().expect("bob");
    let (mut a, pa) = node(&alice, &bob, &PSK);
    let (mut b, _) = node(&bob, &alice, &OTHER_PSK);
    assert!(run(&mut a, &pa, &mut b).is_err());
}

#[test]
fn a_stranger_is_refused() {
    let alice = Keypair::generate().expect("alice");
    let bob = Keypair::generate().expect("bob");
    let mallory = Keypair::generate().expect("mallory");
    let (mut a, pa) = node(&alice, &bob, &PSK);
    let (mut b, _) = node(&bob, &mallory, &PSK);
    let initiation = a.initiate(&pa).expect("an initiation");
    assert!(matches!(
        b.handle(&initiation),
        Err(ExchangeError::Protocol(_))
    ));
}

#[test]
fn a_tampered_initiation_is_refused() {
    let alice = Keypair::generate().expect("alice");
    let bob = Keypair::generate().expect("bob");
    let (mut a, pa) = node(&alice, &bob, &PSK);
    let (mut b, _) = node(&bob, &alice, &PSK);
    let mut initiation = a.initiate(&pa).expect("an initiation");
    initiation[100] ^= 1;
    assert!(b.handle(&initiation).is_err());
}

#[test]
fn malformed_messages_are_errors_not_panics() {
    let alice = Keypair::generate().expect("alice");
    let bob = Keypair::generate().expect("bob");
    let (mut b, _) = node(&bob, &alice, &PSK);
    assert!(b.handle(&[]).is_err());
    assert!(b.handle(&[129, 0, 0]).is_err());
    assert!(b.handle(&[0xff; 64]).is_err());
    assert!(b.handle(&[0x81; 5000]).is_err());
}

#[test]
fn a_key_is_only_available_after_a_session() {
    let alice = Keypair::generate().expect("alice");
    let bob = Keypair::generate().expect("bob");
    let (a, pa) = node(&alice, &bob, &PSK);
    assert!(matches!(a.osk(&pa), Err(ExchangeError::Protocol(_))));
}

#[test]
fn a_peer_cannot_be_added_twice_or_be_oneself() {
    let alice = Keypair::generate().expect("alice");
    let bob = Keypair::generate().expect("bob");
    let (mut a, _) = node(&alice, &bob, &PSK);
    assert!(matches!(
        a.add_peer(bob.public(), &PSK),
        Err(ExchangeError::Protocol(_))
    ));
    assert!(matches!(
        a.add_peer(alice.public(), &PSK),
        Err(ExchangeError::OwnKey)
    ));
}

#[test]
fn a_public_key_of_the_wrong_length_is_refused() {
    let alice = Keypair::generate().expect("alice");
    let mut a = Exchange::new(&alice).expect("an exchange");
    assert!(matches!(
        a.add_peer(&[0; 32], &PSK),
        Err(ExchangeError::PublicKeyLength { found: 32 })
    ));
}

#[test]
fn an_unknown_peer_is_refused() {
    let alice = Keypair::generate().expect("alice");
    let bob = Keypair::generate().expect("bob");
    let (mut a, _) = node(&alice, &bob, &PSK);
    // The second peer of another exchange has no counterpart in `a`.
    let (mut other, _) = node(&bob, &alice, &PSK);
    let carol = other
        .add_peer(Keypair::generate().expect("carol").public(), &PSK)
        .expect("carol");
    assert!(matches!(
        a.initiate(&carol),
        Err(ExchangeError::UnknownPeer)
    ));
    assert!(matches!(a.osk(&carol), Err(ExchangeError::UnknownPeer)));
}

#[test]
fn a_foreign_peer_at_the_same_index_is_refused() {
    let alice = Keypair::generate().expect("alice");
    let bob = Keypair::generate().expect("bob");
    let carol = Keypair::generate().expect("carol");
    let (mut a, _) = node(&alice, &bob, &PSK);
    let (_, foreign) = node(&alice, &carol, &PSK);
    assert!(
        matches!(a.initiate(&foreign), Err(ExchangeError::UnknownPeer)),
        "a foreign peer must not select bob"
    );
    assert!(
        matches!(a.osk(&foreign), Err(ExchangeError::UnknownPeer)),
        "a foreign peer must not select bob's key"
    );
}

#[test]
fn a_peer_from_another_exchange_with_the_same_key_is_refused() {
    let alice = Keypair::generate().expect("alice");
    let bob = Keypair::generate().expect("bob");
    let (mut a, local) = node(&alice, &bob, &PSK);
    let (_, foreign) = node(&alice, &bob, &PSK);
    assert_ne!(local, foreign, "handles belong to different exchanges");
    assert!(
        matches!(a.initiate(&foreign), Err(ExchangeError::UnknownPeer)),
        "another exchange's handle must not initiate a handshake"
    );
    assert!(
        matches!(a.osk(&foreign), Err(ExchangeError::UnknownPeer)),
        "another exchange's handle must not access the output key"
    );
}

#[test]
fn polling_requests_an_initial_handshake_for_each_peer() {
    let alice = Keypair::generate().expect("alice");
    let bob = Keypair::generate().expect("bob");
    let (mut exchange, peer) = node(&alice, &bob, &PSK);
    assert!(
        matches!(exchange.poll().expect("poll succeeds"), Action::Initiate(found) if found == peer),
        "poll requests initiation for the registered peer"
    );
    assert!(
        matches!(exchange.poll().expect("poll succeeds"), Action::Sleep(_)),
        "poll waits after requesting initiation"
    );
}

#[test]
fn polling_requests_retransmission_after_a_lost_initiation() {
    let alice = Keypair::generate().expect("alice");
    let bob = Keypair::generate().expect("bob");
    let (mut exchange, peer) = node(&alice, &bob, &PSK);
    assert!(
        matches!(exchange.poll().expect("poll succeeds"), Action::Initiate(found) if found == peer),
        "the peer needs an initiation"
    );
    let initial = exchange.initiate(&peer).expect("initiation succeeds");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let found = loop {
        let action = exchange.poll().expect("poll succeeds");
        if let Action::Sleep(delay) = action {
            assert!(
                std::time::Instant::now() + delay < deadline,
                "a retransmission is due before the deadline"
            );
            std::thread::sleep(delay);
            continue;
        }
        break action;
    };
    assert_eq!(
        found,
        Action::Retransmit(peer.clone()),
        "the lost message's peer is identified"
    );
    assert_eq!(
        exchange.retransmit(&peer).expect("retransmission succeeds"),
        initial,
        "the lost initiation is retransmitted"
    );
}

#[test]
fn retransmission_reuses_the_outstanding_message() {
    let alice = Keypair::generate().expect("alice");
    let bob = Keypair::generate().expect("bob");
    let (mut exchange, peer) = node(&alice, &bob, &PSK);
    let initial = exchange.initiate(&peer).expect("initiation succeeds");
    assert_eq!(
        exchange.retransmit(&peer).expect("retransmission succeeds"),
        initial,
        "retransmission repeats the outstanding message"
    );
}

#[test]
fn retransmission_rejects_foreign_peers_and_missing_handshakes() {
    let alice = Keypair::generate().expect("alice");
    let bob = Keypair::generate().expect("bob");
    let (mut exchange, peer) = node(&alice, &bob, &PSK);
    let (_, foreign) = node(&alice, &bob, &PSK);
    assert!(
        matches!(
            exchange.retransmit(&foreign),
            Err(ExchangeError::UnknownPeer)
        ),
        "foreign handles are rejected"
    );
    assert!(
        matches!(exchange.retransmit(&peer), Err(ExchangeError::Protocol(_))),
        "a missing handshake is reported"
    );
}

#[test]
fn an_oversized_message_is_refused_before_it_is_parsed() {
    let alice = Keypair::generate().expect("alice");
    let bob = Keypair::generate().expect("bob");
    let (mut b, _) = node(&bob, &alice, &PSK);
    assert!(matches!(
        b.handle(&[0x81; MAX_MESSAGE_LEN + 1]),
        Err(ExchangeError::MessageLength { .. })
    ));
}
