// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use std::collections::HashSet;
use std::time::{Duration, UNIX_EPOCH};

use blake2::Blake2s256;
use blake2::Blake2sMac;
use blake2::digest::consts::U16;
use blake2::digest::{Digest, KeyInit, Mac};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hmac::SimpleHmac;
use snoutwire_handshake::{
    Handshake, HandshakeError, INITIATION_LEN, KEY_LEN, Kind, RESPONSE_LEN, StaticKey, Timestamp,
    random_index, receiver, timestamp,
};
use x25519_dalek::{PublicKey, StaticSecret};

const PSK: [u8; KEY_LEN] = [0x5a; KEY_LEN];
const OTHER_PSK: [u8; KEY_LEN] = [0xa5; KEY_LEN];
const EPHEMERAL: [u8; KEY_LEN] = [0x11; KEY_LEN];
const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const MAC_LABEL: &[u8] = b"mac1----";

fn at(seconds: u64) -> Timestamp {
    timestamp(UNIX_EPOCH + Duration::from_secs(seconds))
}

fn hex(text: &str) -> [u8; KEY_LEN] {
    let mut out = [0u8; KEY_LEN];
    for (byte, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        let pair = std::str::from_utf8(pair).expect("ASCII hex");
        *byte = u8::from_str_radix(pair, 16).expect("hex digits");
    }
    out
}

// An initiator with its static key, and a responder that admits it.
fn parties() -> (StaticKey, Handshake) {
    let initiator = StaticKey::generate();
    let mut responder = Handshake::new(StaticKey::generate(), PSK);
    responder.admit(initiator.public());
    (initiator, responder)
}

fn initiator_of(key: &StaticKey) -> Handshake {
    Handshake::new(key.clone(), PSK)
}

#[test]
fn peer_key_mode_refuses_missing_keys_even_for_admitted_peers() {
    let mut initiator = Handshake::with_peer_keys(StaticKey::generate());
    let mut responder = Handshake::with_peer_keys(StaticKey::generate());
    initiator.admit(responder.public());
    responder.admit(initiator.public());
    assert!(matches!(
        initiator.initiate(&responder.public(), 1, at(1)),
        Err(HandshakeError::MissingPeerKey)
    ));
    initiator.set_peer_key(responder.public(), PSK);
    let (_, message) = initiator
        .initiate(&responder.public(), 1, at(1))
        .expect("initiation");
    assert!(matches!(
        responder.accept(&message, 2),
        Err(HandshakeError::MissingPeerKey)
    ));
    responder.set_peer_key(initiator.public(), PSK);
    assert!(
        responder.accept(&message, 2).is_ok(),
        "a missing key must not consume the timestamp"
    );
}

#[test]
fn a_sender_mismatch_does_not_consume_the_initiators_timestamp() {
    let (key, mut responder) = parties();
    let initiator = initiator_of(&key);
    let wrong_sender = StaticKey::generate().public();
    responder.admit(wrong_sender);
    let (pending, message) = initiator
        .initiate(&responder.public(), 1, at(1))
        .expect("initiation");
    assert!(matches!(
        responder.accept_from(&message, 2, &wrong_sender),
        Err(HandshakeError::SenderMismatch)
    ));
    let accepted = responder
        .accept_from(&message, 2, &key.public())
        .expect("a mismatched envelope must not consume the timestamp");
    let keys = initiator
        .complete(&pending, &accepted.response)
        .expect("completed");
    assert_eq!(keys.send, accepted.keys.recv);
    assert_eq!(keys.recv, accepted.keys.send);
    assert!(matches!(
        responder.accept_from(&message, 3, &key.public()),
        Err(HandshakeError::Replayed)
    ));
    assert!(matches!(
        responder.accept(&message, 3),
        Err(HandshakeError::Replayed)
    ));
}

#[test]
fn different_peers_use_their_own_psks() {
    let mut responder = Handshake::with_peer_keys(StaticKey::generate());
    for (index, psk) in [PSK, OTHER_PSK].into_iter().enumerate() {
        let mut initiator = Handshake::with_peer_keys(StaticKey::generate());
        initiator.set_peer_key(responder.public(), psk);
        responder.admit(initiator.public());
        responder.set_peer_key(initiator.public(), psk);
        let (pending, message) = initiator
            .initiate(&responder.public(), 1, at(1))
            .expect("initiation");
        let accepted = responder.accept(&message, 2).expect("accepted");
        let keys = initiator
            .complete(&pending, &accepted.response)
            .expect("completed");
        assert_eq!(keys.send, accepted.keys.recv, "peer {index}");
        assert_eq!(keys.recv, accepted.keys.send, "peer {index}");
    }
}

#[test]
fn an_in_flight_handshake_keeps_its_original_peer_psk() {
    let mut initiator = Handshake::with_peer_keys(StaticKey::generate());
    let mut responder = Handshake::with_peer_keys(StaticKey::generate());
    initiator.set_peer_key(responder.public(), PSK);
    responder.admit(initiator.public());
    responder.set_peer_key(initiator.public(), PSK);
    let (pending, message) = initiator
        .initiate(&responder.public(), 1, at(1))
        .expect("initiation");
    let accepted = responder.accept(&message, 2).expect("accepted");
    initiator.set_peer_key(responder.public(), OTHER_PSK);
    let keys = initiator
        .complete(&pending, &accepted.response)
        .expect("original PSK");
    assert_eq!(keys.send, accepted.keys.recv);
    let (new_pending, message) = initiator
        .initiate(&responder.public(), 3, at(2))
        .expect("new initiation");
    let accepted = responder
        .accept(&message, 4)
        .expect("response with old PSK");
    assert!(matches!(
        initiator.complete(&new_pending, &accepted.response),
        Err(HandshakeError::Authentication)
    ));
}

#[test]
fn revocation_erases_the_peer_psk_without_resetting_replay_history() {
    let mut initiator = Handshake::with_peer_keys(StaticKey::generate());
    let mut responder = Handshake::with_peer_keys(StaticKey::generate());
    initiator.set_peer_key(responder.public(), PSK);
    responder.admit(initiator.public());
    responder.set_peer_key(initiator.public(), PSK);
    let (_, message) = initiator
        .initiate(&responder.public(), 1, at(1))
        .expect("initiation");
    responder.accept(&message, 2).expect("accepted");
    responder.revoke(&initiator.public());
    responder.admit(initiator.public());
    let (_, newer) = initiator
        .initiate(&responder.public(), 3, at(2))
        .expect("new initiation");
    assert!(matches!(
        responder.accept(&newer, 4),
        Err(HandshakeError::MissingPeerKey)
    ));
    responder.set_peer_key(initiator.public(), PSK);
    assert!(matches!(
        responder.accept(&message, 4),
        Err(HandshakeError::Replayed)
    ));
}

// The first MAC of a message to `public`, written out again here so that the
// tests can sign messages that the handshake would not produce.
fn mac1(public: &[u8; KEY_LEN], message: &[u8]) -> [u8; 16] {
    let key: [u8; KEY_LEN] = Blake2s256::digest([MAC_LABEL, public.as_slice()].concat()).into();
    let mut mac = <Blake2sMac<U16> as KeyInit>::new_from_slice(&key).expect("32-byte key");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

fn resign(message: &mut [u8; INITIATION_LEN], responder: &[u8; KEY_LEN]) {
    let mac = mac1(responder, &message[..116]);
    message[116..132].copy_from_slice(&mac);
}

fn resign_response(response: &mut [u8; RESPONSE_LEN], initiator: &[u8; KEY_LEN]) {
    let mac = mac1(initiator, &response[..60]);
    response[60..76].copy_from_slice(&mac);
}

fn digest(parts: &[&[u8]]) -> [u8; KEY_LEN] {
    let mut hasher = Blake2s256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn hmac(key: &[u8], input: &[u8]) -> [u8; KEY_LEN] {
    let mut mac = <SimpleHmac<Blake2s256> as KeyInit>::new_from_slice(key).expect("any key length");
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

fn seal(key: &[u8; KEY_LEN], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    ChaCha20Poly1305::new(&Key::from(*key))
        .encrypt(
            &Nonce::default(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("seal")
}

// An initiation built the way `Handshake::initiate` builds one, but with the
// static key it claims and the timestamp it carries chosen by the caller.
fn forge(
    initiator: &StaticKey,
    claimed: [u8; KEY_LEN],
    responder: &[u8; KEY_LEN],
    stamp: Timestamp,
    sender: u32,
) -> [u8; INITIATION_LEN] {
    let ephemeral = StaticSecret::from(EPHEMERAL);
    let ephemeral_public = PublicKey::from(&ephemeral).to_bytes();
    let initial_chain = digest(&[CONSTRUCTION]);
    let identified = digest(&[&initial_chain, IDENTIFIER]);
    let initial_hash = digest(&[&identified, responder]);
    let chain = kdf1(&initial_chain, &ephemeral_public);
    let hash = digest(&[&initial_hash, &ephemeral_public]);
    let shared = ephemeral
        .diffie_hellman(&PublicKey::from(*responder))
        .to_bytes();
    let (chain, key) = kdf2(&chain, &shared);
    let encrypted_static = seal(&key, &hash, &claimed);
    let hash = digest(&[&hash, &encrypted_static]);
    let shared = StaticSecret::from(initiator.secret())
        .diffie_hellman(&PublicKey::from(*responder))
        .to_bytes();
    let (_, key) = kdf2(&chain, &shared);
    let encrypted_stamp = seal(&key, &hash, &stamp);

    let mut message = [0u8; INITIATION_LEN];
    message[0] = 1;
    message[4..8].copy_from_slice(&sender.to_le_bytes());
    message[8..40].copy_from_slice(&ephemeral_public);
    message[40..88].copy_from_slice(&encrypted_static);
    message[88..116].copy_from_slice(&encrypted_stamp);
    resign(&mut message, responder);
    message
}

#[test]
fn a_handshake_gives_both_sides_mirrored_transport_keys() {
    let (initiator_key, mut responder) = parties();
    let initiator = initiator_of(&initiator_key);
    let (pending, initiation) = initiator
        .initiate(&responder.public(), 7, at(100))
        .expect("initiation");
    assert_eq!(initiation[0], 1);
    assert_eq!(&initiation[4..8], &7u32.to_le_bytes());
    assert_eq!(pending.sender(), 7);
    assert_eq!(responder.classify(&initiation), Some(Kind::Initiation));

    let accepted = responder.accept(&initiation, 9).expect("accepted");
    assert_eq!(accepted.peer, initiator.public());
    assert_eq!(accepted.keys.remote_index, 7);
    assert_eq!(initiator.classify(&accepted.response), Some(Kind::Response));
    assert_eq!(responder.classify(&accepted.response), None);
    assert_eq!(receiver(&accepted.response), Some(7));

    let keys = initiator
        .complete(&pending, &accepted.response)
        .expect("completed");
    let copy = keys.clone();
    assert_eq!(keys.remote_index, 9);
    assert_eq!(copy.send, accepted.keys.recv);
    assert_eq!(copy.recv, accepted.keys.send);
    assert_ne!(keys.send, keys.recv);
}

#[test]
fn classify_recognizes_only_the_handshake_messages_of_this_node() {
    let (initiator_key, mut responder) = parties();
    let initiator = initiator_of(&initiator_key);
    let (_, initiation) = initiator
        .initiate(&responder.public(), 1, at(1))
        .expect("initiation");
    let response = responder.accept(&initiation, 2).expect("accepted").response;
    assert_eq!(responder.classify(&initiation), Some(Kind::Initiation));
    assert_eq!(initiator.classify(&response), Some(Kind::Response));
    assert_eq!(responder.classify(&response), None);
    assert_eq!(initiator.classify(&initiation), None);

    let stranger = Handshake::new(StaticKey::generate(), PSK);
    let (_, to_stranger) = initiator
        .initiate(&stranger.public(), 3, at(2))
        .expect("initiation");
    assert_eq!(responder.classify(&to_stranger), None);
    assert_eq!(stranger.classify(&to_stranger), Some(Kind::Initiation));

    let mut retyped = initiation;
    retyped[0] = 2;
    assert_eq!(responder.classify(&retyped), None);
    let mut unsigned = initiation;
    unsigned[116] ^= 1;
    assert_eq!(responder.classify(&unsigned), None);
    assert_eq!(responder.classify(&initiation[..INITIATION_LEN - 1]), None);
    assert_eq!(responder.classify(&response[..RESPONSE_LEN - 1]), None);
    let mut response_sized_initiation = [0u8; RESPONSE_LEN];
    response_sized_initiation[0] = 1;
    assert_eq!(responder.classify(&response_sized_initiation), None);
    assert_eq!(responder.classify(&[]), None);
}

#[test]
fn initiation_refuses_a_low_order_peer_key() {
    let initiator = Handshake::new(StaticKey::generate(), PSK);
    assert_eq!(
        initiator.initiate(&[0; KEY_LEN], 1, at(1)).err(),
        Some(HandshakeError::LowOrder)
    );
}

#[test]
fn accept_refuses_a_malformed_initiation() {
    let (initiator_key, mut responder) = parties();
    let initiator = initiator_of(&initiator_key);
    let (_, initiation) = initiator
        .initiate(&responder.public(), 1, at(1))
        .expect("initiation");
    assert_eq!(
        responder.accept(&initiation[..INITIATION_LEN - 1], 2).err(),
        Some(HandshakeError::Malformed)
    );
    let mut longer = initiation.to_vec();
    longer.push(0);
    assert_eq!(
        responder.accept(&longer, 2).err(),
        Some(HandshakeError::Malformed)
    );
    let mut retyped = initiation;
    retyped[0] = 2;
    assert_eq!(
        responder.accept(&retyped, 2).err(),
        Some(HandshakeError::Malformed)
    );
    assert_eq!(
        responder.accept(&[], 2).err(),
        Some(HandshakeError::Malformed)
    );
}

#[test]
fn accept_refuses_an_initiation_with_a_bad_first_mac() {
    let (initiator_key, mut responder) = parties();
    let initiator = initiator_of(&initiator_key);
    let (_, initiation) = initiator
        .initiate(&responder.public(), 1, at(1))
        .expect("initiation");
    let mut tampered = initiation;
    tampered[120] ^= 1;
    assert_eq!(
        responder.accept(&tampered, 2).err(),
        Some(HandshakeError::BadMac)
    );

    let stranger = Handshake::new(StaticKey::generate(), PSK);
    let (_, to_stranger) = initiator
        .initiate(&stranger.public(), 3, at(2))
        .expect("initiation");
    assert_eq!(
        responder.accept(&to_stranger, 4).err(),
        Some(HandshakeError::BadMac)
    );
}

#[test]
fn accept_refuses_an_initiator_that_is_not_admitted() {
    let mut responder = Handshake::new(StaticKey::generate(), PSK);
    let initiator = Handshake::new(StaticKey::generate(), PSK);
    let (_, initiation) = initiator
        .initiate(&responder.public(), 1, at(1))
        .expect("initiation");
    assert_eq!(
        responder.accept(&initiation, 2).err(),
        Some(HandshakeError::NotAdmitted)
    );
}

#[test]
fn accept_refuses_a_replayed_or_older_initiation_and_takes_a_newer_one() {
    let (initiator_key, mut responder) = parties();
    let initiator = initiator_of(&initiator_key);
    let (_, first) = initiator
        .initiate(&responder.public(), 1, at(20))
        .expect("initiation");
    let (_, same_stamp) = initiator
        .initiate(&responder.public(), 2, at(20))
        .expect("initiation");
    let (_, older) = initiator
        .initiate(&responder.public(), 3, at(10))
        .expect("initiation");
    let (_, newer) = initiator
        .initiate(&responder.public(), 4, at(21))
        .expect("initiation");

    responder.accept(&first, 5).expect("first initiation");
    assert_eq!(
        responder.accept(&first, 5).err(),
        Some(HandshakeError::Replayed)
    );
    assert_eq!(
        responder.accept(&same_stamp, 6).err(),
        Some(HandshakeError::Replayed)
    );
    assert_eq!(
        responder.accept(&older, 7).err(),
        Some(HandshakeError::Replayed)
    );
    responder.accept(&newer, 8).expect("newer initiation");
}

#[test]
fn each_initiator_has_its_own_newest_timestamp() {
    let mut responder = Handshake::new(StaticKey::generate(), PSK);
    let late = StaticKey::generate();
    let early = StaticKey::generate();
    responder.admit(late.public());
    responder.admit(early.public());
    let (_, late_initiation) = initiator_of(&late)
        .initiate(&responder.public(), 1, at(50))
        .expect("initiation");
    responder.accept(&late_initiation, 2).expect("accepted");
    let (_, early_initiation) = initiator_of(&early)
        .initiate(&responder.public(), 3, at(10))
        .expect("initiation");
    responder
        .accept(&early_initiation, 4)
        .expect("tracked on its own");
}

#[test]
fn accept_refuses_a_low_order_ephemeral_key() {
    let (initiator_key, mut responder) = parties();
    let initiator = initiator_of(&initiator_key);
    let (_, mut message) = initiator
        .initiate(&responder.public(), 1, at(1))
        .expect("initiation");
    message[8..40].fill(0);
    resign(&mut message, &responder.public());
    assert_eq!(
        responder.accept(&message, 2).err(),
        Some(HandshakeError::LowOrder)
    );
}

#[test]
fn accept_checks_the_static_key_and_the_timestamp_under_the_chain_keys() {
    let (initiator_key, mut responder) = parties();
    let honest = forge(
        &initiator_key,
        initiator_key.public(),
        &responder.public(),
        at(5),
        3,
    );
    let accepted = responder.accept(&honest, 4).expect("the forgery is honest");
    assert_eq!(accepted.peer, initiator_key.public());

    let mut garbled_static = honest;
    garbled_static[40..88].fill(0xa5);
    resign(&mut garbled_static, &responder.public());
    assert_eq!(
        responder.accept(&garbled_static, 4).err(),
        Some(HandshakeError::Authentication)
    );

    let mut garbled_stamp = honest;
    garbled_stamp[88..116].fill(0xa5);
    resign(&mut garbled_stamp, &responder.public());
    assert_eq!(
        responder.accept(&garbled_stamp, 4).err(),
        Some(HandshakeError::Authentication)
    );

    let zero_key = forge(&initiator_key, [0; KEY_LEN], &responder.public(), at(6), 3);
    assert_eq!(
        responder.accept(&zero_key, 4).err(),
        Some(HandshakeError::LowOrder)
    );

    let stranger = StaticKey::generate();
    let unadmitted = forge(&stranger, stranger.public(), &responder.public(), at(7), 3);
    assert_eq!(
        responder.accept(&unadmitted, 4).err(),
        Some(HandshakeError::NotAdmitted)
    );
}

#[test]
fn complete_refuses_a_malformed_or_misdirected_response() {
    let (initiator_key, mut responder) = parties();
    let initiator = initiator_of(&initiator_key);
    let (pending, initiation) = initiator
        .initiate(&responder.public(), 1, at(1))
        .expect("initiation");
    let response = responder.accept(&initiation, 2).expect("accepted").response;

    assert_eq!(
        initiator
            .complete(&pending, &response[..RESPONSE_LEN - 1])
            .err(),
        Some(HandshakeError::Malformed)
    );
    let mut retyped = response;
    retyped[0] = 1;
    assert_eq!(
        initiator.complete(&pending, &retyped).err(),
        Some(HandshakeError::Malformed)
    );

    let (other, _) = initiator
        .initiate(&responder.public(), 5, at(2))
        .expect("initiation");
    assert_eq!(
        initiator.complete(&other, &response).err(),
        Some(HandshakeError::UnknownIndex)
    );

    let mut tampered = response;
    tampered[70] ^= 1;
    assert_eq!(
        initiator.complete(&pending, &tampered).err(),
        Some(HandshakeError::BadMac)
    );
}

#[test]
fn complete_refuses_a_response_made_under_another_group_key() {
    let initiator_key = StaticKey::generate();
    let mut responder = Handshake::new(StaticKey::generate(), OTHER_PSK);
    responder.admit(initiator_key.public());
    let initiator = initiator_of(&initiator_key);
    let (pending, initiation) = initiator
        .initiate(&responder.public(), 1, at(1))
        .expect("initiation");
    let response = responder.accept(&initiation, 2).expect("accepted").response;
    assert_eq!(
        initiator.complete(&pending, &response).err(),
        Some(HandshakeError::Authentication)
    );
}

#[test]
fn complete_refuses_a_response_with_a_low_order_ephemeral_key() {
    let (initiator_key, responder) = parties();
    let initiator = initiator_of(&initiator_key);
    let (pending, _) = initiator
        .initiate(&responder.public(), 1, at(1))
        .expect("initiation");
    let mut response = [0u8; RESPONSE_LEN];
    response[0] = 2;
    response[4..8].copy_from_slice(&9u32.to_le_bytes());
    response[8..12].copy_from_slice(&pending.sender().to_le_bytes());
    resign_response(&mut response, &initiator.public());
    assert_eq!(
        initiator.complete(&pending, &response).err(),
        Some(HandshakeError::LowOrder)
    );
}

#[test]
fn receiver_reads_the_index_only_of_a_response_sized_response() {
    let mut response = [0u8; RESPONSE_LEN];
    response[0] = 2;
    response[8..12].copy_from_slice(&42u32.to_le_bytes());
    assert_eq!(receiver(&response), Some(42));
    assert_eq!(receiver(&response[..RESPONSE_LEN - 1]), None);
    response[0] = 1;
    assert_eq!(receiver(&response), None);
    assert_eq!(receiver(&[]), None);
}

#[test]
fn random_indices_are_drawn_fresh() {
    let drawn: HashSet<u32> = (0..16).map(|_| random_index()).collect();
    assert!(drawn.len() > 1);
}

#[test]
fn timestamps_are_tai64n_and_order_as_bytes() {
    assert_eq!(
        timestamp(UNIX_EPOCH),
        [0x40, 0, 0, 0, 0, 0, 0, 0x0a, 0, 0, 0, 0]
    );
    assert_eq!(
        timestamp(UNIX_EPOCH + Duration::new(1, 5)),
        [0x40, 0, 0, 0, 0, 0, 0, 0x0b, 0, 0, 0, 5]
    );
    let before_epoch = UNIX_EPOCH
        .checked_sub(Duration::from_secs(1))
        .expect("representable");
    assert_eq!(timestamp(before_epoch), timestamp(UNIX_EPOCH));
    assert!(at(1) < at(2));
    assert!(at(2) < timestamp(UNIX_EPOCH + Duration::new(2, 1)));
}

#[test]
fn a_static_key_is_the_x25519_pair_of_its_secret() {
    let secret = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let key = StaticKey::from_secret(secret);
    assert_eq!(key.secret(), secret);
    assert_eq!(
        key.public(),
        hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    );

    let generated = StaticKey::generate();
    let copy = generated.clone();
    assert_eq!(copy.public(), generated.public());
    assert_eq!(
        StaticKey::from_secret(generated.secret()).public(),
        generated.public()
    );
    assert_ne!(StaticKey::generate().public(), generated.public());
    assert_eq!(
        Handshake::new(generated.clone(), PSK).public(),
        generated.public()
    );
}

#[test]
fn every_error_has_its_own_message_and_compares() {
    let errors = [
        HandshakeError::Malformed,
        HandshakeError::BadMac,
        HandshakeError::Authentication,
        HandshakeError::NotAdmitted,
        HandshakeError::SenderMismatch,
        HandshakeError::MissingPeerKey,
        HandshakeError::Replayed,
        HandshakeError::UnknownIndex,
        HandshakeError::LowOrder,
    ];
    let messages: HashSet<String> = errors.iter().map(ToString::to_string).collect();
    assert_eq!(messages.len(), errors.len());
    for error in errors {
        assert_eq!(Clone::clone(&error), error);
        assert!(!format!("{error:?}").is_empty());
    }
    assert_ne!(HandshakeError::Malformed, HandshakeError::BadMac);
}

#[test]
fn every_kind_clones_formats_and_compares() {
    for kind in [Kind::Initiation, Kind::Response] {
        assert_eq!(Clone::clone(&kind), kind);
        assert!(!format!("{kind:?}").is_empty());
    }
    assert_ne!(Kind::Initiation, Kind::Response);
}
