// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use snoutwire_heartbeat::{Peer, PeerStatus};

#[test]
fn down_until_the_first_heartbeat() {
    let peer = Peer::new(100);
    assert_eq!(peer.status(0), PeerStatus::Down);
    assert_eq!(peer.status(1_000_000), PeerStatus::Down);
}

#[test]
fn up_until_the_timeout_expires() {
    let mut peer = Peer::new(100);
    peer.heard(50);
    assert_eq!(peer.status(50), PeerStatus::Up);
    assert_eq!(peer.status(149), PeerStatus::Up);
    assert_eq!(peer.status(150), PeerStatus::Down);
}

#[test]
fn a_new_heartbeat_brings_the_peer_back_up() {
    let mut peer = Peer::new(100);
    peer.heard(0);
    assert_eq!(peer.status(200), PeerStatus::Down);
    peer.heard(200);
    assert_eq!(peer.status(299), PeerStatus::Up);
}

#[test]
fn a_clock_that_goes_backwards_counts_as_just_heard() {
    let mut peer = Peer::new(100);
    peer.heard(500);
    assert_eq!(peer.status(400), PeerStatus::Up);
}
