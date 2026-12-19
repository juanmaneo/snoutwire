// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
use snoutwire::{heartbeat::Heartbeats, process_clock::ProcessClock};
use snoutwire_core::SharedClock;
use snoutwire_heartbeat::{Kind, Message, PeerStatus};
#[test]
fn heartbeat_is_an_inline_control_datagram_not_a_socket() {
    let shared = SharedClock::default();
    let mut beats = Heartbeats::new(
        &snoutwire_config::Heartbeat::default(),
        ProcessClock::new(shared.clone()),
    );
    let first = beats.due(0).expect("clock").expect("due");
    let message = Message::decode(&first).expect("message");
    assert_eq!(message.kind, Kind::Probe);
    assert_eq!(message.hlc, shared.last());
    assert_eq!(beats.status(0), PeerStatus::Down);
    assert!(beats.due(1).expect("clock").is_none());
    assert!(beats.due(1_000_000_000).expect("clock").is_some());
}
