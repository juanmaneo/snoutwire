// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
use snoutwire_handshake::{
    Handshake, INITIATION_LEN, StaticKey,
    cookie::{self, Cookies},
};
use std::net::SocketAddr;
use std::time::SystemTime;

#[test]
fn challenges_bind_the_source_port_initiation_and_rotation_interval() {
    let initiator = Handshake::new(StaticKey::generate(), [7; 32]);
    let responder = Handshake::new(StaticKey::generate(), [7; 32]);
    let (_, initiation) = initiator
        .initiate(
            &responder.public(),
            123,
            snoutwire_handshake::timestamp(SystemTime::now()),
        )
        .expect("initiation");
    let from: SocketAddr = "192.0.2.1:40000".parse().expect("source");
    let mut cookies = Cookies::new(responder.public());
    assert!(!cookies.valid(0, from, &initiation));
    assert!(!cookies.valid(0, from, b"short"));
    assert!(cookies.reply(0, from, b"short").is_none());
    let reply = cookies.reply(0, from, &initiation).expect("cookie reply");
    assert_eq!(&reply[..8], &[3, 0, 0, 0, 123, 0, 0, 0]);
    assert_eq!(cookie::receiver(&reply), Some(123));
    assert!(cookie::receiver(b"short").is_none());
    let retried = cookie::attach(&responder.public(), &initiation, &reply).expect("retry");
    assert_eq!(retried[..132], initiation[..132]);
    assert_ne!(retried[132..], [0; 16]);
    assert!(cookies.valid(1, from, &retried));
    assert!(!cookies.valid(1, "192.0.2.1:40001".parse().expect("other port"), &retried));
    assert!(!cookies.valid(1, "192.0.2.2:40000".parse().expect("other IP"), &retried));
    assert!(!cookies.valid(120_000_000_000, from, &retried));
    let renewed = cookies
        .reply(120_000_000_001, from, &initiation)
        .expect("renewed cookie");
    let retried = cookie::attach(&responder.public(), &initiation, &renewed).expect("retry");
    assert!(cookies.valid(120_000_000_002, from, &retried));
    let ipv6 = "[2001:db8::1]:40000".parse().expect("IPv6 source");
    let reply = cookies
        .reply(120_000_000_003, ipv6, &initiation)
        .expect("IPv6 cookie");
    let retried = cookie::attach(&responder.public(), &initiation, &reply).expect("retry");
    assert!(cookies.valid(120_000_000_004, ipv6, &retried));
}

#[test]
fn malformed_or_unrelated_cookie_replies_do_not_change_the_pending_initiation() {
    let public = StaticKey::generate().public();
    let initiator = Handshake::new(StaticKey::generate(), [7; 32]);
    let (_, initiation) = initiator.initiate(&public, 1, [0; 12]).expect("initiation");
    let mut cookies = Cookies::new(public);
    let reply = cookies
        .reply(0, "192.0.2.1:40000".parse().expect("source"), &initiation)
        .expect("reply");
    for len in 0..reply.len() {
        assert!(cookie::attach(&public, &initiation, &reply[..len]).is_none());
    }
    assert!(cookie::attach(&public, &initiation[..INITIATION_LEN - 1], &reply).is_none());
    for at in [0, 4, 8, 32, 63] {
        let mut changed = reply;
        changed[at] ^= 1;
        assert!(cookie::attach(&public, &initiation, &changed).is_none());
    }
    let mut changed = initiation;
    changed[116] ^= 1;
    assert!(cookie::attach(&public, &changed, &reply).is_none());
    assert!(cookie::attach(&StaticKey::generate().public(), &initiation, &reply).is_none());
}
