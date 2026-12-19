// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use snoutwire::vpn::node::{Event, Node};
use snoutwire_core::{NS_PER_SEC, SharedClock};
use snoutwire_group::{Announcement, Group, Identity, KeyReference, Secret};
use snoutwire_handshake::StaticKey;
use snoutwire_rosenpass::{Keypair, fingerprint};
use std::net::SocketAddr;
use std::sync::Arc;

pub struct Pair {
    pub a: Node,
    pub b: Node,
    pub group: Group,
    pub signer_a: Identity,
    pub signer_b: Identity,
    pub endpoint_a: SocketAddr,
    pub endpoint_b: SocketAddr,
}

impl Pair {
    pub fn connected() -> Self {
        Self::connected_with_ipv6(false)
    }

    pub fn connected_with_ipv6(ipv6: bool) -> Self {
        let group = Group::new(Secret::generate());
        let signer_a = Identity::from_seed([1; 32]);
        let signer_b = Identity::from_seed([2; 32]);
        let key_a = Keypair::generate().expect("PQ key A");
        let key_b = Keypair::generate().expect("PQ key B");
        let node = |signer: &Identity, key: &Keypair| {
            let mut node = Node::new_post_quantum(
                group.clone(),
                StaticKey::from_secret(signer.handshake_secret()),
                key,
                SharedClock::default(),
                512,
            )
            .expect("PQ node");
            node.enable_relay();
            node.enable_ipv6(ipv6);
            node
        };
        let mut a = node(&signer_a, &key_a);
        let mut b = node(&signer_b, &key_b);
        let endpoint_a = SocketAddr::from(([192, 0, 2, 1], 51820));
        let endpoint_b = SocketAddr::from(([192, 0, 2, 2], 51820));
        let announcement = |signer: &Identity, key: &Keypair, endpoint| Announcement {
            public: signer.public(),
            name: "test-peer".into(),
            endpoints: vec![endpoint],
            stamp_ms: 1,
            rosenpass: Some(KeyReference {
                cid: "bafytest".into(),
                fingerprint: fingerprint(key.public()),
            }),
        };
        a.learn_post_quantum(
            announcement(&signer_b, &key_b, endpoint_b),
            Arc::from(key_b.public()),
        );
        b.learn_post_quantum(
            announcement(&signer_a, &key_a, endpoint_a),
            Arc::from(key_a.public()),
        );
        for _ in 0..32 {
            a.tick(NS_PER_SEC);
            b.tick(NS_PER_SEC);
            let aa = a.take_outbound();
            let bb = b.take_outbound();
            if aa.is_empty() && bb.is_empty() {
                break;
            }
            for (to, frame) in aa {
                if to.port() != 0 {
                    assert_eq!(to, endpoint_b);
                    let frame = b.frame(frame.as_slice()).expect("pool");
                    b.from_udp(NS_PER_SEC, vec![(endpoint_a, frame)]);
                }
            }
            for (to, frame) in bb {
                if to.port() != 0 {
                    assert_eq!(to, endpoint_a);
                    let frame = a.frame(frame.as_slice()).expect("pool");
                    a.from_udp(NS_PER_SEC, vec![(endpoint_b, frame)]);
                }
            }
        }
        assert!(
            a.take_events()
                .iter()
                .any(|event| matches!(event, Event::Up { .. }))
        );
        assert!(
            b.take_events()
                .iter()
                .any(|event| matches!(event, Event::Up { .. }))
        );
        Self {
            a,
            b,
            group,
            signer_a,
            signer_b,
            endpoint_a,
            endpoint_b,
        }
    }
}
