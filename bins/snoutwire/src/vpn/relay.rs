// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! Low-bandwidth pubsub fallback. All queues and packet sizes are bounded. The
//! relay carries the normal encrypted control/fragment wire format, never IP.
use super::discovery::Feed;
use super::node::Node;
use snoutwire_core::{Clock, NS_PER_MS, NS_PER_SEC, WallClock};
use snoutwire_group::{Group, Identity, relay};
use snoutwire_ipfs::Ipfs;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::mpsc::{self, SyncSender};
use std::thread;
use std::time::Duration;

const QUEUE: usize = 256;
const DIRECT_HEAD_START: u64 = NS_PER_SEC / 2;

struct Packet {
    to: SocketAddr,
    public: [u8; 32],
    bytes: Vec<u8>,
    due: u64,
}

/// The queue of packets for the relay and the threads that publish and receive them.
pub struct Relay {
    sender: SyncSender<([u8; 32], Vec<u8>)>,
    pending: VecDeque<Packet>,
}

impl Relay {
    #[allow(clippy::expect_used)]
    pub fn start(ipfs: Ipfs, group: Group, signer: Identity, feed: SyncSender<Feed>) -> Self {
        let (sender, packets) = mpsc::sync_channel::<([u8; 32], Vec<u8>)>(QUEUE);
        let publish_ipfs = ipfs.clone();
        let publish_group = group.clone();
        let publish_feed = feed.clone();
        let own = signer.public();
        thread::Builder::new()
            .name("snout-relay-send".into())
            .spawn(move || {
                let mut failures = false;
                for (to, bytes) in packets {
                    let Some(wire) = relay::seal(
                        &publish_group,
                        &signer,
                        to,
                        WallClock.now_ns() / NS_PER_MS,
                        &bytes,
                    ) else {
                        continue;
                    };
                    let outcome = publish_ipfs.publish(&publish_group.relay_topic(), &wire);
                    if let Err(error) = outcome {
                        if !failures {
                            let _ = publish_feed
                                .try_send(Feed::Problem(format!("IPFS relay publish: {error}")));
                        }
                        failures = true;
                    } else if failures {
                        failures = false;
                        let _ = publish_feed
                            .try_send(Feed::Recovered("IPFS relay publish recovered".into()));
                    }
                }
            })
            .expect("cannot start relay publisher");
        thread::Builder::new()
            .name("snout-relay-receive".into())
            .spawn(move || {
                loop {
                    if let Ok(messages) = ipfs.subscribe(&group.relay_topic()) {
                        for message in messages {
                            if let Some(packet) = relay::open(
                                &group,
                                own,
                                WallClock.now_ns() / NS_PER_MS,
                                &message.data,
                            ) && feed.try_send(Feed::Relayed(packet)).is_err_and(|error| {
                                matches!(error, mpsc::TrySendError::Disconnected(_))
                            }) {
                                return;
                            }
                        }
                    }
                    thread::sleep(Duration::from_secs(2));
                }
            })
            .expect("cannot start relay subscriber");
        Self {
            sender,
            pending: VecDeque::new(),
        }
    }

    pub fn enqueue(&mut self, node: &Node, now: u64, to: SocketAddr, bytes: &[u8]) {
        if self.pending.len() >= QUEUE || bytes.len() > relay::MAX_RELAY_PAYLOAD {
            return;
        }
        let Some(public) = node.relay_peer(to) else {
            return;
        };
        if node.direct_live(&public, now) {
            return;
        }
        self.pending.push_back(Packet {
            to,
            public,
            bytes: bytes.to_vec(),
            due: now.saturating_add(if node.relay_active(&public) {
                0
            } else {
                DIRECT_HEAD_START
            }),
        });
    }

    pub fn flush(&mut self, node: &Node, now: u64) {
        // A delayed control message must not hold up established data for another peer.
        for packet in std::mem::take(&mut self.pending) {
            if node.relay_peer(packet.to) != Some(packet.public)
                || node.direct_live(&packet.public, now)
            {
                continue;
            }
            if now < packet.due {
                self.pending.push_back(packet);
                continue;
            }
            let _ = self.sender.try_send((packet.public, packet.bytes));
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use snoutwire_core::SharedClock;
    use snoutwire_group::{Announcement, Secret};
    use snoutwire_handshake::StaticKey;
    use snoutwire_rosenpass::Keypair;

    #[test]
    fn queued_relay_work_is_bounded_nonblocking_and_cancelled_on_revocation() {
        let group = Group::new(Secret::generate());
        let public = StaticKey::generate().public();
        let mut node = Node::new_post_quantum(
            group.clone(),
            StaticKey::generate(),
            &Keypair::generate().expect("PQ key"),
            SharedClock::default(),
            16,
        )
        .expect("node");
        node.enable_relay();
        node.learn(Announcement {
            public,
            name: "peer".into(),
            endpoints: Vec::new(),
            stamp_ms: 1,
            rosenpass: None,
        });
        let target = SocketAddr::new(group.address(&public).into(), 0);
        let (sender, receive) = mpsc::sync_channel(1);
        let mut relay = Relay {
            sender,
            pending: VecDeque::new(),
        };
        relay.enqueue(&node, 0, SocketAddr::from(([203, 0, 113, 9], 0)), &[1; 100]);
        assert!(relay.pending.is_empty(), "an unknown target is not queued");
        for _ in 0..QUEUE + 100 {
            relay.enqueue(&node, 0, target, &[1; 100]);
        }
        assert_eq!(relay.pending.len(), QUEUE);
        relay.flush(&node, 0);
        assert_eq!(relay.pending.len(), QUEUE);
        relay.flush(&node, NS_PER_SEC);
        assert!(relay.pending.is_empty());
        assert_eq!(
            receive.try_iter().count(),
            1,
            "a full publisher queue drops instead of blocking"
        );
        relay.enqueue(&node, 0, target, &[1; 100]);
        node.revoke(public);
        relay.flush(&node, NS_PER_SEC);
        assert!(relay.pending.is_empty());
        assert!(receive.try_recv().is_err());
    }
}
