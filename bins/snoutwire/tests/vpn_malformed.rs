// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
#[allow(dead_code)]
#[path = "common/pq_pair.rs"]
mod pq_pair;
#[allow(dead_code)]
#[path = "common/remote.rs"]
mod remote;

use pq_pair::Pair;
use snoutwire_core::NS_PER_SEC;
use snoutwire_group::{Announcement, relay};

// Fixed-seed corpus: repeatable in normal tests, without a fuzz runtime/dependency.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 as usize
    }
}

#[test]
fn bounded_malformed_wire_corpus_never_admits_or_delivers_and_the_session_recovers() {
    let mut pair = Pair::connected();
    let mut rng = Rng(0x534e_4f55_5457_4952);
    let announcement = Announcement {
        public: pair.signer_a.public(),
        name: "corpus-peer".into(),
        endpoints: vec![pair.endpoint_a],
        stamp_ms: 1,
        rosenpass: None,
    }
    .seal_signed(&pair.group, &pair.signer_a)
    .expect("signed announcement");
    let envelope = relay::seal(
        &pair.group,
        &pair.signer_a,
        pair.signer_b.public(),
        1000,
        b"encrypted fragment",
    )
    .expect("relay envelope");
    for original in [&announcement, &envelope] {
        for length in 0..original.len() {
            assert!(Announcement::open_signed(&pair.group, &original[..length]).is_err());
            assert!(
                relay::open(
                    &pair.group,
                    pair.signer_b.public(),
                    1000,
                    &original[..length]
                )
                .is_none()
            );
        }
        for offset in 0..original.len() {
            let mut mutated = original.clone();
            mutated[offset] ^= 1 << (offset % 8);
            assert!(Announcement::open_signed(&pair.group, &mutated).is_err());
            assert!(relay::open(&pair.group, pair.signer_b.public(), 1000, &mutated).is_none());
        }
    }
    for case in 0..8192 {
        let mut bytes = vec![0; rng.next() % 2049];
        for byte in &mut bytes {
            *byte = rng.next() as u8;
        }
        if bytes.len() >= 4 {
            let prefix = match case % 5 {
                0 => b"SRP\x01",
                1 => b"SRL\x01",
                2 => b"\x01\0\0\0",
                3 => b"\x02\0\0\0",
                _ => b"\x03\0\0\0",
            };
            bytes[..4].copy_from_slice(prefix);
        }
        assert!(Announcement::open_signed(&pair.group, &bytes).is_err());
        assert!(relay::open(&pair.group, pair.signer_b.public(), 1000, &bytes).is_none());
        let frame = pair.b.frame(&bytes).expect("bounded pool input");
        pair.b
            .from_udp(2 * NS_PER_SEC, vec![(pair.endpoint_a, frame)]);
        assert!(
            pair.b.take_tun().is_empty(),
            "case {case} delivered unauthenticated bytes"
        );
        pair.b.take_events();
        pair.b.take_outbound();
    }
    let packet = remote::ipv4(
        pair.a.address(),
        pair.b.address(),
        b"valid after malformed corpus",
    );
    let frame = pair.a.frame(&packet).expect("pool");
    pair.a.from_tun(2 * NS_PER_SEC, vec![frame]);
    for (_, wire) in pair.a.take_outbound() {
        let frame = pair.b.frame(wire.as_slice()).expect("pool");
        pair.b
            .from_udp(2 * NS_PER_SEC, vec![(pair.endpoint_a, frame)]);
    }
    let received = pair.b.take_tun();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].as_slice(), packet);
}

#[test]
fn corrupted_reordered_missing_and_duplicate_fragments_do_not_poison_valid_delivery() {
    let mut pair = Pair::connected();
    let mut rng = Rng(0x5041_434b_4554_5331);
    let mut wrapper = remote::Remote::new(&pair.group);
    for case in 0..128 {
        let mut payload = vec![0; 1 + rng.next() % 1480];
        for byte in &mut payload {
            *byte = rng.next() as u8;
        }
        let packet = remote::ipv4(pair.a.address(), pair.b.address(), &payload);
        let frame = pair.a.frame(&packet).expect("pool");
        pair.a.from_tun(2 * NS_PER_SEC, vec![frame]);
        let mut wire = pair
            .a
            .take_outbound()
            .into_iter()
            .map(|(_, frame)| frame.as_slice().to_vec())
            .collect::<Vec<_>>();
        assert!(!wire.is_empty());
        for bytes in &wire {
            // Replace the public repair parity/tag too, forcing corruption to
            // reach AEAD rather than being repaired by QC-LDPC before decryption.
            let mut damaged = bytes[..bytes.len() - 24].to_vec();
            let offset = 4 + rng.next() % (damaged.len() - 4);
            damaged[offset] ^= 1 << (rng.next() % 8);
            let damaged = wrapper.tagged(&damaged);
            let frame = pair.b.frame(&damaged).expect("pool");
            pair.b
                .from_udp(2 * NS_PER_SEC, vec![(pair.endpoint_a, frame)]);
        }
        assert!(
            pair.b.take_tun().is_empty(),
            "case {case}: corruption passed AEAD"
        );
        for index in (1..wire.len()).rev() {
            let other = rng.next() % (index + 1);
            wire.swap(index, other);
        }
        let missing = wire.pop().expect("one withheld fragment");
        for bytes in &wire {
            for _ in 0..2 {
                let frame = pair.b.frame(bytes).expect("pool");
                pair.b
                    .from_udp(2 * NS_PER_SEC, vec![(pair.endpoint_a, frame)]);
            }
        }
        assert!(
            pair.b.take_tun().is_empty(),
            "case {case}: an incomplete datagram was delivered"
        );
        let frame = pair.b.frame(&missing).expect("pool");
        pair.b
            .from_udp(2 * NS_PER_SEC, vec![(pair.endpoint_a, frame)]);
        let received = pair.b.take_tun();
        assert_eq!(received.len(), 1, "case {case}");
        assert_eq!(received[0].as_slice(), packet);
        drop(received);
        for bytes in wire.iter().chain(std::iter::once(&missing)) {
            let frame = pair.b.frame(bytes).expect("pool");
            pair.b
                .from_udp(2 * NS_PER_SEC, vec![(pair.endpoint_a, frame)]);
        }
        assert!(
            pair.b.take_tun().is_empty(),
            "case {case}: replay delivered twice"
        );
        pair.b.take_events();
    }
    let slots: Vec<_> = (0..513)
        .filter_map(|_| pair.b.frame(b"available"))
        .collect();
    assert_eq!(
        slots.len(),
        512,
        "malformed inputs and reassembly must release every pool slot"
    );
}
