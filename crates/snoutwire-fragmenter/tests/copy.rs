// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

#[allow(dead_code)]
mod common;

use std::collections::BTreeSet;

use common::{
    Spec, assert_delivered_last, client_bytes, cut, default_fragmenter, default_reassembler,
    deliver, fragment, frame_of, tail_of,
};
use snoutwire_fragmenter::{DEFAULT_DATAGRAM_SIZE, MAX_FRAGMENT_SIZE, OVERHEAD};

// A payload is copied in 16-byte blocks, with a plain copy below 16 bytes. The
// fragmenter cuts every length it meets, so the payload lengths it emits must
// cover all of 1..=216, the most a largest fragment carries.
#[test]
fn payloads_of_every_length_from_1_to_216_are_cut_and_rebuilt_exactly() {
    let mut lengths = BTreeSet::new();
    for seed in 0..4 {
        let mut sender = default_fragmenter(seed);
        let mut receiver = default_reassembler();
        for len in 1..=DEFAULT_DATAGRAM_SIZE {
            let datagram = client_bytes(len, seed * 10_000 + len as u64);
            let fragments = cut(&mut sender, &frame_of(&datagram));
            lengths.extend(fragments.iter().map(|sent| tail_of(sent).payload_len));
            let delivered = deliver(&mut receiver, fragments);
            assert_delivered_last(&delivered, &datagram);
        }
    }
    let largest = (MAX_FRAGMENT_SIZE - OVERHEAD) as u8;
    assert_eq!(lengths, (1..=largest).collect::<BTreeSet<u8>>());
}

// One fragment of the largest size carries each payload length from 1 (the
// shortest datagram) to 216, so the plain copy and the block copy, and the
// block boundary at 16 bytes, are each rebuilt byte for byte.
#[test]
fn every_payload_length_from_1_to_216_is_copied_back_byte_for_byte() {
    let mut receiver = default_reassembler();
    for len in 1..=216 {
        let datagram: Vec<u8> = (0..len).map(|byte| byte as u8).collect();
        let spec = Spec {
            size: MAX_FRAGMENT_SIZE,
            ..Spec::new(len as u128, 0, true, datagram.len() as u16)
        };
        let delivered = deliver(&mut receiver, [fragment(spec, &datagram)]);
        assert_delivered_last(&delivered, &datagram);
    }
}
