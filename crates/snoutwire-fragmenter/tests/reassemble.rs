// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

#[allow(dead_code)]
mod common;

use common::{
    Lcg, NOW, SESSION, Spec, assert_delivered_last, client_bytes, cut, default_reassembler,
    deliver, exhausted_clock, fragment, fragment_bytes, frame_of, pieces, restamp, set_payload_len,
    shuffle,
};
use snoutwire_core::{Frame, FramePool, Hlc, MAX_REMOTE_SKEW_NS, RemoteClockError, SharedClock};
use snoutwire_fragmenter::config::{MAX_DATAGRAM_SIZE, VERSION_AT};
use snoutwire_fragmenter::layout::frame_identity;
use snoutwire_fragmenter::{Evicted, FragmentConfig, Fragmenter, FragmenterError, Reassembler};

const PAYLOAD: [u8; 4] = [1; 4];

fn wide_config() -> FragmentConfig {
    FragmentConfig {
        max_datagram: MAX_DATAGRAM_SIZE,
        ..FragmentConfig::default()
    }
}

fn wide_receiver() -> Reassembler {
    Reassembler::new(wide_config(), SharedClock::default()).expect("the config is valid")
}

fn wide_sender(seed: u64) -> Fragmenter {
    Fragmenter::with_identity(wide_config(), seed, SharedClock::default(), SESSION, 0)
        .expect("the config is valid")
}

// A single-fragment datagram whose fields and stamp the test can alter.
fn valid(index: usize, last: bool, datagram_len: u16) -> Vec<u8> {
    fragment_bytes(
        Spec::new(frame_identity(SESSION, 0), index, last, datagram_len),
        &PAYLOAD,
    )
}

fn refusal(bytes: &[u8]) -> FragmenterError {
    default_reassembler()
        .push(frame_of(bytes), NOW)
        .expect_err("the fragment is refused")
}

// Two fragments of one group, the second one judged against the first.
fn contradiction(first: Spec, second: Spec) -> Evicted {
    let mut receiver = default_reassembler();
    let delivered = deliver(
        &mut receiver,
        [fragment(first, &PAYLOAD), fragment(second, &PAYLOAD)],
    );
    assert!(delivered.iter().all(Option::is_none));
    receiver.evicted()
}

#[test]
fn every_length_from_one_to_max_datagram_round_trips_in_order() {
    for len in 1..=MAX_DATAGRAM_SIZE {
        let datagram = client_bytes(len, len as u64);
        let mut receiver = wide_receiver();
        let fragments = cut(&mut wide_sender(len as u64), &frame_of(&datagram));
        let delivered = deliver(&mut receiver, fragments);
        assert_delivered_last(&delivered, &datagram);
        assert_eq!(receiver.buffered_fragments(), 0);
        assert_eq!(receiver.reassembled(), 1);
    }
}

#[test]
fn every_length_from_one_to_max_datagram_round_trips_shuffled() {
    for len in 1..=MAX_DATAGRAM_SIZE {
        let datagram = client_bytes(len, len as u64);
        let mut fragments = cut(&mut wide_sender(len as u64), &frame_of(&datagram));
        shuffle(&mut fragments, &mut Lcg::new(len as u64));
        let mut receiver = wide_receiver();
        let rebuilt: Vec<Frame> = deliver(&mut receiver, fragments)
            .into_iter()
            .flatten()
            .collect();
        assert_eq!(rebuilt.len(), 1);
        assert_eq!(rebuilt[0].as_slice(), datagram.as_slice());
        assert_eq!(receiver.buffered_fragments(), 0);
    }
}

#[test]
fn an_identical_duplicate_is_ignored() {
    let datagram = client_bytes(200, 10);
    let parts = pieces(frame_identity(SESSION, 0), &datagram, 85);
    let mut receiver = default_reassembler();
    let delivered = deliver(&mut receiver, [frame_of(&parts[0]), frame_of(&parts[0])]);
    assert!(delivered.iter().all(Option::is_none));
    assert_eq!(receiver.evicted(), Evicted::default());
    assert_eq!(receiver.buffered_fragments(), 1);
    assert_eq!(receiver.buffered_bytes(), 85);
}

#[test]
fn a_duplicate_with_other_bytes_evicts_the_group() {
    let id = frame_identity(SESSION, 0);
    let first = fragment(Spec::new(id, 0, false, 8), &[1; 4]);
    let second = fragment(Spec::new(id, 0, false, 8), &[2; 4]);
    let mut receiver = default_reassembler();
    deliver(&mut receiver, [first]);
    let delivered = deliver(&mut receiver, [second]);
    assert_eq!(delivered, vec![None]);
    assert_eq!(
        receiver.evicted(),
        Evicted {
            contradiction: 2,
            missing: 0
        }
    );
    assert_eq!(receiver.buffered_fragments(), 0);
}

#[test]
fn a_fragment_whose_length_disagrees_with_its_group_evicts_the_group() {
    let id = frame_identity(SESSION, 0);
    let datagram = client_bytes(200, 11);
    let parts = pieces(id, &datagram, 85);
    let mut receiver = default_reassembler();
    deliver(&mut receiver, [frame_of(&parts[0])]);
    let delivered = deliver(
        &mut receiver,
        [fragment(Spec::new(id, 0, false, 300), &[9; 85])],
    );
    assert_eq!(delivered, vec![None]);
    assert_eq!(
        receiver.evicted(),
        Evicted {
            contradiction: 2,
            missing: 0
        }
    );
    assert_eq!(receiver.buffered_bytes(), 0);
    assert_eq!(receiver.buffered_fragments(), 0);
}

#[test]
fn a_fragment_after_the_last_one_contradicts_the_group() {
    let id = frame_identity(SESSION, 0);
    assert_eq!(
        contradiction(Spec::new(id, 1, true, 8), Spec::new(id, 2, false, 8)),
        Evicted {
            contradiction: 2,
            missing: 0
        }
    );
}

#[test]
fn a_fragment_before_a_higher_last_one_contradicts_the_group() {
    let id = frame_identity(SESSION, 0);
    assert_eq!(
        contradiction(Spec::new(id, 2, false, 12), Spec::new(id, 0, true, 12)),
        Evicted {
            contradiction: 2,
            missing: 0
        }
    );
}

#[test]
fn two_last_fragments_at_different_indices_contradict_each_other() {
    let id = frame_identity(SESSION, 0);
    assert_eq!(
        contradiction(Spec::new(id, 2, true, 12), Spec::new(id, 1, true, 12)),
        Evicted {
            contradiction: 2,
            missing: 0
        }
    );
}

#[test]
fn a_last_flag_on_a_stored_index_contradicts_the_group() {
    let id = frame_identity(SESSION, 0);
    assert_eq!(
        contradiction(Spec::new(id, 0, false, 8), Spec::new(id, 0, true, 8)),
        Evicted {
            contradiction: 2,
            missing: 0
        }
    );
}

#[test]
fn a_fragment_beyond_the_datagram_capacity_contradicts_the_group() {
    let id = frame_identity(SESSION, 0);
    let mut receiver = default_reassembler();
    let delivered = deliver(
        &mut receiver,
        [0, 1, 2].map(|index| fragment(Spec::new(id, index, false, 10), &PAYLOAD)),
    );
    assert!(delivered.iter().all(Option::is_none));
    assert_eq!(
        receiver.evicted(),
        Evicted {
            contradiction: 3,
            missing: 0
        }
    );
}

#[test]
fn two_datagrams_with_different_lengths_contradict_each_other() {
    let id = frame_identity(SESSION, 0);
    assert_eq!(
        contradiction(Spec::new(id, 0, false, 10), Spec::new(id, 1, false, 11)),
        Evicted {
            contradiction: 2,
            missing: 0
        }
    );
}

#[test]
fn a_group_whose_bytes_do_not_add_up_to_its_length_is_dropped() {
    let id = frame_identity(SESSION, 0);
    let mut receiver = default_reassembler();
    let delivered = deliver(
        &mut receiver,
        [
            fragment(Spec::new(id, 0, false, 10), &PAYLOAD),
            fragment(Spec::new(id, 1, true, 10), &PAYLOAD),
        ],
    );
    assert_eq!(delivered, vec![None, None]);
    assert_eq!(
        receiver.evicted(),
        Evicted {
            contradiction: 2,
            missing: 0
        }
    );
    assert_eq!(receiver.buffered_bytes(), 0);
    assert_eq!(receiver.buffered_fragments(), 0);
}

#[test]
fn the_completing_fragment_gives_its_arrival_time_to_the_datagram() {
    let id = frame_identity(SESSION, 0);
    let mut receiver = default_reassembler();
    deliver(
        &mut receiver,
        [fragment(Spec::new(id, 0, false, 10), &[1; 5])],
    );
    let last = fragment(Spec::new(id, 1, true, 10), &[2; 5]).with_rx_ns(99);
    let rebuilt = receiver
        .push(last, NOW)
        .expect("the fragment is accepted")
        .expect("the datagram is complete");
    assert_eq!(rebuilt.rx_ns, 99);
    assert_eq!(rebuilt.as_slice(), &[1, 1, 1, 1, 1, 2, 2, 2, 2, 2][..]);
}

#[test]
fn incomplete_groups_do_not_hold_pool_slots() {
    let pool = FramePool::allocate(4).expect("four slots");
    let mut receiver = default_reassembler();
    for group in 0..10_u64 {
        let bytes = fragment_bytes(
            Spec::new(frame_identity(SESSION, group), 0, false, 300),
            &[group as u8; 4],
        );
        let delivered = receiver
            .push(pool.take_from_slice(&bytes).expect("a slot is free"), NOW)
            .expect("the fragment is accepted");
        assert!(delivered.is_none());
    }
    assert_eq!(pool.available(), 4);
    assert_eq!(receiver.buffered_fragments(), 10);
}

#[test]
fn a_completed_datagram_is_rebuilt_in_the_slot_of_its_last_fragment() {
    let pool = FramePool::allocate(1).expect("one slot");
    let datagram = client_bytes(10, 9);
    let parts = pieces(frame_identity(SESSION, 0), &datagram, 5);
    let mut receiver = default_reassembler();
    let first = receiver
        .push(pool.take_from_slice(&parts[0]).expect("the slot"), NOW)
        .expect("the fragment is accepted");
    assert!(first.is_none());
    assert_eq!(pool.available(), 1);
    let rebuilt = receiver
        .push(pool.take_from_slice(&parts[1]).expect("the slot"), NOW)
        .expect("the fragment is accepted")
        .expect("the datagram is complete");
    assert_eq!(pool.available(), 0);
    assert_eq!(rebuilt.as_slice(), datagram.as_slice());
    drop(rebuilt);
    assert_eq!(pool.available(), 1);
}

#[test]
fn a_refused_fragment_returns_its_slot_to_the_pool() {
    let pool = FramePool::allocate(1).expect("one slot");
    let mut bytes = valid(0, true, 4);
    bytes[0] = b'X';
    let mut receiver = default_reassembler();
    let error = receiver
        .push(pool.take_from_slice(&bytes).expect("the slot"), NOW)
        .expect_err("the fragment is not ours");
    assert_eq!(error, FragmenterError::NotFragment);
    assert_eq!(pool.available(), 1);
}

#[test]
fn the_oldest_group_is_evicted_when_a_257th_group_arrives() {
    let mut receiver = default_reassembler();
    for group in 0..256_u64 {
        let spec = Spec::new(frame_identity(SESSION, group), 0, false, 300);
        receiver
            .push(fragment(spec, &[group as u8; 4]), NOW)
            .expect("the fragment is accepted");
    }
    let spec = Spec::new(frame_identity(SESSION, 256), 0, false, 300);
    receiver
        .push(fragment(spec, &[0; 4]), NOW)
        .expect("the fragment is accepted");
    assert_eq!(
        receiver.evicted(),
        Evicted {
            contradiction: 0,
            missing: 1
        }
    );
    assert_eq!(receiver.buffered_fragments(), 256);
}

#[test]
fn the_fragment_budget_evicts_the_oldest_group_first() {
    let mut receiver = wide_receiver();
    let payload = [7; 85];
    for group in 0..256_u64 {
        for index in 0..16 {
            let spec = Spec::new(frame_identity(SESSION, group), index, false, 2048);
            receiver
                .push(fragment(spec, &payload), NOW)
                .expect("the fragment is accepted");
        }
    }
    assert_eq!(receiver.buffered_fragments(), 4096);
    let spec = Spec::new(frame_identity(SESSION, 255), 16, false, 2048);
    receiver
        .push(fragment(spec, &payload), NOW)
        .expect("the fragment is accepted");
    assert_eq!(
        receiver.evicted(),
        Evicted {
            contradiction: 0,
            missing: 16
        }
    );
    assert_eq!(receiver.buffered_fragments(), 4081);
}

#[test]
fn evicted_counts_describe_only_the_latest_push() {
    let id = frame_identity(SESSION, 0);
    let mut receiver = default_reassembler();
    deliver(
        &mut receiver,
        [fragment(Spec::new(id, 0, false, 10), &PAYLOAD)],
    );
    deliver(
        &mut receiver,
        [fragment(Spec::new(id, 1, false, 11), &PAYLOAD)],
    );
    assert_eq!(receiver.evicted().contradiction, 2);
    deliver(
        &mut receiver,
        [fragment(
            Spec::new(frame_identity(SESSION, 1), 0, false, 10),
            &PAYLOAD,
        )],
    );
    assert_eq!(receiver.evicted(), Evicted::default());
}

#[test]
fn the_reassembler_and_its_counts_have_debug_and_clone_forms() {
    let id = frame_identity(SESSION, 0);
    let mut receiver = default_reassembler();
    deliver(
        &mut receiver,
        [fragment(Spec::new(id, 0, false, 10), &PAYLOAD)],
    );
    assert!(format!("{receiver:?}").contains("Reassembler"));
    let evicted = receiver.evicted();
    assert_eq!(Clone::clone(&evicted), evicted);
    assert!(format!("{evicted:?}").contains("Evicted"));
}

#[test]
fn every_refusal_names_the_check_that_failed() {
    assert_eq!(
        refusal(&[0; 2]),
        FragmenterError::TooSmall { len: 2, min: 3 }
    );

    let mut bytes = valid(0, true, 4);
    bytes[0] = b'X';
    assert_eq!(refusal(&bytes), FragmenterError::NotFragment);

    let mut bytes = valid(0, true, 4);
    bytes[VERSION_AT] = 2;
    assert_eq!(refusal(&bytes), FragmenterError::BadVersion(2));

    let mut bytes = valid(0, true, 4);
    bytes.truncate(127);
    assert_eq!(refusal(&bytes), FragmenterError::BadSize { len: 127 });

    let mut bytes = valid(0, true, 4);
    bytes.resize(257, 0);
    assert_eq!(refusal(&bytes), FragmenterError::BadSize { len: 257 });

    let mut bytes = valid(0, true, 4);
    set_payload_len(&mut bytes, 0);
    assert_eq!(
        refusal(&bytes),
        FragmenterError::BadLen {
            len: 0,
            capacity: 88
        }
    );

    let mut bytes = valid(0, true, 4);
    set_payload_len(&mut bytes, 89);
    assert_eq!(
        refusal(&bytes),
        FragmenterError::BadLen {
            len: 89,
            capacity: 88
        }
    );

    assert_eq!(
        refusal(&valid(0, true, 0)),
        FragmenterError::TooSmall { len: 0, min: 1 }
    );
    assert_eq!(
        refusal(&valid(0, true, 1501)),
        FragmenterError::TooLarge {
            len: 1501,
            max: 1500
        }
    );
    assert_eq!(
        refusal(&valid(1024, false, 1000)),
        FragmenterError::BadIndex(1024)
    );
    let overrun = fragment_bytes(Spec::new(frame_identity(SESSION, 0), 0, true, 4), &[1; 5]);
    assert_eq!(refusal(&overrun), FragmenterError::BadIndex(0));
}

#[test]
fn a_remote_clock_that_cannot_be_trusted_is_refused() {
    let mut future = valid(0, true, 4);
    restamp(&mut future, Hlc::new(NOW + MAX_REMOTE_SKEW_NS + 1, 0));
    assert_eq!(
        refusal(&future),
        FragmenterError::RemoteClock(RemoteClockError::FutureSkew)
    );

    let mut terminal = valid(0, true, 4);
    restamp(&mut terminal, Hlc::new(0, u64::MAX));
    assert_eq!(
        refusal(&terminal),
        FragmenterError::RemoteClock(RemoteClockError::TerminalStamp)
    );
}

#[test]
fn a_receiver_whose_own_clock_is_exhausted_refuses_every_fragment() {
    let mut receiver = Reassembler::new(FragmentConfig::default(), exhausted_clock())
        .expect("the config is valid");
    let error = receiver
        .push(frame_of(&valid(0, true, 4)), NOW)
        .expect_err("the local clock is exhausted");
    assert!(matches!(
        error,
        FragmenterError::RemoteClock(RemoteClockError::Exhausted(_))
    ));
}

#[test]
fn a_fragment_from_a_wide_sender_is_refused_by_a_default_receiver() {
    let mut sender = wide_sender(4);
    let fragments = cut(&mut sender, &frame_of(&client_bytes(1800, 12)));
    let error = default_reassembler()
        .push(fragments.into_iter().next().expect("a fragment"), NOW)
        .expect_err("the datagram exceeds the default limit");
    assert!(matches!(error, FragmenterError::TooLarge { .. }));
}

#[test]
fn a_too_short_frame_is_refused_without_state() {
    let mut receiver = Reassembler::new(FragmentConfig::default(), SharedClock::default())
        .expect("the config is valid");
    let error = receiver
        .push(frame_of(&[0; 2]), NOW)
        .expect_err("a 2-byte frame is too small");
    assert_eq!(error, FragmenterError::TooSmall { len: 2, min: 3 });
    assert_eq!(receiver.buffered_fragments(), 0);
}
