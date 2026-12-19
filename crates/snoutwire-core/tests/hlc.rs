// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
use snoutwire_core::{ClockExhausted, HLC_LEN, Hlc, HybridClock};

#[test]
fn stamp_packs_physical_then_logical() {
    let stamp = Hlc::new(7, 9);
    assert_eq!(stamp.physical_ns(), 7);
    assert_eq!(stamp.logical(), 9);
    assert_eq!(Hlc::default(), Hlc::new(0, 0));
}

#[test]
fn stamp_round_trips_through_bytes() {
    let stamp = Hlc::new(u64::MAX - 1, u64::MAX);
    let bytes = stamp.to_be_bytes();
    assert_eq!(bytes.len(), HLC_LEN);
    assert_eq!(&bytes[..8], &(u64::MAX - 1).to_be_bytes());
    assert_eq!(Hlc::from_be_bytes(bytes), stamp);
}

#[test]
fn stamp_is_read_from_its_offset_in_a_buffer() {
    let mut buffer = vec![0xAA; 3];
    buffer.extend_from_slice(&Hlc::new(7, 9).to_be_bytes());
    assert_eq!(Hlc::try_read_at(&buffer, 3), Some(Hlc::new(7, 9)));
}

#[test]
fn stamps_order_by_physical_then_logical() {
    assert!(Hlc::new(1, u64::MAX) < Hlc::new(2, 0));
    assert!(Hlc::new(2, 0) < Hlc::new(2, 1));
    assert_eq!(Hlc::new(2, 1), Hlc::new(2, 1));
}

#[test]
fn now_follows_the_physical_clock_and_resets_the_logical_part() {
    let mut clock = HybridClock::default();
    assert_eq!(clock.now(100).expect("clock transition"), Hlc::new(100, 0));
    assert_eq!(clock.now(150).expect("clock transition"), Hlc::new(150, 0));
    assert_eq!(clock.last(), Hlc::new(150, 0));
}

#[test]
fn now_counts_events_in_the_same_nanosecond() {
    let mut clock = HybridClock::default();
    assert_eq!(clock.now(100).expect("clock transition"), Hlc::new(100, 0));
    assert_eq!(clock.now(100).expect("clock transition"), Hlc::new(100, 1));
    assert_eq!(clock.now(100).expect("clock transition"), Hlc::new(100, 2));
}

#[test]
fn now_stays_monotonic_when_the_wall_clock_steps_back() {
    let mut clock = HybridClock::default();
    let first = clock.now(500).expect("clock transition");
    let second = clock.now(400).expect("clock transition");
    assert_eq!(second, Hlc::new(500, 1));
    assert!(second > first);
}

#[test]
fn now_carries_logical_overflow_into_physical_time() {
    let mut clock = HybridClock::default();
    clock
        .observe(Hlc::new(9, u64::MAX - 1), 0)
        .expect("clock transition");
    assert_eq!(clock.now(0).expect("clock transition"), Hlc::new(10, 0));
    assert_eq!(clock.now(0).expect("clock transition"), Hlc::new(10, 1));
}

#[test]
fn observe_takes_the_physical_clock_when_it_is_the_latest() {
    let mut clock = HybridClock::default();
    assert_eq!(
        clock
            .observe(Hlc::new(10, 5), 300)
            .expect("clock transition"),
        Hlc::new(300, 0)
    );
}

#[test]
fn observe_is_after_both_the_local_and_the_remote_stamp() {
    let mut clock = HybridClock::default();
    clock.now(100).expect("clock transition");
    let remote = Hlc::new(50, 0);
    // Only the local stamp carries the physical time: the counter follows it.
    assert_eq!(
        clock.observe(remote, 100).expect("clock transition"),
        Hlc::new(100, 1)
    );
}

#[test]
fn observe_follows_the_remote_physical_time() {
    let mut clock = HybridClock::default();
    clock.now(100).expect("clock transition");
    let remote = Hlc::new(200, 4);
    assert_eq!(
        clock.observe(remote, 100).expect("clock transition"),
        Hlc::new(200, 5)
    );
}

#[test]
fn observe_takes_the_larger_counter_when_both_share_the_physical_time() {
    let mut clock = HybridClock::default();
    clock.now(100).expect("clock transition");
    clock.now(100).expect("clock transition");
    assert_eq!(clock.last(), Hlc::new(100, 1));
    let remote = Hlc::new(100, 7);
    assert_eq!(
        clock.observe(remote, 50).expect("clock transition"),
        Hlc::new(100, 8)
    );
    let behind = Hlc::new(100, 2);
    assert_eq!(
        clock.observe(behind, 50).expect("clock transition"),
        Hlc::new(100, 9)
    );
}

#[test]
fn observe_restarts_the_counter_when_no_source_is_latest() {
    let mut clock = HybridClock::default();
    clock.now(900).expect("clock transition");
    let remote = Hlc::new(100, 3);
    assert_eq!(
        clock.observe(remote, 200).expect("clock transition"),
        Hlc::new(900, 1)
    );
    assert_eq!(
        clock.observe(Hlc::new(1, 0), 0).expect("clock transition"),
        Hlc::new(900, 2)
    );
}

#[test]
fn observe_carries_logical_overflow_into_physical_time() {
    let mut clock = HybridClock::default();
    let remote = Hlc::new(5, u64::MAX);
    assert_eq!(
        clock.observe(remote, 5).expect("clock transition"),
        Hlc::new(6, 0)
    );
    clock
        .observe(Hlc::new(6, u64::MAX - 1), 0)
        .expect("clock transition");
    assert_eq!(
        clock.observe(Hlc::new(1, 0), 0).expect("clock transition"),
        Hlc::new(7, 0)
    );
}

#[test]
fn full_exhaustion_is_an_error_and_leaves_state_unchanged() {
    let mut clock = HybridClock::default();
    clock.now(10).expect("clock transition");
    let before = clock.last();
    assert_eq!(
        clock.try_observe(Hlc::new(u64::MAX, u64::MAX), 0),
        Err(ClockExhausted)
    );
    assert_eq!(clock.last(), before);
    assert_eq!(clock.try_now(0), Ok(Hlc::new(10, 1)));

    let maximum = Hlc::new(u64::MAX, u64::MAX);
    assert_eq!(
        clock.try_observe(Hlc::new(u64::MAX, u64::MAX - 1), 0),
        Ok(maximum)
    );
    assert_eq!(clock.try_now(u64::MAX), Err(ClockExhausted));
    assert_eq!(clock.try_observe(Hlc::default(), 0), Err(ClockExhausted));
    assert_eq!(clock.last(), maximum);
}

#[test]
fn exhaustion_error_is_descriptive() {
    assert_eq!(ClockExhausted.to_string(), "hybrid logical clock exhausted");
    let error: &dyn std::error::Error = &ClockExhausted;
    assert!(error.source().is_none());
}

#[test]
fn boundary_merges_match_the_hlc_branches() {
    // An independent, field-wise calculation exercises all merge branches,
    // including carries, physical resets, zero time and full exhaustion.
    let values = [0, 1, 9, u64::MAX - 1, u64::MAX];
    for local_ns in values {
        for local_logical in values {
            let mut initial = HybridClock::default();
            if local_logical == 0 && local_ns > 0 {
                initial.now(local_ns).expect("clock transition");
            } else if local_logical > 0 {
                initial
                    .observe(Hlc::new(local_ns, local_logical - 1), 0)
                    .expect("clock transition");
            }
            let local = initial.last();
            for remote_ns in values {
                for remote_logical in values {
                    let remote = Hlc::new(remote_ns, remote_logical);
                    for wall in values {
                        let mut clock = initial;
                        let physical = local.physical_ns().max(remote_ns).max(wall);
                        let counter = match (physical == local.physical_ns(), physical == remote_ns)
                        {
                            (true, true) => Some(local.logical().max(remote_logical)),
                            (true, false) => Some(local.logical()),
                            (false, true) => Some(remote_logical),
                            (false, false) => None,
                        };
                        let expected = match counter {
                            None => Ok(Hlc::new(physical, 0)),
                            Some(n) if n < u64::MAX => Ok(Hlc::new(physical, n + 1)),
                            Some(_) if physical < u64::MAX => Ok(Hlc::new(physical + 1, 0)),
                            Some(_) => Err(ClockExhausted),
                        };
                        let result = clock.try_observe(remote, wall);
                        assert_eq!(result, expected);
                        match result {
                            Ok(stamp) => {
                                assert!(stamp > local && stamp > remote);
                                assert!(stamp.physical_ns() >= wall);
                                assert_eq!(clock.last(), stamp);
                            }
                            Err(_) => assert_eq!(clock.last(), local),
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn two_clocks_order_a_send_before_its_receipt() {
    let mut sender = HybridClock::default();
    let mut receiver = HybridClock::default();
    // The receiver's wall clock runs far behind the sender's.
    let sent = sender.now(1_000).expect("clock transition");
    let received = receiver.observe(sent, 10).expect("clock transition");
    assert!(received > sent);
    let reply = receiver.now(10).expect("clock transition");
    assert!(reply > received);
}

#[test]
fn fallible_read_checks_short_slices_and_offset_overflow() {
    let stamp = Hlc::new(7, 9);
    let mut bytes = vec![0; 3];
    bytes.extend_from_slice(&stamp.to_be_bytes());
    assert_eq!(Hlc::try_read_at(&bytes, 3), Some(stamp));
    for at in [4, bytes.len(), usize::MAX - HLC_LEN + 1, usize::MAX] {
        assert_eq!(Hlc::try_read_at(&bytes, at), None);
    }
    assert_eq!(Hlc::try_read_at(&[], 0), None);
}

#[test]
fn admitted_merge_still_propagates_local_exhaustion_unchanged() {
    let mut clock = HybridClock::default();
    let maximum = Hlc::new(u64::MAX, u64::MAX);
    clock
        .try_observe(Hlc::new(u64::MAX, u64::MAX - 1), 0)
        .expect("last stamp");
    assert_eq!(
        clock.try_observe_remote(Hlc::new(0, 0), 0),
        Err(snoutwire_core::RemoteClockError::Exhausted(ClockExhausted))
    );
    assert_eq!(clock.last(), maximum);
}

#[test]
fn aliases_propagate_exhaustion_without_panicking() {
    let mut clock = HybridClock::default();
    assert_eq!(
        clock.observe(Hlc::new(u64::MAX, u64::MAX), 0),
        Err(ClockExhausted)
    );
    clock
        .observe(Hlc::new(u64::MAX, u64::MAX - 1), 0)
        .expect("last stamp");
    assert_eq!(clock.now(0), Err(ClockExhausted));
}
