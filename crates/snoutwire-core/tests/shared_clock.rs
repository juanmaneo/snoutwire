// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
use std::thread;

use snoutwire_core::{
    ClockExhausted, Hlc, HybridClock, MAX_REMOTE_SKEW_NS, RemoteClockError, SharedClock,
};

#[test]
fn clones_share_local_events_and_received_stamps() {
    let sender = SharedClock::default();
    let receiver = sender.clone();
    assert_eq!(sender.now(10), Ok(Hlc::new(10, 0)));
    assert_eq!(receiver.now(0), Ok(Hlc::new(10, 1)));
    let receipt = receiver.observe(Hlc::new(100, 9), 0).expect("receipt");
    assert_eq!(receipt, Hlc::new(100, 10));
    assert_eq!(sender.last(), receipt);
    assert_eq!(sender.now(0), Ok(Hlc::new(100, 11)));
}

#[test]
fn separate_defaults_are_independent() {
    let first = SharedClock::default();
    let second = SharedClock::default();
    first.now(100).expect("event");
    assert_eq!(second.last(), Hlc::default());
}

#[test]
fn rejected_remote_stamps_leave_every_handle_usable() {
    let clock = SharedClock::default();
    let peer = clock.clone();
    clock.now(10).expect("event");
    for (remote, error) in [
        (
            Hlc::new(10 + MAX_REMOTE_SKEW_NS + 1, 0),
            RemoteClockError::FutureSkew,
        ),
        (Hlc::new(10, u64::MAX), RemoteClockError::TerminalStamp),
        (
            Hlc::new(u64::MAX, u64::MAX - 1),
            RemoteClockError::TerminalStamp,
        ),
        (
            Hlc::new(u64::MAX, u64::MAX),
            RemoteClockError::TerminalStamp,
        ),
    ] {
        let before = clock.last();
        assert_eq!(peer.try_observe(remote, 10), Err(error));
        assert_eq!(peer.observe(remote, 10), Err(error));
        assert_eq!(clock.last(), before);
        assert!(clock.try_now(10).expect("still usable") > before);
    }
}

#[test]
fn skew_boundary_is_inclusive_and_does_not_overflow() {
    let clock = SharedClock::default();
    let boundary = Hlc::new(10 + MAX_REMOTE_SKEW_NS, 7);
    assert!(clock.try_observe(boundary, 10).expect("boundary") > boundary);
    let near_max = Hlc::new(u64::MAX - 1, u64::MAX - 1);
    assert!(
        clock
            .try_observe(near_max, u64::MAX - 1)
            .expect("saturated limit")
            > near_max
    );
    assert_eq!(clock.try_now(0), Ok(Hlc::new(u64::MAX, 0)));
}

#[test]
fn a_clock_built_from_hybrid_clock_shares_its_state() {
    let mut inner = HybridClock::default();
    inner.try_now(10).expect("event");
    let clock = SharedClock::from(inner);
    let peer = clock.clone();
    assert_eq!(peer.now(0), Ok(Hlc::new(10, 1)));
    assert_eq!(clock.last(), Hlc::new(10, 1));
}

#[test]
fn an_exhausted_clock_from_hybrid_clock_refuses_events_and_receipts() {
    let mut inner = HybridClock::default();
    inner
        .try_observe(Hlc::new(u64::MAX, u64::MAX - 1), 0)
        .expect("maximum reached");
    let clock = SharedClock::from(inner);
    assert_eq!(clock.try_now(0), Err(ClockExhausted));
    assert_eq!(
        clock.try_observe(Hlc::new(u64::MAX - 1, 0), u64::MAX - 1),
        Err(RemoteClockError::Exhausted(ClockExhausted))
    );
}

#[test]
fn a_receipt_is_visible_to_an_already_running_worker() {
    let clock = SharedClock::default();
    let worker = clock.clone();
    let barrier = std::sync::Barrier::new(2);
    thread::scope(|scope| {
        scope.spawn(|| {
            assert_eq!(worker.now(10), Ok(Hlc::new(10, 0)));
            barrier.wait();
            barrier.wait();
            assert!(worker.now(0).expect("event") > Hlc::new(100, 9));
        });
        barrier.wait();
        assert_eq!(clock.observe(Hlc::new(100, 8), 0), Ok(Hlc::new(100, 9)));
        barrier.wait();
    });
}

#[test]
fn concurrent_workers_have_one_unique_event_order() -> thread::Result<()> {
    const WORKERS: usize = 8;
    const EVENTS: usize = 512;
    let clock = SharedClock::default();
    let receipt = clock.observe(Hlc::new(100, 3), 0).expect("receipt");
    let handles: Vec<_> = (0..WORKERS)
        .map(|_| {
            let clock = clock.clone();
            thread::spawn(move || {
                let mut stamps = Vec::with_capacity(EVENTS);
                for _ in 0..EVENTS {
                    let stamp = clock.now(0).expect("event");
                    assert!(stamp > receipt);
                    if let Some(previous) = stamps.last() {
                        assert!(stamp > *previous);
                    }
                    stamps.push(stamp);
                }
                stamps
            })
        })
        .collect();
    let mut stamps = Vec::with_capacity(WORKERS * EVENTS);
    for handle in handles {
        stamps.extend(handle.join()?);
    }
    stamps.sort_unstable();
    assert_eq!(stamps.len(), WORKERS * EVENTS);
    for (index, stamp) in stamps.iter().enumerate() {
        assert_eq!(*stamp, Hlc::new(100, receipt.logical() + index as u64 + 1));
    }
    assert_eq!(stamps.last(), Some(&clock.last()));
    Ok(())
}
