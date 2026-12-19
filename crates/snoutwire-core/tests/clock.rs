// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::sync::Arc;

use snoutwire_core::clock::{
    Clock, ManualClock, MonotonicClock, NS_PER_MS, NS_PER_SEC, NS_PER_US, WallClock,
};

#[test]
fn manual_clock_is_deterministic() {
    let c = ManualClock::new(10);
    assert_eq!(c.now_ns(), 10);
    c.advance(5);
    assert_eq!(c.now_ns(), 15);
    c.set(3);
    assert_eq!(c.now_ns(), 3);
    assert_eq!(ManualClock::default().now_ns(), 0);
}

#[test]
fn wrappers_delegate() {
    let shared = Arc::new(ManualClock::new(7));
    assert_eq!(shared.now_ns(), 7);
    let boxed: Box<dyn Clock> = Box::new(ManualClock::new(8));
    assert_eq!(boxed.now_ns(), 8);
    let borrowed = &ManualClock::new(9);
    assert_eq!(Clock::now_ns(&borrowed), 9);
    let dynamic: Arc<dyn Clock> = Arc::new(ManualClock::new(11));
    assert_eq!(dynamic.now_ns(), 11);
}

#[test]
fn monotonic_clock_never_goes_backwards() {
    let c = MonotonicClock::new();
    let a = c.now_ns();
    let b = c.now_ns();
    assert!(b >= a);
    assert!(MonotonicClock::default().now_ns() < NS_PER_SEC);
}

#[test]
fn wall_clock_is_after_2020() {
    let after_2020 = 1_577_836_800 * NS_PER_SEC;
    assert!(WallClock.now_ns() > after_2020);
    let default_clock: WallClock = Default::default();
    assert!(default_clock.now_ns() > after_2020);
}

#[test]
fn constants() {
    assert_eq!(NS_PER_SEC, 1000 * NS_PER_MS);
    assert_eq!(NS_PER_MS, 1000 * NS_PER_US);
}
