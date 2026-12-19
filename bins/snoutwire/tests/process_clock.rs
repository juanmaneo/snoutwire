// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
use snoutwire::process_clock::ProcessClock;
use snoutwire_core::{Hlc, SharedClock};
#[test]
fn adapter_shares_exactly_one_clock_and_rejects_terminal_remote_time() {
    let shared = SharedClock::default();
    let process = ProcessClock::new(shared.clone());
    let first = process.try_now().expect("clock");
    assert_eq!(shared.last(), first);
    let second = process.clone().try_now().expect("clock");
    assert!(second > first);
    assert!(process.try_observe(Hlc::new(u64::MAX, u64::MAX)).is_err());
    assert_eq!(shared.last(), second);
}
