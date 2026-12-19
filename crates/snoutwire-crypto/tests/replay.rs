// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
use snoutwire_crypto::{CryptoError, MAX_REPLAY_WINDOW, MIN_REPLAY_WINDOW, ReplayWindow, Verdict};

fn accept(window: &mut ReplayWindow, counter: u64) -> Verdict {
    let verdict = window.check(counter);
    if verdict == Verdict::Fresh {
        window.mark(counter);
    }
    verdict
}

#[test]
fn only_powers_of_two_within_the_bounds_are_accepted() {
    assert_eq!(MIN_REPLAY_WINDOW, 64);
    assert_eq!(MAX_REPLAY_WINDOW, 1 << 20);
    for width in [64, 128, 4096, MAX_REPLAY_WINDOW] {
        let window = ReplayWindow::new(width).expect("a valid width");
        assert_eq!(window.width(), width);
        assert_eq!(window.highest(), None);
        assert_eq!(window, window.clone());
    }
    for width in [0, 1, 32, 63, 65, 100, 1000, MAX_REPLAY_WINDOW * 2] {
        let rejected = ReplayWindow::new(width);
        assert_eq!(rejected, Err(CryptoError::InvalidReplayWindow(width)));
    }
    assert_eq!(
        CryptoError::InvalidReplayWindow(100).to_string(),
        "replay window of 100 is not a power of two within 64..=1048576"
    );
    assert!(
        format!("{:?}", ReplayWindow::new(64).expect("a valid width"))
            .starts_with("ReplayWindow {")
    );
}

#[test]
fn an_empty_window_accepts_any_counter_once() {
    for first in [0, 1, 63, 64, 65, 1 << 40, u64::MAX] {
        let mut window = ReplayWindow::new(64).expect("a valid width");
        assert_eq!(accept(&mut window, first), Verdict::Fresh);
        assert_eq!(window.highest(), Some(first));
        assert_eq!(accept(&mut window, first), Verdict::Replayed);
    }
}

#[test]
fn in_order_counters_are_fresh_and_each_is_replayed_once_seen() {
    let mut window = ReplayWindow::new(64).expect("a valid width");
    for counter in 0..1000 {
        assert_eq!(accept(&mut window, counter), Verdict::Fresh);
    }
    for counter in 1000 - 64..1000 {
        assert_eq!(window.check(counter), Verdict::Replayed);
    }
    for counter in [0, 500, 1000 - 65] {
        assert_eq!(window.check(counter), Verdict::Stale);
    }
    assert_eq!(window.highest(), Some(999));
}

#[test]
fn reordering_within_the_window_is_accepted_once() {
    let mut window = ReplayWindow::new(64).expect("a valid width");
    assert_eq!(accept(&mut window, 100), Verdict::Fresh);
    for counter in (37..100).rev() {
        assert_eq!(accept(&mut window, counter), Verdict::Fresh);
    }
    for counter in 37..=100 {
        assert_eq!(accept(&mut window, counter), Verdict::Replayed);
    }
    assert_eq!(accept(&mut window, 36), Verdict::Stale);
    assert_eq!(accept(&mut window, 0), Verdict::Stale);
    assert_eq!(window.highest(), Some(100));
}

#[test]
fn a_gap_forgets_the_counters_that_left_the_window() {
    let mut window = ReplayWindow::new(64).expect("a valid width");
    for counter in 0..64 {
        assert_eq!(accept(&mut window, counter), Verdict::Fresh);
    }
    assert_eq!(accept(&mut window, 100), Verdict::Fresh);
    for counter in 64..100 {
        assert_eq!(window.check(counter), Verdict::Fresh);
    }
    for counter in 37..64 {
        assert_eq!(window.check(counter), Verdict::Replayed);
    }
    assert_eq!(window.check(36), Verdict::Stale);

    assert_eq!(accept(&mut window, 100 + 64), Verdict::Fresh);
    for counter in 101..164 {
        assert_eq!(window.check(counter), Verdict::Fresh);
    }
    assert_eq!(window.check(100), Verdict::Stale);
    assert_eq!(accept(&mut window, 101), Verdict::Fresh);
    assert_eq!(accept(&mut window, 101), Verdict::Replayed);
}

#[test]
fn a_jump_beyond_the_window_clears_every_bit() {
    let mut window = ReplayWindow::new(128).expect("a valid width");
    for counter in 0..128 {
        assert_eq!(accept(&mut window, counter), Verdict::Fresh);
    }
    assert_eq!(accept(&mut window, 1000), Verdict::Fresh);
    for counter in 1000 - 127..1000 {
        assert_eq!(accept(&mut window, counter), Verdict::Fresh);
    }
    for counter in 1000 - 127..=1000 {
        assert_eq!(window.check(counter), Verdict::Replayed);
    }
    assert_eq!(window.check(1000 - 128), Verdict::Stale);
}

#[test]
fn marking_a_stale_or_seen_counter_changes_nothing() {
    let mut window = ReplayWindow::new(64).expect("a valid width");
    assert_eq!(accept(&mut window, 200), Verdict::Fresh);
    let before = window.clone();
    window.mark(0);
    window.mark(200 - 64);
    window.mark(200);
    assert_eq!(window, before);
    assert_eq!(window.check(200 - 63), Verdict::Fresh);
    assert_eq!(window.check(200 - 64), Verdict::Stale);
}

#[test]
fn maximum_counter_preserves_reordering_and_never_wraps() {
    let mut window = ReplayWindow::new(64).expect("a valid width");
    assert_eq!(accept(&mut window, u64::MAX - 2), Verdict::Fresh);
    assert_eq!(accept(&mut window, u64::MAX), Verdict::Fresh);
    assert_eq!(accept(&mut window, u64::MAX - 1), Verdict::Fresh);
    for counter in u64::MAX - 2..=u64::MAX {
        assert_eq!(accept(&mut window, counter), Verdict::Replayed);
    }
    assert_eq!(accept(&mut window, 0), Verdict::Stale);
    assert_eq!(window.highest(), Some(u64::MAX));
}

#[test]
fn the_bits_of_a_wide_window_are_spread_over_many_words() {
    let mut window = ReplayWindow::new(4096).expect("a valid width");
    for counter in (0..4096).step_by(65) {
        assert_eq!(accept(&mut window, counter), Verdict::Fresh);
    }
    for counter in 0..4096 {
        let expected = if counter % 65 == 0 {
            Verdict::Replayed
        } else {
            Verdict::Fresh
        };
        assert_eq!(window.check(counter), expected, "counter {counter}");
    }
    assert_eq!(accept(&mut window, 4096 + 4095), Verdict::Fresh);
    for counter in 0..4096 {
        assert_eq!(window.check(counter), Verdict::Stale, "counter {counter}");
    }
    for counter in 4096..4096 + 4095 {
        assert_eq!(window.check(counter), Verdict::Fresh, "counter {counter}");
    }
}
