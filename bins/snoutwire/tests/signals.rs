// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
#[path = "common/wait.rs"]
mod wait;

use std::process::Command;
use std::sync::atomic::Ordering;

use snoutwire::Signals;

use wait::wait_until;

fn raise(signal: &str) -> bool {
    Command::new("sh")
        .args([
            "-c",
            "kill -$1 \"$2\"",
            "sh",
            signal,
            &std::process::id().to_string(),
        ])
        .status()
        .is_ok_and(|status| status.success())
}

#[test]
fn termination_raises_the_stop_flag_and_hangup_the_reload_flag() {
    let signals = Signals::install().expect("the signals are registered");
    assert!(!signals.stop.load(Ordering::SeqCst));
    assert!(!signals.reload.load(Ordering::SeqCst));
    assert!(raise("HUP"));
    assert!(wait_until(|| signals.reload.load(Ordering::SeqCst)));
    assert!(!signals.stop.load(Ordering::SeqCst));
    assert!(raise("TERM"));
    assert!(wait_until(|| signals.stop.load(Ordering::SeqCst)));
    let fresh = Signals::default();
    assert!(!fresh.stop.load(Ordering::SeqCst) && !fresh.reload.load(Ordering::SeqCst));
}
