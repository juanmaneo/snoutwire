// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::time::{Duration, Instant};

pub const WAIT_LIMIT: Duration = Duration::from_secs(20);
const WAIT_STEP: Duration = Duration::from_millis(5);

pub fn wait_until(condition: impl FnMut() -> bool) -> bool {
    wait_within(WAIT_LIMIT, condition)
}

pub fn wait_within(limit: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if condition() {
            return true;
        }
        std::thread::sleep(WAIT_STEP);
    }
    false
}
