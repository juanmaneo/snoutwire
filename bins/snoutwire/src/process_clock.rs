// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use snoutwire_core::{Clock, ClockExhausted, Hlc, RemoteClockError, SharedClock, WallClock};
/// Adapter over the same clock injected into fragment and reassembly paths.
#[derive(Clone, Debug)]
pub struct ProcessClock(SharedClock);
impl ProcessClock {
    #[must_use]
    pub fn new(clock: SharedClock) -> Self {
        Self(clock)
    }
    pub fn try_now(&self) -> Result<Hlc, ClockExhausted> {
        self.0.try_now(WallClock.now_ns())
    }
    pub fn try_observe(&self, remote: Hlc) -> Result<Hlc, RemoteClockError> {
        self.0.try_observe(remote, WallClock.now_ns())
    }
}
