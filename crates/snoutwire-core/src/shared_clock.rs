// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::{ClockExhausted, Hlc, HybridClock, RemoteClockError};

/// Cloneable handle to one local HLC, shared across workers and receive paths.
/// Create one at process setup and clone it into every participant. Each default
/// construction creates an independent clock, not a process-global singleton.
/// Physical time is explicit so callers can choose their wall clock and tests
/// can drive the same API deterministically.
#[derive(Clone, Debug, Default)]
pub struct SharedClock(Arc<Mutex<HybridClock>>);

impl From<HybridClock> for SharedClock {
    fn from(clock: HybridClock) -> Self {
        Self(Arc::new(Mutex::new(clock)))
    }
}

impl SharedClock {
    /// Returns the last successful transition, without advancing the clock.
    #[must_use]
    pub fn last(&self) -> Hlc {
        self.lock().last()
    }

    /// Fallible alias of `try_now`.
    pub fn now(&self, physical_ns: u64) -> Result<Hlc, ClockExhausted> {
        self.try_now(physical_ns)
    }

    /// Fallible alias of `try_observe`, including remote admission checks.
    pub fn observe(&self, remote: Hlc, physical_ns: u64) -> Result<Hlc, RemoteClockError> {
        self.try_observe(remote, physical_ns)
    }

    pub fn try_now(&self, physical_ns: u64) -> Result<Hlc, ClockExhausted> {
        self.lock().try_now(physical_ns)
    }

    /// Rejects excessive future skew and terminal components before mutation.
    /// Wall time must come from the local clock, never the received message.
    /// Rejecting the maximum physical component also prevents a near-maximum
    /// counter from installing the terminal packed stamp in one merge.
    pub fn try_observe(&self, remote: Hlc, physical_ns: u64) -> Result<Hlc, RemoteClockError> {
        self.lock().try_observe_remote(remote, physical_ns)
    }

    fn lock(&self) -> MutexGuard<'_, HybridClock> {
        // No user code runs under this lock. Each transition either commits a
        // complete stamp or returns an error without changing the state.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
