// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
// A hybrid logical clock (Kulkarni et al., 2014). Physical time is supplied by
// the caller. A successful transition is strictly after the local and received
// stamps, even when wall time moves backwards or the logical counter overflows.

#[cfg(creusot)]
use creusot_std::prelude::*;
#[cfg(creusot)]
use creusot_std::prelude::{Clone, DeepModel, PartialEq};

pub const HLC_LEN: usize = 16;
/// Maximum admitted remote lead over the caller's wall clock: 60 seconds.
pub const MAX_REMOTE_SKEW_NS: u64 = 60_000_000_000;
const RADIX: u128 = 18_446_744_073_709_551_616;

// Physical time occupies the high 64 bits. Arithmetic packing exposes the same
// representation to the prover without relying on opaque bit-shift contracts.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(creusot), derive(Debug, Default, PartialOrd, Ord, Hash))]
pub struct Hlc(u128);

#[cfg(creusot)]
impl DeepModel for Hlc {
    type DeepModelTy = Int;

    #[logic]
    fn deep_model(self) -> Int {
        pearlite! { self.0@ }
    }
}

impl Hlc {
    #[cfg_attr(creusot, ensures(result.value() == physical_ns@ * RADIX@ + logical@))]
    #[must_use]
    pub const fn new(physical_ns: u64, logical: u64) -> Self {
        Self(physical_ns as u128 * RADIX + logical as u128)
    }

    #[cfg_attr(creusot, ensures(result@ == self.value() / RADIX@))]
    #[must_use]
    pub const fn physical_ns(self) -> u64 {
        (self.0 / RADIX) as u64
    }

    #[cfg_attr(creusot, ensures(result@ == self.value() % RADIX@))]
    #[must_use]
    pub const fn logical(self) -> u64 {
        (self.0 % RADIX) as u64
    }

    // Encoding is tested in Rust, not verified by Creusot: the standard-library
    // byte conversions have no Creusot contracts.
    #[cfg(not(creusot))]
    #[must_use]
    pub const fn to_be_bytes(self) -> [u8; HLC_LEN] {
        self.0.to_be_bytes()
    }

    #[cfg(not(creusot))]
    #[must_use]
    pub const fn from_be_bytes(bytes: [u8; HLC_LEN]) -> Self {
        Self(u128::from_be_bytes(bytes))
    }

    /// Reads an untrusted byte slice, returning `None` for missing bytes or an
    /// overflowing offset.
    #[cfg(not(creusot))]
    #[must_use]
    pub fn try_read_at(bytes: &[u8], at: usize) -> Option<Self> {
        let stamp = *bytes.get(at..)?.first_chunk::<HLC_LEN>()?;
        Some(Self::from_be_bytes(stamp))
    }

    /// Checks remote admission independently of the mutable clock state.
    #[cfg_attr(creusot, ensures((match result { Ok(()) => true, Err(_) => false }) == (
        self.value() % RADIX@ < u64::MAX@
        && self.value() / RADIX@ < u64::MAX@
        && self.value() / RADIX@ <= physical_ns@ + MAX_REMOTE_SKEW_NS@
    )))]
    pub fn validate_remote(self, physical_ns: u64) -> Result<(), RemoteClockError> {
        if self.logical() == u64::MAX || self.physical_ns() == u64::MAX {
            return Err(RemoteClockError::TerminalStamp);
        }
        if self.physical_ns() as u128 > physical_ns as u128 + MAX_REMOTE_SKEW_NS as u128 {
            return Err(RemoteClockError::FutureSkew);
        }
        Ok(())
    }

    #[cfg(creusot)]
    #[logic(open)]
    pub fn value(self) -> Int {
        self.deep_model()
    }
}

/// No strictly later timestamp can be represented. Failed checked transitions
/// leave the clock unchanged, so callers can reject a receipt without poisoning
/// the clock with an unrepresentable successor.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(creusot), derive(Debug, thiserror::Error))]
#[cfg_attr(not(creusot), error("hybrid logical clock exhausted"))]
#[cfg_attr(creusot, derive(DeepModel))]
pub struct ClockExhausted;

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(creusot, derive(DeepModel))]
#[cfg_attr(not(creusot), derive(Debug, thiserror::Error))]
pub enum RemoteClockError {
    #[cfg_attr(
        not(creusot),
        error("remote clock exceeds the 60 second future-skew limit")
    )]
    FutureSkew,
    #[cfg_attr(
        not(creusot),
        error("remote clock has a terminal physical or logical component")
    )]
    TerminalStamp,
    #[cfg_attr(not(creusot), error(transparent))]
    Exhausted(#[cfg_attr(not(creusot), from)] ClockExhausted),
}

/// A single-owner clock state machine. Copying it creates an independent clock;
/// use `SharedClock` handles for workers that must share one event order.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(creusot), derive(Debug, Default))]
pub struct HybridClock {
    last: Hlc,
}

#[cfg(creusot)]
impl DeepModel for HybridClock {
    type DeepModelTy = Int;

    #[logic]
    fn deep_model(self) -> Int {
        self.last.deep_model()
    }
}

impl HybridClock {
    #[cfg_attr(creusot, ensures(result.value() == self.last_value()))]
    #[must_use]
    pub const fn last(&self) -> Hlc {
        self.last
    }

    /// Fallible alias of `try_now`; exhaustion never returns a stale stamp.
    #[cfg(not(creusot))]
    pub fn now(&mut self, physical_ns: u64) -> Result<Hlc, ClockExhausted> {
        self.try_now(physical_ns)
    }

    /// Fallible alias of `try_observe`. This raw state machine trusts its input;
    /// use `SharedClock` for remote admission checks.
    #[cfg(not(creusot))]
    pub fn observe(&mut self, remote: Hlc, physical_ns: u64) -> Result<Hlc, ClockExhausted> {
        self.try_observe(remote, physical_ns)
    }

    /// Returns a strictly later local stamp, or an error without changing state.
    #[cfg_attr(creusot, ensures(match result {
        Ok(stamp) => stamp.value() == (^self).last_value() && stamp.value() > (*self).last_value()
            && stamp.value() <= u128::MAX@
            && stamp.value() == (physical_ns@ * RADIX@).max((*self).last_value() + 1),
        Err(_) => (^self).last_value() == (*self).last_value() && (*self).last_value() == u128::MAX@
    }))]
    pub fn try_now(&mut self, physical_ns: u64) -> Result<Hlc, ClockExhausted> {
        self.try_observe(self.last, physical_ns)
    }

    /// Merges a received stamp. Success is strictly after both the previous local
    /// stamp and the remote stamp. At logical overflow the physical part advances
    /// by one nanosecond; at full exhaustion the state is unchanged.
    #[cfg_attr(creusot, ensures(match result {
        Ok(stamp) => stamp.value() == (^self).last_value()
            && stamp.value() <= u128::MAX@
            && stamp.value() > (*self).last_value() && stamp.value() > remote.value()
            && stamp.value() == (physical_ns@ * RADIX@).max((*self).last_value().max(remote.value()) + 1),
        Err(_) => (^self).last_value() == (*self).last_value()
            && ((*self).last_value() == u128::MAX@ || remote.value() == u128::MAX@)
    }))]
    pub fn try_observe(&mut self, remote: Hlc, physical_ns: u64) -> Result<Hlc, ClockExhausted> {
        let latest = self.last.0.max(remote.0);
        if latest == u128::MAX {
            return Err(ClockExhausted);
        }
        // Incrementing the packed stamp carries logical overflow. Taking the
        // maximum with wall time is the usual HLC merge, including a reset to
        // logical zero when wall time is ahead of both stamps.
        self.last = Hlc(Hlc::new(physical_ns, 0).0.max(latest + 1));
        Ok(self.last)
    }

    /// Admits an untrusted remote stamp before attempting any state transition.
    #[cfg_attr(creusot, ensures(match result {
        Ok(stamp) => stamp.value() == (^self).last_value()
            && stamp.value() > (*self).last_value() && stamp.value() > remote.value()
            && remote.value() / RADIX@ <= physical_ns@ + MAX_REMOTE_SKEW_NS@
            && remote.value() / RADIX@ < u64::MAX@
            && remote.value() % RADIX@ < u64::MAX@,
        Err(_) => (^self).last_value() == (*self).last_value()
    }))]
    pub fn try_observe_remote(
        &mut self,
        remote: Hlc,
        physical_ns: u64,
    ) -> Result<Hlc, RemoteClockError> {
        match remote.validate_remote(physical_ns) {
            Ok(()) => match self.try_observe(remote, physical_ns) {
                Ok(stamp) => Ok(stamp),
                Err(error) => Err(RemoteClockError::Exhausted(error)),
            },
            Err(error) => Err(error),
        }
    }

    #[cfg(creusot)]
    #[logic(open)]
    pub fn last_value(self) -> Int {
        self.deep_model()
    }
}
