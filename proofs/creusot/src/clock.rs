// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
// No clock transition is transcribed here. `hlc` includes the production file
// by path; these helpers expose its packed order to the composition theorems.
use creusot_std::prelude::*;

pub use crate::hlc::{ClockExhausted, Hlc, HybridClock, RemoteClockError};

#[logic(open)]
pub fn precedes(a: Hlc, b: Hlc) -> bool {
    pearlite! { a.value() < b.value() }
}

// All clock theorems call the checked production transitions included by path.
// Success is strict; failure is explicit and does not mutate that transition.
#[ensures(match result {
    Ok(stamp) => stamp.value() > (*clock).last_value(),
    Err(_) => (^clock).last_value() == (*clock).last_value()
})]
pub fn every_local_event_advances_or_fails_unchanged(
    clock: &mut HybridClock,
    physical_ns: u64,
) -> Result<Hlc, ClockExhausted> {
    clock.try_now(physical_ns)
}

#[requires((*clock).last_value() < u128::MAX@)]
#[ensures(match result {
    Ok(stamp) => stamp.value() > (*clock).last_value(),
    Err(_) => false
})]
pub fn every_stamp_from_now_is_after_the_previous_one(
    clock: &mut HybridClock,
    physical_ns: u64,
) -> Result<Hlc, ClockExhausted> {
    clock.try_now(physical_ns)
}

// Overflow carries into physical time instead of repeating the previous stamp.
#[requires((*clock).last_value() < u128::MAX@)]
#[requires((*clock).last_value() % 18446744073709551616 == u64::MAX@)]
#[requires(physical_ns@ <= (*clock).last_value() / 18446744073709551616)]
#[ensures(match result {
    Ok(stamp) => stamp.value() == (*clock).last_value() + 1
        && stamp.value() % 18446744073709551616 == 0,
    Err(_) => false
})]
pub fn a_full_logical_counter_carries_into_physical_time(
    clock: &mut HybridClock,
    physical_ns: u64,
) -> Result<Hlc, ClockExhausted> {
    clock.try_now(physical_ns)
}

#[ensures(match result {
    Ok(stamp) => precedes(remote, stamp) && stamp.value() > (*clock).last_value(),
    Err(_) => (^clock).last_value() == (*clock).last_value()
})]
pub fn every_receipt_advances_both_stamps_or_fails_unchanged(
    clock: &mut HybridClock,
    remote: Hlc,
    physical_ns: u64,
) -> Result<Hlc, ClockExhausted> {
    clock.try_observe(remote, physical_ns)
}

#[requires((*clock).last_value() < u128::MAX@)]
#[requires(remote.value() < u128::MAX@)]
#[ensures(match result {
    Ok(stamp) => precedes(remote, stamp) && stamp.value() > (*clock).last_value(),
    Err(_) => false
})]
pub fn every_receipt_is_after_the_remote_and_the_local_stamp(
    clock: &mut HybridClock,
    remote: Hlc,
    physical_ns: u64,
) -> Result<Hlc, ClockExhausted> {
    clock.try_observe(remote, physical_ns)
}

#[requires(remote.value() == u128::MAX@)]
#[ensures(match result { Ok(_) => false, Err(_) => true })]
#[ensures((^clock).last_value() == (*clock).last_value())]
pub fn an_exhausted_remote_stamp_is_rejected_without_changing_state(
    clock: &mut HybridClock,
    remote: Hlc,
    physical_ns: u64,
) -> Result<Hlc, ClockExhausted> {
    clock.try_observe(remote, physical_ns)
}

#[ensures(match result {
    Ok(stamp) => stamp.value() / 18446744073709551616
            >= (*clock).last_value() / 18446744073709551616
        && stamp.value() / 18446744073709551616 >= remote.value() / 18446744073709551616,
    Err(_) => true
})]
pub fn the_physical_part_never_decreases(
    clock: &mut HybridClock,
    physical_ns: u64,
    remote: Hlc,
    later_ns: u64,
) -> Result<Hlc, ClockExhausted> {
    match clock.try_now(physical_ns) {
        Ok(_) => clock.try_observe(remote, later_ns),
        Err(error) => Err(error),
    }
}

// This calls the production admission-and-merge transition used by SharedClock.
// Mutex ordering itself is outside the proof boundary.
#[ensures(match result {
    Ok(stamp) => precedes(remote, stamp) && stamp.value() > (*clock).last_value(),
    Err(_) => (^clock).last_value() == (*clock).last_value()
})]
pub fn admitted_receipts_advance_or_fail_unchanged(
    clock: &mut HybridClock,
    remote: Hlc,
    physical_ns: u64,
) -> Result<Hlc, RemoteClockError> {
    clock.try_observe_remote(remote, physical_ns)
}

// Three representable steps suffice even at arbitrary wall times. Unlike the
// old model, logical overflow alone does not require a precondition.
#[requires((*sender).last_value() <= u128::MAX@ - 3)]
#[requires((*receiver).last_value() <= u128::MAX@ - 3)]
#[ensures(match result {
    Ok(stamps) => precedes(stamps.0, stamps.1) && precedes(stamps.1, stamps.2)
        && precedes(stamps.0, stamps.2),
    Err(_) => false
})]
pub fn a_send_its_receipt_and_the_reply_are_in_order(
    sender: &mut HybridClock,
    receiver: &mut HybridClock,
    sent_at: u64,
    received_at: u64,
    replied_at: u64,
) -> Result<(Hlc, Hlc, Hlc), ClockExhausted> {
    let sent = match sender.try_now(sent_at) {
        Ok(stamp) => stamp,
        Err(error) => return Err(error),
    };
    let received = match receiver.try_observe(sent, received_at) {
        Ok(stamp) => stamp,
        Err(error) => return Err(error),
    };
    let reply = match receiver.try_now(replied_at) {
        Ok(stamp) => stamp,
        Err(error) => return Err(error),
    };
    Ok((sent, received, reply))
}
