// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
// Identity arithmetic calls production helpers; there is no u8 group ring.
// The BTreeMap/FIFO reassembler and random session uniqueness are not proved.
use creusot_std::prelude::*;

use crate::layout::{frame_identity, next_sequence};

#[ensures(result.0 == result.1 ==> a_session == b_session && a_sequence == b_sequence)]
pub fn distinct_identity_components_cannot_alias(
    a_session: u64,
    a_sequence: u64,
    b_session: u64,
    b_sequence: u64,
) -> (u128, u128) {
    (
        frame_identity(a_session, a_sequence),
        frame_identity(b_session, b_sequence),
    )
}

#[ensures(match result {
    Some(id) => id@ > session@ * 18446744073709551616 + sequence@,
    None => sequence@ == u64::MAX@
})]
pub fn the_next_identity_advances_or_refuses_wrap(session: u64, sequence: u64) -> Option<u128> {
    match next_sequence(sequence) {
        Some(next) => Some(frame_identity(session, next)),
        None => None,
    }
}
