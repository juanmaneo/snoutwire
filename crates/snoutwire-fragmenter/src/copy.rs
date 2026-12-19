// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
const BLOCK: usize = 16;

// The encoder copies at most 216 payload bytes per fragment. Fixed 16-byte
// blocks allow inline loads and stores; the last block ends at the end,
// overlapping the one before it when the length is not a multiple of 16.
// Like `copy_from_slice`, slices of different lengths are a programming error.
pub(crate) fn copy_payload(to: &mut [u8], from: &[u8]) {
    let len = from.len();
    if len < BLOCK {
        to.copy_from_slice(from);
        return;
    }
    let mut at = 0;
    while at + BLOCK < len {
        to[at..at + BLOCK].copy_from_slice(&from[at..at + BLOCK]);
        at += BLOCK;
    }
    to[len - BLOCK..].copy_from_slice(&from[len - BLOCK..]);
}
