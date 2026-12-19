// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
// Dependency-free wire arithmetic. Contracts cover identity, size, cut and
// region arithmetic. Byte codecs are tested, not formally verified.
#[cfg(creusot)]
use creusot_std::prelude::*;
// Creusot's derives of `Clone` and `PartialEq` carry the contracts the
// theorems need; named imports are what shadow the standard ones.
#[cfg(creusot)]
use creusot_std::prelude::{Clone, DeepModel, PartialEq};

// Wire indexes have 15 bits; the implementation deliberately bounds seats to 1024.
pub const MAX_FRAGMENTS: usize = 1024;
pub const LAST_FRAGMENT_FLAG: u16 = 0x8000;
// Tail fields: 128-bit frame ID, 16-bit index/last flag, 8-bit payload length
// and 16-bit datagram length, all multibyte fields big-endian.
pub const TAIL_FIELDS_LEN: usize = 21;

const _: () = assert!(MAX_FRAGMENTS <= LAST_FRAGMENT_FLAG as usize);

// The head holds only the decode marker and the protocol version. Everything
// else sits in the tail, which the receiver finds from the fragment length alone.
// Literal sums also support the dependency-free arithmetic contracts.
// Equal to snoutwire_core::MAX_FRAME_LEN, checked in config.rs.
pub const MAX_DATAGRAM_SIZE: usize = 9600;
pub const MIN_FRAGMENT_SIZE: usize = 128;
pub const MAX_FRAGMENT_SIZE: usize = 256;
pub const HEAD_LEN: usize = 3;
pub const HLC_LEN: usize = 16;
pub const TAIL_LEN: usize = 37;
pub const OVERHEAD: usize = 40;
const _: () = assert!(TAIL_LEN == TAIL_FIELDS_LEN + HLC_LEN);
const _: () = assert!(OVERHEAD == HEAD_LEN + TAIL_LEN);

#[cfg_attr(creusot, derive(DeepModel))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fields {
    pub frame_id: u128,
    pub index: usize,
    pub is_last: bool,
    // The payload bytes this fragment carries.
    pub payload_len: u8,
    // The length of the whole opaque client datagram.
    pub datagram_len: u16,
}

/// Packs the independent session and per-session sequence without overlap.
#[cfg_attr(creusot, ensures(result@ == session@ * 18446744073709551616 + sequence@))]
#[must_use]
pub fn frame_identity(session: u64, sequence: u64) -> u128 {
    session as u128 * 18_446_744_073_709_551_616 + sequence as u128
}

/// Refuses sequence wrap instead of reusing an identity within a session.
#[cfg_attr(creusot, ensures(match result {
    Some(next) => next@ == sequence@ + 1,
    None => sequence@ == u64::MAX@
}))]
#[must_use]
pub fn next_sequence(sequence: u64) -> Option<u64> {
    if sequence == u64::MAX {
        None
    } else {
        Some(sequence + 1)
    }
}

// Not compiled under Creusot: the byte codecs are covered by executable tests only.
#[cfg(not(creusot))]
#[must_use]
pub fn encode(fields: Fields) -> [u8; TAIL_FIELDS_LEN] {
    let mut bytes = [0; TAIL_FIELDS_LEN];
    bytes[..16].copy_from_slice(&fields.frame_id.to_be_bytes());
    let index = fields.index as u16
        | if fields.is_last {
            LAST_FRAGMENT_FLAG
        } else {
            0
        };
    bytes[16..18].copy_from_slice(&index.to_be_bytes());
    bytes[18] = fields.payload_len;
    bytes[19..21].copy_from_slice(&fields.datagram_len.to_be_bytes());
    bytes
}

/// Decode a tail whose length has already been checked by the caller.
#[cfg(not(creusot))]
#[must_use]
pub fn decode(bytes: &[u8]) -> Fields {
    let mut id = [0; 16];
    id.copy_from_slice(&bytes[..16]);
    let index = u16::from_be_bytes([bytes[16], bytes[17]]);
    Fields {
        frame_id: u128::from_be_bytes(id),
        index: usize::from(index & !LAST_FRAGMENT_FLAG),
        is_last: index & LAST_FRAGMENT_FLAG != 0,
        payload_len: bytes[18],
        datagram_len: u16::from_be_bytes([bytes[19], bytes[20]]),
    }
}

// The payload of a fragment: what is left of the payload, or what fits.
#[cfg_attr(creusot, requires(0 < capacity@))]
#[cfg_attr(creusot, ensures(result@ <= remaining@ && result@ <= capacity@))]
#[cfg_attr(creusot, ensures(result@ == remaining@ || result@ == capacity@))]
#[cfg_attr(creusot, ensures(0 < remaining@ ==> 0 < result@))]
#[must_use]
pub fn take(remaining: usize, capacity: usize) -> usize {
    remaining.min(capacity)
}

// The room for payload in a fragment of `size` bytes, once `overhead` bytes
// of head and tail are taken out.
#[cfg_attr(creusot, requires(overhead@ < size@))]
#[cfg_attr(creusot, ensures(result@ + overhead@ == size@))]
#[must_use]
pub fn capacity(size: usize, overhead: usize) -> usize {
    size - overhead
}

// The output of the random source is a u32, so its range is 2^32.
const OUTPUT_RANGE: u64 = 4_294_967_296;

// The size of a fragment: the output of the random source scaled to the `span`
// sizes from `min` up, that is min + floor(span * output / 2^32), so it lies
// in [min, min + span - 1].
#[cfg_attr(creusot, requires(0 < span@ && span@ <= 256))]
#[cfg_attr(creusot, requires(min@ + span@ <= usize::MAX@))]
#[cfg_attr(creusot, ensures(min@ <= result@ && result@ < min@ + span@))]
#[must_use]
pub fn size_from_output(output: u32, min: usize, span: usize) -> usize {
    min + ((u64::from(output) * span as u64) / OUTPUT_RANGE) as usize
}

// The table of the random source has SLOT_LEN = 2^6 entries: an output selects its slot
// by its top six bits, that is by dividing it by SLOT_WIDTH = 2^32 / SLOT_LEN.
pub const SLOT_LEN: usize = 64;
const SLOT_WIDTH: u32 = 67_108_864;
const _: () = assert!(SLOT_WIDTH as u64 * SLOT_LEN as u64 == OUTPUT_RANGE);

#[cfg_attr(creusot, ensures(result@ < SLOT_LEN@))]
#[must_use]
pub fn slot_of(previous: u32) -> usize {
    (previous / SLOT_WIDTH) as usize
}

// The regions of a fragment of `size` bytes that carries `payload` bytes, as the
// offsets where they end: payload starts after the head; the fixed tail
// fields precede the HLC stamp.
#[cfg_attr(creusot, derive(DeepModel))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Regions {
    pub payload_end: usize,
    pub tail: usize,
    pub stamp: usize,
}

#[cfg_attr(creusot, requires(MIN_FRAGMENT_SIZE@ <= size@ && size@ <= MAX_FRAGMENT_SIZE@))]
#[cfg_attr(creusot, requires(payload@ <= size@ - OVERHEAD@))]
#[cfg_attr(creusot, ensures(result.payload_end@ == HEAD_LEN@ + payload@))]
#[cfg_attr(creusot, ensures(result.tail@ == size@ - TAIL_LEN@))]
#[cfg_attr(creusot, ensures(result.stamp@ == size@ - HLC_LEN@))]
#[must_use]
pub fn regions(size: usize, payload: usize) -> Regions {
    Regions {
        payload_end: HEAD_LEN + payload,
        tail: size - TAIL_LEN,
        stamp: size - HLC_LEN,
    }
}

// A group is complete once its last fragment is seen and its filled count is its
// highest index plus one, so every seat up to that index is filled.
#[cfg_attr(creusot, requires(highest@ < MAX_FRAGMENTS@))]
#[cfg_attr(creusot, ensures(result == (found_last && filled@ == highest@ + 1)))]
#[must_use]
pub fn complete(found_last: bool, filled: usize, highest: usize) -> bool {
    found_last && filled == highest + 1
}
