// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::mem;

#[cfg(creusot)]
use creusot_std::prelude::*;

#[cfg(creusot)]
#[path = "window/spec.rs"]
pub mod spec;
#[cfg(creusot)]
use spec::Model;

// The largest frame a slot holds: the largest datagram the tunnel accepts, jumbo
// frames included. Every fragment is far smaller, so no function outgrows it.
pub const MAX_FRAME_LEN: usize = 9600;
// Space ahead of the data lets a function prepend a header by moving the few
// bytes in front of the insertion point instead of the whole payload behind
// it, and gives a NIC room for the metadata prefix it writes ahead of a frame.
pub const HEADROOM: usize = 128;

// The capacity is a structural invariant, not a runtime condition: every
// producer bounds what it writes (validated configuration, or an explicit
// check that becomes a typed error) before touching the buffer, so the
// mutation methods are infallible and fail like any out-of-range slice access.
//
// The contracts are that invariant spelled out for the deductive verifier
// (`cfg(creusot)`), in the vocabulary of `window/spec.rs`: every editor
// promises that nothing outside the window it leaves behind has changed,
// which is what lets a frame share its slot with the bytes a NIC wrote
// ahead of it.
pub struct Window<'a> {
    slot: &'a mut [u8],
    start: usize,
    len: usize,
}

impl<'a> Window<'a> {
    #[cfg_attr(creusot, requires(HEADROOM@ + MAX_FRAME_LEN@ <= slot@.len()))]
    #[cfg_attr(creusot, ensures(result.well_formed()))]
    #[cfg_attr(creusot, ensures(result.start_log() == HEADROOM@ && result.len_log() == 0))]
    #[cfg_attr(creusot, ensures(result.slot_log() == slot@))]
    pub fn new(slot: &'a mut [u8]) -> Self {
        Self {
            slot,
            start: HEADROOM,
            len: 0,
        }
    }

    // Hands the slot back to its lender; the window is left over no bytes.
    #[cfg_attr(creusot, ensures(result@ == self.slot_log()))]
    #[cfg_attr(creusot, ensures((^self).slot_log().len() == 0))]
    pub fn release(&mut self) -> &'a mut [u8] {
        mem::take(&mut self.slot)
    }

    #[cfg_attr(creusot, ensures(result@ == self.slot_log()))]
    #[must_use]
    pub fn slot(&self) -> &[u8] {
        self.slot
    }

    #[cfg_attr(creusot, ensures(result@ == self.start_log()))]
    #[must_use]
    pub fn start(&self) -> usize {
        self.start
    }

    #[cfg_attr(creusot, ensures(result@ == self.len_log()))]
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    #[cfg_attr(creusot, ensures(result == (self.len_log() == 0)))]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[cfg_attr(creusot, requires(self.well_formed()))]
    #[cfg_attr(creusot, ensures(result@ == MAX_FRAME_LEN@ - self.len_log()))]
    #[must_use]
    pub fn room(&self) -> usize {
        MAX_FRAME_LEN - self.len
    }

    #[cfg_attr(creusot, requires(self.well_formed()))]
    #[cfg_attr(creusot, ensures(result@ == self.bytes()))]
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.slot[self.start..self.start + self.len]
    }

    #[cfg_attr(creusot, requires(self.well_formed()))]
    #[cfg_attr(creusot, ensures((^self).well_formed()))]
    #[cfg_attr(creusot, ensures(result@ == self.bytes() && (^result)@ == (^self).bytes()))]
    #[cfg_attr(creusot, ensures((^self).start_log() == self.start_log() && (^self).len_log() == self.len_log()))]
    #[cfg_attr(creusot, ensures((^self).keeps_outside(*self, self.start_log(), self.start_log() + self.len_log())))]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.slot[self.start..self.start + self.len]
    }

    #[cfg_attr(creusot, requires(self.well_formed()))]
    #[cfg_attr(creusot, ensures((^self).well_formed()))]
    #[cfg_attr(creusot, ensures(result@.len() == MAX_FRAME_LEN@ && (^result)@.len() == MAX_FRAME_LEN@))]
    #[cfg_attr(creusot, ensures(forall<i: Int> self.start_log() <= i && i < self.start_log() + MAX_FRAME_LEN@
        ==> result@[i - self.start_log()] == self.slot_log()[i]
            && (^result)@[i - self.start_log()] == (^self).slot_log()[i]))]
    #[cfg_attr(creusot, ensures((^self).start_log() == self.start_log() && (^self).len_log() == self.len_log()))]
    #[cfg_attr(creusot, ensures((^self).keeps_outside(*self, self.start_log(), self.start_log() + MAX_FRAME_LEN@)))]
    pub fn capacity_mut(&mut self) -> &mut [u8] {
        &mut self.slot[self.start..self.start + MAX_FRAME_LEN]
    }

    // The `len` bytes just ahead of the window: where a NIC or a kernel
    // program leaves what it knows about the frame.
    #[cfg_attr(creusot, requires(self.well_formed() && len@ <= self.start_log()))]
    #[cfg_attr(creusot, ensures(result@ == self.slot_log().subsequence(self.start_log() - len@, self.start_log())))]
    #[must_use]
    pub fn preceding(&self, len: usize) -> &[u8] {
        &self.slot[self.start - len..self.start]
    }

    // Every length update goes through the capacity window so that a producer
    // which overran its own bound fails here rather than corrupting the slot.
    #[cfg_attr(creusot, requires(self.well_formed() && len@ <= MAX_FRAME_LEN@))]
    #[cfg_attr(creusot, ensures((^self).well_formed()))]
    #[cfg_attr(creusot, ensures((^self).start_log() == self.start_log() && (^self).len_log() == len@))]
    #[cfg_attr(creusot, ensures((^self).slot_log() == self.slot_log()))]
    pub fn set_len(&mut self, len: usize) {
        self.len = self.capacity_mut()[..len].len();
    }

    #[cfg_attr(creusot, requires(self.well_formed()))]
    #[cfg_attr(creusot, requires(start@ + MAX_FRAME_LEN@ <= self.slot_log().len() && len@ <= MAX_FRAME_LEN@))]
    #[cfg_attr(creusot, ensures((^self).well_formed()))]
    #[cfg_attr(creusot, ensures((^self).start_log() == start@ && (^self).len_log() == len@))]
    #[cfg_attr(creusot, ensures((^self).slot_log() == self.slot_log()))]
    pub fn set_window(&mut self, start: usize, len: usize) {
        self.start = start;
        self.set_len(len);
    }

    #[cfg_attr(creusot, requires(self.well_formed()))]
    #[cfg_attr(creusot, ensures((^self).well_formed()))]
    #[cfg_attr(creusot, ensures((^self).start_log() == HEADROOM@ && (^self).len_log() == 0))]
    #[cfg_attr(creusot, ensures((^self).slot_log() == self.slot_log()))]
    pub fn clear(&mut self) {
        self.start = HEADROOM;
        self.len = 0;
    }

    #[cfg_attr(creusot, requires(self.well_formed()))]
    #[cfg_attr(creusot, ensures((^self).well_formed()))]
    #[cfg_attr(creusot, ensures((^self).start_log() == self.start_log()))]
    #[cfg_attr(creusot, ensures((^self).len_log() == if len@ < self.len_log() { len@ } else { self.len_log() }))]
    #[cfg_attr(creusot, ensures((^self).slot_log() == self.slot_log()))]
    pub fn truncate(&mut self, len: usize) {
        if len < self.len {
            self.len = len;
        }
    }

    // The destination is taken as `[at..][..n]` rather than `[at..at + n]`:
    // its length is then the literal length of the source.
    #[cfg_attr(creusot, requires(self.well_formed() && at@ + bytes@.len() <= MAX_FRAME_LEN@))]
    #[cfg_attr(creusot, ensures((^self).well_formed()))]
    #[cfg_attr(creusot, ensures((^self).start_log() == self.start_log() && (^self).len_log() == self.len_log()))]
    #[cfg_attr(creusot, ensures(forall<i: Int> self.start_log() + at@ <= i && i < self.start_log() + at@ + bytes@.len()
        ==> (^self).slot_log()[i] == bytes@[i - self.start_log() - at@]))]
    #[cfg_attr(creusot, ensures((^self).keeps_outside(*self, self.start_log() + at@, self.start_log() + at@ + bytes@.len())))]
    fn write_at(&mut self, at: usize, bytes: &[u8]) {
        self.capacity_mut()[at..][..bytes.len()].copy_from_slice(bytes);
    }

    #[cfg_attr(creusot, requires(self.well_formed()))]
    #[cfg_attr(creusot, requires(self.len_log() + bytes@.len() <= MAX_FRAME_LEN@))]
    #[cfg_attr(creusot, ensures((^self).well_formed()))]
    #[cfg_attr(creusot, ensures((^self).start_log() == self.start_log()))]
    #[cfg_attr(creusot, ensures((^self).len_log() == self.len_log() + bytes@.len()))]
    #[cfg_attr(creusot, ensures((^self).bytes() == self.bytes().concat(bytes@)))]
    #[cfg_attr(creusot, ensures((^self).keeps_outside(*self, (^self).start_log(), (^self).start_log() + (^self).len_log())))]
    pub fn extend_from_slice(&mut self, bytes: &[u8]) {
        let len = self.len;
        self.write_at(len, bytes);
        self.set_len(len + bytes.len());
    }

    #[cfg_attr(creusot, requires(self.well_formed()))]
    #[cfg_attr(creusot, requires(at@ <= self.len_log() && self.len_log() + bytes@.len() <= MAX_FRAME_LEN@))]
    #[cfg_attr(creusot, ensures((^self).well_formed()))]
    #[cfg_attr(creusot, ensures((^self).len_log() == self.len_log() + bytes@.len()))]
    #[cfg_attr(creusot, ensures((^self).bytes().ext_eq(self.after_insert(at@, bytes@))))]
    #[cfg_attr(creusot, ensures((^self).start_log() == if at@ <= self.len_log() - at@ && bytes@.len() <= self.start_log() { self.start_log() - bytes@.len() } else { self.start_log() }))]
    #[cfg_attr(creusot, ensures((^self).keeps_outside(*self, (^self).start_log(), (^self).start_log() + (^self).len_log())))]
    pub fn insert_slice(&mut self, at: usize, bytes: &[u8]) {
        let moved = bytes.len();
        let tail = self.as_slice()[at..].len();
        if at <= tail && moved <= self.start {
            let start = self.start;
            self.slot.copy_within(start..start + at, start - moved);
            self.start = start - moved;
        } else {
            self.capacity_mut().copy_within(at..at + tail, at + moved);
        }
        self.set_len(self.len + moved);
        self.write_at(at, bytes);
    }

    #[cfg_attr(creusot, requires(self.well_formed()))]
    #[cfg_attr(creusot, requires(at@ + len@ <= self.len_log()))]
    #[cfg_attr(creusot, ensures((^self).well_formed()))]
    #[cfg_attr(creusot, ensures((^self).len_log() == self.len_log() - len@))]
    #[cfg_attr(creusot, ensures((^self).bytes().ext_eq(self.after_remove(at@, len@))))]
    #[cfg_attr(creusot, ensures((^self).start_log() == if at@ <= self.len_log() - (at@ + len@) && self.start_log() + len@ <= HEADROOM@ { self.start_log() + len@ } else { self.start_log() }))]
    #[cfg_attr(creusot, ensures((^self).keeps_outside(*self, (^self).start_log(), (^self).start_log() + (^self).len_log())))]
    pub fn remove_range(&mut self, at: usize, len: usize) {
        let end = at + len;
        let tail = self.as_slice()[end..].len();
        if at <= tail && self.start + len <= HEADROOM {
            let start = self.start;
            self.slot.copy_within(start..start + at, start + len);
            self.start = start + len;
        } else {
            self.capacity_mut().copy_within(end..end + tail, at);
        }
        self.len -= len;
    }

    #[cfg_attr(creusot, requires(self.well_formed() && len@ <= MAX_FRAME_LEN@))]
    #[cfg_attr(creusot, ensures((^self).well_formed()))]
    #[cfg_attr(creusot, ensures((^self).start_log() == self.start_log() && (^self).len_log() == len@))]
    #[cfg_attr(creusot, ensures(forall<i: Int> 0 <= i && i < len@ && i < self.len_log() ==> (^self).bytes()[i] == self.bytes()[i]))]
    #[cfg_attr(creusot, ensures(forall<i: Int> self.len_log() <= i && i < len@ ==> (^self).bytes()[i] == fill))]
    #[cfg_attr(creusot, ensures((^self).keeps_outside(*self, (^self).start_log(), (^self).start_log() + (^self).len_log())))]
    pub fn resize(&mut self, len: usize, fill: u8) {
        if len > self.len {
            let old = self.len;
            self.capacity_mut()[old..len].fill(fill);
        }
        self.set_len(len);
    }
}
