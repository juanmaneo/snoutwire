// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
// Theorems over production window/layout helpers and explicit cut/seat models.
// HLC and identity theorems live in clock.rs and groups.rs. The distinction
// between production proofs and model-only results is documented in README.md.
use creusot_std::prelude::*;

use crate::layout::{
    capacity, complete, regions, size_from_output, slot_of, take, Regions, HEAD_LEN, HLC_LEN,
    MAX_DATAGRAM_SIZE, MAX_FRAGMENTS, MAX_FRAGMENT_SIZE, MIN_FRAGMENT_SIZE, OVERHEAD, SLOT_LEN,
    TAIL_FIELDS_LEN,
};
use crate::seats::{filled_below, filled_below_full, filled_below_stable};
use crate::source::{cut_drawn, cut_payloads, total, Sizes};
use crate::window::spec::Model;
use crate::window::{Window, HEADROOM, MAX_FRAME_LEN};

// A generic window-editing example, unrelated to the wire head or Fairway tag.
const TAG_AT: usize = 12;
const TAG_LEN: usize = 4;

// Inserting bytes at an offset and removing them again restores the bytes the window
// held, for any offset inside the window and any bytes that still fit.
#[requires(w.well_formed())]
#[requires(at@ <= w.len_log())]
#[requires(w.len_log() + bytes@.len() <= MAX_FRAME_LEN@)]
#[ensures((^w).well_formed())]
#[ensures((^w).bytes() == w.bytes())]
pub fn insert_then_remove_restores_the_window(w: &mut Window<'_>, at: usize, bytes: &[u8]) {
    let before = snapshot!(w.bytes());
    w.insert_slice(at, bytes);
    w.remove_range(at, bytes.len());
    proof_assert!(w.bytes().ext_eq(*before));
}

// A four-byte field inserted at TAG_AT and removed again leaves the window's bytes as
// they were.
#[requires(w.well_formed())]
#[requires(TAG_AT@ <= w.len_log())]
#[requires(w.len_log() + TAG_LEN@ <= MAX_FRAME_LEN@)]
#[requires(tag@.len() == TAG_LEN@)]
#[ensures((^w).well_formed())]
#[ensures((^w).bytes() == w.bytes())]
pub fn inserting_then_removing_a_fixed_field_restores_bytes(w: &mut Window<'_>, tag: &[u8]) {
    let before = snapshot!(w.bytes());
    w.insert_slice(TAG_AT, tag);
    proof_assert!(w.bytes().subsequence(TAG_AT@, TAG_AT@ + TAG_LEN@).ext_eq(tag@));
    w.remove_range(TAG_AT, TAG_LEN);
    proof_assert!(w.bytes().ext_eq(*before));
}

// An insert at an offset no further from the head than from the tail takes its room
// from the headroom when the bytes fit in front of the start, and the matching remove
// gives the room back: the start offset is unchanged. These are the two branches of
// `insert_slice` and `remove_range` that move the start.
#[requires(w.well_formed())]
#[requires(w.start_log() <= HEADROOM@)]
#[requires(at@ <= w.len_log() - at@)]
#[requires(bytes@.len() <= w.start_log())]
#[requires(w.len_log() + bytes@.len() <= MAX_FRAME_LEN@)]
#[ensures((^w).well_formed())]
#[ensures((^w).start_log() == w.start_log())]
#[ensures((^w).bytes() == w.bytes())]
pub fn a_headroom_round_trip_restores_the_start(w: &mut Window<'_>, at: usize, bytes: &[u8]) {
    let before = snapshot!(w.bytes());
    let start = snapshot!(w.start_log());
    w.insert_slice(at, bytes);
    proof_assert!(w.start_log() == *start - bytes@.len());
    w.remove_range(at, bytes.len());
    proof_assert!(w.bytes().ext_eq(*before));
}

// The current head carries no size code. Capacity and fixed overhead recover
// the wire size, which is known from the received fragment length.
#[requires(MIN_FRAGMENT_SIZE@ <= size@ && size@ <= MAX_FRAGMENT_SIZE@)]
#[ensures(result == size)]
pub fn capacity_and_overhead_recover_size(size: usize) -> usize {
    capacity(size, OVERHEAD) + OVERHEAD
}

// For any random source output, and any minimum and span that the arguments of
// `size_from_output` allow (not the constants of `sizes.rs`), a fragment takes a
// positive payload from the bytes left, never more than remains and never more than
// the LEN byte holds, so each step of the cut makes progress. The precondition on
// the span and the overhead keeps the largest capacity within the LEN byte. The
// constants and the draw of `sizes.rs` are covered by
// `a_draw_takes_a_positive_payload_from_the_cut`.
#[requires(0 < span@ && span@ <= 256)]
#[requires(min@ + span@ <= usize::MAX@)]
#[requires(overhead@ < min@)]
#[requires(min@ + span@ - 1 - overhead@ <= u8::MAX@)]
#[requires(0 < remaining@)]
#[ensures(0 < result@ && result@ <= remaining@)]
#[ensures(result@ <= u8::MAX@)]
pub fn every_cut_makes_progress(
    output: u32,
    min: usize,
    span: usize,
    overhead: usize,
    remaining: usize,
) -> usize {
    let size = size_from_output(output, min, span);
    take(remaining, capacity(size, overhead))
}

// The read of the table at the slot that the previous output selects stays inside
// the table. Creusot discharges the bounds check of the read with the bound of
// `slot_of`, so the random source never reads past its table. The slot's value
// is not proved: the contract of `slot_of` gives only the bound.
#[requires(table@.len() == SLOT_LEN@)]
pub fn the_slot_indexes_the_table(previous: u32, table: &[u32]) -> u32 {
    table[slot_of(previous)]
}

// The cut model spends the entire opaque datagram in at most 110 fragments.
// Production uses the same take/capacity helpers; the whole planning loop is
// linked to this model by executable tests, not a formal refinement proof.
#[requires(1 <= frame_len@ && frame_len@ <= MAX_DATAGRAM_SIZE@)]
#[requires(frame_len@ <= sizes@.len())]
#[requires(forall<j: Int> 0 <= j && j < sizes@.len() ==>
    MIN_FRAGMENT_SIZE@ <= sizes[j]@ && sizes[j]@ <= MAX_FRAGMENT_SIZE@)]
#[ensures(total(result@) == frame_len@)]
#[ensures(result@.len() <= 110)]
#[ensures(result@.len() <= MAX_FRAGMENTS@)]
#[ensures(forall<j: Int> 0 <= j && j < result@.len() ==>
    1 <= result[j]@ && result[j]@ + OVERHEAD@ <= sizes[j]@ && result[j]@ <= u8::MAX@)]
pub fn every_frame_is_cut_into_numbered_fragments(frame_len: usize, sizes: &[usize]) -> Vec<usize> {
    cut_payloads(frame_len, sizes)
}

// The regions of every fragment, from the smallest to the largest size, tile it in
// order: the head, the payload, the padding, the five tail fields and the HLC stamp.
#[requires(MIN_FRAGMENT_SIZE@ <= size@ && size@ <= MAX_FRAGMENT_SIZE@)]
#[requires(payload@ <= size@ - OVERHEAD@)]
#[ensures(HEAD_LEN@ <= result.payload_end@ && result.payload_end@ <= result.tail@)]
#[ensures(result.payload_end@ - HEAD_LEN@ == payload@)]
#[ensures(result.tail@ + TAIL_FIELDS_LEN@ == result.stamp@)]
#[ensures(result.stamp@ + HLC_LEN@ == size@)]
pub fn the_regions_tile_every_fragment(size: usize, payload: usize) -> Regions {
    regions(size, payload)
}

// A group whose last fragment is seen and whose filled count is its highest index
// plus one has every seat up to that index filled. This is a lemma about `complete`
// under a precondition: the count is the count of the seat flags, and no flag above
// the highest index is set. The reassembler's own invariant, which would establish
// the precondition, is not proved here.
#[requires(seats@.len() == MAX_FRAGMENTS@)]
#[requires(highest@ < MAX_FRAGMENTS@)]
#[requires(forall<j: Int> 0 <= j && j < MAX_FRAGMENTS@ ==> seats[j] ==> j <= highest@)]
#[requires(filled@ == filled_below(seats@, MAX_FRAGMENTS@))]
#[ensures(result ==> forall<i: Int> 0 <= i && i <= highest@ ==> seats[i])]
pub fn a_complete_group_holds_every_seat_up_to_its_highest(
    seats: &[bool],
    found_last: bool,
    filled: usize,
    highest: usize,
) -> bool {
    let done = complete(found_last, filled, highest);
    if done {
        proof_assert!({ filled_below_stable(seats@, highest@ + 1, MAX_FRAGMENTS@); true });
        proof_assert!(filled_below(seats@, highest@ + 1) == highest@ + 1);
        proof_assert!({ filled_below_full(seats@, highest@ + 1); true });
    }
    done
}

// A draw of the random source gives the size of a fragment within the span. The take
// of that fragment gives a positive payload that fits the fragment and the one-byte
// PAYLOAD_LEN field, for every refill and every payload still to cut. The payload is
// the one the cut would take from this fragment, so the two results describe the same
// fragment.
#[requires(0 < remaining@)]
#[ensures(MIN_FRAGMENT_SIZE@ <= result.0@ && result.0@ <= MAX_FRAGMENT_SIZE@)]
#[ensures(0 < result.1@ && result.1@ <= remaining@)]
#[ensures(result.1@ + OVERHEAD@ <= result.0@)]
#[ensures(result.1@ <= u8::MAX@)]
pub fn a_draw_takes_a_positive_payload_from_the_cut(
    sizes: &mut Sizes,
    refill: u32,
    remaining: usize,
) -> (usize, usize) {
    let size = sizes.next_size(refill);
    (size, take(remaining, capacity(size, OVERHEAD)))
}

// The model `cut_drawn` takes a frame of up to MAX_DATAGRAM_SIZE bytes
// and draws the size of every fragment from the random source. The fragments number
// at most 110, and their payloads add up to the whole opaque datagram. The
// caller gives one refill for each payload byte, which covers every draw. No test
// links `cut_drawn` to the production cut.
#[requires(1 <= frame_len@ && frame_len@ <= MAX_DATAGRAM_SIZE@)]
#[requires(frame_len@ <= refills@.len())]
#[ensures(total(result@) == frame_len@)]
#[ensures(result@.len() <= 110)]
pub fn a_frame_cut_by_the_random_source_spends_its_payload(
    sizes: &mut Sizes,
    refills: &[u32],
    frame_len: usize,
) -> Vec<usize> {
    cut_drawn(sizes, refills, frame_len)
}
