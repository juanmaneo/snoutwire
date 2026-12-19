// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use snoutwire_window::{HEADROOM, MAX_FRAME_LEN, Window};

const SLOT_LEN: usize = (HEADROOM + MAX_FRAME_LEN).next_multiple_of(4096);

fn slot() -> Vec<u8> {
    vec![0xA5; SLOT_LEN]
}

fn window_over<'a>(slot: &'a mut [u8], bytes: &[u8]) -> Window<'a> {
    let mut w = Window::new(slot);
    w.extend_from_slice(bytes);
    w
}

fn xorshift(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn random_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len).map(|_| xorshift(&mut state) as u8).collect()
}

#[test]
fn a_new_window_is_empty_behind_the_headroom() {
    let mut slot = slot();
    let w = Window::new(&mut slot);
    assert!(w.is_empty());
    assert_eq!(w.len(), 0);
    assert_eq!(w.start(), HEADROOM);
    assert_eq!(w.room(), MAX_FRAME_LEN);
    assert_eq!(w.as_slice(), &[]);
    assert_eq!(w.slot().len(), SLOT_LEN);
}

#[test]
fn release_hands_the_slot_back_and_leaves_no_bytes() {
    let mut slot = slot();
    let address = slot.as_ptr() as usize;
    let mut w = window_over(&mut slot, &[1, 2, 3]);
    let released = w.release();
    assert_eq!(released.as_ptr() as usize, address);
    assert_eq!(released.len(), SLOT_LEN);
    assert_eq!(&released[HEADROOM..HEADROOM + 3], &[1, 2, 3]);
    assert!(w.slot().is_empty());
}

#[test]
fn the_window_reads_and_writes_through_the_slot() {
    let mut slot = slot();
    let mut w = window_over(&mut slot, &[1, 2, 3, 4]);
    w.as_mut_slice()[0] = 9;
    assert_eq!(w.as_slice(), &[9, 2, 3, 4]);
    assert_eq!(w.room(), MAX_FRAME_LEN - 4);
    assert_eq!(&w.slot()[HEADROOM..HEADROOM + 4], &[9, 2, 3, 4]);
}

#[test]
fn truncate_never_grows() {
    let mut slot = slot();
    let mut w = window_over(&mut slot, &[1, 2, 3, 4]);
    w.truncate(5);
    assert_eq!(w.as_slice(), &[1, 2, 3, 4]);
    w.truncate(4);
    assert_eq!(w.as_slice(), &[1, 2, 3, 4]);
    w.truncate(2);
    assert_eq!(w.as_slice(), &[1, 2]);
    w.truncate(0);
    assert!(w.is_empty());
}

#[test]
fn resize_fills_the_new_tail_and_keeps_the_prefix() {
    let mut slot = slot();
    let mut w = window_over(&mut slot, &[1, 2]);
    w.resize(4, 0xAA);
    assert_eq!(w.as_slice(), &[1, 2, 0xAA, 0xAA]);
    w.resize(1, 0);
    assert_eq!(w.as_slice(), &[1]);
    w.resize(MAX_FRAME_LEN, 7);
    assert_eq!(w.room(), 0);
    assert!(w.as_slice()[1..].iter().all(|byte| *byte == 7));
}

#[test]
fn clear_restores_the_headroom() {
    let mut slot = slot();
    let mut w = window_over(&mut slot, &[1, 2, 3]);
    w.insert_slice(0, &[0]);
    assert_eq!(w.start(), HEADROOM - 1);
    w.clear();
    assert!(w.is_empty());
    assert_eq!(w.start(), HEADROOM);
}

#[test]
fn inserting_near_the_head_consumes_headroom_and_removing_gives_it_back() {
    let mut slot = slot();
    let mut w = window_over(&mut slot, &[5, 6, 7]);
    w.insert_slice(0, &[1, 2]);
    assert_eq!(w.as_slice(), &[1, 2, 5, 6, 7]);
    assert_eq!(w.start(), HEADROOM - 2);
    w.insert_slice(2, &[3, 4]);
    assert_eq!(w.as_slice(), &[1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(w.start(), HEADROOM - 4);
    w.remove_range(0, 3);
    assert_eq!(w.as_slice(), &[4, 5, 6, 7]);
    assert_eq!(w.start(), HEADROOM - 1);
    w.remove_range(1, 1);
    assert_eq!(w.as_slice(), &[4, 6, 7]);
    assert_eq!(w.start(), HEADROOM);
    w.remove_range(1, 1);
    assert_eq!(w.as_slice(), &[4, 7]);
    assert_eq!(
        w.start(),
        HEADROOM,
        "the head never moves past the headroom"
    );
}

#[test]
fn edits_near_the_tail_leave_the_head_in_place() {
    let mut slot = slot();
    let mut w = window_over(&mut slot, &[1, 2, 3, 4, 5, 6]);
    w.insert_slice(5, &[9, 9]);
    assert_eq!(w.as_slice(), &[1, 2, 3, 4, 5, 9, 9, 6]);
    assert_eq!(w.start(), HEADROOM);
    w.remove_range(6, 2);
    assert_eq!(w.as_slice(), &[1, 2, 3, 4, 5, 9]);
    assert_eq!(w.start(), HEADROOM);
}

#[test]
fn a_slice_longer_than_the_headroom_is_inserted_behind_the_head() {
    let mut slot = slot();
    let mut w = window_over(&mut slot, &[1, 2]);
    let long = vec![3u8; HEADROOM + 1];
    w.insert_slice(0, &long);
    assert_eq!(w.start(), HEADROOM);
    assert_eq!(w.len(), HEADROOM + 3);
    assert_eq!(&w.as_slice()[..HEADROOM + 1], &long[..]);
    assert_eq!(&w.as_slice()[HEADROOM + 1..], &[1, 2]);
}

#[test]
fn insert_and_remove_are_inverse_wherever_the_bytes_move() {
    let mut seed = 0x9E37_79B9_7F4A_7C15;
    for case in 0..64_usize {
        let len = (xorshift(&mut seed) % 200) as usize;
        let mut original = random_bytes(seed, len);
        let mut slot = slot();
        let mut w = window_over(&mut slot, &original);
        if case % 2 == 0 {
            let head = random_bytes(
                seed ^ 0x55,
                1 + (xorshift(&mut seed) % HEADROOM as u64) as usize,
            );
            w.insert_slice(0, &head);
            original.splice(0..0, head);
        }
        let len = original.len();
        let at = (xorshift(&mut seed) as usize) % (len + 1);
        let inserted = random_bytes(seed ^ 0xABCD, (xorshift(&mut seed) % 40) as usize);
        w.insert_slice(at, &inserted);
        assert_eq!(&w.as_slice()[..at], &original[..at]);
        assert_eq!(&w.as_slice()[at..at + inserted.len()], &inserted[..]);
        assert_eq!(&w.as_slice()[at + inserted.len()..], &original[at..]);
        w.remove_range(at, inserted.len());
        assert_eq!(w.as_slice(), &original[..]);
        assert!(w.start() <= HEADROOM);
    }
}

#[test]
fn the_whole_capacity_is_writable() {
    let mut slot = slot();
    let mut w = Window::new(&mut slot);
    w.resize(MAX_FRAME_LEN, 1);
    assert_eq!(w.room(), 0);
    w.remove_range(0, MAX_FRAME_LEN);
    assert!(w.is_empty());
    w.insert_slice(0, &[2u8; MAX_FRAME_LEN]);
    assert_eq!(w.len(), MAX_FRAME_LEN);
    assert!(w.as_slice().iter().all(|byte| *byte == 2));
    w.remove_range(0, 1);
    w.insert_slice(0, &[3]);
    assert_eq!(w.len(), MAX_FRAME_LEN);
    assert_eq!(w.as_slice()[0], 3);
}

#[test]
fn a_producer_reveals_what_it_wrote_through_the_capacity_window() {
    let mut slot = slot();
    let mut w = Window::new(&mut slot);
    let capacity = w.capacity_mut();
    assert_eq!(capacity.len(), MAX_FRAME_LEN);
    capacity[..4].copy_from_slice(&[1, 2, 3, 4]);
    w.set_len(4);
    assert_eq!(w.as_slice(), &[1, 2, 3, 4]);
    w.set_window(HEADROOM - 64, 2);
    assert_eq!(w.start(), HEADROOM - 64);
    assert_eq!(w.len(), 2);
    assert_eq!(w.capacity_mut().len(), MAX_FRAME_LEN);
    w.set_window(0, MAX_FRAME_LEN);
    assert_eq!(w.room(), 0);
}

#[test]
fn the_bytes_ahead_of_the_window_are_readable() {
    let mut slot = slot();
    let mut w = Window::new(&mut slot);
    w.set_window(HEADROOM - 8, 8);
    w.as_mut_slice().copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    w.set_window(HEADROOM, 0);
    assert_eq!(w.preceding(8), &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(w.preceding(2), &[7, 8]);
    assert_eq!(w.preceding(0), &[]);
    assert_eq!(w.preceding(HEADROOM).len(), HEADROOM);
}

#[test]
#[should_panic(expected = "range end index 9601 out of range")]
fn a_length_past_the_capacity_is_refused() {
    let mut slot = slot();
    let mut w = Window::new(&mut slot);
    w.set_len(MAX_FRAME_LEN + 1);
}
