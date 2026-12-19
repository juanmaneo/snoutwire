// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use snoutwire_core::{CoreError, Frame, FramePool, HEADROOM, MAX_FRAME_LEN, PAGE_LEN, SLOT_LEN};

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
fn an_empty_frame_has_full_room_and_headroom() {
    let f = Frame::empty();
    assert!(f.is_empty());
    assert_eq!(f.len(), 0);
    assert_eq!(f.room(), MAX_FRAME_LEN);
    assert_eq!(f.start(), HEADROOM);
    assert_eq!(SLOT_LEN, 3 * PAGE_LEN);
    assert_eq!(f.slot_address() % PAGE_LEN, 0);
    assert!(f.start() + f.room() <= SLOT_LEN);
    assert!(FramePool::shared().contains(&f));
}

#[test]
fn from_slice_copies_the_bytes() {
    let f = Frame::from_slice(&[1, 2, 3]).expect("three bytes fit in a frame");
    assert_eq!(f.as_slice(), &[1, 2, 3]);
    assert_eq!(f.as_ref(), &[1, 2, 3]);
    assert_eq!(&*f, &[1, 2, 3]);
    assert_eq!(f.room(), MAX_FRAME_LEN - 3);
}

#[test]
fn fill_from_replaces_the_content_and_restores_the_headroom() {
    let mut f = Frame::from_slice(&[1, 2, 3]).expect("three bytes fit in a frame");
    f.insert_slice(0, &[0]);
    assert_eq!(f.start(), HEADROOM - 1);
    f.fill_from(&[9]).expect("one byte fits in a frame");
    assert_eq!(f.as_slice(), &[9]);
    assert_eq!(f.start(), HEADROOM);
    let full = vec![7u8; MAX_FRAME_LEN];
    f.fill_from(&full).expect("a maximum size frame fits");
    assert_eq!(f.len(), MAX_FRAME_LEN);
    assert_eq!(f.room(), 0);
}

#[test]
fn oversize_inputs_are_rejected() {
    let big = vec![0u8; MAX_FRAME_LEN + 1];
    let expected = CoreError::TooLarge {
        len: MAX_FRAME_LEN + 1,
        max: MAX_FRAME_LEN,
    };
    assert_eq!(Frame::from_slice(&big), Err(expected.clone()));
    let mut f = Frame::from_slice(&[1]).expect("one byte fits in a frame");
    assert_eq!(f.fill_from(&big), Err(expected));
    assert_eq!(f.as_slice(), &[1]);
}

#[test]
fn builders_set_metadata() {
    let f = Frame::empty().with_rx_ns(42).with_ingress(7);
    assert_eq!(f.rx_ns, 42);
    assert_eq!(f.ingress, 7);
    assert!(!f.fcs_bad, "a frame starts with a good check sequence");
}

#[test]
fn try_clone_copies_bytes_and_metadata() {
    let mut f = Frame::from_slice(&[1, 2, 3])
        .expect("three bytes fit in a frame")
        .with_rx_ns(42)
        .with_ingress(7);
    f.fcs_bad = true;
    let copy = f.try_clone().expect("the shared pool has frames left");
    assert_eq!(copy, f);
    assert_eq!(copy.rx_ns, 42);
    assert_eq!(copy.ingress, 7);
    assert!(copy.fcs_bad);
    let blank = f.clone_empty().expect("the shared pool has frames left");
    assert!(blank.is_empty());
    assert_eq!(blank.rx_ns, 42);
    assert_eq!(blank.ingress, 7);
    assert!(blank.fcs_bad);
    assert_ne!(blank, f);
}

#[test]
fn equality_covers_bytes_and_metadata() {
    let a = Frame::from_slice(&[1]).expect("one byte fits in a frame");
    let same = || a.try_clone().expect("the shared pool has frames left");
    assert_ne!(
        a,
        Frame::from_slice(&[2]).expect("one byte fits in a frame")
    );
    assert_ne!(a, same().with_rx_ns(1));
    assert_ne!(a, same().with_ingress(1));
    let mut damaged = same();
    damaged.fcs_bad = true;
    assert_ne!(a, damaged);
    assert_eq!(a, same());
}

#[test]
fn debug_shows_content_and_metadata() {
    let f = Frame::from_slice(&[1, 2]).expect("two bytes fit in a frame");
    assert_eq!(
        format!("{f:?}"),
        "Frame { data: [1, 2], rx_ns: 0, ingress: 0, fcs_bad: false }"
    );
}

#[test]
fn mutation_helpers() {
    let mut f = Frame::from_slice(&[1, 2, 3, 4]).expect("four bytes fit in a frame");
    f.as_mut_slice()[0] = 9;
    f[1] = 8;
    assert_eq!(f.as_slice(), &[9, 8, 3, 4]);
    f.truncate(2);
    assert_eq!(f.as_slice(), &[9, 8]);
    f.truncate(5);
    assert_eq!(f.as_slice(), &[9, 8]);
    f.extend_from_slice(&[5, 6]);
    assert_eq!(f.as_slice(), &[9, 8, 5, 6]);
    f.insert_slice(1, &[0, 0]);
    assert_eq!(f.as_slice(), &[9, 0, 0, 8, 5, 6]);
    f.insert_slice(6, &[7]);
    assert_eq!(f.as_slice(), &[9, 0, 0, 8, 5, 6, 7]);
    f.remove_range(1, 2);
    assert_eq!(f.as_slice(), &[9, 8, 5, 6, 7]);
    f.remove_range(4, 1);
    assert_eq!(f.as_slice(), &[9, 8, 5, 6]);
    f.resize(6, 0xAA);
    assert_eq!(f.as_slice(), &[9, 8, 5, 6, 0xAA, 0xAA]);
    f.resize(2, 0);
    assert_eq!(f.as_slice(), &[9, 8]);
    f.clear();
    assert!(f.is_empty());
    assert_eq!(f.start(), HEADROOM);
}

#[test]
fn prepending_consumes_headroom_and_stripping_gives_it_back() {
    let mut f = Frame::from_slice(&[5, 6, 7]).expect("three bytes fit in a frame");
    f.insert_slice(0, &[1, 2]);
    assert_eq!(f.as_slice(), &[1, 2, 5, 6, 7]);
    assert_eq!(f.start(), HEADROOM - 2);
    f.insert_slice(2, &[3, 4]);
    assert_eq!(f.as_slice(), &[1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(f.start(), HEADROOM - 4);
    f.remove_range(0, 3);
    assert_eq!(f.as_slice(), &[4, 5, 6, 7]);
    assert_eq!(f.start(), HEADROOM - 1);
    f.remove_range(1, 1);
    assert_eq!(f.as_slice(), &[4, 6, 7]);
    assert_eq!(f.start(), HEADROOM);
    f.remove_range(1, 1);
    assert_eq!(f.as_slice(), &[4, 7]);
    assert_eq!(
        f.start(),
        HEADROOM,
        "the head never moves past the headroom"
    );
}

#[test]
fn edits_near_the_tail_leave_the_head_in_place() {
    let mut f = Frame::from_slice(&[1, 2, 3, 4, 5, 6]).expect("six bytes fit in a frame");
    f.insert_slice(5, &[9, 9]);
    assert_eq!(f.as_slice(), &[1, 2, 3, 4, 5, 9, 9, 6]);
    assert_eq!(f.start(), HEADROOM);
    f.remove_range(6, 2);
    assert_eq!(f.as_slice(), &[1, 2, 3, 4, 5, 9]);
    assert_eq!(f.start(), HEADROOM);
}

#[test]
fn insert_and_remove_are_inverse_wherever_the_bytes_move() {
    let mut seed = 0x9E37_79B9_7F4A_7C15;
    for case in 0..64_usize {
        let len = (xorshift(&mut seed) % 200) as usize;
        let mut original = random_bytes(seed, len);
        let mut f = Frame::from_slice(&original).expect("short frames fit");
        if case % 2 == 0 {
            let head = random_bytes(
                seed ^ 0x55,
                1 + (xorshift(&mut seed) % HEADROOM as u64) as usize,
            );
            f.insert_slice(0, &head);
            original.splice(0..0, head);
        }
        let len = original.len();
        let at = (xorshift(&mut seed) as usize) % (len + 1);
        let inserted = random_bytes(seed ^ 0xABCD, (xorshift(&mut seed) % 40) as usize);
        f.insert_slice(at, &inserted);
        assert_eq!(&f[..at], &original[..at]);
        assert_eq!(&f[at..at + inserted.len()], &inserted[..]);
        assert_eq!(&f[at + inserted.len()..], &original[at..]);
        f.remove_range(at, inserted.len());
        assert_eq!(f.as_slice(), &original[..]);
        assert!(f.start() <= HEADROOM);
    }
}

#[test]
fn the_whole_capacity_is_writable() {
    let mut f = Frame::empty();
    f.resize(MAX_FRAME_LEN, 1);
    assert_eq!(f.room(), 0);
    f.remove_range(0, MAX_FRAME_LEN);
    assert!(f.is_empty());
    f.insert_slice(0, &[2u8; MAX_FRAME_LEN]);
    assert_eq!(f.len(), MAX_FRAME_LEN);
    assert!(f.iter().all(|byte| *byte == 2));
    f.remove_range(0, 1);
    f.insert_slice(0, &[3]);
    assert_eq!(f.len(), MAX_FRAME_LEN);
    assert_eq!(f[0], 3);
}

#[test]
fn a_backend_reveals_what_it_wrote_through_the_capacity_window() {
    let mut f = Frame::empty();
    let capacity = f.capacity_mut();
    assert_eq!(capacity.len(), MAX_FRAME_LEN);
    capacity[..4].copy_from_slice(&[1, 2, 3, 4]);
    f.set_len(4);
    assert_eq!(f.as_slice(), &[1, 2, 3, 4]);
    f.set_window(HEADROOM - 64, 2);
    assert_eq!(f.start(), HEADROOM - 64);
    assert_eq!(f.len(), 2);
    assert_eq!(f.capacity_mut().len(), MAX_FRAME_LEN);
    f.set_window(0, MAX_FRAME_LEN);
    assert_eq!(f.room(), 0);
}

#[test]
fn the_bytes_ahead_of_the_frame_are_readable() {
    let mut f = Frame::empty();
    f.set_window(HEADROOM - 8, 8);
    f.as_mut_slice().copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    f.set_window(HEADROOM, 0);
    assert_eq!(f.preceding(8), &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(f.preceding(2), &[7, 8]);
    assert_eq!(f.preceding(0), &[]);
    assert_eq!(f.preceding(HEADROOM).len(), HEADROOM);
}

#[test]
fn slots_are_distinct_and_the_pool_is_known() {
    let a = Frame::empty();
    let b = Frame::empty();
    assert_ne!(a.slot_address(), b.slot_address());
    assert_eq!(a.slot_address() % 64, 0, "slots start on a cache line");
    assert!(std::ptr::eq(a.pool(), FramePool::shared()));
}
