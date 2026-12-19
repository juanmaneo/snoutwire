// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use snoutwire_core::{CoreError, Frame, FramePool, MAX_FRAME_LEN, PAGE_LEN, SLOT_LEN};

#[test]
fn a_pool_needs_at_least_one_buffer() {
    assert_eq!(
        FramePool::allocate(0).err(),
        Some(CoreError::EmptyPool),
        "an empty pool would make every frame a miss"
    );
}

// A page-aligned region of `slots` slots that lives for the rest of the
// process, with `skew` extra bytes before it when a misaligned start is wanted.
fn leaked_region(slots: usize, skew: usize) -> &'static mut [u8] {
    let padded: &'static mut [u8] =
        Box::leak(vec![0u8; slots * SLOT_LEN + 2 * PAGE_LEN].into_boxed_slice());
    let to_page = (PAGE_LEN - padded.as_ptr() as usize % PAGE_LEN) % PAGE_LEN;
    let start = to_page + skew;
    &mut padded[start..start + slots * SLOT_LEN]
}

#[test]
fn a_pool_over_a_region_of_its_own_serves_that_memory_prefaulted() {
    let region = leaked_region(3, 0);
    let address = region.as_ptr() as usize;
    let pool = FramePool::allocate_over(region).expect("three aligned slots");
    assert_eq!(pool.capacity(), 3);
    assert_eq!(pool.available(), 3);
    assert_eq!(pool.region_address(), address);
    assert_eq!(pool.region_len(), 3 * SLOT_LEN);
    let mut frame = pool.take().expect("a slot");
    assert!(pool.contains(&frame));
    frame.extend_from_slice(&[1, 2, 3]);
    assert_eq!(
        frame.capacity_mut()[3],
        0xA5,
        "every byte was written at build"
    );
    drop(frame);
    assert_eq!(pool.available(), 3);
}

#[test]
fn a_region_must_be_whole_aligned_slots() {
    assert_eq!(
        FramePool::allocate_over(&mut []).err(),
        Some(CoreError::EmptyPool)
    );
    let ragged = &mut leaked_region(2, 0)[..SLOT_LEN + 1];
    assert_eq!(
        FramePool::allocate_over(ragged).err(),
        Some(CoreError::RegionNotSlotted {
            len: SLOT_LEN + 1,
            slot: SLOT_LEN
        })
    );
    let skewed = leaked_region(1, 16);
    let address = skewed.as_ptr() as usize;
    assert_eq!(
        FramePool::allocate_over(skewed).err(),
        Some(CoreError::RegionMisaligned {
            address,
            page: PAGE_LEN
        })
    );
}

#[test]
fn frames_return_to_their_pool_when_dropped() {
    let pool = FramePool::allocate(2).expect("two buffers");
    assert_eq!(pool.capacity(), 2);
    assert_eq!(pool.available(), 2);
    let frame = pool.take().expect("a fresh pool has frames");
    assert!(frame.is_empty());
    assert_eq!(frame.room(), MAX_FRAME_LEN);
    assert_eq!(pool.available(), 1);
    drop(frame);
    assert_eq!(pool.available(), 2);
    assert_eq!(pool.misses(), 0);
}

#[test]
fn an_exhausted_pool_reports_misses_instead_of_allocating() {
    let pool = FramePool::allocate(1).expect("one buffer");
    let first = pool.take().expect("a fresh pool has frames");
    assert!(pool.take().is_none());
    assert_eq!(pool.available(), 0);
    assert_eq!(pool.misses(), 1);
    assert_eq!(
        pool.take_from_slice(&[1]).err(),
        Some(CoreError::PoolExhausted)
    );
    assert_eq!(pool.misses(), 2);
    drop(first);
    assert_eq!(pool.available(), 1);
    assert!(pool.take().is_some());
}

#[test]
fn derived_frames_share_the_pool() {
    let pool = FramePool::allocate(4).expect("four buffers");
    let original = pool
        .take_from_slice(&[1, 2, 3])
        .expect("three bytes fit in a frame")
        .with_rx_ns(9)
        .with_ingress(2);
    let copy = original.try_clone().expect("the pool has frames left");
    let blank = original.clone_empty().expect("the pool has frames left");
    assert!(pool.contains(&copy));
    assert!(pool.contains(&blank));
    assert_eq!(copy, original);
    assert_eq!((blank.rx_ns, blank.ingress, blank.len()), (9, 2, 0));
    assert_eq!(pool.available(), 1);
    drop((original, copy, blank));
    assert_eq!(pool.available(), 4);
    let held: Vec<Frame> = (0..4)
        .map(|_| pool.take().expect("every frame came back"))
        .collect();
    assert!(held[0].clone_empty().is_none());
    assert!(held[0].try_clone().is_none());
    assert_eq!(pool.misses(), 2);
}

#[test]
fn take_from_slice_rejects_oversize_input() {
    let pool = FramePool::allocate(1).expect("one buffer");
    let big = vec![0u8; MAX_FRAME_LEN + 1];
    assert_eq!(
        pool.take_from_slice(&big).err(),
        Some(CoreError::TooLarge {
            len: MAX_FRAME_LEN + 1,
            max: MAX_FRAME_LEN,
        })
    );
    assert_eq!(pool.available(), 1, "the rejected frame went back");
}

#[test]
fn the_region_is_one_page_aligned_run_of_slots() {
    let pool = FramePool::allocate(3).expect("three buffers");
    assert_eq!(pool.region_address() % PAGE_LEN, 0);
    assert_eq!(pool.region_len(), 3 * SLOT_LEN);
    let frames: Vec<Frame> = (0..3)
        .map(|_| pool.take().expect("three buffers"))
        .collect();
    let mut offsets: Vec<usize> = frames
        .iter()
        .map(|frame| frame.slot_address() - pool.region_address())
        .collect();
    offsets.sort_unstable();
    assert_eq!(offsets, vec![0, SLOT_LEN, 2 * SLOT_LEN]);
    let other = FramePool::allocate(1).expect("one buffer");
    let foreign = other.take().expect("a fresh pool has frames");
    assert!(frames.iter().all(|frame| pool.contains(frame)));
    assert!(frames.iter().all(|frame| !other.contains(frame)));
    assert!(!pool.contains(&foreign));
}

#[test]
fn the_shared_pool_never_runs_dry() {
    let shared = FramePool::shared();
    assert!(std::ptr::eq(shared, FramePool::shared()));
    let capacity = shared.capacity();
    let held: Vec<Frame> = (0..capacity + 2).map(|_| Frame::empty()).collect();
    assert!(shared.misses() >= 2);
    let outside = held.iter().filter(|frame| !shared.contains(frame)).count();
    assert!(
        outside >= 2,
        "frames past the capacity live outside the region"
    );
    let extra = Frame::from_slice(&[1]).expect("one byte fits in a frame");
    assert_eq!(extra.as_slice(), &[1]);
    drop(held);
    assert_eq!(shared.available(), capacity);
}

#[test]
fn pools_describe_themselves() {
    let pool = FramePool::allocate(1).expect("one buffer");
    assert!(format!("{pool:?}").starts_with("FramePool"));
}
