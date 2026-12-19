// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::mem;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use crossbeam_queue::ArrayQueue;

use crate::error::CoreError;
use crate::frame::{Frame, SLOT_LEN};

// Buffers are filled with a non-zero pattern so that every page is really
// mapped at start-up: zero-filled allocations may be served from lazily mapped
// pages, which would fault the first time a frame is written on the hot path.
const UNTOUCHED_FILL: u8 = 0xA5;
// NICs register memory by whole pages, so the region starts on one.
pub const PAGE_LEN: usize = 4096;
const SHARED_POOL_SLOTS: usize = 4096;

// The allocator honours the alignment of the slot type, so a run of slots
// starts on a page boundary by construction: no padding, no address
// arithmetic. The attribute wants a literal; the assertion ties it to the
// constant.
#[repr(C, align(4096))]
#[derive(Clone, Copy)]
struct Slot([u8; SLOT_LEN]);
const _: () = assert!(mem::align_of::<Slot>() == PAGE_LEN && mem::size_of::<Slot>() == SLOT_LEN);

// One contiguous region split into equal slots: a NIC can register the whole
// region once and address any frame by its offset, so frames travel from the
// wire to the wire without being copied.
#[derive(Debug)]
pub struct FramePool {
    slots: ArrayQueue<&'static mut [u8]>,
    region_address: usize,
    region_len: usize,
    misses: AtomicU64,
}

impl FramePool {
    // A pool lives as long as the process; a static reference lets every frame
    // find its way back without a reference count bouncing between the cores
    // of all worker threads.
    pub fn allocate(count: usize) -> Result<&'static Self, CoreError> {
        if count == 0 {
            return Err(CoreError::EmptyPool);
        }
        Ok(Self::build(count))
    }

    // Builds the pool over memory obtained elsewhere, such as huge pages: a
    // page-aligned region of whole slots that lives for the rest of the
    // process. Every byte is written so that no page is left to fault on
    // the hot path.
    pub fn allocate_over(region: &'static mut [u8]) -> Result<&'static Self, CoreError> {
        if region.is_empty() {
            return Err(CoreError::EmptyPool);
        }
        if !region.len().is_multiple_of(SLOT_LEN) {
            return Err(CoreError::RegionNotSlotted {
                len: region.len(),
                slot: SLOT_LEN,
            });
        }
        let address = region.as_ptr() as usize;
        if !address.is_multiple_of(PAGE_LEN) {
            return Err(CoreError::RegionMisaligned {
                address,
                page: PAGE_LEN,
            });
        }
        region.fill(UNTOUCHED_FILL);
        let len = region.len();
        Ok(Self::build_over(
            address,
            len,
            region
                .as_chunks_mut::<SLOT_LEN>()
                .0
                .iter_mut()
                .map(|slot| slot.as_mut_slice()),
        ))
    }

    pub fn shared() -> &'static Self {
        static SHARED: OnceLock<&'static FramePool> = OnceLock::new();
        SHARED.get_or_init(|| Self::build(SHARED_POOL_SLOTS))
    }

    fn build(count: usize) -> &'static Self {
        let slots: &'static mut [Slot] =
            Box::leak(vec![Slot([UNTOUCHED_FILL; SLOT_LEN]); count].into_boxed_slice());
        Self::build_over(
            slots.as_ptr() as usize,
            count * SLOT_LEN,
            slots.iter_mut().map(|slot| slot.0.as_mut_slice()),
        )
    }

    fn build_over(
        region_address: usize,
        region_len: usize,
        slots: impl ExactSizeIterator<Item = &'static mut [u8]>,
    ) -> &'static Self {
        let pool = Self {
            slots: ArrayQueue::new(slots.len()),
            region_address,
            region_len,
            misses: AtomicU64::new(0),
        };
        for slot in slots {
            pool.recycle(slot);
        }
        Box::leak(Box::new(pool))
    }

    // Inlined: a frame returned through memory by an out-of-line call is
    // read back before the stores that wrote it have retired, a stall that
    // cost as much as the rest of taking it.
    #[inline]
    #[must_use]
    pub fn take(&'static self) -> Option<Frame> {
        match self.slots.pop() {
            Some(slot) => Some(Frame::from_slot(slot, self)),
            None => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    pub fn take_from_slice(&'static self, bytes: &[u8]) -> Result<Frame, CoreError> {
        let mut frame = self.take().ok_or(CoreError::PoolExhausted)?;
        frame.fill_from(bytes)?;
        Ok(frame)
    }

    #[must_use]
    pub fn capacity(&self) -> usize {
        self.slots.capacity()
    }

    #[must_use]
    pub fn available(&self) -> usize {
        self.slots.len()
    }

    #[must_use]
    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn region_address(&self) -> usize {
        self.region_address
    }

    #[must_use]
    pub fn region_len(&self) -> usize {
        self.region_len
    }

    #[must_use]
    pub fn contains(&self, frame: &Frame) -> bool {
        frame.slot_address().wrapping_sub(self.region_address) < self.region_len
    }

    pub(crate) fn recycle(&self, slot: &'static mut [u8]) {
        // Only the shared pool hands out slots beyond its capacity (see
        // `Frame::empty`); such a slot was leaked at creation and simply
        // stays leaked when the queue has no room for it.
        match self.slots.push(slot) {
            Ok(()) => {}
            Err(_leaked_excess) => {}
        }
    }
}

pub(crate) fn leaked_slot() -> &'static mut [u8] {
    Box::leak(vec![UNTOUCHED_FILL; SLOT_LEN].into_boxed_slice())
}
