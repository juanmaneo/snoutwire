// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::fmt;
use std::ops::{Deref, DerefMut};

use snoutwire_window::Window;
pub use snoutwire_window::{HEADROOM, MAX_FRAME_LEN};

use crate::error::CoreError;
use crate::pool::{FramePool, leaked_slot};

pub const MIN_FRAME_LEN: usize = 60;
// Whole pages keep every slot page-aligned and let the pool be one allocation.
pub const SLOT_LEN: usize = (HEADROOM + MAX_FRAME_LEN).next_multiple_of(crate::pool::PAGE_LEN);
const _: () = assert!(HEADROOM + MAX_FRAME_LEN <= SLOT_LEN);

// A window over a pool slot, plus what the composed functions need to know
// about the frame in it; the byte-level model and its invariants live in `snoutwire-window`.
pub struct Frame {
    window: Window<'static>,
    pub rx_ns: u64,
    pub ingress: u16,
    // The adapter received the frame with a frame check sequence that did not
    // match. Only a source that was told to accept such frames sets it, and
    // the link monitor right behind the source consumes every one: no other
    // function may see a frame that carries it.
    pub fcs_bad: bool,
    pool: &'static FramePool,
}

impl Frame {
    pub(crate) fn from_slot(slot: &'static mut [u8], pool: &'static FramePool) -> Self {
        Self {
            window: Window::new(slot),
            rx_ns: 0,
            ingress: 0,
            fcs_bad: false,
            pool,
        }
    }

    // Set-up code and tests have no configured pool to draw from; the shared
    // pool grows by leaking past its capacity so this stays infallible, while
    // configured pools report exhaustion instead.
    #[must_use]
    pub fn empty() -> Self {
        let shared = FramePool::shared();
        match shared.take() {
            Some(frame) => frame,
            None => Self::from_slot(leaked_slot(), shared),
        }
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, CoreError> {
        let mut frame = Self::empty();
        frame.fill_from(bytes)?;
        Ok(frame)
    }

    pub fn fill_from(&mut self, bytes: &[u8]) -> Result<(), CoreError> {
        if bytes.len() > MAX_FRAME_LEN {
            return Err(CoreError::TooLarge {
                len: bytes.len(),
                max: MAX_FRAME_LEN,
            });
        }
        self.clear();
        self.extend_from_slice(bytes);
        Ok(())
    }

    #[must_use]
    pub fn clone_empty(&self) -> Option<Self> {
        self.pool.take().map(|frame| {
            let mut frame = frame.with_rx_ns(self.rx_ns).with_ingress(self.ingress);
            frame.fcs_bad = self.fcs_bad;
            frame
        })
    }

    #[must_use]
    pub fn try_clone(&self) -> Option<Self> {
        let mut copy = self.clone_empty()?;
        copy.extend_from_slice(self.as_slice());
        Some(copy)
    }

    #[must_use]
    pub fn with_rx_ns(mut self, rx_ns: u64) -> Self {
        self.rx_ns = rx_ns;
        self
    }

    #[must_use]
    pub fn with_ingress(mut self, ingress: u16) -> Self {
        self.ingress = ingress;
        self
    }

    #[must_use]
    pub fn pool(&self) -> &'static FramePool {
        self.pool
    }

    #[must_use]
    pub fn slot_address(&self) -> usize {
        self.window.slot().as_ptr() as usize
    }

    #[must_use]
    pub fn start(&self) -> usize {
        self.window.start()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.window.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.window.is_empty()
    }

    #[must_use]
    pub fn room(&self) -> usize {
        self.window.room()
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.window.as_slice()
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.window.as_mut_slice()
    }

    pub fn capacity_mut(&mut self) -> &mut [u8] {
        self.window.capacity_mut()
    }

    #[must_use]
    pub fn preceding(&self, len: usize) -> &[u8] {
        self.window.preceding(len)
    }

    pub fn set_len(&mut self, len: usize) {
        self.window.set_len(len);
    }

    pub fn set_window(&mut self, start: usize, len: usize) {
        self.window.set_window(start, len);
    }

    pub fn clear(&mut self) {
        self.window.clear();
    }

    pub fn truncate(&mut self, len: usize) {
        self.window.truncate(len);
    }

    pub fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.window.extend_from_slice(bytes);
    }

    pub fn insert_slice(&mut self, at: usize, bytes: &[u8]) {
        self.window.insert_slice(at, bytes);
    }

    pub fn remove_range(&mut self, at: usize, len: usize) {
        self.window.remove_range(at, len);
    }

    pub fn resize(&mut self, len: usize, fill: u8) {
        self.window.resize(len, fill);
    }
}

impl Drop for Frame {
    fn drop(&mut self) {
        self.pool.recycle(self.window.release());
    }
}

impl PartialEq for Frame {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
            && self.rx_ns == other.rx_ns
            && self.ingress == other.ingress
            && self.fcs_bad == other.fcs_bad
    }
}

impl Eq for Frame {}

impl fmt::Debug for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Frame")
            .field("data", &self.as_slice())
            .field("rx_ns", &self.rx_ns)
            .field("ingress", &self.ingress)
            .field("fcs_bad", &self.fcs_bad)
            .finish()
    }
}

impl Deref for Frame {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl DerefMut for Frame {
    fn deref_mut(&mut self) -> &mut [u8] {
        self.as_mut_slice()
    }
}

impl AsRef<[u8]> for Frame {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}
