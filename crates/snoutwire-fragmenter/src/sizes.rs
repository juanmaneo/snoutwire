// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
// Random fragment sizes: Algorithm M of Knuth, The Art of Computer Programming,
// volume 2, section 3.2.2, fed by a combined random source. The range of the
// source is 2^32 and the table has 2^SHUFFLE_BITS entries, so floor(K * Y / m)
// is the top bits of Y and the size, 128 + floor(129 * Y / m), is one
// multiplication and a shift: no division runs per fragment. The tests check
// that this is the division form of the algorithm, value for value.
use crate::config::{MAX_FRAGMENT_SIZE, MIN_FRAGMENT_SIZE};
use crate::layout::{SLOT_LEN, size_from_output, slot_of};

pub const SHUFFLE_BITS: u32 = 6;
pub const SHUFFLE_LEN: usize = 1 << SHUFFLE_BITS;
const _: () = assert!(SHUFFLE_LEN == SLOT_LEN);
const SIZE_SPAN: usize = MAX_FRAGMENT_SIZE - MIN_FRAGMENT_SIZE + 1;
const _: () = assert!(SIZE_SPAN <= 256);

// Two random sources with unrelated structure, combined so that the weakness of
// one is masked by the other: the top 32 bits of a xorshift64* output and of a
// 64-bit linear congruential state, XORed. Both are fully determined by the
// seed, so the sizes are reproducible in tests.
#[derive(Clone, Copy, Debug)]
pub struct Mix {
    xorshift: u64,
    lcg: u64,
}

impl Mix {
    #[must_use]
    pub fn new(seed: u64) -> Self {
        // The xorshift state must not be zero, and an odd seed is never zero.
        Self {
            xorshift: seed | 1,
            lcg: seed,
        }
    }

    pub fn next_u32(&mut self) -> u32 {
        let mut x = self.xorshift;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.xorshift = x;
        let scrambled = x.wrapping_mul(0x2545_F491_4F6C_DD1D);
        self.lcg = self
            .lcg
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        ((scrambled >> 32) as u32) ^ ((self.lcg >> 32) as u32)
    }
}

#[derive(Clone, Debug)]
pub struct Sizes {
    mix: Mix,
    table: [u32; SHUFFLE_LEN],
    previous: u32,
}

impl Sizes {
    #[must_use]
    pub fn new(seed: u64) -> Self {
        let mut mix = Mix::new(seed);
        let table = std::array::from_fn(|_| mix.next_u32());
        let previous = mix.next_u32();
        Self {
            mix,
            table,
            previous,
        }
    }

    // The index comes from the previous output, as Algorithm M prescribes, so
    // a size depends on the whole history of the random source, not on one draw.
    pub fn next_size(&mut self) -> usize {
        let index = slot_of(self.previous);
        let output = self.table[index];
        self.table[index] = self.mix.next_u32();
        self.previous = output;
        size_from_output(output, MIN_FRAGMENT_SIZE, SIZE_SPAN)
    }
}
