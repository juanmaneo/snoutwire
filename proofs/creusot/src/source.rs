// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
// A model of the random source of `snoutwire-fragmenter` (`sizes.rs`) and of
// the cut that draws from it (`Fragmenter::fragment_bytes`). `Mix` is not
// modelled: each output of `Mix` is an argument of the model, so its contracts
// hold for every u32 the source could produce. The table index comes from
// `slot_of`, whose contract bounds it but does not give its formula.
use creusot_std::prelude::*;

use crate::layout::{
    capacity, size_from_output, slot_of, take, MAX_FRAGMENT_SIZE, MIN_FRAGMENT_SIZE, OVERHEAD,
    SLOT_LEN,
};

// The sizes run from MIN_FRAGMENT_SIZE to MAX_FRAGMENT_SIZE: a span of 129.
pub const SIZE_SPAN: usize = 129;
const _: () = assert!(SIZE_SPAN == MAX_FRAGMENT_SIZE - MIN_FRAGMENT_SIZE + 1);
// The room for payload in the smallest fragment, which is its size less the overhead.
const MIN_CAPACITY: usize = MIN_FRAGMENT_SIZE - OVERHEAD;
const _: () = assert!(MIN_CAPACITY == MIN_FRAGMENT_SIZE - OVERHEAD);

// The state of the random source: the table of outputs and the previous output.
pub struct Sizes {
    pub table: [u32; SLOT_LEN],
    pub previous: u32,
}

impl Sizes {
    // The output is the table entry that the previous output selects. That entry
    // is replaced by the refill, and the size is the output scaled to the span.
    #[ensures(MIN_FRAGMENT_SIZE@ <= result@ && result@ <= MAX_FRAGMENT_SIZE@)]
    pub fn next_size(&mut self, refill: u32) -> usize {
        let index = slot_of(self.previous);
        let output = self.table[index];
        self.table[index] = refill;
        self.previous = output;
        size_from_output(output, MIN_FRAGMENT_SIZE, SIZE_SPAN)
    }
}

// Specification and cut models live here, not in production wire arithmetic.
#[logic(open)]
#[variant(s.len())]
pub fn total(s: Seq<usize>) -> Int {
    pearlite! { if s.len() == 0 { 0 } else { s[0]@ + total(s.tail()) } }
}

#[requires(payload_len@ <= sizes@.len())]
#[requires(forall<j: Int> 0 <= j && j < sizes@.len() ==>
    MIN_FRAGMENT_SIZE@ <= sizes[j]@ && sizes[j]@ <= MAX_FRAGMENT_SIZE@)]
#[ensures(total(result@) == payload_len@)]
#[ensures(forall<j: Int> 0 <= j && j < result@.len() ==>
    1 <= result[j]@ && result[j]@ + OVERHEAD@ <= sizes[j]@ && result[j]@ <= u8::MAX@)]
#[ensures(result@.len() * MIN_CAPACITY@ <= payload_len@ + MIN_CAPACITY@ - 1)]
pub fn cut_payloads(payload_len: usize, sizes: &[usize]) -> Vec<usize> {
    let mut payloads = Vec::new();
    let mut remaining = payload_len;
    #[invariant(total(payloads@) + remaining@ == payload_len@)]
    #[invariant(payloads@.len() + remaining@ <= payload_len@)]
    #[invariant(forall<j: Int> 0 <= j && j < payloads@.len() ==>
        1 <= payloads[j]@ && payloads[j]@ + OVERHEAD@ <= sizes[j]@ && payloads[j]@ <= u8::MAX@)]
    #[invariant(remaining@ > 0 ==> MIN_CAPACITY@ * payloads@.len() <= total(payloads@))]
    #[invariant(MIN_CAPACITY@ * payloads@.len() <= total(payloads@) + MIN_CAPACITY@ - 1)]
    #[variant(remaining@)]
    while remaining > 0 {
        let payload = take(remaining, capacity(sizes[payloads.len()], OVERHEAD));
        proof_assert!({ total_push_back(payloads@, payload); true });
        payloads.push(payload);
        remaining -= payload;
    }
    payloads
}

// The lemma that appending a payload adds it to the total. The same lemma is
// private to layout.rs, so it is stated again here.
#[logic]
#[variant(s.len())]
#[ensures(total(s.push_back(x)) == total(s) + x@)]
fn total_push_back(s: Seq<usize>, x: usize) {
    if s.len() > 0 {
        proof_assert!(s.push_back(x).tail() == s.tail().push_back(x));
        total_push_back(s.tail(), x);
    }
}

// The model of `Fragmenter::fragment_bytes` over the random source: each fragment draws its
// size from `sizes`, takes as much payload as fits and the cut ends when the payload
// is spent. The draw of fragment `k` is `refills[k]`. A fragment takes at least one
// byte, so the cut draws at most `payload_len` times.
#[requires(payload_len@ <= refills@.len())]
#[ensures(total(result@) == payload_len@)]
#[ensures(forall<j: Int> 0 <= j && j < result@.len() ==>
    1 <= result[j]@ && result[j]@ + OVERHEAD@ <= MAX_FRAGMENT_SIZE@)]
#[ensures(result@.len() * MIN_CAPACITY@ <= payload_len@ + MIN_CAPACITY@ - 1)]
pub fn cut_drawn(sizes: &mut Sizes, refills: &[u32], payload_len: usize) -> Vec<usize> {
    let mut payloads = Vec::new();
    let mut remaining = payload_len;
    #[invariant(total(payloads@) + remaining@ == payload_len@)]
    #[invariant(payloads@.len() + remaining@ <= payload_len@)]
    #[invariant(forall<j: Int> 0 <= j && j < payloads@.len() ==>
        1 <= payloads[j]@ && payloads[j]@ + OVERHEAD@ <= MAX_FRAGMENT_SIZE@)]
    #[invariant(remaining@ > 0 ==> MIN_CAPACITY@ * payloads@.len() <= total(payloads@))]
    #[invariant(MIN_CAPACITY@ * payloads@.len() <= total(payloads@) + MIN_CAPACITY@ - 1)]
    #[variant(remaining@)]
    while remaining > 0 {
        let size = sizes.next_size(refills[payloads.len()]);
        let payload = take(remaining, capacity(size, OVERHEAD));
        proof_assert!({ total_push_back(payloads@, payload); true });
        payloads.push(payload);
        remaining -= payload;
    }
    payloads
}
