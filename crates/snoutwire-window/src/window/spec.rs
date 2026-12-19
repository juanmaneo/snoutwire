// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
// The logical model of a window and the specifications of the two slice
// methods `creusot-std` does not cover. Compiled by Creusot only.
//
// The model functions that read the fields are opened to the `window`
// module alone, where the bodies are verified against them; elsewhere a
// window is known through the contracts only, which is what a theorem
// composed from them should rest on. The splice functions carry their
// byte-for-byte characterisation as lemmas: a solver proves a sequence
// equality from pointwise facts, not from the concatenation it is built of.
// Every pointwise fact is quantified over the position it is about, so that
// the term a goal mentions is the one that instantiates it: a solver matches
// `s[i]`, never `s[i - k]` against `s[j]`.
use core::ops::Bound;

use creusot_std::prelude::*;
use creusot_std::std::ops::RangeBoundsSpec;

use super::{HEADROOM, MAX_FRAME_LEN, Window};

// A trait rather than inherent methods because a trait may carry a law: a
// lemma Creusot adds to the context of every proof that mentions the model.
pub trait Model {
    #[logic]
    fn well_formed(self) -> bool;

    #[logic]
    fn slot_log(self) -> Seq<u8>;

    #[logic]
    fn start_log(self) -> Int;

    #[logic]
    fn len_log(self) -> Int;

    #[logic]
    fn bytes(self) -> Seq<u8>;

    #[logic]
    fn keeps_outside(self, before: Self, lo: Int, hi: Int) -> bool;

    #[logic]
    fn after_insert(self, at: Int, bytes: Seq<u8>) -> Seq<u8>;

    #[logic]
    fn after_remove(self, at: Int, len: Int) -> Seq<u8>;

    // Why3's `Seq` relates a subsequence to its source by the position in
    // the subsequence; a contract speaks of positions in the source, and a
    // nested slice (`s[at..][..n]`) is reached through the first direction
    // only. The law states the other one.
    #[logic(law)]
    fn a_subsequence_covers_its_positions(self);
}

impl Model for Window<'_> {
    #[logic(open(super))]
    fn well_formed(self) -> bool {
        pearlite! {
            HEADROOM@ + MAX_FRAME_LEN@ <= self.slot@.len()
                && self.start@ + MAX_FRAME_LEN@ <= self.slot@.len()
                && self.len@ <= MAX_FRAME_LEN@
        }
    }

    #[logic(open(super))]
    fn slot_log(self) -> Seq<u8> {
        pearlite! { self.slot@ }
    }

    #[logic(open(super))]
    #[ensures(0 <= result)]
    fn start_log(self) -> Int {
        pearlite! { self.start@ }
    }

    #[logic(open(super))]
    #[ensures(0 <= result)]
    fn len_log(self) -> Int {
        pearlite! { self.len@ }
    }

    #[logic(open(super))]
    #[ensures(self.well_formed() ==> result.len() == self.len_log())]
    #[ensures(self.well_formed() ==> forall<i: Int> 0 <= i && i < self.len_log()
        ==> result[i] == self.slot_log()[self.start_log() + i])]
    fn bytes(self) -> Seq<u8> {
        pearlite! { self.slot@.subsequence(self.start@, self.start@ + self.len@) }
    }

    // The slot is the one of `before`, and byte for byte the same outside
    // `[lo, hi)`.
    #[logic(open(super))]
    fn keeps_outside(self, before: Self, lo: Int, hi: Int) -> bool {
        pearlite! {
            self.slot@.len() == before.slot@.len()
                && forall<i: Int> 0 <= i && i < before.slot@.len() && (i < lo || hi <= i)
                    ==> self.slot@[i] == before.slot@[i]
        }
    }

    #[logic(open)]
    #[ensures(self.well_formed() && 0 <= at && at <= self.len_log()
        ==> result.len() == self.len_log() + bytes.len()
            && (forall<i: Int> 0 <= i && i < at ==> result[i] == self.bytes()[i])
            && (forall<i: Int> at <= i && i < at + bytes.len() ==> result[i] == bytes[i - at])
            && (forall<i: Int> at + bytes.len() <= i && i < self.len_log() + bytes.len()
                ==> result[i] == self.bytes()[i - bytes.len()]))]
    fn after_insert(self, at: Int, bytes: Seq<u8>) -> Seq<u8> {
        pearlite! {
            self.bytes().subsequence(0, at)
                .concat(bytes)
                .concat(self.bytes().subsequence(at, self.len_log()))
        }
    }

    #[logic(open)]
    #[ensures(self.well_formed() && 0 <= at && 0 <= len && at + len <= self.len_log()
        ==> result.len() == self.len_log() - len
            && (forall<i: Int> 0 <= i && i < at ==> result[i] == self.bytes()[i])
            && (forall<i: Int> at <= i && i < self.len_log() - len ==> result[i] == self.bytes()[i + len]))]
    fn after_remove(self, at: Int, len: Int) -> Seq<u8> {
        pearlite! {
            self.bytes().subsequence(0, at)
                .concat(self.bytes().subsequence(at + len, self.len_log()))
        }
    }

    #[logic(law)]
    #[ensures(forall<s: Seq<u8>, lo: Int, hi: Int, i: Int> #[trigger(s.subsequence(lo, hi), s[i])]
        0 <= lo && lo <= i && i < hi && hi <= s.len() ==> s.subsequence(lo, hi)[i - lo] == s[i])]
    fn a_subsequence_covers_its_positions(self) {}
}

#[logic(open)]
pub fn lower(bound: Bound<&usize>) -> Int {
    pearlite! {
        match bound {
            Bound::Included(i) => i@,
            Bound::Excluded(i) => i@ + 1,
            Bound::Unbounded => 0,
        }
    }
}

#[logic(open)]
pub fn upper(bound: Bound<&usize>, len: Int) -> Int {
    pearlite! {
        match bound {
            Bound::Included(i) => i@ + 1,
            Bound::Excluded(i) => i@,
            Bound::Unbounded => len,
        }
    }
}

// `copy_within` is a `memmove`: the destination receives what the source
// held before the call, whether or not the two overlap.
extern_spec! {
    impl<T> [T] {
        #[requires(lower(src.start_bound_logic()) <= upper(src.end_bound_logic(), self@.len()))]
        #[requires(upper(src.end_bound_logic(), self@.len()) <= self@.len())]
        #[requires(dest@ + upper(src.end_bound_logic(), self@.len()) - lower(src.start_bound_logic()) <= self@.len())]
        #[ensures((^self)@.len() == self@.len())]
        #[ensures(forall<i: Int> dest@ <= i && i < dest@ + upper(src.end_bound_logic(), self@.len()) - lower(src.start_bound_logic())
            ==> (^self)@[i] == self@[i - dest@ + lower(src.start_bound_logic())])]
        #[ensures(forall<i: Int> 0 <= i && i < self@.len()
            && (i < dest@ || dest@ + upper(src.end_bound_logic(), self@.len()) - lower(src.start_bound_logic()) <= i)
            ==> (^self)@[i] == self@[i])]
        fn copy_within<R: RangeBoundsSpec<usize>>(&mut self, src: R, dest: usize) where T: Copy;

        #[ensures((^self)@.len() == self@.len())]
        #[ensures(forall<i: Int> 0 <= i && i < self@.len() ==> T::clone.postcondition((&value,), (^self)@[i]))]
        fn fill(&mut self, value: T) where T: Clone;
    }
}
