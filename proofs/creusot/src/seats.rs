// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
// Abstract seat flags for the 1024 possible indexes. Production Assembly stores
// a BTreeMap of distinct indexes and an optional last index, not this array.
// These lemmas do not prove that the map maintains the required invariant.
use creusot_std::prelude::*;

// The number of filled seats among the first `n`.
#[logic(open)]
#[requires(0 <= n && n <= seats.len())]
#[variant(n)]
pub fn filled_below(seats: Seq<bool>, n: Int) -> Int {
    pearlite! {
        if n == 0 { 0 } else { filled_below(seats, n - 1) + if seats[n - 1] { 1 } else { 0 } }
    }
}

// The count of the first `n` seats never exceeds `n`.
#[logic]
#[requires(0 <= n && n <= seats.len())]
#[variant(n)]
#[ensures(filled_below(seats, n) <= n)]
pub fn filled_below_at_most(seats: Seq<bool>, n: Int) {
    if n > 0 {
        filled_below_at_most(seats, n - 1);
    }
}

// When the count of the first `n` seats is `n`, each of them is filled.
#[logic]
#[requires(0 <= n && n <= seats.len())]
#[requires(filled_below(seats, n) == n)]
#[variant(n)]
#[ensures(forall<i: Int> 0 <= i && i < n ==> seats[i])]
pub fn filled_below_full(seats: Seq<bool>, n: Int) {
    if n > 0 {
        filled_below_at_most(seats, n - 1);
        filled_below_full(seats, n - 1);
    }
}

// Seats from `n` up to `m` that are all empty add nothing to the count.
#[logic]
#[requires(0 <= n && n <= m && m <= seats.len())]
#[requires(forall<j: Int> n <= j && j < m ==> !seats[j])]
#[variant(m - n)]
#[ensures(filled_below(seats, m) == filled_below(seats, n))]
pub fn filled_below_stable(seats: Seq<bool>, n: Int, m: Int) {
    if n < m {
        filled_below_stable(seats, n, m - 1);
    }
}
