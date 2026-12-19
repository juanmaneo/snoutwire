// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use crate::error::CoresError;
use crate::measure::Matrix;

/// The most candidate cores `place` searches. Its tables take `2^n * n`
/// entries, so the limit keeps the search to a few megabytes.
pub const MAX_CANDIDATES: usize = 16;

const NO_PREDECESSOR: u8 = u8::MAX;

/// Chooses `k` of the cores of `matrix` and orders them into a chain, so that
/// the sum of the costs of adjacent cores is the smallest possible. The chain
/// is the order of the workers of a lane. The search is exact (Held-Karp over
/// subsets), and ties resolve to the same chain every time.
pub fn place(matrix: &Matrix, k: usize) -> Result<Vec<usize>, CoresError> {
    let ids = matrix.ids();
    let n = ids.len();
    if k > n {
        return Err(CoresError::NotEnoughCores {
            wanted: k,
            available: n,
        });
    }
    if n > MAX_CANDIDATES {
        return Err(CoresError::TooManyCandidates {
            candidates: n,
            limit: MAX_CANDIDATES,
        });
    }
    if k == 0 {
        return Ok(Vec::new());
    }

    // `cost[mask * n + last]` is the cheapest chain over exactly the cores of
    // `mask` that ends at `last`; `previous` is the core before `last` on it.
    let states = 1usize << n;
    let mut cost = vec![f64::INFINITY; states * n];
    let mut previous = vec![NO_PREDECESSOR; states * n];
    for first in 0..n {
        cost[(1 << first) * n + first] = 0.0;
    }
    for mask in 1..states {
        if mask.count_ones() as usize >= k {
            continue;
        }
        for last in 0..n {
            let here = cost[mask * n + last];
            if !here.is_finite() {
                continue;
            }
            for next in 0..n {
                if mask & (1 << next) != 0 {
                    continue;
                }
                let to = (mask | (1 << next)) * n + next;
                let total = here + matrix.cost(last, next);
                if total < cost[to] {
                    cost[to] = total;
                    previous[to] = last as u8;
                }
            }
        }
    }

    // `k <= n` and `k >= 1` leave at least one subset of size `k`, and every
    // such subset has a reachable chain, so the search always has a best end.
    #[allow(clippy::expect_used)]
    let (mut mask, mut last) = (1..states)
        .filter(|mask| mask.count_ones() as usize == k)
        .flat_map(|mask| (0..n).map(move |last| (mask, last)))
        .min_by(|&(mask_a, last_a), &(mask_b, last_b)| {
            cost[mask_a * n + last_a].total_cmp(&cost[mask_b * n + last_b])
        })
        .expect("a subset of size k exists when 1 <= k <= n");

    let mut chain = Vec::with_capacity(k);
    loop {
        chain.push(ids[last]);
        let before = previous[mask * n + last];
        mask &= !(1 << last);
        if before == NO_PREDECESSOR {
            break;
        }
        last = usize::from(before);
    }
    chain.reverse();
    Ok(chain)
}
