// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use snoutwire_cpu_cores::{CoresError, MAX_CANDIDATES, Matrix, place};

/// A directed cost that is not symmetric, so that the order of a chain matters.
fn asymmetric(i: usize, j: usize) -> f64 {
    if i == j {
        0.0
    } else {
        ((i * 7 + j * 13 + i * j * 5) % 23 + 1) as f64
    }
}

fn index_of(matrix: &Matrix, id: usize) -> Option<usize> {
    matrix.ids().iter().position(|&candidate| candidate == id)
}

/// The cost of a chain of core ids, or `None` when it names a core that the
/// matrix does not hold.
fn chain_cost(matrix: &Matrix, chain: &[usize]) -> Option<f64> {
    chain
        .windows(2)
        .map(|pair| {
            let from = index_of(matrix, pair[0])?;
            let to = index_of(matrix, pair[1])?;
            Some(matrix.cost(from, to))
        })
        .sum()
}

/// The cheapest chain of `k` distinct cores, found by trying every ordering.
fn cheapest(matrix: &Matrix, k: usize) -> f64 {
    fn extend(matrix: &Matrix, chain: &mut Vec<usize>, k: usize, best: &mut f64) {
        if chain.len() == k {
            let total: f64 = chain.windows(2).map(|p| matrix.cost(p[0], p[1])).sum();
            *best = best.min(total);
            return;
        }
        for next in 0..matrix.ids().len() {
            if !chain.contains(&next) {
                chain.push(next);
                extend(matrix, chain, k, best);
                chain.pop();
            }
        }
    }
    let mut best = f64::INFINITY;
    extend(matrix, &mut Vec::new(), k, &mut best);
    best
}

#[test]
fn zero_cores_place_to_an_empty_chain() {
    let matrix = Matrix::from_fn(vec![0, 1], |_, _| 1.0);
    assert_eq!(place(&matrix, 0), Ok(Vec::new()));
}

#[test]
fn asking_for_more_cores_than_there_are_is_an_error() {
    let matrix = Matrix::from_fn(vec![0, 1], |_, _| 1.0);
    assert_eq!(
        place(&matrix, 3),
        Err(CoresError::NotEnoughCores {
            wanted: 3,
            available: 2
        })
    );
}

#[test]
fn more_candidates_than_the_search_limit_are_refused() {
    let ids: Vec<usize> = (0..=MAX_CANDIDATES).collect();
    let matrix = Matrix::from_fn(ids, |_, _| 1.0);
    assert_eq!(
        place(&matrix, 2),
        Err(CoresError::TooManyCandidates {
            candidates: MAX_CANDIDATES + 1,
            limit: MAX_CANDIDATES,
        })
    );
}

#[test]
fn the_closest_pair_is_chosen_out_of_several() {
    let close = |i: usize, j: usize| i != j && (i.min(j), i.max(j)) == (1, 3);
    let matrix = Matrix::from_fn(vec![10, 11, 12, 13], |i, j| {
        if i == j {
            0.0
        } else if close(i, j) {
            1.0
        } else {
            10.0
        }
    });
    let mut pair = place(&matrix, 2).expect("two of four cores");
    pair.sort_unstable();
    assert_eq!(pair, vec![11, 13]);
}

#[test]
fn a_line_of_cores_is_laid_out_in_order() {
    let matrix = Matrix::from_fn(vec![0, 1, 2, 3], |i, j| i.abs_diff(j) as f64);
    let chain = place(&matrix, 4).expect("four of four cores");
    assert!(
        chain == vec![0, 1, 2, 3] || chain == vec![3, 2, 1, 0],
        "{chain:?}"
    );
}

#[test]
fn the_chain_is_the_cheapest_one_for_every_length() {
    let ids: Vec<usize> = (100..107).collect();
    let matrix = Matrix::from_fn(ids.clone(), asymmetric);
    for k in 0..=ids.len() {
        let chain = place(&matrix, k).expect("placement");
        assert_eq!(chain.len(), k);
        assert_eq!(
            chain_cost(&matrix, &chain),
            Some(cheapest(&matrix, k)),
            "k = {k}"
        );
        let mut distinct = chain.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), k);
        assert!(chain.iter().all(|id| ids.contains(id)));
        assert_eq!(place(&matrix, k), Ok(chain), "placement is deterministic");
    }
}
