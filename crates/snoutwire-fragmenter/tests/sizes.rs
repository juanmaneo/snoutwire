// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use snoutwire_fragmenter::sizes::{Mix, SHUFFLE_BITS, SHUFFLE_LEN, Sizes};

const OUTPUT_RANGE: u64 = 1 << 32;

// Knuth's Algorithm M, The Art of Computer Programming vol. 2, 3.2.2, written
// with the divisions of the algorithm rather than the shifts of the code: the
// table holds the first 64 outputs, the 65th output is the first `previous`,
// and each step returns the table entry chosen from `previous` and refills it.
fn algorithm_m(seed: u64, steps: usize) -> Vec<usize> {
    let mut mix = Mix::new(seed);
    let mut table = [0_u32; 64];
    table.fill_with(|| mix.next_u32());
    let mut previous = mix.next_u32();
    (0..steps)
        .map(|_| {
            let index = (u64::from(previous) * 64 / OUTPUT_RANGE) as usize;
            let output = table[index];
            table[index] = mix.next_u32();
            previous = output;
            128 + (u64::from(output) * 129 / OUTPUT_RANGE) as usize
        })
        .collect()
}

fn sizes_of(seed: u64, steps: usize) -> Vec<usize> {
    let mut sizes = Sizes::new(seed);
    (0..steps).map(|_| sizes.next_size()).collect()
}

#[test]
fn table_has_64_slots_selected_by_six_bits() {
    assert_eq!(SHUFFLE_BITS, 6);
    assert_eq!(SHUFFLE_LEN, 64);
}

#[test]
fn mix_is_fully_determined_by_its_seed() {
    let mut first = Mix::new(0xdead_beef);
    let mut second = Mix::new(0xdead_beef);
    for _ in 0..1_000 {
        assert_eq!(first.next_u32(), second.next_u32());
    }
}

#[test]
fn mix_seeds_that_differ_give_different_streams() {
    let mut first = Mix::new(1);
    let mut second = Mix::new(2);
    let same = (0..64)
        .filter(|_| first.next_u32() == second.next_u32())
        .count();
    assert!(same < 4, "{same} of 64 outputs match");
}

#[test]
fn mix_of_the_zero_seed_is_not_stuck() {
    let mut mix = Mix::new(0);
    assert!((0..16).any(|_| mix.next_u32() != 0));
}

#[test]
fn mix_copy_continues_the_same_stream() {
    let mut original = Mix::new(9);
    original.next_u32();
    let mut copy = original;
    for _ in 0..100 {
        assert_eq!(original.next_u32(), copy.next_u32());
    }
    assert!(format!("{original:?}").contains("xorshift"));
}

#[test]
fn sizes_are_fully_determined_by_their_seed() {
    assert_eq!(sizes_of(42, 1_000), sizes_of(42, 1_000));
    assert_ne!(sizes_of(42, 1_000), sizes_of(43, 1_000));
}

#[test]
fn sizes_copy_continues_the_same_sequence() {
    let mut original = Sizes::new(7);
    for _ in 0..100 {
        original.next_size();
    }
    let mut copy = Clone::clone(&original);
    for _ in 0..1_000 {
        assert_eq!(original.next_size(), copy.next_size());
    }
    assert!(format!("{original:?}").contains("previous"));
}

#[test]
fn every_size_lies_between_128_and_256() {
    let mut sizes = Sizes::new(0x5eed);
    for _ in 0..10_000 {
        let size = sizes.next_size();
        assert!((128..=256).contains(&size), "size {size}");
    }
}

#[test]
fn every_size_from_128_to_256_occurs() {
    let mut seen = [false; 129];
    for size in sizes_of(42, 20_000) {
        seen[size - 128] = true;
    }
    assert!(seen.iter().all(|&occurs| occurs));
}

#[test]
fn sizes_follow_algorithm_m_value_for_value() {
    for seed in [0, 1, 42, 0xdead_beef, u64::MAX] {
        assert_eq!(
            sizes_of(seed, 5_000),
            algorithm_m(seed, 5_000),
            "seed {seed}"
        );
    }
}
