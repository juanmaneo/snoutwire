// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
// The helpers below are not `#[test]` functions, which is all that
// `allow-expect-in-tests` covers.
#![allow(clippy::expect_used)]

use std::collections::HashSet;

use snoutwire_protect::ProtectError;
use snoutwire_protect::Qcldpc;
use snoutwire_protect::qcldpc::{MAX_CORRECTABLE, MAX_DATA_LEN, ROW_LEN, TRAILER_LEN};

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

// A received frame: the data and the trailer as the code reads them.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Word {
    data: Vec<u8>,
    parity: [u8; TRAILER_LEN],
}

impl Word {
    fn new(code: &Qcldpc, data: Vec<u8>) -> Self {
        let parity = code.parity(&data).expect("fits the block");
        Self { data, parity }
    }

    fn bits(&self) -> usize {
        8 * (self.data.len() + TRAILER_LEN)
    }

    // The bit `index` of the data and then of the trailer, flipped.
    fn flip(&mut self, index: usize) {
        let data_bits = 8 * self.data.len();
        if index < data_bits {
            self.data[index / 8] ^= 1 << (index % 8);
        } else {
            let bit = index - data_bits;
            self.parity[bit / 8] ^= 1 << (bit % 8);
        }
    }

    fn flipped(&self, indexes: &[usize]) -> Self {
        let mut word = self.clone();
        for index in indexes {
            word.flip(*index);
        }
        word
    }

    fn correct(&mut self, code: &Qcldpc) -> Result<usize, ProtectError> {
        code.correct(&mut self.data, &mut self.parity)
    }
}

const LENGTHS: [usize; 9] = [0, 1, 14, 15, 16, 17, 249, 1500, MAX_DATA_LEN];

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(a, b)| a ^ b).collect()
}

#[test]
fn the_trailer_of_nothing_is_nothing_and_of_a_pattern_is_not() {
    let code = Qcldpc::new();
    assert_eq!(code.parity(&[]), Ok([0; TRAILER_LEN]));
    assert_eq!(code.parity(&[0; 100]), Ok([0; TRAILER_LEN]));
    assert_ne!(code.parity(&[1]), Ok([0; TRAILER_LEN]));
    assert_eq!(Qcldpc::default().parity(&[7; 33]), code.parity(&[7; 33]));
}

#[test]
fn data_beyond_the_block_is_refused() {
    let code = Qcldpc::new();
    assert!(code.parity(&vec![1; MAX_DATA_LEN]).is_ok());
    assert_eq!(
        code.parity(&vec![1; MAX_DATA_LEN + 1]),
        Err(ProtectError::QcldpcTooLong {
            len: MAX_DATA_LEN + 1
        })
    );
    let mut data = vec![1; MAX_DATA_LEN + 1];
    assert_eq!(
        code.correct(&mut data, &mut [0; TRAILER_LEN]),
        Err(ProtectError::QcldpcTooLong {
            len: MAX_DATA_LEN + 1
        })
    );
}

#[test]
fn the_trailer_is_linear_in_the_data_and_blind_to_zero_padding() {
    let code = Qcldpc::new();
    let mut random = XorShift(0x9E37_79B9_7F4A_7C15);
    for len in LENGTHS {
        let (a, b) = (random.bytes(len), random.bytes(len));
        let parity = |data: &[u8]| code.parity(data).expect("fits the block");
        let (pa, pb) = (parity(&a), parity(&b));
        assert_eq!(parity(&xor(&a, &b)), xor(&pa, &pb)[..], "length {len}");
        let mut padded = a.clone();
        padded.resize(MAX_DATA_LEN, 0);
        assert_eq!(parity(&padded), pa, "length {len}");
    }
}

// The trailer of a frame of one bit is the running sum of the checks the bit
// is in, so what it adds to its neighbour in the trailer is the column.
fn column_of(code: &Qcldpc, bit: usize) -> u128 {
    let mut data = vec![0; MAX_DATA_LEN];
    data[bit / 8] = 1 << (bit % 8);
    let parity = u128::from_le_bytes(code.parity(&data).expect("fits the block"));
    parity ^ (parity << 1)
}

#[test]
fn every_bit_of_the_data_is_in_three_checks_that_no_other_bit_is_in() {
    let code = Qcldpc::new();
    let mut seen = HashSet::new();
    for bit in 0..8 * MAX_DATA_LEN {
        let column = column_of(&code, bit);
        assert_eq!(column.count_ones(), 3, "bit {bit}");
        assert!(seen.insert(column), "bit {bit} repeats a column");
    }
    for check in 0..8 * TRAILER_LEN {
        let parity_bit = 3u128 << check;
        assert!(!seen.contains(&parity_bit), "check {check}");
    }
}

// Two bits of the data whose columns sum to a column of the trailer, with
// that bit of the trailer, are three bits that the code takes for no error:
// two flipped bits would be repaired as one, wrongly. There is none.
#[test]
fn no_two_bits_of_the_data_sum_to_a_bit_of_the_trailer_or_to_a_third() {
    let code = Qcldpc::new();
    let columns: HashSet<u128> = (0..8 * MAX_DATA_LEN)
        .map(|bit| column_of(&code, bit))
        .collect();
    for column in &columns {
        for check in 0..8 * TRAILER_LEN - 1 {
            let sum = column ^ (3u128 << check);
            assert!(!columns.contains(&sum), "check {check}");
        }
    }
}

#[test]
fn an_intact_frame_is_left_alone() {
    let code = Qcldpc::new();
    let mut random = XorShift(11);
    for len in LENGTHS {
        let word = Word::new(&code, random.bytes(len));
        let mut received = word.clone();
        assert_eq!(received.correct(&code), Ok(0), "length {len}");
        assert_eq!(received, word);
    }
}

#[test]
fn any_single_flipped_bit_is_found_and_repaired() {
    let code = Qcldpc::new();
    let mut random = XorShift(12);
    for len in LENGTHS {
        let word = Word::new(&code, random.bytes(len));
        for index in 0..word.bits() {
            let mut received = word.flipped(&[index]);
            assert_eq!(received.correct(&code), Ok(1), "length {len} bit {index}");
            assert_eq!(received, word, "length {len} bit {index}");
        }
    }
}

// What becomes of a frame with two bits flipped: it is repaired to what was
// sent, or it is rejected because another pair of bits would do as well. It
// is never repaired to something else.
#[derive(Debug, PartialEq, Eq)]
enum Pair {
    Repaired,
    Rejected,
}

fn two_flipped(code: &Qcldpc, word: &Word, first: usize, second: usize) -> Pair {
    let mut received = word.flipped(&[first, second]);
    match received.correct(code) {
        Ok(found) => {
            assert_eq!(found, 2, "bits {first} and {second}");
            assert_eq!(received, *word, "bits {first} and {second}");
            Pair::Repaired
        }
        Err(error) => {
            assert_eq!(error, ProtectError::Uncorrectable);
            Pair::Rejected
        }
    }
}

#[test]
fn two_flipped_bits_are_repaired_or_rejected_and_nearly_always_repaired() {
    let code = Qcldpc::new();
    let mut random = XorShift(13);
    for len in LENGTHS {
        let word = Word::new(&code, random.bytes(len));
        let bits = word.bits();
        let mut rejected = 0;
        for _ in 0..3000 {
            let first = random.below(bits);
            let second = (first + 1 + random.below(bits - 1)) % bits;
            if two_flipped(&code, &word, first, second) == Pair::Rejected {
                rejected += 1;
            }
        }
        assert!(rejected < 150, "length {len}: {rejected} of 3000 rejected");
    }
}

#[test]
fn a_pair_with_the_syndrome_of_another_pair_is_rejected_not_guessed() {
    let code = Qcldpc::new();
    let word = Word::new(&code, XorShift(21).bytes(249));
    for (first, second) in [(1, 1654), (2, 1655), (0, 128), (0, 256)] {
        assert_eq!(
            two_flipped(&code, &word, first, second),
            Pair::Rejected,
            "bits {first} and {second}"
        );
    }
}

#[test]
fn neighbouring_aligned_and_trailer_pairs_are_never_repaired_wrongly() {
    let code = Qcldpc::new();
    let word = Word::new(&code, XorShift(14).bytes(MAX_DATA_LEN));
    let mut repaired = 0;
    let mut rejected = 0;
    let mut tally = |first: usize, second: usize| match two_flipped(&code, &word, first, second) {
        Pair::Repaired => repaired += 1,
        Pair::Rejected => rejected += 1,
    };
    for row in [0, 1, 47, 95] {
        let base = row * 8 * ROW_LEN;
        for distance in 1..8 * ROW_LEN {
            for start in [0, 5, 64, 127 - distance] {
                tally(base + start, base + start + distance);
            }
        }
    }
    let bits = word.bits();
    for first in (bits - 8 * TRAILER_LEN..bits).step_by(7) {
        for second in (0..bits).step_by(997) {
            if first != second {
                tally(first, second);
            }
        }
    }
    assert!(
        repaired > 20 * rejected,
        "{repaired} repaired, {rejected} rejected"
    );
}

#[test]
fn the_correction_capacity_is_two_bits() {
    let code = Qcldpc::new();
    let word = Word::new(&code, XorShift(15).bytes(300));

    let mut one = word.flipped(&[100]);
    assert_eq!(one.correct(&code), Ok(1));
    assert_eq!(one, word);

    let mut two = word.flipped(&[100, 2000]);
    assert_eq!(two.correct(&code), Ok(2));
    assert_eq!(two, word);
    assert_eq!(MAX_CORRECTABLE, 2);
}

#[test]
fn three_flipped_bits_are_detected_or_end_in_a_codeword() {
    let code = Qcldpc::new();
    let mut random = XorShift(16);
    let mut mistaken = 0;
    let mut detected = 0;
    for len in LENGTHS {
        let word = Word::new(&code, random.bytes(len));
        let bits = word.bits();
        for _ in 0..2000 {
            let (a, b, c) = (random.below(bits), random.below(bits), random.below(bits));
            if a == b || b == c || a == c {
                continue;
            }
            let mut received = word.flipped(&[a, b, c]);
            match received.correct(&code) {
                Ok(found) => {
                    assert!(found <= 2);
                    mistaken += 1;
                    assert_eq!(received.correct(&code), Ok(0));
                    assert_ne!(received, word);
                }
                Err(error) => {
                    assert_eq!(error, ProtectError::Uncorrectable);
                    detected += 1;
                }
            }
        }
    }
    assert!(
        detected > 100 * mistaken,
        "{detected} detected, {mistaken} not"
    );
}

// What the correction costs in detection: with a budget of two, a frame that
// has three or four flipped bits is now and then taken for a frame of two
// errors and repaired into another one, about two in ten thousand. Those
// frames are what an inner check ends a fragment for, since their data is not
// the data that was sent.
#[test]
fn a_few_frames_with_three_or_four_flipped_bits_are_repaired_wrongly_and_their_data_differs() {
    let code = Qcldpc::new();
    let mut random = XorShift(22);
    let word = Word::new(&code, random.bytes(64));
    let bits = word.bits();
    let samples = 300_000;
    for flips in [3usize, 4] {
        let mut wrong = 0;
        for _ in 0..samples {
            let mut indexes = Vec::with_capacity(flips);
            while indexes.len() < flips {
                let index = random.below(bits);
                if !indexes.contains(&index) {
                    indexes.push(index);
                }
            }
            let mut received = word.flipped(&indexes);
            if received.correct(&code).is_ok() {
                wrong += 1;
                assert_ne!(received, word);
                assert_ne!(received.data, word.data);
            }
        }
        assert!(
            (10..300).contains(&wrong),
            "{flips} flipped bits: {wrong} of {samples} repaired wrongly"
        );
    }
}

#[test]
fn a_burst_of_flipped_bits_is_not_taken_for_a_repairable_frame() {
    let code = Qcldpc::new();
    let mut random = XorShift(17);
    let word = Word::new(&code, random.bytes(249));
    let mut mistaken = 0;
    for start in 0..8 * 249 - 40 {
        for length in [3, 8, 16, 32] {
            let burst: Vec<usize> = (start..start + length).collect();
            let mut received = word.flipped(&burst);
            if received.correct(&code).is_ok() {
                mistaken += 1;
            }
        }
    }
    assert!(
        mistaken < 40,
        "{mistaken} bursts taken for repairable frames"
    );
}

#[test]
fn garbage_is_not_taken_for_a_repairable_frame() {
    let code = Qcldpc::new();
    let mut random = XorShift(18);
    for _ in 0..200 {
        let mut data = random.bytes(500);
        let mut parity = [0; TRAILER_LEN];
        parity.copy_from_slice(&random.bytes(TRAILER_LEN));
        assert_eq!(
            code.correct(&mut data, &mut parity),
            Err(ProtectError::Uncorrectable)
        );
    }
}

// The code is a constant in the length of the frame, so an error that
// sits in the part of the block that is never sent cannot be one.
#[test]
fn an_error_in_the_padding_is_not_repaired() {
    let code = Qcldpc::new();
    let long = XorShift(19).bytes(400);
    for padding_bit in [8 * 100, 8 * 100 + 7, 8 * 399, 8 * 400 - 1] {
        let mut data = long[..100].to_vec();
        // The trailer of a block whose padding carries the error.
        let mut padded = vec![0; 400];
        padded[..100].copy_from_slice(&data);
        padded[padding_bit / 8] ^= 1 << (padding_bit % 8);
        let mut parity = code.parity(&padded).expect("fits the block");
        assert_eq!(
            code.correct(&mut data, &mut parity),
            Err(ProtectError::Uncorrectable),
            "padding bit {padding_bit}"
        );

        // With an error of the data beside it, it is a pair that has one of
        // its columns in the padding.
        let mut data = long[..100].to_vec();
        let mut parity = code.parity(&padded).expect("fits the block");
        data[3] ^= 0x10;
        assert_eq!(
            code.correct(&mut data, &mut parity),
            Err(ProtectError::Uncorrectable),
            "padding bit {padding_bit} and a data bit"
        );
    }
}

// Every pair of bits of a block of the largest size, some eighty million
// frames: none is repaired wrongly, and a few in a hundred are rejected. Run
// with `cargo test --release -- --ignored`.
#[test]
#[ignore = "takes minutes"]
fn every_pair_of_bits_of_a_full_block_is_repaired_or_rejected() {
    let code = Qcldpc::new();
    let word = Word::new(&code, XorShift(20).bytes(MAX_DATA_LEN));
    let bits = word.bits();
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let (wrong, rejected): (usize, usize) = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|thread| {
                let (code, word) = (&code, &word);
                scope.spawn(move || {
                    let (mut wrong, mut rejected) = (0usize, 0usize);
                    for first in (thread..bits).step_by(threads) {
                        for second in first + 1..bits {
                            let mut received = word.flipped(&[first, second]);
                            match received.correct(code) {
                                Ok(_) if received != *word => wrong += 1,
                                Ok(_) => {}
                                Err(_) => rejected += 1,
                            }
                        }
                    }
                    (wrong, rejected)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap_or((usize::MAX, 0)))
            .fold((0usize, 0usize), |(w, r), (wrong, rejected)| {
                (w.saturating_add(wrong), r + rejected)
            })
    });
    let pairs = bits * (bits - 1) / 2;
    assert_eq!(wrong, 0);
    assert!(rejected * 20 < pairs, "{rejected} of {pairs} rejected");
}
