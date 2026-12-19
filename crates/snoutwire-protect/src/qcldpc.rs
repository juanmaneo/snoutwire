// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use crate::error::ProtectError;

// A quasi-cyclic code with a sparse parity-check matrix, of the repeat-
// accumulate family, sized for a frame trailer.
//
// The data is read as rows of sixteen bytes, one circulant of 128 bits each.
// The row `r` of a frame is spread over the 128 checks by `1 + x^a + x^b`, a
// polynomial of three terms of its own, so every data bit is in three checks:
//
//   s = sum over rows of  v_r * (1 + x^a_r + x^b_r)      (mod x^128 + 1)
//
// and the trailer is the running sum of the bits of `s`, which is the dual
// diagonal of the parity part of the matrix: each parity bit is in two
// checks, the last in one. A row of sixteen bytes costs two rotations of a
// 128-bit word and no table, so a frame is protected in a few nanoseconds a
// row on any processor, with no special instruction.
//
// A trailer of sixteen bytes is far too small for iterative decoding to
// converge: a check covers hundreds of bits of the data. What the sparse columns
// give instead is a syndrome of at most six bits for one or two errors, and
// those are found by search, exactly: the columns that share a bit with the
// syndrome are few, a column found is removed, and what is left is looked up.
// The polynomials of the rows are chosen so that no two data columns sum to
// a column of the trailer, which keeps a single error from being taken for
// two (`row_shifts`; a test checks it over the whole block, and another over
// every pair of bits on demand). Some pairs of errors do have the syndrome
// of another pair, a few in a hundred, and those frames are rejected rather
// than guessed at. So one error is always corrected, and two are corrected or
// rejected and never corrected wrongly. Three or more flipped bits are mostly
// detected, but a syndrome that happens to be one column's or one pair's is
// taken for that error and the frame is repaired into another one: measured
// on random damage, about 2 frames in 10 000 for three or four flipped bits,
// a few in a million for five or six, and none in 50 million trials beyond.
// A check on each fragment, a checksum or a hash, is what catches those. The
// code corrects a few flipped bits wherever they are, and no burst of them.

pub const ROW_LEN: usize = 16;
pub const ROWS: usize = 96;
pub const MAX_DATA_LEN: usize = ROW_LEN * ROWS;
pub const TRAILER_LEN: usize = 16;
pub const MAX_CORRECTABLE: u8 = 2;

const CHECKS: usize = 8 * TRAILER_LEN;
const DATA_BITS: usize = 8 * MAX_DATA_LEN;
const COLUMNS: usize = DATA_BITS + CHECKS;
// The three terms of a row are at least this far apart around the circle, so
// that a column and the columns of its neighbours differ in as many checks
// as can be.
const MIN_GAP: usize = 8;
const COLUMN_WEIGHT: u32 = 3;

#[derive(Clone, Debug)]
pub struct Qcldpc {
    shifts: [(u32, u32); ROWS],
    patterns: [u128; ROWS],
    // The columns of the matrix that are in each check, by index.
    by_check: Vec<Vec<u16>>,
}

impl Qcldpc {
    #[must_use]
    pub fn new() -> Self {
        let shifts = row_shifts();
        let patterns = shifts.map(polynomial);
        let mut by_check = vec![Vec::new(); CHECKS];
        for index in 0..COLUMNS {
            let mut checks = column(&patterns, index);
            while checks != 0 {
                by_check[checks.trailing_zeros() as usize].push(index as u16);
                checks &= checks - 1;
            }
        }
        Self {
            shifts,
            patterns,
            by_check,
        }
    }

    // The trailer for `data`, as the running sum of its checks.
    pub fn parity(&self, data: &[u8]) -> Result<[u8; TRAILER_LEN], ProtectError> {
        check_data_len(data.len())?;
        Ok(accumulate(self.data_checks(data)).to_le_bytes())
    }

    // The trailers of `rows` in `out`, in the order of the rows; a row
    // without a slot is not encoded.
    pub fn parity_many<R: AsRef<[u8]>>(
        &self,
        rows: &[R],
        out: &mut [Result<[u8; TRAILER_LEN], ProtectError>],
    ) {
        for (row, slot) in rows.iter().zip(out) {
            *slot = self.parity(row.as_ref());
        }
    }

    // Repairs up to `MAX_CORRECTABLE` flipped bits of `data` and `parity`,
    // and says how many it repaired. A frame with more is rejected, as is one
    // whose errors would be in the padding that is never sent.
    pub fn correct(
        &self,
        data: &mut [u8],
        parity: &mut [u8; TRAILER_LEN],
    ) -> Result<usize, ProtectError> {
        check_data_len(data.len())?;
        let received = u128::from_le_bytes(*parity);
        let syndrome = received ^ (received << 1) ^ self.data_checks(data);
        if syndrome == 0 {
            return Ok(0);
        }
        let (first, second) = self
            .locate(syndrome, 8 * data.len())
            .ok_or(ProtectError::Uncorrectable)?;
        flip(data, parity, first);
        let Some(second) = second else {
            return Ok(1);
        };
        flip(data, parity, second);
        Ok(2)
    }

    // The checks that the data alone sets.
    fn data_checks(&self, data: &[u8]) -> u128 {
        let (rows, tail) = data.as_chunks::<ROW_LEN>();
        let mut checks = 0;
        for (index, row) in rows.iter().enumerate() {
            checks ^= self.spread(index, u128::from_le_bytes(*row));
        }
        if !tail.is_empty() {
            let mut bytes = [0; ROW_LEN];
            bytes[..tail.len()].copy_from_slice(tail);
            checks ^= self.spread(data.len() / ROW_LEN, u128::from_le_bytes(bytes));
        }
        checks
    }

    fn spread(&self, row: usize, bits: u128) -> u128 {
        let (a, b) = self.shifts[row];
        bits ^ bits.rotate_left(a) ^ bits.rotate_left(b)
    }

    // The one or two columns whose sum is `syndrome`, among those of the
    // data of `valid_bits` bits and of the trailer. A column that is the
    // syndrome is the error: one flipped bit is far likelier than two. Else
    // the pair of columns that sum to it, if there is one and no other; a
    // few pairs of bits have the syndrome of another pair, and a frame whose
    // syndrome has two explanations is rejected rather than guessed at.
    fn locate(&self, syndrome: u128, valid_bits: usize) -> Option<(usize, Option<usize>)> {
        let usable = |index: usize| index < valid_bits || index >= DATA_BITS;
        let weight = syndrome.count_ones();
        let single = (weight <= COLUMN_WEIGHT)
            .then(|| self.matching(syndrome))
            .flatten()
            .filter(|index| usable(*index));
        if single.is_some() {
            return single.map(|index| (index, None));
        }
        // Two columns of three checks each set six at most.
        if weight > 2 * COLUMN_WEIGHT {
            return None;
        }
        match self.pairs(syndrome, usable).as_slice() {
            [(first, second)] => Some((*first, Some(*second))),
            _ => None,
        }
    }

    // The column that is `syndrome`, if there is one.
    fn matching(&self, syndrome: u128) -> Option<usize> {
        self.by_check[syndrome.trailing_zeros() as usize]
            .iter()
            .map(|index| usize::from(*index))
            .find(|index| column(&self.patterns, *index) == syndrome)
    }

    // Every pair of usable columns that sum to `syndrome`, each once. One
    // of a pair is in a check of the syndrome, and what it leaves is the
    // other.
    fn pairs(&self, syndrome: u128, usable: impl Fn(usize) -> bool) -> Vec<(usize, usize)> {
        let mut found = Vec::new();
        for check in (0..CHECKS).filter(|check| syndrome >> check & 1 == 1) {
            for first in &self.by_check[check] {
                let first = usize::from(*first);
                let rest = syndrome ^ column(&self.patterns, first);
                let second = (1..=COLUMN_WEIGHT)
                    .contains(&rest.count_ones())
                    .then(|| self.matching(rest))
                    .flatten();
                let Some(second) = second.filter(|second| usable(first) && usable(*second)) else {
                    continue;
                };
                let pair = (first.min(second), first.max(second));
                if !found.contains(&pair) {
                    found.push(pair);
                }
            }
        }
        found
    }
}

impl Default for Qcldpc {
    fn default() -> Self {
        Self::new()
    }
}

// The checks that bit `index` of the matrix is in: a bit of the data, then a
// bit of the trailer.
fn column(patterns: &[u128; ROWS], index: usize) -> u128 {
    if index < DATA_BITS {
        patterns[index / CHECKS].rotate_left((index % CHECKS) as u32)
    } else {
        3 << (index - DATA_BITS)
    }
}

// The sum of the bits of `checks` up to each bit: what the trailer holds.
fn accumulate(checks: u128) -> u128 {
    (0..7).fold(checks, |sum, step| sum ^ sum << (1 << step))
}

fn flip(data: &mut [u8], parity: &mut [u8; TRAILER_LEN], index: usize) {
    if index < DATA_BITS {
        data[index / 8] ^= 1 << (index % 8);
    } else {
        let bit = index - DATA_BITS;
        parity[bit / 8] ^= 1 << (bit % 8);
    }
}

// The terms of each row's polynomial: from a list of every triple of
// distinct terms whose gaps around the circle are all `MIN_GAP` or more,
// counted once however it is turned, a spread of `ROWS` of them. A row takes
// the first triple from its place in the list on that does not clash with
// the rows before it.
fn row_shifts() -> [(u32, u32); ROWS] {
    let mut triples = Vec::new();
    for first in MIN_GAP..=CHECKS - 2 * MIN_GAP {
        for second in MIN_GAP..=CHECKS - first - MIN_GAP {
            let gaps = [first, second, CHECKS - first - second];
            let turns = [[gaps[1], gaps[2], gaps[0]], [gaps[2], gaps[0], gaps[1]]];
            if turns.iter().all(|turn| gaps <= *turn) {
                triples.push((first as u32, (first + second) as u32));
            }
        }
    }
    let mut chosen: Vec<u128> = Vec::with_capacity(ROWS);
    std::array::from_fn(|row| {
        let place = row * triples.len() / ROWS;
        let free = |triple: &&(u32, u32)| {
            let candidate = polynomial(**triple);
            !clashes(candidate, candidate, 1..CHECKS as u32)
                && chosen
                    .iter()
                    .all(|other| !clashes(candidate, *other, 0..CHECKS as u32))
        };
        let triple = *triples
            .iter()
            .cycle()
            .skip(place)
            .take(triples.len())
            .find(free)
            .unwrap_or(&triples[place]);
        chosen.push(polynomial(triple));
        triple
    })
}

// The polynomial `1 + x^a + x^b` as the checks that a bit of the row is in.
fn polynomial((a, b): (u32, u32)) -> u128 {
    1 | 1 << a | 1 << b
}

// Whether `a` turned by some number of checks from `turns` is `b`, or is
// `b` but for two checks that are next to each other, round the circle: some
// turn of the pair of bits is then two bits of the trailer's columns, and
// with that bit of the trailer they are a codeword of three bits, two errors
// that look like one.
fn clashes(a: u128, b: u128, turns: std::ops::Range<u32>) -> bool {
    turns.into_iter().any(|turn| {
        let sum = a.rotate_left(turn) ^ b;
        sum == 0 || sum.count_ones() == 2 && sum & sum.rotate_right(1) != 0
    })
}

fn check_data_len(len: usize) -> Result<(), ProtectError> {
    if len > MAX_DATA_LEN {
        return Err(ProtectError::QcldpcTooLong { len });
    }
    Ok(())
}
