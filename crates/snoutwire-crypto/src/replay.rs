// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use crate::error::CryptoError;

pub const MIN_REPLAY_WINDOW: usize = 64;
pub const MAX_REPLAY_WINDOW: usize = 1 << 20;

const WORD_BITS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Fresh,
    Replayed,
    Stale,
}

// The bits form a ring indexed by the counter, so accepting counters in
// order touches one bit however wide the window is; a gap costs one clear
// per skipped counter, bounded by the width.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayWindow {
    seen: Vec<u64>,
    mask: u64,
    highest: Option<u64>,
}

impl ReplayWindow {
    pub fn new(width: usize) -> Result<Self, CryptoError> {
        if !width.is_power_of_two() || !(MIN_REPLAY_WINDOW..=MAX_REPLAY_WINDOW).contains(&width) {
            return Err(CryptoError::InvalidReplayWindow(width));
        }
        Ok(Self {
            seen: vec![0; width / WORD_BITS],
            mask: width as u64 - 1,
            highest: None,
        })
    }

    #[must_use]
    pub fn width(&self) -> usize {
        self.mask as usize + 1
    }

    #[must_use]
    pub fn highest(&self) -> Option<u64> {
        self.highest
    }

    #[must_use]
    pub fn check(&self, counter: u64) -> Verdict {
        let Some(highest) = self.highest else {
            return Verdict::Fresh;
        };
        if counter > highest {
            return Verdict::Fresh;
        }
        if highest - counter > self.mask {
            return Verdict::Stale;
        }
        if self.is_seen(counter) {
            Verdict::Replayed
        } else {
            Verdict::Fresh
        }
    }

    // Only a counter whose frame authenticated is marked, so that a forged
    // counter cannot close the window on the genuine one.
    pub fn mark(&mut self, counter: u64) {
        match self.highest {
            Some(highest) if counter <= highest => {
                if highest - counter > self.mask {
                    return;
                }
            }
            Some(highest) => {
                if counter - highest > self.mask {
                    self.seen.fill(0);
                } else {
                    for skipped in highest + 1..counter {
                        self.clear(skipped);
                    }
                }
                self.highest = Some(counter);
            }
            None => self.highest = Some(counter),
        }
        self.set(counter);
    }

    fn slot(&self, counter: u64) -> (usize, u64) {
        let bit = counter & self.mask;
        (
            (bit / WORD_BITS as u64) as usize,
            1 << (bit % WORD_BITS as u64),
        )
    }

    fn is_seen(&self, counter: u64) -> bool {
        let (word, bit) = self.slot(counter);
        self.seen[word] & bit != 0
    }

    fn set(&mut self, counter: u64) {
        let (word, bit) = self.slot(counter);
        self.seen[word] |= bit;
    }

    fn clear(&mut self, counter: u64) {
        let (word, bit) = self.slot(counter);
        self.seen[word] &= !bit;
    }
}
