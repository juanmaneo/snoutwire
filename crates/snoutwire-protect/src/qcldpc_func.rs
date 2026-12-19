// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use snoutwire_core::{Counters, Emitter, Frame, Func, MAX_FRAME_LEN, Port, Report};

use crate::error::ProtectError;
use crate::parallel::Workers;
use crate::qcldpc::{MAX_DATA_LEN, Qcldpc, TRAILER_LEN};

type Parity = Result<[u8; TRAILER_LEN], ProtectError>;

const OUTPUT_PORT: Port = 0;

// The trailer computation rejects any frame longer than the data block, so a
// protected frame always fits and appending the trailer needs no room check.
const _: () = assert!(MAX_DATA_LEN + TRAILER_LEN <= MAX_FRAME_LEN);

fn invert(bytes: &mut [u8]) {
    for byte in bytes {
        *byte ^= 0xFF;
    }
}

// Splits the trailer off `frame` and returns it inverted, as it was sent. A
// frame too short to carry a trailer is left alone and yields nothing.
fn split_trailer(frame: &mut Frame) -> Option<[u8; TRAILER_LEN]> {
    if frame.len() < TRAILER_LEN {
        return None;
    }
    let data_len = frame.len() - TRAILER_LEN;
    let mut parity = [0u8; TRAILER_LEN];
    parity.copy_from_slice(&frame[data_len..]);
    invert(&mut parity);
    frame.truncate(data_len);
    Some(parity)
}

// Frames are buffered by `apply` and protected by `tick`, as one burst per
// pass of the lane. A burst is computed on as many threads as `with_threads`
// gave, from `PARALLEL_FROM` frames on; the frames leave in the order they
// came.
//
// The trailer is the sparse parity of the frame, transmitted inverted so that
// an all-zero frame never travels as an all-zero codeword.
pub struct QcldpcProtect {
    code: Qcldpc,
    counters: Counters,
    protected: u64,
    workers: Workers,
    pending: Vec<Frame>,
    parities: Vec<Parity>,
}

impl QcldpcProtect {
    #[must_use]
    pub fn new() -> Self {
        Self {
            code: Qcldpc::new(),
            counters: Counters::new(&["dropped_too_long"]),
            protected: 0,
            workers: Workers::default(),
            pending: Vec::new(),
            parities: Vec::new(),
        }
    }

    // Spreads large bursts over `threads` threads of the function's own.
    #[must_use]
    pub fn with_threads(mut self, threads: usize) -> Self {
        self.workers = Workers::new(threads);
        self
    }
}

impl Default for QcldpcProtect {
    fn default() -> Self {
        Self::new()
    }
}

impl Func for QcldpcProtect {
    fn apply<E: Emitter>(&mut self, _now_ns: u64, frame: Frame, _out: &mut E) {
        self.pending.push(frame);
    }

    fn tick<E: Emitter>(&mut self, _now_ns: u64, out: &mut E) {
        if self.pending.is_empty() {
            return;
        }
        self.parities.clear();
        self.parities
            .resize(self.pending.len(), Ok([0; TRAILER_LEN]));
        let code = &self.code;
        self.workers
            .run(&self.pending, &mut self.parities, |frames, parities| {
                code.parity_many(frames, parities);
            });
        for (mut frame, parity) in self.pending.drain(..).zip(self.parities.drain(..)) {
            match parity {
                Ok(mut parity) => {
                    invert(&mut parity);
                    frame.extend_from_slice(&parity);
                    self.protected += 1;
                    out.emit(OUTPUT_PORT, frame);
                }
                Err(error) => self.counters.dropped(error.drop_metric()),
            }
        }
    }

    fn report<R: Report>(&self, report: &mut R) {
        self.counters.report(report);
        report.metric("protected", self.protected);
        report.metric("workers", self.workers.count() as u64);
    }
}

// A frame is intact when the trailer of its data is the trailer it carries,
// which is nearly every frame; only the others go through the correction. A
// burst is checked on the threads of `with_threads`, as it is protected.
pub struct QcldpcCheck {
    code: Qcldpc,
    counters: Counters,
    verified: u64,
    corrected: u64,
    workers: Workers,
    pending: Vec<Frame>,
    carried: Vec<Option<[u8; TRAILER_LEN]>>,
    computed: Vec<Parity>,
}

impl QcldpcCheck {
    #[must_use]
    pub fn new() -> Self {
        Self {
            code: Qcldpc::new(),
            counters: Counters::new(&[
                "dropped_too_long",
                "dropped_too_short",
                "dropped_uncorrectable",
            ]),
            verified: 0,
            corrected: 0,
            workers: Workers::default(),
            pending: Vec::new(),
            carried: Vec::new(),
            computed: Vec::new(),
        }
    }

    // Spreads large bursts over `threads` threads of the function's own.
    #[must_use]
    pub fn with_threads(mut self, threads: usize) -> Self {
        self.workers = Workers::new(threads);
        self
    }
}

impl Default for QcldpcCheck {
    fn default() -> Self {
        Self::new()
    }
}

impl Func for QcldpcCheck {
    fn apply<E: Emitter>(&mut self, _now_ns: u64, frame: Frame, _out: &mut E) {
        self.pending.push(frame);
    }

    fn tick<E: Emitter>(&mut self, _now_ns: u64, out: &mut E) {
        if self.pending.is_empty() {
            return;
        }
        // Each frame loses the trailer it carries; the frames too short to
        // carry one are dropped below.
        self.carried.clear();
        self.carried
            .extend(self.pending.iter_mut().map(split_trailer));
        self.computed.clear();
        self.computed
            .resize(self.pending.len(), Ok([0; TRAILER_LEN]));
        let code = &self.code;
        self.workers
            .run(&self.pending, &mut self.computed, |frames, computed| {
                code.parity_many(frames, computed);
            });
        for ((mut frame, carried), computed) in self
            .pending
            .drain(..)
            .zip(self.carried.drain(..))
            .zip(self.computed.drain(..))
        {
            let Some(mut parity) = carried else {
                self.counters.dropped(ProtectError::TooShort.drop_metric());
                continue;
            };
            let checked = match computed {
                Ok(expected) if expected == parity => Ok(0),
                Err(error) => Err(error),
                Ok(_) => self.code.correct(&mut frame, &mut parity),
            };
            match checked {
                Ok(corrected) => {
                    self.verified += 1;
                    self.corrected += corrected as u64;
                    out.emit(OUTPUT_PORT, frame);
                }
                Err(error) => self.counters.dropped(error.drop_metric()),
            }
        }
    }

    fn report<R: Report>(&self, report: &mut R) {
        self.counters.report(report);
        report.metric("verified", self.verified);
        report.metric("corrected", self.corrected);
        report.metric("workers", self.workers.count() as u64);
    }
}

// For a frame whose integrity is already proven by the fairway tag: the
// trailer is removed without computing any parity, since an intact frame
// carries the trailer it was protected with. Frames too short to carry one
// are dropped. Calling it on an unverified frame passes damage on unrepaired.
pub struct QcldpcUnprotect {
    counters: Counters,
    unprotected: u64,
}

impl QcldpcUnprotect {
    #[must_use]
    pub fn new() -> Self {
        Self {
            counters: Counters::new(&["dropped_too_short"]),
            unprotected: 0,
        }
    }
}

impl Default for QcldpcUnprotect {
    fn default() -> Self {
        Self::new()
    }
}

impl Func for QcldpcUnprotect {
    fn apply<E: Emitter>(&mut self, _now_ns: u64, mut frame: Frame, out: &mut E) {
        if split_trailer(&mut frame).is_some() {
            self.unprotected += 1;
            out.emit(OUTPUT_PORT, frame);
        } else {
            self.counters.dropped(ProtectError::TooShort.drop_metric());
        }
    }

    fn report<R: Report>(&self, report: &mut R) {
        self.counters.report(report);
        report.metric("unprotected", self.unprotected);
    }
}
