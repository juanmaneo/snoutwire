// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use fairway_hash::{Key, fairway64};
use snoutwire_core::{Counters, Emitter, Frame, Func, Port, Report};

use crate::config::{FAIRWAY_KEY, FAIRWAY_TAG_LEN};
use crate::error::FragmenterError;

/// Port of the intact frames of [`Inspect`].
pub const INTACT_PORT: Port = 0;
/// Port of the damaged frames of [`Inspect`], which QC-LDPC may still repair.
pub const DAMAGED_PORT: Port = 1;

// Appends the fairway tag of the frame: every protected fragment ends with one.
pub fn seal(frame: &mut Frame) {
    let tag = fairway64(Key(FAIRWAY_KEY), frame);
    frame.extend_from_slice(&tag.to_be_bytes());
}

// Removes the tag from `frame` and reports whether it matched the body. A
// frame too short to hold a tag is left alone and yields nothing.
fn split_tag(frame: &mut Frame) -> Option<bool> {
    let body_len = frame.len().checked_sub(FAIRWAY_TAG_LEN)?;
    let mut tag = [0u8; FAIRWAY_TAG_LEN];
    tag.copy_from_slice(&frame[body_len..]);
    let intact = fairway64(Key(FAIRWAY_KEY), &frame[..body_len]).to_be_bytes() == tag;
    frame.truncate(body_len);
    Some(intact)
}

// Checks and strips the tag of every frame. Intact frames leave on port 0 and
// damaged ones on port 1, both without the tag, so that QC-LDPC can repair the
// damaged ones and the caller never sees the tag. A damaged frame is a repair
// candidate, not a dropped frame. A frame too short to hold a tag is dropped.
#[derive(Debug)]
pub struct Inspect {
    counters: Counters,
    intact: u64,
    damaged: u64,
}

impl Inspect {
    #[must_use]
    pub fn new() -> Self {
        Self {
            counters: Counters::new(&[FragmenterError::BadCheck.drop_metric()]),
            intact: 0,
            damaged: 0,
        }
    }
}

impl Default for Inspect {
    fn default() -> Self {
        Self::new()
    }
}

impl Func for Inspect {
    fn apply<E: Emitter>(&mut self, _now_ns: u64, mut frame: Frame, out: &mut E) {
        match split_tag(&mut frame) {
            Some(true) => {
                self.intact += 1;
                out.emit(INTACT_PORT, frame);
            }
            Some(false) => {
                self.damaged += 1;
                out.emit(DAMAGED_PORT, frame);
            }
            None => self
                .counters
                .dropped(FragmenterError::BadCheck.drop_metric()),
        }
    }

    fn report<R: Report>(&self, report: &mut R) {
        self.counters.report(report);
        report.metric("intact", self.intact);
        report.metric("damaged", self.damaged);
    }
}

// Seals every frame it receives.
#[derive(Clone, Copy, Debug, Default)]
pub struct Tag;

impl Func for Tag {
    fn apply<E: Emitter>(&mut self, _now_ns: u64, mut frame: Frame, out: &mut E) {
        seal(&mut frame);
        out.emit(INTACT_PORT, frame);
    }
}
