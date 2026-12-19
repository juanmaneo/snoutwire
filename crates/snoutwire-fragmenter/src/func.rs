// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use snoutwire_core::{Counters, Emitter, Frame, Func, Port, Report, SharedClock};

use crate::config::FragmentConfig;
use crate::error::FragmenterError;
use crate::fragment::Fragmenter;
use crate::reassemble::Reassembler;

const OUTPUT_PORT: Port = 0;

pub struct Fragment {
    inner: Fragmenter,
    counters: Counters,
    fragments_out: u64,
}

impl Fragment {
    pub fn new(config: FragmentConfig, clock: SharedClock) -> Result<Self, FragmenterError> {
        Ok(Self::from_fragmenter(Fragmenter::new(config, clock)?))
    }

    fn from_fragmenter(inner: Fragmenter) -> Self {
        Self {
            inner,
            counters: Counters::new(&[
                "dropped_too_large",
                "dropped_too_small",
                "dropped_identity_exhausted",
                "dropped_clock_exhausted",
                "dropped_pool_exhausted",
            ]),
            fragments_out: 0,
        }
    }
}

impl Func for Fragment {
    fn apply<E: Emitter>(&mut self, now_ns: u64, frame: Frame, out: &mut E) {
        let result = self.inner.fragment(&frame, now_ns, &mut |fragment| {
            out.emit(OUTPUT_PORT, fragment);
        });
        match result {
            Ok(count) => self.fragments_out += count as u64,
            Err(error) => self.counters.dropped(error.drop_metric()),
        }
    }

    fn report<R: Report>(&self, report: &mut R) {
        self.counters.report(report);
        report.metric("fragments_out", self.fragments_out);
    }
}

pub struct Reassemble {
    inner: Reassembler,
    counters: Counters,
}

impl Reassemble {
    pub fn new(config: FragmentConfig, clock: SharedClock) -> Result<Self, FragmenterError> {
        Ok(Self::from_reassembler(Reassembler::new(config, clock)?))
    }

    fn from_reassembler(inner: Reassembler) -> Self {
        Self {
            inner,
            counters: Counters::new(&[
                "dropped_bad_marker",
                "dropped_clock_exhausted",
                "dropped_remote_clock",
                "dropped_bad_version",
                "dropped_bad_size",
                "dropped_too_small",
                "dropped_too_large",
                "dropped_bad_len",
                "dropped_contradiction",
                "dropped_missing",
            ]),
        }
    }
}

impl Func for Reassemble {
    fn apply<E: Emitter>(&mut self, now_ns: u64, frame: Frame, out: &mut E) {
        let result = self.inner.push(frame, now_ns);
        // Evicted fragments were counted in when they arrived, so each one is
        // a drop of its own.
        let evicted = self.inner.evicted();
        for (metric, count) in [
            ("dropped_contradiction", evicted.contradiction),
            ("dropped_missing", evicted.missing),
        ] {
            for _ in 0..count {
                self.counters.dropped(metric);
            }
        }
        match result {
            Ok(Some(rebuilt)) => out.emit(OUTPUT_PORT, rebuilt),
            Ok(None) => {}
            Err(error) => self.counters.dropped(error.drop_metric()),
        }
    }

    fn report<R: Report>(&self, report: &mut R) {
        self.counters.report(report);
        report.metric("frames_reassembled", self.inner.reassembled());
    }
}

/// Builds both halves of the fragment layer from one config, which is validated once.
pub fn fragment_pair(
    config: FragmentConfig,
    clock: SharedClock,
) -> Result<(Fragment, Reassemble), FragmenterError> {
    config.validate()?;
    Ok((
        Fragment::from_fragmenter(Fragmenter::from_validated(config.clone(), clock.clone())),
        Reassemble::from_reassembler(Reassembler::from_validated(config, clock)),
    ))
}
