// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use crate::frame::Frame;
use crate::func::Report;

pub type Port = usize;

pub trait Emitter {
    fn emit(&mut self, port: Port, frame: Frame);
}

#[derive(Debug, Default)]
pub struct VecEmitter {
    pub frames: Vec<(Port, Frame)>,
}

impl VecEmitter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn drain(&mut self) -> Vec<Frame> {
        self.frames.drain(..).map(|(_, f)| f).collect()
    }

    pub fn drain_port(&mut self, port: Port) -> Vec<Frame> {
        let (taken, kept): (Vec<_>, Vec<_>) = self.frames.drain(..).partition(|(p, _)| *p == port);
        self.frames = kept;
        taken.into_iter().map(|(_, f)| f).collect()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.frames.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }
}

impl Emitter for VecEmitter {
    fn emit(&mut self, port: Port, frame: Frame) {
        self.frames.push((port, frame));
    }
}

// Drop reasons are registered up front so that counting on the hot path
// never allocates; a handful of names is faster to scan than to hash.
// Frames received and emitted are counted by the node that holds the
// function, so only the reasons for dropping are kept here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Counters {
    drops: Vec<(&'static str, u64)>,
    unregistered: u64,
}

impl Counters {
    #[must_use]
    pub fn new(drop_metrics: &[&'static str]) -> Self {
        Self {
            drops: drop_metrics.iter().map(|name| (*name, 0)).collect(),
            unregistered: 0,
        }
    }

    // A reason the function did not register is a programming error; it is
    // counted under one fixed name rather than recorded, so that even then
    // nothing allocates.
    pub fn dropped(&mut self, metric: &'static str) {
        match self.drops.iter_mut().find(|(name, _)| *name == metric) {
            Some((_, count)) => *count += 1,
            None => self.unregistered += 1,
        }
    }

    #[must_use]
    pub fn frames_dropped(&self) -> u64 {
        self.drops.iter().map(|(_, count)| count).sum::<u64>() + self.unregistered
    }

    pub fn report<R: Report>(&self, report: &mut R) {
        report.metric("frames_dropped", self.frames_dropped());
        for (name, count) in &self.drops {
            report.metric(name, *count);
        }
        if self.unregistered > 0 {
            report.metric("dropped_unregistered", self.unregistered);
        }
    }
}
