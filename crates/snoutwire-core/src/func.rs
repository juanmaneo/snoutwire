// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! Functions over frames and their composition.
//!
//! A [`Func`] takes one frame and emits zero or more frames on numbered
//! ports. A [`Source`] produces frames from outside the process. Functions
//! compose statically: [`FuncExt::wire`] routes one port of a function into
//! the next, `Option` makes a function optional without changing its type,
//! and [`Named`] gives a function the name its metrics are reported under.
//! Every combinator is generic, so a composed function is one inlined call
//! chain per frame, with no dynamic dispatch and no allocation.

use crate::emit::{Emitter, Port};
use crate::frame::Frame;

/// Receives the metrics of a composed function. A node opens with
/// [`Report::node`]; the metrics that follow belong to it until the next one.
pub trait Report {
    fn node(&mut self, name: &'static str, received: u64, emitted: u64);
    fn metric(&mut self, name: &'static str, value: u64);
}

/// The metrics of a composition, flattened in report order. Node counts are
/// not kept: [`Report::node`] is ignored, so this is the view tests and
/// single-function callers want.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Metrics {
    entries: Vec<(&'static str, u64)>,
}

impl Metrics {
    #[must_use]
    pub fn entries(&self) -> &[(&'static str, u64)] {
        &self.entries
    }

    #[must_use]
    pub fn get(&self, name: &str) -> Option<u64> {
        self.entries
            .iter()
            .find(|(metric, _)| *metric == name)
            .map(|(_, value)| *value)
    }
}

impl Report for Metrics {
    fn node(&mut self, _name: &'static str, _received: u64, _emitted: u64) {}

    fn metric(&mut self, name: &'static str, value: u64) {
        self.entries.push((name, value));
    }
}

/// A function over frames. `apply` handles one frame and may emit any number
/// of frames on any ports. `tick` runs once per pass of the worker, after the
/// sources have been polled, and is where buffered work is released.
pub trait Func {
    fn apply<E: Emitter>(&mut self, now_ns: u64, frame: Frame, out: &mut E);

    fn tick<E: Emitter>(&mut self, _now_ns: u64, _out: &mut E) {}

    fn report<R: Report>(&self, _report: &mut R) {}
}

/// A producer of frames. `poll` emits what has arrived on port 0 and returns
/// how many frames were received, including any the source itself dropped.
pub trait Source {
    fn poll<E: Emitter>(&mut self, now_ns: u64, out: &mut E) -> u64;

    fn report<R: Report>(&self, _report: &mut R) {}
}

/// An emitter that hands frames on `PORT` to a function and passes every
/// other port to `out`.
pub struct Route<'a, G, E, const PORT: Port> {
    func: &'a mut G,
    now_ns: u64,
    out: &'a mut E,
}

impl<'a, G, E, const PORT: Port> Route<'a, G, E, PORT> {
    pub fn new(func: &'a mut G, now_ns: u64, out: &'a mut E) -> Self {
        Self { func, now_ns, out }
    }
}

impl<G: Func, E: Emitter, const PORT: Port> Emitter for Route<'_, G, E, PORT> {
    fn emit(&mut self, port: Port, frame: Frame) {
        if port == PORT {
            self.func.apply(self.now_ns, frame, &mut *self.out);
        } else {
            self.out.emit(port, frame);
        }
    }
}

/// `first` followed by `next`: the frames `first` emits on `PORT` are applied
/// by `next`, and its other ports and `next`'s own ports go to the outer
/// emitter. Build one with [`FuncExt::wire`] or [`FuncExt::then`].
pub struct Wire<F, G, const PORT: Port = 0> {
    first: F,
    next: G,
}

impl<F: Func, G: Func, const PORT: Port> Func for Wire<F, G, PORT> {
    fn apply<E: Emitter>(&mut self, now_ns: u64, frame: Frame, out: &mut E) {
        let mut route = Route::<G, E, PORT>::new(&mut self.next, now_ns, out);
        self.first.apply(now_ns, frame, &mut route);
    }

    // Upstream first, so that what it releases still reaches `next` before
    // `next` releases its own work.
    fn tick<E: Emitter>(&mut self, now_ns: u64, out: &mut E) {
        {
            let mut route = Route::<G, E, PORT>::new(&mut self.next, now_ns, out);
            self.first.tick(now_ns, &mut route);
        }
        self.next.tick(now_ns, out);
    }

    fn report<R: Report>(&self, report: &mut R) {
        self.first.report(report);
        self.next.report(report);
    }
}

pub trait FuncExt: Func + Sized {
    /// Routes port 0 of `self` into `next`.
    fn then<G: Func>(self, next: G) -> Wire<Self, G, 0> {
        Wire { first: self, next }
    }

    /// Routes `PORT` of `self` into `next`.
    fn wire<const PORT: Port, G: Func>(self, next: G) -> Wire<Self, G, PORT> {
        Wire { first: self, next }
    }
}

impl<F: Func> FuncExt for F {}

// An absent optional function is the identity: it passes each frame on port 0,
// unchanged, so the composition keeps the same type whether or not the function
// runs.
impl<F: Func> Func for Option<F> {
    fn apply<E: Emitter>(&mut self, now_ns: u64, frame: Frame, out: &mut E) {
        match self {
            Some(func) => func.apply(now_ns, frame, out),
            None => out.emit(0, frame),
        }
    }

    fn tick<E: Emitter>(&mut self, now_ns: u64, out: &mut E) {
        if let Some(func) = self {
            func.tick(now_ns, out);
        }
    }

    fn report<R: Report>(&self, report: &mut R) {
        if let Some(func) = self {
            func.report(report);
        }
    }
}

impl<S: Source> Source for Option<S> {
    fn poll<E: Emitter>(&mut self, now_ns: u64, out: &mut E) -> u64 {
        match self {
            Some(source) => source.poll(now_ns, out),
            None => 0,
        }
    }

    fn report<R: Report>(&self, report: &mut R) {
        if let Some(source) = self {
            source.report(report);
        }
    }
}

struct Counted<'a, E> {
    out: &'a mut E,
    emitted: &'a mut u64,
}

impl<E: Emitter> Emitter for Counted<'_, E> {
    fn emit(&mut self, port: Port, frame: Frame) {
        *self.emitted += 1;
        self.out.emit(port, frame);
    }
}

/// A function or source under a name, counting the frames it receives and
/// emits. Its node is reported with those two counts and the inner metrics.
pub struct Named<T> {
    name: &'static str,
    inner: T,
    received: u64,
    emitted: u64,
}

impl<T> Named<T> {
    pub fn new(name: &'static str, inner: T) -> Self {
        Self {
            name,
            inner,
            received: 0,
            emitted: 0,
        }
    }

    #[must_use]
    pub fn name(&self) -> &'static str {
        self.name
    }

    #[must_use]
    pub fn inner(&self) -> &T {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

impl<F: Func> Func for Named<F> {
    fn apply<E: Emitter>(&mut self, now_ns: u64, frame: Frame, out: &mut E) {
        self.received += 1;
        let mut counted = Counted {
            out,
            emitted: &mut self.emitted,
        };
        self.inner.apply(now_ns, frame, &mut counted);
    }

    fn tick<E: Emitter>(&mut self, now_ns: u64, out: &mut E) {
        let mut counted = Counted {
            out,
            emitted: &mut self.emitted,
        };
        self.inner.tick(now_ns, &mut counted);
    }

    fn report<R: Report>(&self, report: &mut R) {
        report.node(self.name, self.received, self.emitted);
        self.inner.report(report);
    }
}

impl<S: Source> Source for Named<S> {
    fn poll<E: Emitter>(&mut self, now_ns: u64, out: &mut E) -> u64 {
        let mut counted = Counted {
            out,
            emitted: &mut self.emitted,
        };
        let received = self.inner.poll(now_ns, &mut counted);
        self.received += received;
        received
    }

    fn report<R: Report>(&self, report: &mut R) {
        report.node(self.name, self.received, self.emitted);
        self.inner.report(report);
    }
}

/// Two sources on one lane, polled in order. Their frames interleave by
/// poll, never by a race between threads.
pub struct Merge<A, B> {
    first: A,
    second: B,
}

impl<A, B> Merge<A, B> {
    pub fn new(first: A, second: B) -> Self {
        Self { first, second }
    }
}

impl<A: Source, B: Source> Source for Merge<A, B> {
    fn poll<E: Emitter>(&mut self, now_ns: u64, out: &mut E) -> u64 {
        let first = self.first.poll(now_ns, &mut *out);
        first + self.second.poll(now_ns, out)
    }

    fn report<R: Report>(&self, report: &mut R) {
        self.first.report(report);
        self.second.report(report);
    }
}

/// One of two sources, chosen when the composition is built. Only the chosen
/// variant is polled and reported.
pub enum Either<A, B> {
    Left(A),
    Right(B),
}

impl<A: Source, B: Source> Source for Either<A, B> {
    fn poll<E: Emitter>(&mut self, now_ns: u64, out: &mut E) -> u64 {
        match self {
            Self::Left(source) => source.poll(now_ns, out),
            Self::Right(source) => source.poll(now_ns, out),
        }
    }

    fn report<R: Report>(&self, report: &mut R) {
        match self {
            Self::Left(source) => source.report(report),
            Self::Right(source) => source.report(report),
        }
    }
}

impl<A: Func, B: Func> Func for Either<A, B> {
    fn apply<E: Emitter>(&mut self, now_ns: u64, frame: Frame, out: &mut E) {
        match self {
            Self::Left(func) => func.apply(now_ns, frame, out),
            Self::Right(func) => func.apply(now_ns, frame, out),
        }
    }

    fn tick<E: Emitter>(&mut self, now_ns: u64, out: &mut E) {
        match self {
            Self::Left(func) => func.tick(now_ns, out),
            Self::Right(func) => func.tick(now_ns, out),
        }
    }

    fn report<R: Report>(&self, report: &mut R) {
        match self {
            Self::Left(func) => func.report(report),
            Self::Right(func) => func.report(report),
        }
    }
}

/// A source with a function in front of its frames, such as a link monitor
/// that measures what arrives and then lets it through.
pub struct Ingress<S, M> {
    source: S,
    monitor: M,
}

impl<S, M> Ingress<S, M> {
    pub fn new(source: S, monitor: M) -> Self {
        Self { source, monitor }
    }
}

impl<S: Source, M: Func> Source for Ingress<S, M> {
    fn poll<E: Emitter>(&mut self, now_ns: u64, out: &mut E) -> u64 {
        let received = {
            let mut route = Route::<M, E, 0>::new(&mut self.monitor, now_ns, &mut *out);
            self.source.poll(now_ns, &mut route)
        };
        self.monitor.tick(now_ns, out);
        received
    }

    fn report<R: Report>(&self, report: &mut R) {
        self.source.report(report);
        self.monitor.report(report);
    }
}

/// Port 0 carries the frame and port 1 a copy of it. When the pool cannot
/// provide the copy, only port 0 gets the frame, and the refusal is counted.
#[derive(Debug, Default)]
pub struct Duplicate {
    copies_refused: u64,
}

impl Func for Duplicate {
    fn apply<E: Emitter>(&mut self, _now_ns: u64, frame: Frame, out: &mut E) {
        match frame.try_clone() {
            Some(copy) => out.emit(1, copy),
            None => self.copies_refused += 1,
        }
        out.emit(0, frame);
    }

    fn report<R: Report>(&self, report: &mut R) {
        report.metric("dropped_pool_exhausted", self.copies_refused);
    }
}

/// The end of a composition that takes its frames and transmits none: they
/// go back to their pool.
#[derive(Debug, Default)]
pub struct Discard {
    discarded: u64,
}

impl Func for Discard {
    fn apply<E: Emitter>(&mut self, _now_ns: u64, frame: Frame, _out: &mut E) {
        self.discarded += 1;
        drop(frame);
    }

    fn report<R: Report>(&self, report: &mut R) {
        report.metric("discarded", self.discarded);
    }
}

/// The emitter of a composition's outermost port. A composition wires every
/// port it emits on, so frames counted here are a wiring fault.
#[derive(Debug, Default)]
pub struct Unconnected {
    dropped: u64,
}

impl Unconnected {
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

impl Emitter for Unconnected {
    fn emit(&mut self, _port: Port, frame: Frame) {
        self.dropped += 1;
        drop(frame);
    }
}

#[cfg(test)]
mod tests;
