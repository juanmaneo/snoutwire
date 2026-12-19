// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use snoutwire_core::{
    Discard, Duplicate, Either, Emitter, Frame, FramePool, Func, FuncExt, Ingress, Merge, Metrics,
    Named, Port, Report, Source, Unconnected, VecEmitter,
};

const PULSE: u8 = 0xFF;

fn frame(bytes: &[u8]) -> Frame {
    Frame::from_slice(bytes).expect("frame fits in a slot")
}

fn payloads(out: &VecEmitter) -> Vec<(Port, Vec<u8>)> {
    out.frames
        .iter()
        .map(|(port, frame)| (*port, frame.as_slice().to_vec()))
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
enum Line {
    Node(&'static str, u64, u64),
    Metric(&'static str, u64),
}

#[derive(Default)]
struct Lines(Vec<Line>);

impl Report for Lines {
    fn node(&mut self, name: &'static str, received: u64, emitted: u64) {
        self.0.push(Line::Node(name, received, emitted));
    }

    fn metric(&mut self, name: &'static str, value: u64) {
        self.0.push(Line::Metric(name, value));
    }
}

/// Appends one byte to each frame and emits it on port 0.
struct Mark(u8);

impl Func for Mark {
    fn apply<E: Emitter>(&mut self, _now_ns: u64, mut frame: Frame, out: &mut E) {
        frame.extend_from_slice(&[self.0]);
        out.emit(0, frame);
    }
}

/// Emits every frame on a fixed port, unchanged.
struct Forward(Port);

impl Func for Forward {
    fn apply<E: Emitter>(&mut self, _now_ns: u64, frame: Frame, out: &mut E) {
        out.emit(self.0, frame);
    }
}

/// Appends a byte to each frame it applies, and emits a pulse frame on each tick.
struct Stamp(u8);

impl Func for Stamp {
    fn apply<E: Emitter>(&mut self, _now_ns: u64, mut frame: Frame, out: &mut E) {
        frame.extend_from_slice(&[self.0]);
        out.emit(0, frame);
    }

    fn tick<E: Emitter>(&mut self, _now_ns: u64, out: &mut E) {
        out.emit(0, frame(&[PULSE]));
    }
}

/// Holds every frame until its tick, then releases them on port 0.
#[derive(Default)]
struct Buffer {
    held: Vec<Frame>,
}

impl Func for Buffer {
    fn apply<E: Emitter>(&mut self, _now_ns: u64, frame: Frame, _out: &mut E) {
        self.held.push(frame);
    }

    fn tick<E: Emitter>(&mut self, _now_ns: u64, out: &mut E) {
        for frame in self.held.drain(..) {
            out.emit(0, frame);
        }
    }
}

/// Counts the frames it applies and reports the count.
#[derive(Default)]
struct Count {
    seen: u64,
}

impl Func for Count {
    fn apply<E: Emitter>(&mut self, _now_ns: u64, frame: Frame, out: &mut E) {
        self.seen += 1;
        out.emit(0, frame);
    }

    fn report<R: Report>(&self, report: &mut R) {
        report.metric("seen", self.seen);
    }
}

/// Polls a fixed number of frames, each holding one byte.
struct Burst {
    frames: u64,
    mark: u8,
}

impl Source for Burst {
    fn poll<E: Emitter>(&mut self, _now_ns: u64, out: &mut E) -> u64 {
        for _ in 0..self.frames {
            out.emit(0, frame(&[self.mark]));
        }
        self.frames
    }
}

#[test]
fn then_applies_functions_in_order() {
    let mut chain = Mark(1).then(Mark(2)).then(Mark(3));
    let mut out = VecEmitter::new();

    chain.apply(0, frame(&[0]), &mut out);

    assert_eq!(payloads(&out), vec![(0, vec![0, 1, 2, 3])]);
}

#[test]
fn wire_routes_the_chosen_port_and_passes_other_ports_with_their_number() {
    let mut out = VecEmitter::new();
    Forward(1)
        .wire::<1, _>(Mark(9))
        .apply(0, frame(&[0]), &mut out);
    Forward(0)
        .wire::<1, _>(Mark(9))
        .apply(0, frame(&[0]), &mut out);
    Forward(2)
        .wire::<1, _>(Mark(9))
        .apply(0, frame(&[0]), &mut out);

    assert_eq!(
        payloads(&out),
        vec![(0, vec![0, 9]), (0, vec![0]), (2, vec![0])]
    );
}

#[test]
fn wire_on_port_one_keeps_emission_order_and_port_zero_goes_outward() {
    let mut out = VecEmitter::new();

    Duplicate::default()
        .wire::<1, _>(Mark(9))
        .apply(0, frame(&[0]), &mut out);

    assert_eq!(payloads(&out), vec![(0, vec![0, 9]), (0, vec![0])]);
}

#[test]
fn nested_wire_on_port_one_routes_down_to_the_innermost_function() {
    let mut out = VecEmitter::new();

    Forward(1)
        .wire::<1, _>(Forward(1).wire::<1, _>(Mark(9)))
        .apply(0, frame(&[0]), &mut out);

    assert_eq!(payloads(&out), vec![(0, vec![0, 9])]);
}

#[test]
fn wire_passes_the_same_slot_through_without_copying() {
    let input = frame(&[1]);
    let slot = input.slot_address();
    let mut out = VecEmitter::new();

    Mark(2).then(Mark(3)).apply(0, input, &mut out);

    assert_eq!(out.frames[0].1.slot_address(), slot);
}

#[test]
fn tick_releases_upstream_frames_into_downstream_apply_before_downstream_tick() {
    let mut chain = Buffer::default().then(Stamp(7));
    let mut out = VecEmitter::new();

    chain.apply(0, frame(&[0]), &mut out);
    assert!(out.is_empty());

    chain.tick(0, &mut out);

    assert_eq!(payloads(&out), vec![(0, vec![0, 7]), (0, vec![PULSE])]);
}

#[test]
fn option_none_is_identity_on_port_zero_and_some_applies_its_function() {
    let absent: Option<Mark> = None;
    let present = Some(Mark(3));
    let mut out = VecEmitter::new();

    absent.then(Mark(4)).apply(0, frame(&[0]), &mut out);
    present.then(Mark(4)).apply(0, frame(&[0]), &mut out);

    assert_eq!(payloads(&out), vec![(0, vec![0, 4]), (0, vec![0, 3, 4])]);
}

#[test]
fn option_some_on_port_one_is_routed_like_any_function() {
    let mut out = VecEmitter::new();

    Forward(1)
        .wire::<1, _>(Some(Mark(9)))
        .apply(0, frame(&[0]), &mut out);

    assert_eq!(payloads(&out), vec![(0, vec![0, 9])]);
}

#[test]
fn option_none_source_polls_nothing() {
    let mut absent: Option<Burst> = None;
    let mut out = VecEmitter::new();

    assert_eq!(absent.poll(0, &mut out), 0);
    assert!(out.is_empty());
}

#[test]
fn merge_polls_sources_in_order_and_sums_their_frames() {
    let mut source = Merge::new(Burst { frames: 2, mark: 1 }, Burst { frames: 1, mark: 2 });
    let mut out = VecEmitter::new();

    assert_eq!(source.poll(0, &mut out), 3);

    assert_eq!(
        payloads(&out),
        vec![(0, vec![1]), (0, vec![1]), (0, vec![2])]
    );
}

#[test]
fn ingress_applies_its_monitor_to_each_frame_then_ticks_it_once_per_poll() {
    let mut source = Ingress::new(Burst { frames: 2, mark: 1 }, Stamp(0xAA));
    let mut out = VecEmitter::new();

    assert_eq!(source.poll(0, &mut out), 2);

    assert_eq!(
        payloads(&out),
        vec![(0, vec![1, 0xAA]), (0, vec![1, 0xAA]), (0, vec![PULSE])]
    );
}

#[test]
fn named_counts_frames_received_and_emitted_including_those_from_tick() {
    let mut node = Named::new("stamp", Stamp(1));
    let mut out = VecEmitter::new();

    node.apply(0, frame(&[0]), &mut out);
    node.apply(0, frame(&[0]), &mut out);
    node.tick(0, &mut out);

    let mut report = Lines::default();
    node.report(&mut report);
    assert_eq!(report.0, vec![Line::Node("stamp", 2, 3)]);
}

#[test]
fn named_counts_emissions_on_every_port() {
    let mut node = Named::new("dup", Duplicate::default());
    let mut out = VecEmitter::new();

    node.apply(0, frame(&[1]), &mut out);

    assert_eq!(payloads(&out), vec![(1, vec![1]), (0, vec![1])]);
    let mut report = Lines::default();
    node.report(&mut report);
    assert_eq!(
        report.0,
        vec![
            Line::Node("dup", 1, 2),
            Line::Metric("dropped_pool_exhausted", 0),
        ]
    );
}

#[test]
fn named_source_counts_the_frames_it_polls() {
    let mut source = Named::new("rx", Burst { frames: 3, mark: 1 });
    let mut out = VecEmitter::new();

    assert_eq!(source.poll(0, &mut out), 3);

    let mut report = Lines::default();
    source.report(&mut report);
    assert_eq!(report.0, vec![Line::Node("rx", 3, 3)]);
}

#[test]
fn report_visits_nodes_in_composition_order_before_their_metrics() {
    let chain = Named::new("a", Mark(1))
        .then(Named::new("b", Duplicate::default()))
        .then(Named::new("c", Discard::default()));

    let mut report = Lines::default();
    chain.report(&mut report);

    assert_eq!(
        report.0,
        vec![
            Line::Node("a", 0, 0),
            Line::Node("b", 0, 0),
            Line::Metric("dropped_pool_exhausted", 0),
            Line::Node("c", 0, 0),
            Line::Metric("discarded", 0),
        ]
    );
}

#[test]
fn duplicate_emits_the_copy_on_port_one_and_the_original_on_port_zero() {
    let mut out = VecEmitter::new();

    Duplicate::default().apply(0, frame(&[4]), &mut out);

    assert_eq!(payloads(&out), vec![(1, vec![4]), (0, vec![4])]);
}

#[test]
fn duplicate_counts_copies_refused_when_its_pool_is_exhausted() {
    let pool = FramePool::allocate(1).expect("pool has one slot");
    let held = pool.take_from_slice(&[7]).expect("the only slot");
    let mut duplicate = Duplicate::default();
    let mut out = VecEmitter::new();

    duplicate.apply(0, held, &mut out);

    assert_eq!(payloads(&out), vec![(0, vec![7])]);
    let mut report = Lines::default();
    duplicate.report(&mut report);
    assert_eq!(report.0, vec![Line::Metric("dropped_pool_exhausted", 1)]);
}

#[test]
fn discard_returns_frames_to_their_pool_and_counts_them() {
    let pool = FramePool::allocate(1).expect("pool has one slot");
    let held = pool.take_from_slice(&[1]).expect("the only slot");
    assert_eq!(pool.available(), 0);
    let mut discard = Discard::default();

    discard.apply(0, held, &mut VecEmitter::new());

    assert_eq!(pool.available(), 1);
    let mut report = Lines::default();
    discard.report(&mut report);
    assert_eq!(report.0, vec![Line::Metric("discarded", 1)]);
}

#[test]
fn unconnected_counts_every_frame_that_reaches_it_on_any_port() {
    let mut sink = Unconnected::default();

    sink.emit(0, frame(&[1]));
    sink.emit(3, frame(&[2]));

    assert_eq!(sink.dropped(), 2);
}

#[test]
fn function_metrics_are_reported_after_its_node_in_a_named_chain() {
    let mut chain = Named::new("count", Count::default()).then(Named::new("mark", Mark(1)));
    let mut out = VecEmitter::new();
    chain.apply(0, frame(&[0]), &mut out);

    let mut report = Lines::default();
    chain.report(&mut report);

    assert_eq!(
        report.0,
        vec![
            Line::Node("count", 1, 1),
            Line::Metric("seen", 1),
            Line::Node("mark", 1, 1),
        ]
    );
}

#[test]
fn either_polls_only_the_chosen_source_and_reports_only_it() {
    let mut left: Either<Named<Burst>, Named<Burst>> =
        Either::Left(Named::new("left", Burst { frames: 2, mark: 1 }));
    let mut right: Either<Named<Burst>, Named<Burst>> =
        Either::Right(Named::new("right", Burst { frames: 1, mark: 2 }));
    let mut out = VecEmitter::new();

    assert_eq!(left.poll(0, &mut out), 2);
    assert_eq!(right.poll(0, &mut out), 1);

    assert_eq!(
        payloads(&out),
        vec![(0, vec![1]), (0, vec![1]), (0, vec![2])]
    );
    let mut report = Lines::default();
    right.report(&mut report);
    assert_eq!(report.0, vec![Line::Node("right", 1, 1)]);
}

#[test]
fn either_applies_only_the_chosen_function() {
    let mut left: Either<Mark, Mark> = Either::Left(Mark(1));
    let mut right: Either<Mark, Mark> = Either::Right(Mark(2));
    let mut out = VecEmitter::new();

    left.apply(0, frame(&[0]), &mut out);
    right.apply(0, frame(&[0]), &mut out);

    assert_eq!(payloads(&out), vec![(0, vec![0, 1]), (0, vec![0, 2])]);
}

#[test]
fn either_ticks_and_reports_the_chosen_function() {
    let mut chosen: Either<Stamp, Count> = Either::Left(Stamp(5));
    let mut out = VecEmitter::new();

    chosen.tick(0, &mut out);
    chosen.apply(0, frame(&[0]), &mut out);

    assert_eq!(payloads(&out), vec![(0, vec![PULSE]), (0, vec![0, 5])]);
    let mut report = Lines::default();
    chosen.report(&mut report);
    assert!(report.0.is_empty());

    let other: Either<Stamp, Count> = Either::Right(Count { seen: 4 });
    other.report(&mut report);
    assert_eq!(report.0, vec![Line::Metric("seen", 4)]);
}

#[test]
fn either_reports_the_chosen_node_even_before_it_is_polled() {
    let source: Either<Named<Burst>, Named<Burst>> =
        Either::Left(Named::new("left", Burst { frames: 3, mark: 1 }));
    let mut report = Lines::default();

    source.report(&mut report);

    assert_eq!(report.0, vec![Line::Node("left", 0, 0)]);
}

/// Passes frames through on port 0 and emits a pulse on `PORT` at each tick.
struct TickOn(Port);

impl Func for TickOn {
    fn apply<E: Emitter>(&mut self, _now_ns: u64, frame: Frame, out: &mut E) {
        out.emit(0, frame);
    }

    fn tick<E: Emitter>(&mut self, _now_ns: u64, out: &mut E) {
        out.emit(self.0, frame(&[PULSE]));
    }
}

#[test]
fn a_long_chain_applies_every_function_once_in_order() {
    let mut chain = Mark(1)
        .then(Mark(2))
        .then(Mark(3))
        .then(Mark(4))
        .then(Mark(5))
        .then(Mark(6));
    let mut out = VecEmitter::new();

    chain.apply(0, frame(&[0]), &mut out);

    assert_eq!(payloads(&out), vec![(0, vec![0, 1, 2, 3, 4, 5, 6])]);
}

#[test]
fn wire_routes_any_port_number_not_only_port_one() {
    let mut out = VecEmitter::new();

    Forward(3)
        .wire::<3, _>(Mark(9))
        .apply(0, frame(&[0]), &mut out);
    Forward(2)
        .wire::<3, _>(Mark(9))
        .apply(0, frame(&[0]), &mut out);

    assert_eq!(payloads(&out), vec![(0, vec![0, 9]), (2, vec![0])]);
}

#[test]
fn chained_wires_keep_the_order_of_copies_and_originals() {
    let mut chain = Duplicate::default().wire::<1, _>(Mark(9)).then(Mark(8));
    let mut out = VecEmitter::new();

    chain.apply(0, frame(&[0]), &mut out);

    assert_eq!(payloads(&out), vec![(0, vec![0, 9, 8]), (0, vec![0, 8])]);
}

#[test]
fn a_copy_wired_to_discard_returns_its_slot_while_the_original_goes_on() {
    let pool = FramePool::allocate(2).expect("pool has two slots");
    let held = pool.take_from_slice(&[5]).expect("a slot");
    let mut chain = Duplicate::default()
        .wire::<1, _>(Discard::default())
        .then(Count::default());
    let mut out = VecEmitter::new();

    chain.apply(0, held, &mut out);

    assert_eq!(payloads(&out), vec![(0, vec![5])]);
    assert_eq!(pool.available(), 1);
}

#[test]
fn every_frame_returns_to_the_pool_when_both_copies_are_discarded() {
    let pool = FramePool::allocate(2).expect("pool has two slots");
    let held = pool.take_from_slice(&[5]).expect("a slot");

    Duplicate::default()
        .wire::<1, _>(Discard::default())
        .then(Discard::default())
        .apply(0, held, &mut VecEmitter::new());

    assert_eq!(pool.available(), 2);
}

#[test]
fn report_lists_nodes_on_a_wired_port_in_wiring_order() {
    let mut chain = Named::new("dup", Duplicate::default())
        .wire::<1, _>(Named::new("copy", Discard::default()))
        .then(Named::new("count", Count::default()));
    let mut out = VecEmitter::new();

    chain.apply(0, frame(&[0]), &mut out);

    let mut report = Lines::default();
    chain.report(&mut report);
    assert_eq!(
        report.0,
        vec![
            Line::Node("dup", 1, 2),
            Line::Metric("dropped_pool_exhausted", 0),
            Line::Node("copy", 1, 0),
            Line::Metric("discarded", 1),
            Line::Node("count", 1, 1),
            Line::Metric("seen", 1),
        ]
    );
}

#[test]
fn absent_function_wired_on_port_one_emits_on_port_zero() {
    let mut out = VecEmitter::new();

    Forward(1)
        .wire::<1, _>(None::<Mark>)
        .apply(0, frame(&[3]), &mut out);

    assert_eq!(payloads(&out), vec![(0, vec![3])]);
}

#[test]
fn absent_function_wired_on_port_one_joins_the_original_on_port_zero() {
    let mut out = VecEmitter::new();

    Duplicate::default()
        .wire::<1, _>(None::<Mark>)
        .apply(0, frame(&[3]), &mut out);

    assert_eq!(payloads(&out), vec![(0, vec![3]), (0, vec![3])]);
}

#[test]
fn port_one_feeds_a_composition_whose_first_function_is_absent() {
    let mut out = VecEmitter::new();

    Forward(1)
        .wire::<1, _>(None::<Mark>.then(Mark(9)))
        .apply(0, frame(&[0]), &mut out);

    assert_eq!(payloads(&out), vec![(0, vec![0, 9])]);
}

#[test]
fn absent_function_on_port_zero_passes_the_same_slot() {
    let input = frame(&[1]);
    let slot = input.slot_address();
    let mut out = VecEmitter::new();

    None::<Mark>.then(Mark(2)).apply(0, input, &mut out);

    assert_eq!(payloads(&out), vec![(0, vec![1, 2])]);
    assert_eq!(out.frames[0].1.slot_address(), slot);
}

#[test]
fn absent_function_has_nothing_to_tick_or_report() {
    let mut chain = None::<Stamp>.then(Count::default());
    let mut out = VecEmitter::new();

    chain.tick(0, &mut out);

    assert!(out.is_empty());
    let mut report = Lines::default();
    chain.report(&mut report);
    assert_eq!(report.0, vec![Line::Metric("seen", 0)]);
}

#[test]
fn named_absent_function_counts_the_frames_it_passes_through() {
    let mut gate = Named::new("gate", None::<Mark>);
    let mut out = VecEmitter::new();

    gate.apply(0, frame(&[1]), &mut out);

    assert_eq!(payloads(&out), vec![(0, vec![1])]);
    let mut report = Lines::default();
    gate.report(&mut report);
    assert_eq!(report.0, vec![Line::Node("gate", 1, 1)]);
}

#[test]
fn an_absent_optional_node_is_missing_from_the_report() {
    let absent: Option<Named<Count>> = None;
    let mut report = Lines::default();

    absent.report(&mut report);

    assert!(report.0.is_empty());
}

#[test]
fn tick_output_on_a_wired_port_reaches_the_function_wired_to_it() {
    let mut chain = TickOn(1).wire::<1, _>(Count::default());
    let mut out = VecEmitter::new();

    chain.tick(0, &mut out);

    assert_eq!(payloads(&out), vec![(0, vec![PULSE])]);
    let mut report = Lines::default();
    chain.report(&mut report);
    assert_eq!(report.0, vec![Line::Metric("seen", 1)]);
}

#[test]
fn either_wired_on_port_one_applies_the_chosen_function_to_the_copy() {
    let copy_side: Either<Mark, Mark> = Either::Right(Mark(7));
    let mut out = VecEmitter::new();

    Duplicate::default()
        .wire::<1, _>(copy_side)
        .apply(0, frame(&[3]), &mut out);

    assert_eq!(payloads(&out), vec![(0, vec![3, 7]), (0, vec![3])]);
}

#[test]
fn ingress_passes_the_monitors_other_ports_outward() {
    let mut source = Ingress::new(Burst { frames: 2, mark: 1 }, Duplicate::default());
    let mut out = VecEmitter::new();

    assert_eq!(source.poll(0, &mut out), 2);

    assert_eq!(
        payloads(&out),
        vec![(1, vec![1]), (0, vec![1]), (1, vec![1]), (0, vec![1])]
    );
}

#[test]
fn ingress_reports_the_source_node_before_the_monitor_node() {
    let mut source = Ingress::new(
        Named::new("rx", Burst { frames: 2, mark: 1 }),
        Named::new("monitor", Count::default()),
    );
    let mut out = VecEmitter::new();
    source.poll(0, &mut out);

    let mut report = Lines::default();
    source.report(&mut report);
    assert_eq!(
        report.0,
        vec![
            Line::Node("rx", 2, 2),
            Line::Node("monitor", 2, 2),
            Line::Metric("seen", 2),
        ]
    );
}

#[test]
fn merge_with_an_absent_source_polls_only_the_present_one() {
    let mut source = Merge::new(None::<Burst>, Burst { frames: 2, mark: 2 });
    let mut out = VecEmitter::new();

    assert_eq!(source.poll(0, &mut out), 2);

    assert_eq!(payloads(&out), vec![(0, vec![2]), (0, vec![2])]);
}

#[test]
fn merge_reports_its_sources_in_poll_order_even_when_one_is_absent() {
    let mut source = Merge::new(
        None::<Named<Burst>>,
        Named::new("second", Burst { frames: 1, mark: 2 }),
    );
    let mut out = VecEmitter::new();
    source.poll(0, &mut out);

    let mut report = Lines::default();
    source.report(&mut report);
    assert_eq!(report.0, vec![Line::Node("second", 1, 1)]);
}

#[test]
fn metrics_collect_every_node_metric_in_order_and_ignore_node_counts() {
    let mut chain = Named::new("count", Count::default())
        .then(Named::new("dup", Duplicate::default()))
        .then(Named::new("drop", Discard::default()));
    let mut out = VecEmitter::new();
    chain.apply(0, frame(&[0]), &mut out);

    let mut metrics = Metrics::default();
    chain.report(&mut metrics);

    assert_eq!(
        metrics.entries(),
        &[("seen", 1), ("dropped_pool_exhausted", 0), ("discarded", 1),]
    );
    assert_eq!(metrics.get("discarded"), Some(1));
    assert_eq!(metrics.get("absent"), None);
}

#[test]
fn metrics_keep_repeated_names_and_get_returns_the_first() {
    let mut chain = Count::default().then(Count::default());
    let mut out = VecEmitter::new();
    chain.apply(0, frame(&[0]), &mut out);

    let mut metrics = Metrics::default();
    chain.report(&mut metrics);

    assert_eq!(metrics.entries(), &[("seen", 1), ("seen", 1)]);
    assert_eq!(metrics.get("seen"), Some(1));
}

#[test]
fn unconnected_counts_the_copies_and_originals_of_a_composition() {
    let mut sink = Unconnected::default();

    Duplicate::default().apply(0, frame(&[1]), &mut sink);

    assert_eq!(sink.dropped(), 2);
}

#[test]
fn named_exposes_its_name_and_the_function_it_wraps() {
    let mut node = Named::new("count", Count::default());
    node.inner_mut().seen = 5;

    assert_eq!(node.name(), "count");
    assert_eq!(node.inner().seen, 5);
}

#[test]
fn option_some_ticks_and_reports_its_function() {
    let mut present = Some(Stamp(5));
    let mut out = VecEmitter::new();

    present.tick(0, &mut out);
    assert_eq!(payloads(&out), vec![(0, vec![PULSE])]);

    let mut report = Lines::default();
    Some(Count { seen: 2 }).report(&mut report);
    assert_eq!(report.0, vec![Line::Metric("seen", 2)]);
}

#[test]
fn option_some_source_polls_and_reports_its_source() {
    let mut present = Some(Named::new("burst", Burst { frames: 2, mark: 7 }));
    let mut out = VecEmitter::new();

    assert_eq!(present.poll(0, &mut out), 2);
    assert_eq!(payloads(&out), vec![(0, vec![7]), (0, vec![7])]);

    let mut report = Lines::default();
    present.report(&mut report);
    assert_eq!(report.0, vec![Line::Node("burst", 2, 2)]);
}

#[test]
fn option_source_polls_only_when_present() {
    let mut absent: Option<Named<Burst>> = None;
    let mut present = Some(Burst { frames: 2, mark: 7 });
    let mut out = VecEmitter::new();

    assert_eq!(absent.poll(0, &mut out), 0);
    assert_eq!(present.poll(0, &mut out), 2);

    assert_eq!(payloads(&out), vec![(0, vec![7]), (0, vec![7])]);
}

#[test]
fn either_reports_the_chosen_function_and_an_absent_option_reports_nothing() {
    let chosen: Either<Count, Stamp> = Either::Left(Count { seen: 3 });
    let mut report = Lines::default();
    chosen.report(&mut report);
    assert_eq!(report.0, vec![Line::Metric("seen", 3)]);

    let chosen_right: Either<Count, Stamp> = Either::Right(Stamp(1));
    let mut report = Lines::default();
    chosen_right.report(&mut report);
    assert!(report.0.is_empty());

    let absent: Option<Named<Burst>> = None;
    let mut report = Lines::default();
    absent.report(&mut report);
    assert!(report.0.is_empty());

    let mut absent_count: Option<Count> = None;
    let mut out = VecEmitter::new();
    absent_count.tick(0, &mut out);
    let mut report = Lines::default();
    absent_count.report(&mut report);
    assert!(report.0.is_empty());
    assert!(payloads(&out).is_empty());
}

#[test]
fn either_source_polls_the_chosen_source() {
    let mut chosen: Either<Burst, Burst> = Either::Right(Burst { frames: 1, mark: 9 });
    let mut out = VecEmitter::new();

    assert_eq!(chosen.poll(0, &mut out), 1);
    assert_eq!(payloads(&out), vec![(0, vec![9])]);

    let mut report = Lines::default();
    chosen.report(&mut report);
    assert!(report.0.is_empty());
}

#[test]
fn either_ticks_the_chosen_right_function() {
    let mut chosen: Either<Count, Stamp> = Either::Right(Stamp(6));
    let mut out = VecEmitter::new();

    chosen.tick(0, &mut out);

    assert_eq!(payloads(&out), vec![(0, vec![PULSE])]);
}
