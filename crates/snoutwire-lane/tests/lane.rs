// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::sync::mpsc;

use common::{Inbox, Relay, frame, metric, received};
use snoutwire_core::{Discard, ManualClock, Named};
use snoutwire_lane::{Chain, IdlePolicy, Lane, Workers};

type Clock = Arc<ManualClock>;

fn names(stats: &[snoutwire_lane::NodeStats]) -> Vec<&'static str> {
    stats.iter().map(|node| node.name).collect()
}

#[test]
fn a_pass_carries_frames_across_every_hop_in_order() {
    let (sender, receiver) = mpsc::channel();
    let mut lane: Lane<Clock> = Chain::start(
        "ingest",
        8,
        IdlePolicy::Yield,
        Named::new("inbox", Inbox(receiver)),
    )
    .then(Some(Named::new("relay", Relay::default())))
    .end(Named::new("sink", Discard::default()));
    for fill in 1..=3 {
        sender
            .send(frame(fill))
            .expect("the lane holds the receiver");
    }

    assert_eq!(lane.name(), "ingest");
    assert_eq!(lane.step(10), 3);

    let stats = lane.stats();
    assert_eq!(names(&stats), ["inbox", "relay", "sink"]);
    assert_eq!(received(&stats, "relay"), Some(3));
    assert_eq!(metric(&stats, "relay", "seen"), Some(3));
    assert_eq!(metric(&stats, "sink", "discarded"), Some(3));
    assert_eq!(metric(&stats, "inbox", "dropped_hop_full"), Some(0));
}

#[test]
fn a_full_hop_drops_the_frame_and_counts_it_on_the_upstream_node() {
    let (sender, receiver) = mpsc::channel();
    let mut lane: Lane<Clock> = Chain::start(
        "ingest",
        1,
        IdlePolicy::Yield,
        Named::new("inbox", Inbox(receiver)),
    )
    .end(Named::new("sink", Discard::default()));
    for fill in 1..=3 {
        sender
            .send(frame(fill))
            .expect("the lane holds the receiver");
    }

    assert_eq!(lane.step(0), 3);

    let stats = lane.stats();
    assert_eq!(metric(&stats, "inbox", "dropped_hop_full"), Some(2));
    assert_eq!(received(&stats, "sink"), Some(1));
}

#[test]
fn an_absent_function_adds_neither_a_worker_nor_a_hop() {
    for enabled in [false, true] {
        let (sender, receiver) = mpsc::channel();
        let optional = enabled.then(|| Named::new("relay", Relay::default()));
        let mut lane: Lane<Clock> = Chain::start(
            "optional",
            8,
            IdlePolicy::Yield,
            Named::new("inbox", Inbox(receiver)),
        )
        .then(optional)
        .end(Named::new("sink", Discard::default()));
        for fill in 1..=2 {
            sender
                .send(frame(fill))
                .expect("the lane holds the receiver");
        }

        assert_eq!(lane.step(0), 2);

        let stats = lane.stats();
        let expected: &[&str] = if enabled {
            &["inbox", "relay", "sink"]
        } else {
            &["inbox", "sink"]
        };
        assert_eq!(names(&stats), expected);
        assert_eq!(received(&stats, "sink"), Some(2));
    }
}

#[test]
fn pin_gives_each_worker_the_next_core_and_leaves_the_rest_unpinned() {
    let available = core_affinity::get_core_ids()
        .and_then(|cores| cores.into_iter().next())
        .map_or(0, |core| core.id);
    let clock: Clock = Arc::new(ManualClock::new(0));
    let mut workers = Workers::new(Arc::clone(&clock));
    let (_sender, receiver) = mpsc::channel();
    let mut lane: Lane<Clock> = Chain::start(
        "ingest",
        8,
        IdlePolicy::Yield,
        Named::new("inbox", Inbox(receiver)),
    )
    .then(Some(Named::new("relay", Relay::default())))
    .end(Named::new("sink", Discard::default()));

    let mut cores = [available, 1_000_000].into_iter();
    lane.pin(&mut cores);
    lane.spawn(&mut workers).expect("threads start");

    assert_eq!(workers.stop(), Ok(()));
    let stats = workers.snapshot();
    assert_eq!(metric(&stats, "inbox", "pinned"), Some(1));
    assert_eq!(metric(&stats, "relay", "pinned"), Some(0));
    assert_eq!(metric(&stats, "sink", "pinned"), Some(0));
}
