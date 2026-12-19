// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::{Duration, Instant};

use common::{Failing, Flagged, Inbox, Payload, Relay, frame, metric, node, received};
use snoutwire_core::{Frame, ManualClock, Named};
use snoutwire_lane::{
    IdlePolicy, METRICS_PUBLISH_NS, NodeStats, Worker, WorkerError, WorkerOptions, Workers,
};

const WAIT_LIMIT: Duration = Duration::from_secs(30);

type Clock = Arc<ManualClock>;

fn workers(clock: &Clock) -> Workers<Clock> {
    Workers::new(Arc::clone(clock))
}

fn relay_worker(
    name: &'static str,
    receiver: mpsc::Receiver<Frame>,
    idle: IdlePolicy,
) -> Worker<Named<Inbox>, Named<Relay>> {
    Worker::new(
        name,
        Named::new("inbox", Inbox(receiver)),
        Named::new("relay", Relay::default()),
    )
    .with_options(WorkerOptions { core: None, idle })
}

fn pinned_relay_worker(
    name: &'static str,
    receiver: mpsc::Receiver<Frame>,
    core: usize,
) -> Worker<Named<Inbox>, Named<Relay>> {
    Worker::new(
        name,
        Named::new("inbox", Inbox(receiver)),
        Named::new(name, Relay::default()),
    )
    .with_options(WorkerOptions {
        core: Some(core),
        idle: IdlePolicy::Yield,
    })
}

// A worker publishes only when the clock has moved past the cadence, so each
// round advances it, and a worker then publishes what it has counted by then.
fn settle(
    clock: &Clock,
    workers: &Workers<Clock>,
    done: impl Fn(&[NodeStats]) -> bool,
) -> Vec<NodeStats> {
    let deadline = Instant::now() + WAIT_LIMIT;
    loop {
        clock.advance(METRICS_PUBLISH_NS);
        let stats = workers.snapshot();
        if done(&stats) || Instant::now() >= deadline {
            return stats;
        }
        thread::yield_now();
    }
}

fn wait_for(done: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + WAIT_LIMIT;
    while !done() {
        if Instant::now() >= deadline {
            return false;
        }
        thread::yield_now();
    }
    true
}

fn send_frames(sender: &Sender<Frame>, count: u8) {
    for fill in 1..=count {
        sender
            .send(frame(fill))
            .expect("the worker holds the receiver");
    }
}

#[test]
fn a_worker_publishes_its_counts_on_schedule_and_names_its_nodes_before_that() {
    let clock = Arc::new(ManualClock::new(0));
    let mut workers = workers(&clock);
    let (sender, receiver) = mpsc::channel();
    workers
        .spawn(relay_worker("ingest", receiver, IdlePolicy::Yield))
        .expect("thread starts");
    send_frames(&sender, 4);

    // The clock stands still, so nothing is published: the snapshot is the
    // initial one, which already names every node.
    assert_eq!(
        workers.snapshot(),
        vec![
            node("inbox", 0, 0, &[]),
            node(
                "relay",
                0,
                0,
                &[
                    ("seen", 0),
                    ("polls", 0),
                    ("pinned", 0),
                    ("dropped_unconnected", 0),
                ],
            ),
        ]
    );

    let stats = settle(&clock, &workers, |stats| {
        received(stats, "relay") == Some(4)
    });
    assert_eq!(metric(&stats, "relay", "dropped_unconnected"), Some(4));
    assert_eq!(metric(&stats, "relay", "pinned"), Some(0));
    assert_eq!(received(&stats, "inbox"), Some(4));
    assert_eq!(metric(&stats, "relay", "seen"), Some(4));

    assert_eq!(workers.stop(), Ok(()));
}

#[test]
fn stop_publishes_the_final_counts_without_clock_progress() {
    let clock = Arc::new(ManualClock::new(0));
    let mut workers = workers(&clock);
    let (sender, receiver) = mpsc::channel();
    let relay = Relay::default();
    let seen = relay.counter();
    workers
        .spawn(Worker::new(
            "ingest",
            Named::new("inbox", Inbox(receiver)),
            Named::new("relay", relay),
        ))
        .expect("thread starts");
    send_frames(&sender, 2);
    assert!(wait_for(|| seen.load(Ordering::SeqCst) == 2));
    assert_eq!(received(&workers.snapshot(), "relay"), Some(0));

    assert_eq!(workers.stop(), Ok(()));
    assert_eq!(workers.stop(), Ok(()));
    let final_stats = workers.snapshot();
    assert_eq!(received(&final_stats, "relay"), Some(2));
    assert_eq!(metric(&final_stats, "relay", "seen"), Some(2));
    assert_eq!(
        metric(&final_stats, "relay", "dropped_unconnected"),
        Some(2)
    );
}

#[test]
fn every_idle_policy_moves_frames_through_its_worker() {
    let clock = Arc::new(ManualClock::new(7));
    let mut workers = workers(&clock);
    let policies = [
        ("spin", IdlePolicy::Spin),
        ("yield", IdlePolicy::Yield),
        ("sleep", IdlePolicy::Sleep { ns: 1_000 }),
    ];
    let mut senders = Vec::new();
    for (name, idle) in policies {
        let (sender, receiver) = mpsc::channel();
        senders.push(sender);
        workers
            .spawn(relay_worker(name, receiver, idle))
            .expect("thread starts");
    }
    for sender in &senders {
        send_frames(sender, 3);
    }

    let stats = settle(&clock, &workers, |stats| {
        stats
            .iter()
            .filter(|entry| entry.name == "relay")
            .all(|entry| entry.received == 3)
    });
    let relays: Vec<&NodeStats> = stats.iter().filter(|entry| entry.name == "relay").collect();
    assert_eq!(relays.len(), 3);
    assert!(
        relays
            .iter()
            .all(|entry| entry.received == 3 && entry.emitted == 3)
    );

    assert_eq!(workers.stop(), Ok(()));
}

#[test]
fn a_worker_reports_whether_its_core_was_available() {
    let available = core_affinity::get_core_ids()
        .and_then(|cores| cores.into_iter().next())
        .map_or(0, |core| core.id);
    let clock = Arc::new(ManualClock::new(0));
    let mut workers = workers(&clock);
    for (name, core) in [("pinned", available), ("unavailable", 1_000_000)] {
        let (_sender, receiver) = mpsc::channel();
        workers
            .spawn(pinned_relay_worker(name, receiver, core))
            .expect("thread starts");
    }

    assert_eq!(workers.stop(), Ok(()));
    let stats = workers.snapshot();
    assert_eq!(metric(&stats, "pinned", "pinned"), Some(1));
    assert_eq!(metric(&stats, "unavailable", "pinned"), Some(0));
}

#[test]
fn dropping_the_workers_signals_their_threads() {
    let clock = Arc::new(ManualClock::new(0));
    let mut workers = workers(&clock);
    let dropped = Arc::new(AtomicBool::new(false));
    let (_sender, receiver) = mpsc::channel();
    workers
        .spawn(
            Worker::new(
                "flagged",
                Named::new("inbox", Inbox(receiver)),
                Flagged(Arc::clone(&dropped)),
            )
            .with_options(WorkerOptions {
                core: None,
                idle: IdlePolicy::Spin,
            }),
        )
        .expect("thread starts");
    assert!(!dropped.load(Ordering::SeqCst));

    drop(workers);
    assert!(wait_for(|| dropped.load(Ordering::SeqCst)));
}

#[test]
fn stop_reports_each_panicking_worker_in_turn() {
    let clock = Arc::new(ManualClock::new(0));
    let mut workers = workers(&clock);
    let failing = [
        ("text", Payload::Text),
        ("formatted", Payload::Formatted(60)),
        ("opaque", Payload::Opaque),
    ];
    let mut reached = Vec::new();
    let mut senders = Vec::new();
    for (name, payload) in failing {
        let flag = Arc::new(AtomicBool::new(false));
        reached.push(Arc::clone(&flag));
        let (sender, receiver) = mpsc::channel();
        senders.push(sender);
        workers
            .spawn(Worker::new(
                name,
                Named::new("inbox", Inbox(receiver)),
                Failing {
                    payload,
                    reached: flag,
                },
            ))
            .expect("thread starts");
    }
    let healthy = Relay::default();
    let seen = healthy.counter();
    let (sender, receiver) = mpsc::channel();
    senders.push(sender);
    workers
        .spawn(Worker::new(
            "healthy",
            Named::new("inbox", Inbox(receiver)),
            Named::new("relay", healthy),
        ))
        .expect("thread starts");
    for sender in &senders {
        sender
            .send(frame(1))
            .expect("the worker holds the receiver");
    }
    assert!(wait_for(|| reached
        .iter()
        .all(|flag| flag.load(Ordering::SeqCst))));
    assert!(wait_for(|| seen.load(Ordering::SeqCst) == 1));

    assert_eq!(
        workers.stop(),
        Err(WorkerError::WorkerPanicked {
            worker: "text",
            message: "only empty frames are accepted".to_owned(),
        })
    );
    assert_eq!(
        workers.stop(),
        Err(WorkerError::WorkerPanicked {
            worker: "formatted",
            message: "frame of 60 bytes".to_owned(),
        })
    );
    assert_eq!(
        workers.stop(),
        Err(WorkerError::WorkerPanicked {
            worker: "opaque",
            message: "non-string panic payload".to_owned(),
        })
    );
    assert_eq!(workers.stop(), Ok(()));
    assert_eq!(workers.stop(), Ok(()));
    assert_eq!(metric(&workers.snapshot(), "relay", "seen"), Some(1));
}

#[test]
fn a_worker_with_an_invalid_thread_name_stops_prior_workers_and_reports_spawn_failure() {
    let clock = Arc::new(ManualClock::new(0));
    let mut workers = workers(&clock);
    let (_sender, receiver) = mpsc::channel();
    let error = workers
        .spawn(relay_worker("invalid\0name", receiver, IdlePolicy::Yield))
        .expect_err("OS thread names cannot contain NUL");
    assert!(matches!(error, WorkerError::ThreadSpawn { worker, .. } if worker == "invalid\0name"));
    assert_eq!(workers.stop(), Ok(()));
}
