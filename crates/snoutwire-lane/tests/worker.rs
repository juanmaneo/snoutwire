// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

mod common;

use std::collections::VecDeque;
use std::sync::mpsc;

use common::{Inbox, Relay, frame, node};
use snoutwire_core::{Discard, Emitter, Frame, Func, Named};
use snoutwire_lane::Worker;

const HOLD_NS: u64 = 10;

// Keeps each frame for `HOLD_NS` and releases it on the first tick at or
// after its deadline, which is work a function does without any new frame.
struct Hold {
    due: VecDeque<(u64, Frame)>,
}

impl Func for Hold {
    fn apply<E: Emitter>(&mut self, now_ns: u64, frame: Frame, _out: &mut E) {
        self.due.push_back((now_ns + HOLD_NS, frame));
    }

    fn tick<E: Emitter>(&mut self, now_ns: u64, out: &mut E) {
        while self.due.front().is_some_and(|(due, _)| *due <= now_ns) {
            let Some((_, frame)) = self.due.pop_front() else {
                break;
            };
            out.emit(0, frame);
        }
    }
}

#[test]
fn step_applies_each_polled_frame_to_the_function() {
    let (sender, receiver) = mpsc::channel();
    let mut worker = Worker::new(
        "relay",
        Named::new("inbox", Inbox(receiver)),
        Named::new("relay", Relay::default()),
    );
    for fill in 1..=3 {
        sender
            .send(frame(fill))
            .expect("the worker holds the receiver");
    }

    assert_eq!(worker.step(10), 3);

    assert_eq!(
        worker.stats(),
        vec![
            node("inbox", 3, 3, &[]),
            node(
                "relay",
                3,
                3,
                &[
                    ("seen", 3),
                    ("polls", 1),
                    ("pinned", 0),
                    ("dropped_unconnected", 3),
                ],
            ),
        ]
    );
}

#[test]
fn step_without_frames_polls_and_moves_nothing() {
    let (_sender, receiver) = mpsc::channel();
    let mut worker = Worker::new(
        "idle",
        Named::new("inbox", Inbox(receiver)),
        Named::new("sink", Discard::default()),
    );

    assert_eq!(worker.step(0), 0);
    assert_eq!(worker.step(1), 0);

    assert_eq!(
        worker.stats(),
        vec![
            node("inbox", 0, 0, &[]),
            node(
                "sink",
                0,
                0,
                &[
                    ("discarded", 0),
                    ("polls", 2),
                    ("pinned", 0),
                    ("dropped_unconnected", 0),
                ],
            ),
        ]
    );
}

#[test]
fn tick_runs_after_every_pass_even_without_frames() {
    let (sender, receiver) = mpsc::channel();
    let mut worker = Worker::new(
        "held",
        Named::new("inbox", Inbox(receiver)),
        Named::new(
            "hold",
            Hold {
                due: VecDeque::new(),
            },
        ),
    );
    sender
        .send(frame(1))
        .expect("the worker holds the receiver");

    assert_eq!(worker.step(0), 1);
    assert_eq!(worker.step(HOLD_NS / 2), 0);
    assert_eq!(worker.step(HOLD_NS), 0);

    assert_eq!(
        worker.stats(),
        vec![
            node("inbox", 1, 1, &[]),
            node(
                "hold",
                1,
                1,
                &[("polls", 3), ("pinned", 0), ("dropped_unconnected", 1),],
            ),
        ]
    );
}
