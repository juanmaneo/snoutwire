// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
#[path = "common/output.rs"]
mod output;
#[path = "common/paths.rs"]
mod paths;
#[path = "common/wait.rs"]
mod wait;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use serde::Deserialize;
use serde_json::json;
use snoutwire::AppError;
use snoutwire::monitor_cmd::{FOLLOW_INTERVAL, monitor};
use snoutwire_core::Hlc;
use snoutwire_monitor::{
    MonitorError, NodeSnapshot, Rate, Snapshot, SnapshotWriter, rates_between,
};

use output::FailAfter;
use paths::temp_dir;
use wait::wait_until;

// One line of `--follow` output.
#[derive(Debug, Deserialize, PartialEq)]
struct Printed {
    snapshot: Snapshot,
    rates: Vec<Rate>,
}

fn sample(physical_ns: u64) -> Snapshot {
    Snapshot {
        hlc: Hlc::new(physical_ns, 0),
        instance: "test".to_owned(),
        peer: "up".to_owned(),
        rtt_ns: None,
        nodes: vec![NodeSnapshot {
            name: "rx_inner".to_owned(),
            received: 1,
            emitted: 2,
            metrics: vec![("frames_rx".to_owned(), 2)],
        }],
    }
}

fn written(label: &str, physical_ns: u64) -> Result<PathBuf, MonitorError> {
    let path = temp_dir(label)?.join("stats.json");
    SnapshotWriter::new(&path)
        .write(&sample(physical_ns))
        .map(|()| path)
}

fn once(path: &Path) -> Result<Vec<u8>, AppError> {
    let mut out = Vec::new();
    monitor(path, false, &AtomicBool::new(false), &mut out).map(|()| out)
}

// The bytes one line of `--follow` output takes: the snapshot with its rates
// and a newline.
fn line_len(snapshot: &Snapshot, rates: &[Rate]) -> usize {
    serde_json::to_string(&json!({"snapshot": snapshot, "rates": rates}))
        .map_or(0, |line| line.len() + 1)
}

#[test]
fn prints_the_snapshot_as_json() {
    let path = written("once", 1_700_000_000_000_000_000).expect("snapshot written");
    let json = once(&path).expect("json printed");
    assert_eq!(
        serde_json::from_slice::<Snapshot>(&json).expect("valid json"),
        sample(1_700_000_000_000_000_000)
    );
    assert!(json.ends_with(b"}\n"));
}

#[test]
fn missing_snapshot_and_closed_output_are_errors() {
    let missing = temp_dir("missing")
        .expect("temporary directory")
        .join("stats.json");
    let error = once(&missing).expect_err("missing snapshot");
    assert!(error.to_string().starts_with("monitor error: i/o error: "));
    assert_eq!(
        error,
        AppError::Monitor("i/o error: No such file or directory (os error 2)".to_owned())
    );

    let path = written("closed", 1).expect("snapshot written");
    let mut out = FailAfter::bytes(0);
    assert_eq!(
        monitor(&path, false, &AtomicBool::new(false), &mut out),
        Err(AppError::Io("writer closed".to_owned()))
    );
}

#[test]
fn a_closed_output_fails_the_first_follow_line_at_once() {
    let path = written("closed-follow", 1).expect("snapshot written");
    let mut out = FailAfter::bytes(0);
    assert_eq!(
        monitor(&path, true, &AtomicBool::new(false), &mut out),
        Err(AppError::Io("writer closed".to_owned()))
    );
}

#[test]
fn follow_prints_each_new_snapshot_with_its_rates_until_stopped() {
    let path = written("follow", 10).expect("snapshot written");
    let stop = Arc::new(AtomicBool::new(false));
    let out = FailAfter::unlimited();
    let follower = {
        let (path, flag, mut out) = (path.clone(), Arc::clone(&stop), out.clone());
        thread::spawn(move || monitor(&path, true, &flag, &mut out))
    };
    let first = line_len(&sample(10), &[]);
    assert!(wait_until(|| out.written().len() == first));
    // Long enough for the follower to read the unchanged file at least once.
    thread::sleep(2 * FOLLOW_INTERVAL);
    assert_eq!(out.written().len(), first);
    SnapshotWriter::new(&path)
        .write(&sample(20))
        .expect("snapshot written");
    let rates = rates_between(&sample(10), &sample(20));
    assert!(!rates.is_empty());
    assert!(wait_until(
        || out.written().len() == first + line_len(&sample(20), &rates)
    ));
    stop.store(true, Ordering::SeqCst);
    assert_eq!(follower.join().expect("follower thread"), Ok(()));
    let printed: Vec<Printed> = serde_json::Deserializer::from_str(&out.text())
        .into_iter::<Printed>()
        .collect::<Result<_, _>>()
        .expect("every line is a snapshot with its rates");
    assert_eq!(
        printed,
        [
            Printed {
                snapshot: sample(10),
                rates: Vec::new(),
            },
            Printed {
                snapshot: sample(20),
                rates,
            },
        ]
    );
    assert_eq!(out.text().lines().count(), 2);
}

#[test]
fn follow_stops_when_the_snapshot_disappears_or_output_closes() {
    let path = written("vanish", 10).expect("snapshot written");
    let flag = Arc::new(AtomicBool::new(false));
    let out = FailAfter::unlimited();
    let follower = {
        let (path, flag, mut out) = (path.clone(), Arc::clone(&flag), out.clone());
        thread::spawn(move || monitor(&path, true, &flag, &mut out))
    };
    assert!(wait_until(|| !out.written().is_empty()));
    fs::remove_file(&path).expect("snapshot removed");
    let error = follower
        .join()
        .expect("follower thread")
        .expect_err("vanished snapshot");
    assert!(error.to_string().starts_with("monitor error: i/o error: "));

    let path = written("close", 10).expect("snapshot written");
    let first = line_len(&sample(10), &[]);
    let out = FailAfter::bytes(first);
    let follower = {
        let (path, flag, mut out) = (path.clone(), Arc::clone(&flag), out.clone());
        thread::spawn(move || monitor(&path, true, &flag, &mut out))
    };
    assert!(wait_until(|| out.written().len() == first));
    SnapshotWriter::new(&path)
        .write(&sample(20))
        .expect("snapshot written");
    assert_eq!(
        follower.join().expect("follower thread"),
        Err(AppError::Io("writer closed".to_owned()))
    );
}
