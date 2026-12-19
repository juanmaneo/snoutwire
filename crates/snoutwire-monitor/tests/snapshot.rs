// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use snoutwire_core::Hlc;
use snoutwire_monitor::{
    MonitorError, NODE_COUNTERS, NodeSnapshot, Snapshot, SnapshotWriter, read_snapshot,
};

static NEXT_PATH: AtomicU32 = AtomicU32::new(0);

fn temp_path(label: &str) -> PathBuf {
    let unique = NEXT_PATH.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!(
        "snoutwire-monitor-{label}-{}-{unique}",
        std::process::id()
    ))
}

fn tmp_of(path: &Path) -> PathBuf {
    let mut tmp = path.to_path_buf().into_os_string();
    tmp.push(".tmp");
    PathBuf::from(tmp)
}

fn text<T>(result: Result<T, MonitorError>) -> Result<T, String> {
    result.map_err(|error| error.to_string())
}

fn node(name: &str, received: u64, emitted: u64) -> NodeSnapshot {
    NodeSnapshot {
        name: name.to_owned(),
        received,
        emitted,
        metrics: Vec::new(),
    }
}

fn sample() -> Snapshot {
    let mut nic = node("nic_inner", 10, 9);
    nic.metrics = vec![("rx_batches".to_owned(), 3), ("rx_errors".to_owned(), 0)];
    Snapshot {
        hlc: Hlc::new(1_700_000_000_123_456_789, 7),
        instance: "snout-east-1".to_owned(),
        peer: "up".to_owned(),
        rtt_ns: Some(1_250_000),
        nodes: vec![nic, node("fragment", 9, 20)],
    }
}

#[test]
fn write_then_read_round_trip() {
    let path = temp_path("round-trip");
    let writer = SnapshotWriter::new(&path);
    assert_eq!(writer.path(), path.as_path());
    let snapshot = sample();
    assert_eq!(text(writer.write(&snapshot)), Ok(()));
    assert_eq!(text(read_snapshot(&path)), Ok(snapshot));
    assert!(!tmp_of(&path).exists());
    fs::remove_file(&path).expect("the snapshot file exists");
}

#[test]
fn write_replaces_the_previous_snapshot() {
    let path = temp_path("replace");
    let writer = SnapshotWriter::new(path.clone());
    let first = sample();
    let mut second = sample();
    second.hlc = Hlc::new(second.hlc.physical_ns() + 1_000_000_000, 0);
    second.nodes[0].received += 5;
    assert_eq!(text(writer.write(&first)), Ok(()));
    assert_eq!(text(writer.write(&second)), Ok(()));
    assert_eq!(text(read_snapshot(&path)), Ok(second));
    assert_eq!(writer.clone(), writer);
    assert_ne!(writer, SnapshotWriter::new(tmp_of(&path)));
    assert_eq!(
        format!("{writer:?}"),
        format!(
            "SnapshotWriter {{ path: {:?}, tmp: {:?} }}",
            path,
            tmp_of(&path)
        )
    );
    fs::remove_file(&path).expect("the snapshot file exists");
}

#[test]
fn written_file_is_json() {
    let path = temp_path("json");
    assert_eq!(text(SnapshotWriter::new(&path).write(&sample())), Ok(()));
    let file = fs::read_to_string(&path).expect("the snapshot file exists");
    let value: serde_json::Value = serde_json::from_str(&file).expect("valid JSON");
    assert_eq!(value["instance"], "snout-east-1");
    assert_eq!(
        value["hlc"],
        serde_json::json!({"physical_ns": 1_700_000_000_123_456_789_u64, "logical": 7})
    );
    assert_eq!(value["nodes"][0]["name"], "nic_inner");
    assert_eq!(value["nodes"][0]["metrics"][0][0], "rx_batches");
    assert_eq!(value["nodes"][0]["metrics"][0][1], 3);
    fs::remove_file(&path).expect("the snapshot file exists");
}

#[test]
fn reading_a_missing_file_is_an_io_error() {
    let path = temp_path("missing");
    let expected = fs::read_to_string(&path)
        .err()
        .map(|error| format!("i/o error: {error}"));
    assert_ne!(expected, None);
    assert_eq!(text(read_snapshot(&path)).err(), expected);
}

#[test]
fn reading_malformed_json_is_a_format_error() {
    let path = temp_path("malformed");
    fs::write(&path, "{\"hlc\": {\"physical_ns\": 1, \"logical\": 0},")
        .expect("the temp dir is writable");
    assert_eq!(
        text(read_snapshot(&path)),
        Err("snapshot format error: EOF while parsing a value at line 1 column 41".to_owned())
    );
    fs::write(&path, "{\"hlc\": {\"physical_ns\": 1, \"logical\": 0}}")
        .expect("the temp dir is writable");
    assert_eq!(
        text(read_snapshot(&path)),
        Err("snapshot format error: missing field `instance` at line 1 column 41".to_owned())
    );
    fs::remove_file(&path).expect("the malformed file exists");
}

#[test]
fn writing_into_a_missing_directory_is_an_io_error() {
    let path = temp_path("no-such-dir").join("stats.json");
    let expected = fs::write(tmp_of(&path), b"")
        .err()
        .map(|error| format!("i/o error: {error}"));
    assert_ne!(expected, None);
    assert_eq!(
        text(SnapshotWriter::new(&path).write(&sample())).err(),
        expected
    );
}

#[test]
fn writing_over_a_directory_is_an_io_error() {
    let path = temp_path("over-dir");
    fs::create_dir(&path).expect("the temp dir is writable");
    let probe = temp_path("probe");
    fs::write(&probe, b"").expect("the temp dir is writable");
    let expected = fs::rename(&probe, &path)
        .err()
        .map(|error| format!("i/o error: {error}"));
    assert_ne!(expected, None);
    assert_eq!(
        text(SnapshotWriter::new(&path).write(&sample())).err(),
        expected
    );
    fs::remove_file(&probe).expect("the probe file exists");
    fs::remove_file(tmp_of(&path)).expect("the temporary file is left behind");
    fs::remove_dir(&path).expect("the directory is empty");
}

#[test]
fn node_and_metric_lookup() {
    let snapshot = sample();
    assert_eq!(snapshot.node("fragment"), Some(&snapshot.nodes[1]));
    assert_eq!(snapshot.node("absent"), None);
    let nic = snapshot.node("nic_inner").expect("the nic node exists");
    assert_eq!(nic.metric("received"), Some(10));
    assert_eq!(nic.metric("emitted"), Some(9));
    assert_eq!(nic.metric("rx_batches"), Some(3));
    assert_eq!(nic.metric("rx_errors"), Some(0));
    assert_eq!(nic.metric("dropped_full"), None);
    assert_eq!(nic.metric("absent"), None);
    assert_eq!(
        nic.all_metrics().collect::<Vec<_>>(),
        vec![
            ("received", 10),
            ("emitted", 9),
            ("rx_batches", 3),
            ("rx_errors", 0),
        ]
    );
    assert_eq!(NODE_COUNTERS, ["received", "emitted"]);
}

#[test]
fn metric_count_covers_every_counter_and_metric() {
    let snapshot = sample();
    assert_eq!(snapshot.metric_count(), 6);
    assert_eq!(
        snapshot.metric_count(),
        snapshot
            .nodes
            .iter()
            .map(|node| node.all_metrics().count())
            .sum::<usize>()
    );
    assert_eq!(
        Snapshot {
            nodes: Vec::new(),
            ..snapshot
        }
        .metric_count(),
        0
    );
}

#[test]
fn hlc_json_shape_and_round_trip() {
    let snapshot = sample();
    let value = serde_json::to_value(&snapshot).expect("serializable");
    assert_eq!(
        value["hlc"],
        serde_json::json!({"physical_ns": 1_700_000_000_123_456_789_u64, "logical": 7})
    );
    let back: Snapshot = serde_json::from_value(value).expect("deserializable");
    assert_eq!(back, snapshot);
    let extreme = Snapshot {
        hlc: Hlc::new(u64::MAX, u64::MAX),
        ..snapshot
    };
    let text = serde_json::to_string(&extreme).expect("serializable");
    assert_eq!(
        serde_json::from_str::<Snapshot>(&text).expect("deserializable"),
        extreme
    );
}
