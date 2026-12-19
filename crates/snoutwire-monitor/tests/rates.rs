// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
use snoutwire_core::Hlc;
use snoutwire_monitor::{NodeSnapshot, Rate, Snapshot, rates_between};

const NS_PER_SEC: u64 = 1_000_000_000;

fn node(name: &str, received: u64, emitted: u64, metrics: &[(&str, u64)]) -> NodeSnapshot {
    NodeSnapshot {
        name: name.to_owned(),
        received,
        emitted,
        metrics: metrics
            .iter()
            .map(|(metric, value)| ((*metric).to_owned(), *value))
            .collect(),
    }
}

fn snapshot(physical_ns: u64, nodes: Vec<NodeSnapshot>) -> Snapshot {
    stamped(Hlc::new(physical_ns, 0), nodes)
}

fn stamped(hlc: Hlc, nodes: Vec<NodeSnapshot>) -> Snapshot {
    Snapshot {
        hlc,
        instance: "snout".to_owned(),
        peer: "up".to_owned(),
        rtt_ns: None,
        nodes,
    }
}

fn rate(node: &str, metric: &str, per_second: f64) -> Rate {
    Rate {
        node: node.to_owned(),
        metric: metric.to_owned(),
        per_second,
    }
}

#[test]
fn rates_are_differences_per_elapsed_second() {
    let old = snapshot(
        NS_PER_SEC,
        vec![node("nic", 10, 50, &[("x", 5)]), node("gone", 1, 1, &[])],
    );
    let new = snapshot(
        3 * NS_PER_SEC,
        vec![
            node("nic", 30, 20, &[("y", 7), ("x", 5)]),
            node("fresh", 2, 2, &[("z", 1)]),
        ],
    );
    assert_eq!(
        rates_between(&old, &new),
        vec![
            rate("nic", "received", 10.0),
            rate("nic", "emitted", 0.0),
            rate("nic", "x", 0.0),
        ]
    );
}

#[test]
fn non_increasing_timestamps_give_no_rates() {
    let old = snapshot(5 * NS_PER_SEC, vec![node("nic", 1, 1, &[])]);
    let same = snapshot(5 * NS_PER_SEC, vec![node("nic", 9, 9, &[])]);
    let earlier = snapshot(4 * NS_PER_SEC, vec![node("nic", 9, 9, &[])]);
    assert_eq!(rates_between(&old, &same), vec![]);
    assert_eq!(rates_between(&old, &earlier), vec![]);
}

#[test]
fn sub_second_intervals_scale_up() {
    let old = snapshot(0, vec![node("nic", 0, 0, &[("bytes", 1000)])]);
    let new = snapshot(NS_PER_SEC / 4, vec![node("nic", 3, 0, &[("bytes", 1250)])]);
    assert_eq!(
        rates_between(&old, &new),
        vec![
            rate("nic", "received", 12.0),
            rate("nic", "emitted", 0.0),
            rate("nic", "bytes", 1000.0),
        ]
    );
    let first = rates_between(&old, &new).remove(0);
    assert_eq!(first.clone(), first);
    assert_eq!(
        format!("{first:?}"),
        "Rate { node: \"nic\", metric: \"received\", per_second: 12.0 }"
    );
}

#[test]
fn same_physical_time_gives_no_rates_even_with_a_later_logical_part() {
    let old = stamped(Hlc::new(NS_PER_SEC, 1), vec![node("nic", 1, 1, &[])]);
    let new = stamped(Hlc::new(NS_PER_SEC, 2), vec![node("nic", 9, 9, &[])]);
    assert_eq!(rates_between(&old, &new), vec![]);
    assert_eq!(rates_between(&new, &old), vec![]);
}

#[test]
fn equal_and_older_hlc_give_no_rates() {
    let old = stamped(Hlc::new(2 * NS_PER_SEC, 3), vec![node("nic", 1, 1, &[])]);
    let older = stamped(Hlc::new(NS_PER_SEC, 9), vec![node("nic", 9, 9, &[])]);
    assert_eq!(rates_between(&old, &old.clone()), vec![]);
    assert_eq!(rates_between(&old, &older), vec![]);
}

#[test]
fn rates_serialize_and_round_trip() {
    let rates = vec![rate("nic", "received", 12.5)];
    let value = serde_json::to_value(&rates).expect("serializable");
    assert_eq!(
        value,
        serde_json::json!([{"node": "nic", "metric": "received", "per_second": 12.5}])
    );
    let back: Vec<Rate> = serde_json::from_value(value).expect("deserializable");
    assert_eq!(back, rates);
}
