// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use serde::{Deserialize, Serialize};
use snoutwire_core::NS_PER_SEC;

use crate::snapshot::Snapshot;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Rate {
    pub node: String,
    pub metric: String,
    pub per_second: f64,
}

#[must_use]
pub fn rates_between(old: &Snapshot, new: &Snapshot) -> Vec<Rate> {
    // Only a snapshot after the previous one by hlc order has rates; two stamps
    // that share their physical time have no elapsed time to divide by.
    let elapsed_ns = new.hlc.physical_ns().saturating_sub(old.hlc.physical_ns());
    if new.hlc <= old.hlc || elapsed_ns == 0 {
        return Vec::new();
    }
    let elapsed_seconds = elapsed_ns as f64 / NS_PER_SEC as f64;
    let mut rates = Vec::with_capacity(new.metric_count());
    for node in &new.nodes {
        let Some(before) = old.node(&node.name) else {
            continue;
        };
        for (metric, value) in node.all_metrics() {
            let Some(previous) = before.metric(metric) else {
                continue;
            };
            rates.push(Rate {
                node: node.name.clone(),
                metric: metric.to_owned(),
                // Counters restart from zero with the process; a backwards step
                // reports a zero rate instead of wrapping.
                per_second: value.saturating_sub(previous) as f64 / elapsed_seconds,
            });
        }
    }
    rates
}
