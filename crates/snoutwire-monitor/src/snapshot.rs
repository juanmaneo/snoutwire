// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use snoutwire_core::Hlc;

use crate::error::MonitorError;

pub const NODE_COUNTERS: [&str; 2] = ["received", "emitted"];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    #[serde(with = "hlc_json")]
    pub hlc: Hlc,
    pub instance: String,
    pub peer: String,
    // A gauge, not a counter: the last measured round trip, absent until the first echo.
    pub rtt_ns: Option<u64>,
    pub nodes: Vec<NodeSnapshot>,
}

// `Hlc` has no serde support: it is written as its two halves.
mod hlc_json {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use snoutwire_core::Hlc;

    #[derive(Serialize, Deserialize)]
    struct Parts {
        physical_ns: u64,
        logical: u64,
    }

    pub fn serialize<S: Serializer>(hlc: &Hlc, serializer: S) -> Result<S::Ok, S::Error> {
        Parts {
            physical_ns: hlc.physical_ns(),
            logical: hlc.logical(),
        }
        .serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Hlc, D::Error> {
        let parts = Parts::deserialize(deserializer)?;
        Ok(Hlc::new(parts.physical_ns, parts.logical))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeSnapshot {
    pub name: String,
    pub received: u64,
    pub emitted: u64,
    pub metrics: Vec<(String, u64)>,
}

impl Snapshot {
    #[must_use]
    pub fn node(&self, name: &str) -> Option<&NodeSnapshot> {
        self.nodes.iter().find(|node| node.name == name)
    }

    #[must_use]
    pub fn metric_count(&self) -> usize {
        self.nodes
            .iter()
            .map(|node| NODE_COUNTERS.len() + node.metrics.len())
            .sum()
    }
}

impl NodeSnapshot {
    pub fn all_metrics(&self) -> impl Iterator<Item = (&str, u64)> {
        let counters = [
            (NODE_COUNTERS[0], self.received),
            (NODE_COUNTERS[1], self.emitted),
        ];
        counters.into_iter().chain(
            self.metrics
                .iter()
                .map(|(name, value)| (name.as_str(), *value)),
        )
    }

    #[must_use]
    pub fn metric(&self, name: &str) -> Option<u64> {
        self.all_metrics()
            .find(|(metric, _)| *metric == name)
            .map(|(_, value)| value)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotWriter {
    path: PathBuf,
    tmp: PathBuf,
}

impl SnapshotWriter {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        // Readers never see a partially written file: the JSON lands in a
        // sibling temporary file that is renamed over the destination.
        let mut tmp = path.clone().into_os_string();
        tmp.push(".tmp");
        Self {
            path,
            tmp: PathBuf::from(tmp),
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    // A temporary file left behind by a failed rename is overwritten by the
    // next write, so removing it would only add a second failure to report.
    pub fn write(&self, snapshot: &Snapshot) -> Result<(), MonitorError> {
        serde_json::to_vec_pretty(snapshot)
            .map_err(MonitorError::from)
            .and_then(|json| fs::write(&self.tmp, json).map_err(MonitorError::from))
            .and_then(|()| fs::rename(&self.tmp, &self.path).map_err(MonitorError::from))
    }
}

pub fn read_snapshot(path: impl AsRef<Path>) -> Result<Snapshot, MonitorError> {
    let text = fs::read_to_string(path)?;
    Ok(serde_json::from_str(&text)?)
}

#[cfg(test)]
mod tests {
    use super::Snapshot;
    use snoutwire_core::Hlc;

    #[test]
    fn hlc_parts_round_trip_through_json_text() {
        let snapshot = Snapshot {
            hlc: Hlc::new(7, 3),
            instance: "instance".to_owned(),
            peer: "peer".to_owned(),
            rtt_ns: Some(5),
            nodes: Vec::new(),
        };
        let json = serde_json::to_string(&snapshot).unwrap_or_default();
        assert_eq!(serde_json::from_str::<Snapshot>(&json).ok(), Some(snapshot));
    }

    #[test]
    fn malformed_hlc_parts_fail_snapshot_deserialization() {
        let json = r#"{
            "hlc": { "physical_ns": "not-a-number", "logical": 0 },
            "instance": "instance",
            "peer": "peer",
            "rtt_ns": null,
            "nodes": []
        }"#;

        assert!(serde_json::from_str::<Snapshot>(json).is_err());
    }

    #[test]
    fn missing_hlc_part_error_is_propagated() {
        let json = r#"{
            "hlc": { "physical_ns": 1 },
            "instance": "instance",
            "peer": "peer",
            "rtt_ns": null,
            "nodes": []
        }"#;

        let error = serde_json::from_str::<Snapshot>(json).unwrap_err();
        assert!(error.to_string().starts_with("missing field `logical`"));
    }
}
