// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use serde::Serialize;
use snoutwire_monitor::{Rate, Snapshot, rates_between, read_snapshot};

use crate::error::AppError;

// Instances publish at 100 ms or slower, so polling at that pace never skips
// a snapshot.
pub const FOLLOW_INTERVAL: Duration = Duration::from_millis(100);

// One line per snapshot while following: the snapshot and its rates against
// the one printed before it.
#[derive(Serialize)]
struct Following<'a> {
    snapshot: &'a Snapshot,
    rates: &'a [Rate],
}

pub fn monitor(
    path: &Path,
    follow: bool,
    stop: &AtomicBool,
    out: &mut dyn Write,
) -> Result<(), AppError> {
    let mut last = read_snapshot(path)?;
    if !follow {
        return print(out, serde_json::to_string_pretty(&last));
    }
    print_following(out, &last, &[])?;
    // The stop flag is checked after each read so that a snapshot written
    // before the flag was raised is always printed.
    loop {
        thread::sleep(FOLLOW_INTERVAL);
        let snapshot = read_snapshot(path)?;
        if snapshot.hlc != last.hlc {
            let rates = rates_between(&last, &snapshot);
            print_following(out, &snapshot, &rates)?;
            last = snapshot;
        }
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
    }
}

fn print_following(
    out: &mut dyn Write,
    snapshot: &Snapshot,
    rates: &[Rate],
) -> Result<(), AppError> {
    print(out, serde_json::to_string(&Following { snapshot, rates }))
}

fn print(out: &mut dyn Write, json: serde_json::Result<String>) -> Result<(), AppError> {
    json.map_err(io::Error::other)
        .and_then(|text| writeln!(out, "{text}"))
        .map_err(AppError::from)
}

#[cfg(test)]
mod tests {
    use serde::ser::Error as _;
    use serde::{Serialize, Serializer};

    use super::{AppError, print};

    // Snapshots always serialize, so the failure of the encoder is only
    // reachable with a value that refuses it.
    struct Refused;

    impl Serialize for Refused {
        fn serialize<S: Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
            Err(S::Error::custom("refused"))
        }
    }

    #[test]
    fn a_value_that_refuses_to_serialize_is_an_io_error_and_prints_nothing() {
        let json = serde_json::to_string(&Refused);
        let mut out = Vec::new();
        assert!(matches!(print(&mut out, json), Err(AppError::Io(_))));
        assert!(out.is_empty());
    }
}
