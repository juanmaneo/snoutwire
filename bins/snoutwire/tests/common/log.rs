// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
// Log lines start with a wall-clock timestamp; the tests compare what follows.
pub fn without_timestamps(text: &str) -> String {
    text.lines()
        .map(|line| line.split_once(' ').map_or(line, |(_, rest)| rest))
        .map(|rest| format!("{rest}\n"))
        .collect()
}
