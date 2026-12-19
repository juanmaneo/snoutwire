// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::fmt::Display;

// Counts the outcomes of a periodic action and tells when an outcome is
// news: the first failure of a streak, a failure with a new reason, or the
// first success after failures. Repeats are counted silently, so a fault
// that lasts for hours costs one line, not one per interval.
#[derive(Debug, Default)]
pub struct Health {
    pub failed: u64,
    pub last_error: Option<String>,
    streak: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change<'a> {
    Failing(&'a str),
    Recovered { after: u64 },
}

impl Health {
    pub fn record<E: Display>(&mut self, outcome: Result<(), E>) -> Option<Change<'_>> {
        match outcome {
            Ok(()) => {
                let streak = std::mem::take(&mut self.streak);
                (streak > 0).then_some(Change::Recovered { after: streak })
            }
            Err(error) => {
                self.failed += 1;
                self.streak += 1;
                let reason = error.to_string();
                let news = self.streak == 1 || self.last_error.as_deref() != Some(reason.as_str());
                let reason: &str = self.last_error.insert(reason);
                news.then_some(Change::Failing(reason))
            }
        }
    }
}
