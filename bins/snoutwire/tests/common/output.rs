// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::io::{self, Write};
use std::sync::{Arc, Mutex, PoisonError};

enum Budget {
    Lines(usize),
    Bytes(usize),
}

struct Captured {
    budget: Budget,
    written: Vec<u8>,
}

impl Captured {
    fn exhausted(&self) -> bool {
        match self.budget {
            Budget::Lines(count) => self.written.iter().filter(|b| **b == b'\n').count() >= count,
            Budget::Bytes(count) => self.written.len() >= count,
        }
    }
}

// Accepts output until the budget is spent and fails afterwards, so each
// write site of a command can be driven into its error path. Clones share
// the capture, which lets a test watch a command running on another thread.
#[derive(Clone)]
pub struct FailAfter {
    captured: Arc<Mutex<Captured>>,
}

impl FailAfter {
    pub fn lines(count: usize) -> Self {
        Self::new(Budget::Lines(count))
    }

    pub fn bytes(count: usize) -> Self {
        Self::new(Budget::Bytes(count))
    }

    pub fn unlimited() -> Self {
        Self::lines(usize::MAX)
    }

    fn new(budget: Budget) -> Self {
        Self {
            captured: Arc::new(Mutex::new(Captured {
                budget,
                written: Vec::new(),
            })),
        }
    }

    // A reader that comes back: what was refused stays lost, what follows
    // is accepted. Only the tests of the running log have a reason to
    // reopen; the other binaries sharing this file never do.
    #[allow(dead_code)]
    pub fn reopen(&self) {
        self.captured
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .budget = Budget::Lines(usize::MAX);
    }

    pub fn written(&self) -> Vec<u8> {
        self.captured
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .written
            .clone()
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.written()).into_owned()
    }
}

impl Write for FailAfter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut captured = self.captured.lock().unwrap_or_else(PoisonError::into_inner);
        if captured.exhausted() {
            return Err(io::Error::other("writer closed"));
        }
        captured.written.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
