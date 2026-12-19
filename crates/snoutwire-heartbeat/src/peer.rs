// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerStatus {
    Up,
    Down,
}

// The peer is up while a heartbeat from it arrived less than `timeout_ns` ago.
#[derive(Clone, Copy, Debug)]
pub struct Peer {
    timeout_ns: u64,
    last_heard_ns: Option<u64>,
}

impl Peer {
    #[must_use]
    pub fn new(timeout_ns: u64) -> Self {
        Self {
            timeout_ns,
            last_heard_ns: None,
        }
    }

    pub fn heard(&mut self, now_ns: u64) {
        self.last_heard_ns = Some(now_ns);
    }

    #[must_use]
    pub fn status(&self, now_ns: u64) -> PeerStatus {
        match self.last_heard_ns {
            Some(heard) if now_ns.saturating_sub(heard) < self.timeout_ns => PeerStatus::Up,
            _ => PeerStatus::Down,
        }
    }
}
