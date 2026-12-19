// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::collections::VecDeque;

use crate::{AppError, process_clock::ProcessClock};
use snoutwire_config::Heartbeat;
use snoutwire_core::NS_PER_MS;
use snoutwire_heartbeat::{Kind, MESSAGE_LEN, Message, Peer, PeerStatus};

/// Probes and echoes travel inline through the same encrypted pipeline as IP.
/// The round trip is measured on the local monotonic clock; the HLC stamps only
/// order events between the two hosts.
pub struct Heartbeats {
    clock: ProcessClock,
    peer: Peer,
    period_ns: u64,
    timeout_ns: u64,
    next_ns: u64,
    sequence: u32,
    // Probes waiting for their echo, oldest first: (sequence, sent_ns).
    awaiting: VecDeque<(u32, u64)>,
    echoes: Vec<[u8; MESSAGE_LEN]>,
    rtt_ns: Option<u64>,
    probes_sent: u64,
    echoes_received: u64,
    probes_lost: u64,
}

impl Heartbeats {
    pub fn new(config: &Heartbeat, clock: ProcessClock) -> Self {
        let timeout_ns = u64::from(config.timeout_ms) * NS_PER_MS;
        Self {
            clock,
            peer: Peer::new(timeout_ns),
            period_ns: u64::from(config.period_ms) * NS_PER_MS,
            timeout_ns,
            next_ns: 0,
            sequence: 0,
            awaiting: VecDeque::new(),
            echoes: Vec::new(),
            rtt_ns: None,
            probes_sent: 0,
            echoes_received: 0,
            probes_lost: 0,
        }
    }

    pub fn due(&mut self, now_ns: u64) -> Result<Option<[u8; MESSAGE_LEN]>, AppError> {
        if now_ns < self.next_ns {
            return Ok(None);
        }
        let hlc = self
            .clock
            .try_now()
            .map_err(|e| AppError::Heartbeat(e.to_string()))?;
        self.expire(now_ns);
        self.next_ns = now_ns.saturating_add(self.period_ns);
        self.sequence = self.sequence.wrapping_add(1);
        self.awaiting.push_back((self.sequence, now_ns));
        self.probes_sent = self.probes_sent.saturating_add(1);
        Ok(Some(
            Message {
                kind: Kind::Probe,
                sequence: self.sequence,
                hlc,
            }
            .encode(),
        ))
    }

    /// Only the private post-AEAD reassembly path may update peer state.
    pub(crate) fn authenticated(&mut self, bytes: &[u8], now_ns: u64) -> Result<(), AppError> {
        let message = Message::decode(bytes).map_err(|e| AppError::Heartbeat(e.to_string()))?;
        let hlc = self
            .clock
            .try_observe(message.hlc)
            .map_err(|e| AppError::Heartbeat(e.to_string()))?;
        self.peer.heard(now_ns);
        match message.kind {
            Kind::Probe => self.echoes.push(
                Message {
                    kind: Kind::Echo,
                    sequence: message.sequence,
                    hlc,
                }
                .encode(),
            ),
            Kind::Echo => {
                if let Some(sent_ns) = self.take_sent(message.sequence) {
                    self.rtt_ns = Some(now_ns.saturating_sub(sent_ns));
                    self.echoes_received = self.echoes_received.saturating_add(1);
                }
            }
        }
        Ok(())
    }

    /// Echoes owed to the peer, to be sent in the same turn that received the probes.
    pub fn take_echoes(&mut self) -> Vec<[u8; MESSAGE_LEN]> {
        std::mem::take(&mut self.echoes)
    }

    fn take_sent(&mut self, sequence: u32) -> Option<u64> {
        let index = self.awaiting.iter().position(|&(seq, _)| seq == sequence)?;
        self.awaiting.remove(index).map(|(_, sent_ns)| sent_ns)
    }

    // Probes are sent in order, so the expired ones are at the front.
    fn expire(&mut self, now_ns: u64) {
        while let Some(&(_, sent_ns)) = self.awaiting.front() {
            if now_ns.saturating_sub(sent_ns) < self.timeout_ns {
                break;
            }
            self.awaiting.pop_front();
            self.probes_lost = self.probes_lost.saturating_add(1);
        }
    }

    #[must_use]
    pub fn status(&self, now_ns: u64) -> PeerStatus {
        self.peer.status(now_ns)
    }

    #[must_use]
    pub fn rtt_ns(&self) -> Option<u64> {
        self.rtt_ns
    }

    #[must_use]
    pub fn metrics(&self) -> Vec<(String, u64)> {
        vec![
            ("probes_sent".into(), self.probes_sent),
            ("echoes_received".into(), self.echoes_received),
            ("probes_lost".into(), self.probes_lost),
        ]
    }
}

#[must_use]
pub fn peer_name(status: PeerStatus) -> &'static str {
    match status {
        PeerStatus::Up => "up",
        PeerStatus::Down => "down",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use snoutwire_core::{Hlc, HybridClock, SharedClock};
    use snoutwire_heartbeat::VERSION;

    fn fresh() -> (Heartbeats, SharedClock) {
        let shared = SharedClock::default();
        let beats = Heartbeats::new(&Heartbeat::default(), ProcessClock::new(shared.clone()));
        (beats, shared)
    }

    fn control(kind: Kind, sequence: u32) -> [u8; MESSAGE_LEN] {
        Message {
            kind,
            sequence,
            hlc: Hlc::new(1, 0),
        }
        .encode()
    }

    fn metric(beats: &Heartbeats, name: &str) -> u64 {
        beats
            .metrics()
            .iter()
            .find(|(metric, _)| metric == name)
            .map_or(0, |(_, value)| *value)
    }

    fn due_probe(beats: &mut Heartbeats, now_ns: u64) {
        assert!(beats.due(now_ns).expect("clock").is_some());
    }

    #[test]
    fn a_probe_is_queued_once_per_period() {
        let (mut beats, _) = fresh();
        assert!(beats.due(0).expect("clock").is_some());
        assert!(beats.due(1).expect("clock").is_none());
        assert_eq!(metric(&beats, "probes_sent"), 1);
    }

    #[test]
    fn a_probe_waits_when_the_clock_is_exhausted() {
        let mut clock = HybridClock::default();
        clock
            .try_observe(Hlc::new(u64::MAX, u64::MAX - 1), 0)
            .expect("fill the clock");
        let mut beats = Heartbeats::new(
            &Heartbeat::default(),
            ProcessClock::new(SharedClock::from(clock)),
        );
        assert!(matches!(beats.due(0), Err(AppError::Heartbeat(_))));
        assert_eq!(metric(&beats, "probes_sent"), 0);
    }

    #[test]
    fn undecodable_bytes_are_refused_without_hearing_the_peer() {
        let (mut beats, _) = fresh();
        assert!(beats.authenticated(&[VERSION; 3], 0).is_err());
        assert_eq!(beats.status(0), PeerStatus::Down);
    }

    #[test]
    fn a_stamp_beyond_the_skew_limit_is_refused_without_hearing_the_peer() {
        let (mut beats, shared) = fresh();
        let future = Message {
            kind: Kind::Probe,
            sequence: 1,
            hlc: Hlc::new(u64::MAX - 1, 0),
        }
        .encode();
        assert!(beats.authenticated(&future, 0).is_err());
        assert_eq!(beats.status(0), PeerStatus::Down);
        assert!(beats.take_echoes().is_empty());
        assert_eq!(shared.last(), Hlc::default());
    }

    #[test]
    fn probes_are_answered_in_order_and_each_answer_is_taken_once() {
        let (mut beats, _) = fresh();
        beats
            .authenticated(&control(Kind::Probe, 7), 0)
            .expect("probe");
        beats
            .authenticated(&control(Kind::Probe, 8), 0)
            .expect("probe");
        let answers: Vec<(Kind, u32)> = beats
            .take_echoes()
            .iter()
            .map(|bytes| {
                let message = Message::decode(bytes).expect("echo");
                (message.kind, message.sequence)
            })
            .collect();
        assert_eq!(answers, vec![(Kind::Echo, 7), (Kind::Echo, 8)]);
        assert!(beats.take_echoes().is_empty());
        assert_eq!(beats.status(0), PeerStatus::Up);
    }

    #[test]
    fn an_echo_times_its_probe_on_the_local_clock() {
        let (mut beats, _) = fresh();
        due_probe(&mut beats, 0);
        beats
            .authenticated(&control(Kind::Echo, 1), 250 * NS_PER_MS)
            .expect("echo");
        assert_eq!(beats.rtt_ns(), Some(250 * NS_PER_MS));
        assert_eq!(metric(&beats, "echoes_received"), 1);
        assert!(beats.take_echoes().is_empty());
    }

    #[test]
    fn an_echo_without_a_probe_neither_sets_the_rtt_nor_counts() {
        let (mut beats, _) = fresh();
        due_probe(&mut beats, 0);
        beats
            .authenticated(&control(Kind::Echo, 9), 5)
            .expect("echo");
        assert_eq!(beats.rtt_ns(), None);
        assert_eq!(metric(&beats, "echoes_received"), 0);
        assert_eq!(beats.status(5), PeerStatus::Up);
    }

    #[test]
    fn a_probe_without_an_echo_is_lost_once_its_timeout_has_passed() {
        let (mut beats, _) = fresh();
        let timeout_ns = u64::from(Heartbeat::default().timeout_ms) * NS_PER_MS;
        due_probe(&mut beats, 0);
        due_probe(&mut beats, 1000 * NS_PER_MS);
        assert_eq!(metric(&beats, "probes_lost"), 0);
        due_probe(&mut beats, timeout_ns);
        assert_eq!(metric(&beats, "probes_lost"), 1);
        assert_eq!(metric(&beats, "probes_sent"), 3);
    }

    #[test]
    fn a_late_echo_for_a_lost_probe_is_not_counted() {
        let (mut beats, _) = fresh();
        let timeout_ns = u64::from(Heartbeat::default().timeout_ms) * NS_PER_MS;
        due_probe(&mut beats, 0);
        due_probe(&mut beats, timeout_ns);
        beats
            .authenticated(&control(Kind::Echo, 1), timeout_ns + 1)
            .expect("late echo");
        assert_eq!(beats.rtt_ns(), None);
        assert_eq!(metric(&beats, "echoes_received"), 0);
    }

    #[test]
    fn peer_names_are_up_and_down() {
        assert_eq!(peer_name(PeerStatus::Up), "up");
        assert_eq!(peer_name(PeerStatus::Down), "down");
    }
}
