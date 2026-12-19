// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! Bounded L3 discovery, not Ethernet bridging or IP forwarding.
use snoutwire_core::NS_PER_SEC;
use std::net::Ipv4Addr;

const PACKETS_PER_SECOND: usize = 256;
const BYTES_PER_SECOND: usize = 256 * 1024;

/// Only complete, option-free IPv4 UDP datagrams may be replicated. Source
/// ownership is checked separately against the authenticated session.
pub(super) fn discovery(bytes: &[u8], subnet: Ipv4Addr) -> bool {
    if bytes.len() < 28
        || bytes[0] != 0x45
        || bytes[9] != 17
        || bytes[8] == 0
        || bytes[6] & !0x40 != 0
        || bytes[7] != 0
        || usize::from(u16::from_be_bytes([bytes[24], bytes[25]])) != bytes.len() - 20
        || bytes[22..24] == [0, 0]
    {
        return false;
    }
    let destination = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);
    let [a, b, _, _] = subnet.octets();
    destination == Ipv4Addr::BROADCAST
        || destination == Ipv4Addr::new(a, b, 255, 255)
        || bytes[16..19] == [224, 0, 0]
        || bytes[16] == 239
}

/// Each replicated recipient consumes budget, bounding amplification as the mesh
/// grows. Send and receive have independent node-wide budgets, not per-identity
/// allowances that a member could multiply by creating identities.
#[derive(Default)]
pub(super) struct Budget {
    since: u64,
    packets: usize,
    bytes: usize,
}

impl Budget {
    pub(super) fn allow(&mut self, now: u64, len: usize) -> bool {
        if now.saturating_sub(self.since) >= NS_PER_SEC {
            self.since = now;
            self.packets = 0;
            self.bytes = 0;
        }
        if self.packets >= PACKETS_PER_SECOND || len > BYTES_PER_SECOND - self.bytes {
            return false;
        }
        self.packets += 1;
        self.bytes += len;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(destination: [u8; 4]) -> Vec<u8> {
        let mut bytes = vec![0; 28];
        bytes[0] = 0x45;
        bytes[8] = 1;
        bytes[9] = 17;
        bytes[16..20].copy_from_slice(&destination);
        bytes[22..24].copy_from_slice(&5353_u16.to_be_bytes());
        bytes[24..26].copy_from_slice(&8_u16.to_be_bytes());
        bytes
    }

    #[test]
    fn only_local_and_administratively_scoped_discovery_destinations_pass() {
        let subnet = Ipv4Addr::new(10, 170, 0, 0);
        for address in [
            [255; 4],
            [10, 170, 255, 255],
            [224, 0, 0, 251],
            [239, 255, 255, 250],
        ] {
            assert!(discovery(&packet(address), subnet));
        }
        for address in [
            [10, 170, 0, 1],
            [10, 171, 255, 255],
            [224, 1, 0, 1],
            [238, 0, 0, 1],
        ] {
            assert!(!discovery(&packet(address), subnet));
        }
    }

    #[test]
    fn malformed_fragmented_optioned_and_non_udp_packets_cannot_be_replicated() {
        let subnet = Ipv4Addr::new(10, 170, 0, 0);
        let original = packet([224, 0, 0, 251]);
        assert!(!discovery(&original[..27], subnet));
        for (index, value) in [
            (0, 0x46),
            (9, 6),
            (8, 0),
            (6, 0x20),
            (6, 0x80),
            (7, 1),
            (24, 1),
            (25, 7),
        ] {
            let mut bytes = original.clone();
            bytes[index] = value;
            assert!(!discovery(&bytes, subnet), "index {index}");
        }
        let mut bytes = original;
        bytes[22..24].fill(0);
        assert!(!discovery(&bytes, subnet));
        bytes[22] = 1;
        bytes[6] = 0x40;
        assert!(discovery(&bytes, subnet), "don't-fragment is allowed");
    }

    #[test]
    fn budgets_bound_packets_bytes_and_backwards_time_without_consuming_refusals() {
        let mut budget = Budget::default();
        assert!(!budget.allow(0, BYTES_PER_SECOND + 1));
        assert!(budget.allow(0, BYTES_PER_SECOND));
        assert!(!budget.allow(0, 1));
        for _ in 0..PACKETS_PER_SECOND {
            assert!(budget.allow(NS_PER_SEC, 1));
        }
        assert!(!budget.allow(NS_PER_SEC, 1));
        assert!(!budget.allow(0, 1));
        assert!(budget.allow(2 * NS_PER_SEC, 1));
    }
}
