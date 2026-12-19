// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::net::{Ipv4Addr, Ipv6Addr};

use blake2::Blake2sMac;
use blake2::digest::Mac;
use blake2::digest::consts::U32;

use crate::secret::{SECRET_LEN, Secret};

// The first octet and the second one's base are fixed; the second octet is
// drawn from the group secret, so that a group's subnet is not 10.0.0.0/16,
// the most common home LAN.
const FIRST_OCTET: u8 = 10;
const SECOND_OCTET_BASE: u8 = 128;
// Hosts 1 through 65534 of the /16: no network or broadcast address.
const HOST_SPAN: u16 = 65534;

/// The keys, topic and addresses that a group secret derives. Every value is a
/// keyed hash of the secret with a label, so the derivations are independent.
#[derive(Clone, Debug)]
pub struct Group {
    secret: Secret,
}

impl Group {
    #[must_use]
    pub fn new(secret: Secret) -> Self {
        Self { secret }
    }

    /// The pubsub topic of the group, as raw bytes.
    #[must_use]
    pub fn topic(&self) -> [u8; SECRET_LEN] {
        self.derive(b"topic", &[])
    }

    /// The pre-shared key that every handshake of the group mixes in.
    #[must_use]
    pub fn handshake_key(&self) -> [u8; SECRET_LEN] {
        self.derive(b"handshake", &[])
    }

    /// Domain-separated Rosenpass PSK binding the exchange to both Noise identities.
    #[must_use]
    pub fn rosenpass_key(&self, a: &[u8; 32], b: &[u8; 32]) -> [u8; SECRET_LEN] {
        let (first, second) = if a < b { (a, b) } else { (b, a) };
        self.derive(
            b"rosenpass peers v1",
            &[first.as_slice(), second.as_slice()].concat(),
        )
    }

    /// Envelope key for Rosenpass control datagrams, distinct from its protocol PSK.
    #[must_use]
    pub fn control_key(&self) -> [u8; SECRET_LEN] {
        self.derive(b"rosenpass control v1", &[])
    }

    /// Rendezvous topic for low-bandwidth encrypted fallback traffic.
    #[must_use]
    pub fn relay_topic(&self) -> [u8; SECRET_LEN] {
        self.derive(b"relay topic v1", &[])
    }

    pub(crate) fn relay_key(&self) -> [u8; SECRET_LEN] {
        self.derive(b"relay envelope v1", &[])
    }

    pub(crate) fn announcement_key(&self) -> [u8; SECRET_LEN] {
        self.derive(b"announcement", &[])
    }

    /// The network address of the group's subnet, a /16.
    #[must_use]
    pub fn subnet(&self) -> Ipv4Addr {
        Ipv4Addr::new(FIRST_OCTET, self.second_octet(), 0, 0)
    }

    /// The virtual address of the node whose static public key is `public`.
    #[must_use]
    pub fn address(&self, public: &[u8; SECRET_LEN]) -> Ipv4Addr {
        let hash = self.derive(b"host", public);
        let host = 1 + u16::from_be_bytes([hash[0], hash[1]]) % HOST_SPAN;
        let [high, low] = host.to_be_bytes();
        Ipv4Addr::new(FIRST_OCTET, self.second_octet(), high, low)
    }

    #[must_use]
    pub fn contains(&self, address: Ipv4Addr) -> bool {
        let [first, second, _, _] = address.octets();
        first == FIRST_OCTET && second == self.second_octet()
    }

    /// A private /64, with a group-derived ULA prefix and the same host number
    /// as IPv4. Therefore the IPv4 collision check also covers IPv6 identities.
    #[must_use]
    pub fn address_v6(&self, public: &[u8; SECRET_LEN]) -> Ipv6Addr {
        let prefix = self.derive(b"ipv6 subnet", &[]);
        let mut bytes = [0; 16];
        bytes[..8].copy_from_slice(&prefix[..8]);
        bytes[0] = 0xfd;
        bytes[14..].copy_from_slice(&self.address(public).octets()[2..]);
        Ipv6Addr::from(bytes)
    }

    fn second_octet(&self) -> u8 {
        SECOND_OCTET_BASE + self.derive(b"subnet", &[])[0] % 128
    }

    // Keyed BLAKE2s, a PRF on the label and the input. Both are short and fixed
    // for each use, so their concatenation is unambiguous.
    #[allow(clippy::expect_used)] // A 32-byte key is within the range of keyed BLAKE2s.
    fn derive(&self, label: &[u8], input: &[u8]) -> [u8; SECRET_LEN] {
        let mut mac =
            <Blake2sMac<U32> as blake2::digest::KeyInit>::new_from_slice(self.secret.bytes())
                .expect("a 32-byte key is valid for BLAKE2s");
        mac.update(label);
        mac.update(input);
        mac.finalize().into_bytes().into()
    }
}
