// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! Minimal RFC 8489 IPv4 binding discovery. Requests use the tunnel's socket,
//! not a second socket whose NAT mapping would describe the wrong port.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use snoutwire_core::NS_PER_SEC;
use snoutwire_handshake::random_index;

const MAGIC: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
const REFRESH: u64 = 20 * NS_PER_SEC;
const RESPONSE_FOR: u64 = 5 * NS_PER_SEC;

pub type Mapping = Arc<Mutex<Option<SocketAddr>>>;

pub struct Stun {
    server: SocketAddr,
    transaction: [u8; 12],
    sent: Option<u64>,
    mapping: Mapping,
}

impl Stun {
    #[must_use]
    pub fn new(server: SocketAddr, mapping: Mapping) -> Self {
        Self {
            server,
            transaction: [0; 12],
            sent: None,
            mapping,
        }
    }

    /// The caller sends this request on the very socket that carries the VPN.
    pub fn due(&mut self, now: u64) -> Option<(SocketAddr, [u8; 20])> {
        if self
            .sent
            .is_some_and(|sent| now.saturating_sub(sent) < REFRESH)
        {
            return None;
        }
        for chunk in self.transaction.as_chunks_mut::<4>().0 {
            chunk.copy_from_slice(&random_index().to_be_bytes());
        }
        self.sent = Some(now);
        let mut request = [0; 20];
        request[..2].copy_from_slice(&[0, 1]);
        request[4..8].copy_from_slice(&MAGIC);
        request[8..].copy_from_slice(&self.transaction);
        Some((self.server, request))
    }

    /// Source, transaction and deadline bind an unauthenticated STUN response to
    /// our request. It changes only the advertised candidate, never peer trust.
    pub fn receive(&mut self, now: u64, from: SocketAddr, bytes: &[u8]) -> bool {
        if from != self.server || bytes.len() < 20 || bytes[4..8] != MAGIC {
            return false;
        }
        if self
            .sent
            .is_none_or(|sent| now.saturating_sub(sent) > RESPONSE_FOR)
            || bytes[..2] != [1, 1]
            || bytes[8..20] != self.transaction
            || usize::from(u16::from_be_bytes([bytes[2], bytes[3]])) + 20 != bytes.len()
        {
            return true;
        }
        let mut attributes = &bytes[20..];
        while attributes.len() >= 4 {
            let kind = u16::from_be_bytes([attributes[0], attributes[1]]);
            let len = usize::from(u16::from_be_bytes([attributes[2], attributes[3]]));
            let padded = (len + 3) & !3;
            if attributes.len() < 4 + padded {
                return true;
            }
            let value = &attributes[4..4 + len];
            if kind == 0x0020 && len == 8 && value[..2] == [0, 1] {
                let port = u16::from_be_bytes([value[2], value[3]]) ^ 0x2112;
                let ip = Ipv4Addr::new(
                    value[4] ^ MAGIC[0],
                    value[5] ^ MAGIC[1],
                    value[6] ^ MAGIC[2],
                    value[7] ^ MAGIC[3],
                );
                if port != 0 && !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast() {
                    *self
                        .mapping
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                        Some(SocketAddr::from((ip, port)));
                }
                return true;
            }
            attributes = &attributes[4 + padded..];
        }
        true
    }
}
