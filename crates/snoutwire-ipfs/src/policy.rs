// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! Which addresses the worker dials and announces, and the content identifiers.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use data_encoding::BASE32_NOPAD;
use libp2p::Multiaddr;
use libp2p::multiaddr::Protocol;
use sha2::{Digest, Sha256};

/// An IP network, written `ADDRESS/PREFIX`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Net {
    address: IpAddr,
    prefix: u8,
}

impl FromStr for Net {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let invalid = || format!("{text:?} is not an ADDRESS/PREFIX network");
        let (address, prefix) = text.split_once('/').ok_or_else(invalid)?;
        let address: IpAddr = address.parse().map_err(|_| invalid())?;
        let prefix: u8 = prefix.parse().map_err(|_| invalid())?;
        let bits = if address.is_ipv4() { 32 } else { 128 };
        if prefix > bits {
            return Err(invalid());
        }
        Ok(Self { address, prefix })
    }
}

impl std::fmt::Display for Net {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}/{}", self.address, self.prefix)
    }
}

impl Net {
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.address, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

/// The address rules of one worker. Excluded networks are the VPN's own: IPFS
/// must neither run over the tunnel nor reveal its addresses.
#[derive(Clone, Debug, Default)]
pub struct Policy {
    pub excluded: Vec<Net>,
    /// Loopback peers are dialable only in tests that run nodes on one host.
    pub loopback: bool,
}

impl Policy {
    fn first_ip(addr: &Multiaddr) -> Option<IpAddr> {
        match addr.iter().next()? {
            Protocol::Ip4(ip) => Some(IpAddr::V4(ip)),
            Protocol::Ip6(ip) => Some(IpAddr::V6(ip)),
            _ => None,
        }
    }

    /// True when the address is inside an excluded network.
    #[must_use]
    pub fn excluded(&self, addr: &Multiaddr) -> bool {
        Self::first_ip(addr).is_some_and(|ip| self.excluded.iter().any(|net| net.contains(ip)))
    }

    fn safe_ip(&self, ip: IpAddr) -> bool {
        let allowed = match ip {
            IpAddr::V4(ip) => v4(ip, self.loopback),
            IpAddr::V6(ip) => v6(ip, self.loopback),
        };
        allowed && !self.excluded.iter().any(|net| net.contains(ip))
    }

    /// A complete TCP or QUIC address of a public or private host, with at most
    /// one circuit through a named relay. Names, nested circuits and special
    /// ranges are refused, so a remote record cannot aim the worker elsewhere.
    #[must_use]
    pub fn dialable(&self, addr: &Multiaddr) -> bool {
        let mut parts = addr.iter().peekable();
        let ip = match parts.next() {
            Some(Protocol::Ip4(ip)) => IpAddr::V4(ip),
            Some(Protocol::Ip6(ip)) => IpAddr::V6(ip),
            _ => return false,
        };
        if !self.safe_ip(ip) {
            return false;
        }
        match parts.next() {
            Some(Protocol::Tcp(port)) if port != 0 => {}
            Some(Protocol::Udp(port)) if port != 0 => {
                if parts.next() != Some(Protocol::QuicV1) {
                    return false;
                }
            }
            _ => return false,
        }
        let first = match parts.next() {
            None => return true,
            Some(Protocol::P2p(peer)) => peer,
            Some(_) => return false,
        };
        match parts.next() {
            None => return true,
            Some(Protocol::P2pCircuit) => {}
            Some(_) => return false,
        }
        match (parts.next(), parts.next()) {
            (None, _) => true,
            (Some(Protocol::P2p(target)), None) => target != first,
            _ => false,
        }
    }
}

fn v4(ip: Ipv4Addr, loopback: bool) -> bool {
    (loopback || !ip.is_loopback())
        && !ip.is_link_local()
        && ip.octets()[0] != 0
        && ip.octets()[0] < 224
}

fn v6(ip: Ipv6Addr, loopback: bool) -> bool {
    (loopback || !ip.is_loopback())
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && ip.segments()[0] & 0xffc0 != 0xfe80
}

const CID_PREFIX: [u8; 4] = [0x01, 0x55, 0x12, 0x20];

/// The CID version 1 of `data`: raw content, SHA-256, base32.
#[must_use]
pub fn cid(data: &[u8]) -> String {
    let mut bytes = CID_PREFIX.to_vec();
    bytes.extend_from_slice(&Sha256::digest(data));
    format!("b{}", BASE32_NOPAD.encode(&bytes).to_ascii_lowercase())
}

/// The SHA-256 digest a CID of [`cid`]'s form names.
#[must_use]
pub fn digest(cid: &str) -> Option<[u8; 32]> {
    let encoded = cid.strip_prefix('b')?.to_ascii_uppercase();
    let bytes = BASE32_NOPAD.decode(encoded.as_bytes()).ok()?;
    let digest = bytes.strip_prefix(&CID_PREFIX)?;
    digest.try_into().ok()
}

/// The DHT key of a CID: its multihash.
#[must_use]
pub fn key(digest: &[u8; 32]) -> Vec<u8> {
    let mut key = vec![0x12, 0x20];
    key.extend_from_slice(digest);
    key
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    const PEER: &str = "12D3KooWLqXpfuqKmALnUXFTqsdVhGRkTvcDtq3Bvw8fNmQ3NTo1";
    const RELAY: &str = "12D3KooWPjceQrSwdWXPyLLeABRXmuqt69Rg3sBYbU1Nft9HyQ6X";

    fn policy() -> Policy {
        Policy {
            excluded: vec![
                "10.77.0.0/16".parse().expect("v4"),
                "fd00:1::/64".parse().expect("v6"),
            ],
            loopback: false,
        }
    }

    #[test]
    fn networks_parse_print_and_contain() {
        let net: Net = "10.77.0.0/16".parse().expect("net");
        assert_eq!(net.to_string(), "10.77.0.0/16");
        assert!(net.contains("10.77.200.1".parse().expect("ip")));
        assert!(!net.contains("10.78.0.1".parse().expect("ip")));
        assert!(!net.contains("::1".parse().expect("ip")));
        let all: Net = "0.0.0.0/0".parse().expect("everything");
        assert!(all.contains("192.0.2.1".parse().expect("ip")));
        let v6: Net = "fd00:1::/64".parse().expect("v6");
        assert!(v6.contains("fd00:1::5".parse().expect("ip")));
        assert!(!v6.contains("fd00:2::5".parse().expect("ip")));
        assert!(!v6.contains("10.0.0.1".parse().expect("ip")));
        let every_v6: Net = "::/0".parse().expect("every v6");
        assert!(every_v6.contains("2001:db8::1".parse().expect("ip")));
        for bad in ["10.0.0.0", "10.0.0.0/33", "::/129", "x/8", "10.0.0.0/x"] {
            assert!(bad.parse::<Net>().is_err(), "{bad}");
        }
    }

    #[test]
    fn only_complete_safe_addresses_with_one_circuit_are_dialable() {
        let policy = policy();
        for good in [
            "/ip4/192.0.2.1/tcp/4001".to_owned(),
            format!("/ip4/192.0.2.1/tcp/4001/p2p/{PEER}"),
            format!("/ip4/192.0.2.1/udp/4001/quic-v1/p2p/{PEER}"),
            format!("/ip4/192.0.2.1/tcp/4001/p2p/{RELAY}/p2p-circuit"),
            format!("/ip4/192.0.2.1/tcp/4001/p2p/{RELAY}/p2p-circuit/p2p/{PEER}"),
            format!("/ip6/2001:db8::1/tcp/4001/p2p/{PEER}"),
        ] {
            assert!(policy.dialable(&good.parse().expect("addr")), "{good}");
        }
        for bad in [
            "/ip4/127.0.0.1/tcp/4001".to_owned(),
            "/ip4/169.254.0.1/tcp/4001".to_owned(),
            "/ip4/0.0.0.1/tcp/4001".to_owned(),
            "/ip4/224.0.0.1/tcp/4001".to_owned(),
            "/ip4/10.77.1.2/tcp/4001".to_owned(),
            "/ip6/::1/tcp/4001".to_owned(),
            "/ip6/::/tcp/4001".to_owned(),
            "/ip6/ff02::1/tcp/4001".to_owned(),
            "/ip6/fe80::1/tcp/4001".to_owned(),
            "/ip6/fd00:1::9/tcp/4001".to_owned(),
            "/dns4/example.com/tcp/4001".to_owned(),
            "/ip4/192.0.2.1/tcp/0".to_owned(),
            "/ip4/192.0.2.1/udp/0/quic-v1".to_owned(),
            "/ip4/192.0.2.1/udp/4001".to_owned(),
            "/ip4/192.0.2.1".to_owned(),
            "/ip4/192.0.2.1/tcp/1/tcp/2".to_owned(),
            format!("/ip4/192.0.2.1/tcp/1/p2p/{PEER}/tcp/2"),
            format!("/ip4/192.0.2.1/tcp/1/p2p/{PEER}/p2p-circuit/p2p/{PEER}"),
            format!("/ip4/192.0.2.1/tcp/1/p2p/{RELAY}/p2p-circuit/ip4/127.0.0.1/tcp/80"),
            format!("/ip4/192.0.2.1/tcp/1/p2p/{RELAY}/p2p-circuit/p2p/{PEER}/p2p-circuit"),
        ] {
            assert!(!policy.dialable(&bad.parse().expect("addr")), "{bad}");
        }
        let local = Policy {
            loopback: true,
            ..Policy::default()
        };
        assert!(local.dialable(&"/ip4/127.0.0.1/tcp/4001".parse().expect("addr")));
        assert!(local.dialable(&"/ip6/::1/tcp/4001".parse().expect("addr")));
    }

    #[test]
    fn exclusion_follows_the_first_address() {
        let policy = policy();
        assert!(policy.excluded(&"/ip4/10.77.0.9/tcp/1".parse().expect("addr")));
        assert!(policy.excluded(&"/ip6/fd00:1::9/tcp/1".parse().expect("addr")));
        assert!(!policy.excluded(&"/ip4/192.0.2.1/tcp/1".parse().expect("addr")));
        assert!(!policy.excluded(&"/dns4/example.com/tcp/1".parse().expect("addr")));
        assert!(!policy.excluded(&Multiaddr::empty()));
    }

    #[test]
    fn cids_name_their_content() {
        let cid = cid(b"hello");
        assert!(cid.starts_with("bafkrei"), "{cid}");
        assert!(cid.bytes().all(|byte| byte.is_ascii_alphanumeric()));
        let digest = digest(&cid).expect("digest");
        assert_eq!(digest.as_slice(), Sha256::digest(b"hello").as_slice());
        assert_eq!(key(&digest)[..2], [0x12, 0x20]);
        assert!(super::digest("Qm123").is_none());
        assert!(super::digest("b!!").is_none());
        assert!(
            super::digest("bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi").is_none()
        );
        assert!(super::digest("baeaq").is_none());
    }
}
