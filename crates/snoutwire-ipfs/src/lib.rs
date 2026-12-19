// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! IPFS for the VPN, in Rust on rust-libp2p: pubsub, content routing on the
//! public DHT, relays and hole punching. The node runs in a sandboxed worker
//! process that the VPN drives through a pipe ([`Managed`] and [`Ipfs`]); the
//! same node also runs as a hub for private deployments ([`hub`]).

mod client;
pub mod error;
mod managed;
mod node;
pub mod policy;
mod private;
pub mod sandbox;
pub mod wire;

pub use client::{Ipfs, Message, SUBSCRIPTION_QUEUE, Subscription};
pub use error::IpfsError;
pub use libp2p::Multiaddr;
pub use managed::Managed;
pub use node::{Config, DEFAULT_BOOTSTRAP, default_bootstrap, hub, serve};
pub use policy::{Net, Policy};

/// The largest content the node stores or fetches.
pub const MAX_CONTENT: usize = 1024 * 1024;
/// The largest message the node publishes.
pub const MAX_MESSAGE: usize = 16 * 1024;
const MAX_CID_LEN: usize = 128;

/// A CID as the worker writes it: short and alphanumeric, so it never needs quoting.
///
/// # Errors
/// Fails for an empty, overlong or non-alphanumeric CID.
pub fn checked_cid(cid: &str) -> Result<&str, IpfsError> {
    if cid.is_empty()
        || cid.len() > MAX_CID_LEN
        || !cid.bytes().all(|byte| byte.is_ascii_alphanumeric())
    {
        return Err(IpfsError::Malformed(format!("invalid CID {cid:?}")));
    }
    Ok(cid)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn cids_are_short_and_alphanumeric() {
        assert_eq!(checked_cid("bafkrei1").expect("cid"), "bafkrei1");
        for bad in ["", "baf/k", &"a".repeat(MAX_CID_LEN + 1)] {
            assert!(checked_cid(bad).is_err(), "{bad}");
        }
    }
}
