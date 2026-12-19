// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! An Ed25519 signing identity and its library-provided X25519 conversion.
//! Conversion binds the signed announcement to the Noise static public key;
//! accepting an unrelated signing key would allow a member to impersonate peers.

use ed25519_dalek::SigningKey;

#[derive(Clone)]
pub struct Identity(pub(crate) SigningKey);

impl Identity {
    #[must_use]
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let seed = zeroize::Zeroizing::new(seed);
        Self(SigningKey::from_bytes(&seed))
    }

    /// The static X25519 key for the Noise exchange, using dalek's conversion.
    #[must_use]
    pub fn handshake_secret(&self) -> [u8; 32] {
        self.0.to_scalar_bytes()
    }

    #[must_use]
    pub fn public(&self) -> [u8; 32] {
        self.0.verifying_key().to_montgomery().to_bytes()
    }
}
