// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::fmt;

use chacha20poly1305::aead::OsRng;
use chacha20poly1305::aead::rand_core::RngCore;
use data_encoding::BASE32_NOPAD;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::GroupError;

pub const SECRET_LEN: usize = 32;
const GROUP_LEN: usize = 4;

/// The 256-bit secret that every node of a group holds. It is printed as 52
/// base32 characters in groups of four, and read back with or without the dashes.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Secret([u8; SECRET_LEN]);

impl Secret {
    #[must_use]
    pub fn generate() -> Self {
        let mut secret = Self([0u8; SECRET_LEN]);
        OsRng.fill_bytes(&mut secret.0);
        secret
    }

    pub fn parse(text: &str) -> Result<Self, GroupError> {
        let compact = Zeroizing::new(
            text.bytes()
                .filter(|byte| !byte.is_ascii_whitespace() && *byte != b'-')
                .map(|byte| byte.to_ascii_uppercase())
                .collect::<Vec<u8>>(),
        );
        let bytes = Zeroizing::new(
            BASE32_NOPAD
                .decode(&compact)
                .map_err(|_| GroupError::Secret)?,
        );
        let bytes: [u8; SECRET_LEN] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| GroupError::Secret)?;
        Ok(Self(bytes))
    }

    pub(crate) fn bytes(&self) -> &[u8; SECRET_LEN] {
        &self.0
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut text = Zeroizing::new(String::new());
        let encoded = Zeroizing::new(BASE32_NOPAD.encode(&self.0));
        for (index, character) in encoded.chars().enumerate() {
            if index > 0 && index.is_multiple_of(GROUP_LEN) {
                text.push('-');
            }
            text.push(character);
        }
        f.write_str(&text)
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}
