// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
use snoutwire_rosenpass::{Keypair, PUBLIC_KEY_LEN, SECRET_KEY_LEN};

// A separate test executable deliberately never calls key generation or Exchange::new.
#[test]
fn stored_keys_initialize_sodium_before_allocating_secret_memory() {
    assert!(
        Keypair::from_parts(&vec![0; SECRET_KEY_LEN], &vec![0; PUBLIC_KEY_LEN]).is_err(),
        "same-length invalid keys are refused after safe sodium initialization"
    );
}
