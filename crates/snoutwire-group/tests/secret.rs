// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use data_encoding::BASE32_NOPAD;
use snoutwire_group::{GroupError, SECRET_LEN, Secret};

#[test]
fn a_secret_prints_as_52_base32_characters_in_groups_of_four() {
    let text = Secret::generate().to_string();
    let groups: Vec<&str> = text.split('-').collect();
    assert_eq!(groups.len(), 13);
    assert!(groups.iter().all(|group| group.len() == 4));
    assert!(
        text.bytes()
            .filter(|byte| *byte != b'-')
            .all(|byte| byte.is_ascii_uppercase() || (b'2'..=b'7').contains(&byte))
    );
}

#[test]
fn a_printed_secret_reads_back_with_or_without_dashes_in_any_case() {
    let secret = Secret::generate();
    let text = secret.to_string();
    assert_eq!(Secret::parse(&text).expect("dashed"), secret);
    assert_eq!(
        Secret::parse(&text.replace('-', "")).expect("compact"),
        secret
    );
    assert_eq!(Secret::parse(&text.to_lowercase()).expect("lower"), secret);
    assert_eq!(
        Secret::parse(&format!("  {}\n", text.replace('-', " "))).expect("spaced"),
        secret
    );
}

#[test]
fn text_that_is_not_a_secret_is_refused() {
    let text = Secret::generate().to_string();
    let mut outside_the_alphabet = text.clone();
    outside_the_alphabet.replace_range(0..1, "1");
    assert_eq!(
        Secret::parse(&outside_the_alphabet).err(),
        Some(GroupError::Secret)
    );
    assert_eq!(Secret::parse("!").err(), Some(GroupError::Secret));
    assert_eq!(Secret::parse("").err(), Some(GroupError::Secret));
    assert_eq!(
        Secret::parse(&BASE32_NOPAD.encode(&[7u8; SECRET_LEN - 1])).err(),
        Some(GroupError::Secret)
    );
    assert_eq!(
        Secret::parse(&BASE32_NOPAD.encode(&[7u8; SECRET_LEN + 1])).err(),
        Some(GroupError::Secret)
    );
}

#[test]
fn a_secret_is_cloned_and_debugged_without_its_bytes() {
    let secret = Secret::generate();
    assert_eq!(secret.clone(), secret);
    assert_eq!(format!("{secret:?}"), "Secret(..)");
}
