// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]

use std::collections::HashSet;

use snoutwire_group::GroupError;

#[test]
fn every_error_has_its_own_message_and_compares() {
    let errors = [
        GroupError::Secret,
        GroupError::TooLarge,
        GroupError::Malformed,
        GroupError::Unauthenticated,
    ];
    let messages: HashSet<String> = errors.iter().map(ToString::to_string).collect();
    assert_eq!(messages.len(), errors.len());
    for error in errors {
        assert_eq!(Clone::clone(&error), error);
        assert!(!format!("{error:?}").is_empty());
    }
    assert_ne!(GroupError::Secret, GroupError::Malformed);
}
