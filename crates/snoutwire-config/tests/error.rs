// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::error::Error;

use snoutwire_config::ConfigError;

#[test]
fn display_messages() {
    assert_eq!(
        ConfigError::Parse("unexpected token".to_owned()).to_string(),
        "parse error: unexpected token"
    );
    assert_eq!(
        ConfigError::Io("permission denied".to_owned()).to_string(),
        "i/o error: permission denied"
    );
    assert_eq!(
        ConfigError::invalid("fragmenter.max_datagram", "too small").to_string(),
        "invalid value for fragmenter.max_datagram: too small"
    );
}

#[test]
fn invalid_constructor_builds_the_struct_variant() {
    assert_eq!(
        ConfigError::invalid("a.b", "why"),
        ConfigError::Invalid {
            key: "a.b".to_owned(),
            reason: "why".to_owned(),
        }
    );
}

#[test]
fn clone_and_eq() {
    let error = ConfigError::Io("x".to_owned());
    assert_eq!(error.clone(), error);
    assert_ne!(error, ConfigError::Parse("x".to_owned()));
    assert_ne!(
        ConfigError::invalid("k", "v"),
        ConfigError::invalid("k", "w")
    );
    assert_eq!(
        format!("{:?}", ConfigError::invalid("k", "v")),
        "Invalid { key: \"k\", reason: \"v\" }"
    );
}

#[test]
fn is_std_error_without_a_source() {
    let kinds: [Box<dyn Error>; 3] = [
        Box::new(ConfigError::Parse("x".to_owned())),
        Box::new(ConfigError::Io("x".to_owned())),
        Box::new(ConfigError::invalid("k", "r")),
    ];
    for error in kinds {
        assert!(error.source().is_none());
    }
}
