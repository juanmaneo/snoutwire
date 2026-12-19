// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
use std::fs;
use std::path::PathBuf;
use std::process;

use snoutwire_config::{Config, ConfigError};

fn config_with_key_file(path: PathBuf) -> Config {
    let mut config = Config::default();
    config.encrypt.key_file = path;
    config
}

fn temp_file(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("snoutwire-key-{}-{name}", process::id()))
}

fn key_file_with(name: &str, bytes: &[u8]) -> PathBuf {
    let path = temp_file(name);
    fs::write(&path, bytes).expect("write temp key file");
    path
}

#[test]
fn empty_key_file_path_needs_provisioning() {
    assert_eq!(
        Config::default().encrypt.key_bytes(),
        Err(ConfigError::invalid(
            "encrypt.key_file",
            "a provisioned 32-byte binary key file is required",
        ))
    );
}

#[test]
fn missing_key_file_is_an_io_error() {
    let config = config_with_key_file(temp_file("missing.key"));
    assert!(matches!(
        config.encrypt.key_bytes(),
        Err(ConfigError::Io(_))
    ));
}

#[test]
fn directory_as_key_file_is_an_io_error() {
    let config = config_with_key_file(std::env::temp_dir());
    assert!(matches!(
        config.encrypt.key_bytes(),
        Err(ConfigError::Io(_))
    ));
}

#[test]
fn key_file_must_hold_exactly_32_bytes() {
    for (name, len) in [("short.key", 31), ("long.key", 33), ("empty.key", 0)] {
        let path = key_file_with(name, &vec![0xA5; len]);
        let result = config_with_key_file(path.clone()).encrypt.key_bytes();
        fs::remove_file(&path).expect("remove temp key file");
        assert_eq!(
            result,
            Err(ConfigError::invalid(
                "encrypt.key_file",
                "must contain exactly 32 binary bytes",
            ))
        );
    }
}

#[test]
fn key_file_of_32_bytes_is_the_key() {
    let bytes: Vec<u8> = (0..32).collect();
    let path = key_file_with("exact.key", &bytes);
    let result = config_with_key_file(path.clone()).encrypt.key_bytes();
    fs::remove_file(&path).expect("remove temp key file");
    assert_eq!(result.expect("a 32-byte key loads").as_slice(), bytes);
}

#[cfg(target_os = "linux")]
#[test]
fn endless_special_file_is_read_only_up_to_the_key_length() {
    let config = config_with_key_file(PathBuf::from("/dev/zero"));
    assert_eq!(
        config.encrypt.key_bytes(),
        Err(ConfigError::invalid(
            "encrypt.key_file",
            "must contain exactly 32 binary bytes",
        ))
    );
}
