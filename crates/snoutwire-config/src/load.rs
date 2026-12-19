// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::fs;
use std::path::Path;
use std::str::FromStr;

use crate::error::ConfigError;
use crate::model::Config;

const EXAMPLE: &str = include_str!("example.toml");

impl FromStr for Config {
    type Err = ConfigError;

    fn from_str(toml_text: &str) -> Result<Self, ConfigError> {
        toml::from_str(toml_text).map_err(|error| ConfigError::Parse(error.to_string()))
    }
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        fs::read_to_string(path)
            .map_err(|error| ConfigError::Io(error.to_string()))?
            .parse()
    }

    #[must_use]
    pub fn example() -> &'static str {
        EXAMPLE
    }
}
