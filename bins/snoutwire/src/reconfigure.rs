// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::path::{Path, PathBuf};

use snoutwire_config::{self as cfg, Config, LogLevel};

use crate::error::AppError;
use crate::runtime::validate_config;

// What a reload changed, for the control thread to log.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reloaded {
    pub restart_needed: Vec<&'static str>,
    pub level: Option<(LogLevel, LogLevel)>,
}

// Re-reads the file the instance was started from and applies what can
// change while the lanes run: the log level. Every other section is compared
// and named when it differs, since only a restart takes it into account.
pub struct Reloader {
    source: PathBuf,
    current: Config,
}

impl Reloader {
    #[must_use]
    pub fn new(source: &Path, current: Config) -> Self {
        Self {
            source: source.to_owned(),
            current,
        }
    }

    #[must_use]
    pub fn source(&self) -> &Path {
        &self.source
    }

    pub fn reload(&mut self) -> Result<Reloaded, AppError> {
        let config = Config::load(&self.source)?;
        validate_config(&config)?;
        Ok(self.apply(config))
    }

    fn apply(&mut self, config: Config) -> Reloaded {
        let restart_needed = restart_sections(&self.current, &config);
        let level = (self.current.log.level != config.log.level)
            .then_some((self.current.log.level, config.log.level));
        // Only log level is live. Compare future reloads with the actual active
        // transport config, not a previous restart-only request.
        self.current.log.level = config.log.level;
        Reloaded {
            restart_needed,
            level,
        }
    }
}

fn restart_sections(old: &Config, new: &Config) -> Vec<&'static str> {
    let log_changed = cfg::Log {
        level: old.log.level,
        ..new.log.clone()
    } != old.log;
    let sections = [
        ("general", old.general != new.general),
        ("tunnel", old.tunnel != new.tunnel),
        ("fragmenter", old.fragmenter != new.fragmenter),
        ("encrypt", old.encrypt != new.encrypt),
        ("heartbeat", old.heartbeat != new.heartbeat),
        ("monitor", old.monitor != new.monitor),
        ("log", log_changed),
    ];
    sections
        .into_iter()
        .filter_map(|(name, changed)| changed.then_some(name))
        .collect()
}
