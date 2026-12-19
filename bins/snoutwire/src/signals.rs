// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::flag;

use crate::error::AppError;

// The flags the signals raise: SIGINT and SIGTERM ask for the stop, SIGHUP
// for a reload of the configuration file.
#[derive(Debug, Default)]
pub struct Signals {
    pub stop: Arc<AtomicBool>,
    pub reload: Arc<AtomicBool>,
}

impl Signals {
    pub fn install() -> Result<Self, AppError> {
        let signals = Self::default();
        // The registrations live as long as the process: the ids that would
        // undo them are not needed.
        let registered = [
            (SIGINT, &signals.stop),
            (SIGTERM, &signals.stop),
            (SIGHUP, &signals.reload),
        ]
        .into_iter()
        .try_for_each(|(signal, flag)| flag::register(signal, Arc::clone(flag)).map(drop));
        registered.map(|()| signals).map_err(AppError::from)
    }
}
