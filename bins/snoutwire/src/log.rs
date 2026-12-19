// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::fmt::Arguments;
use std::io::{self, Write};

use snoutwire_config::{Log, LogLevel};
use snoutwire_core::{Clock, WallClock};
use snoutwire_monitor::format_timestamp;

use crate::error::AppError;
use crate::health::{Change, Health};
use crate::sink::Sink;

// One line per event, `timestamp LEVEL instance: message`, with the
// timestamp format of `format_timestamp` so that log and snapshots merge by time.
// The line is the same whatever the sink, so that the nanoseconds survive
// readers whose own timestamps are coarser.
pub struct Logger<'a> {
    sink: Sink<'a>,
    level: LogLevel,
    instance: &'a str,
    health: Health,
}

impl<'a> Logger<'a> {
    pub fn new(out: &'a mut dyn Write, level: LogLevel, instance: &'a str) -> Self {
        Self::with_sink(Sink::Writer(out), level, instance)
    }

    // `out` is where the lines go when the configured sink is the standard
    // output; a sink that cannot be opened is a start-up error.
    pub fn open(config: &Log, instance: &'a str, out: &'a mut dyn Write) -> Result<Self, AppError> {
        Sink::open(config, out).map(|sink| Self::with_sink(sink, config.level, instance))
    }

    fn with_sink(sink: Sink<'a>, level: LogLevel, instance: &'a str) -> Self {
        Self {
            sink,
            level,
            instance,
            health: Health::default(),
        }
    }

    // The log observes the traffic and must never stop it: a line the output
    // refuses is skipped and counted, and the gap is announced on the first
    // line that gets through, so that a reader knows what it missed.
    pub fn log(&mut self, level: LogLevel, message: Arguments<'_>) {
        if level > self.level {
            return;
        }
        let written = self.write(level, message);
        if let Some(Change::Recovered { after }) = self.health.record(written) {
            self.warn(format_args!(
                "log write recovered after {after} skipped lines"
            ));
        }
    }

    pub fn error(&mut self, message: Arguments<'_>) {
        self.log(LogLevel::Error, message);
    }

    pub fn warn(&mut self, message: Arguments<'_>) {
        self.log(LogLevel::Warn, message);
    }

    pub fn info(&mut self, message: Arguments<'_>) {
        self.log(LogLevel::Info, message);
    }

    pub fn debug(&mut self, message: Arguments<'_>) {
        self.log(LogLevel::Debug, message);
    }

    pub fn set_level(&mut self, level: LogLevel) {
        self.level = level;
    }

    #[must_use]
    pub fn skipped(&self) -> u64 {
        self.health.failed
    }

    #[must_use]
    pub fn last_error(&self) -> Option<&str> {
        self.health.last_error.as_deref()
    }

    fn write(&mut self, level: LogLevel, message: Arguments<'_>) -> io::Result<()> {
        let line = format!(
            "{} {} {}: {message}",
            format_timestamp(WallClock.now_ns()),
            label(level),
            self.instance
        );
        let mut escaped = String::with_capacity(line.len());
        for character in line.chars() {
            if character.is_control()
                || matches!(character, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            {
                escaped.extend(character.escape_default());
            } else {
                escaped.push(character);
            }
        }
        self.sink.write_line(level, &escaped)
    }
}

fn label(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Error => "ERROR",
        LogLevel::Warn => "WARN",
        LogLevel::Info => "INFO",
        LogLevel::Debug => "DEBUG",
    }
}
