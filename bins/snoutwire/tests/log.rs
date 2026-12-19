// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
#[path = "common/log.rs"]
mod log;
#[path = "common/output.rs"]
mod output;
#[path = "common/paths.rs"]
mod paths;

use std::fs;

use snoutwire::AppError;
use snoutwire::log::Logger;
use snoutwire_config::{Log, LogLevel, LogSink};

use log::without_timestamps;
use output::FailAfter;
use paths::temp_dir;

const ALL_LEVELS: [LogLevel; 4] = [
    LogLevel::Error,
    LogLevel::Warn,
    LogLevel::Info,
    LogLevel::Debug,
];

fn log_every_level(logger: &mut Logger<'_>) {
    logger.error(format_args!("e{}", 1));
    logger.warn(format_args!("w{}", 2));
    logger.info(format_args!("i{}", 3));
    logger.debug(format_args!("d{}", 4));
}

fn is_timestamp(text: &str) -> bool {
    let template = "00000000-00:00:00.000000000";
    text.len() == template.len()
        && text
            .chars()
            .zip(template.chars())
            .all(|(actual, expected)| match expected {
                '0' => actual.is_ascii_digit(),
                separator => actual == separator,
            })
}

#[test]
fn untrusted_names_and_messages_cannot_inject_log_lines_or_terminal_controls() {
    let mut out = Vec::new();
    let mut logger = Logger::new(&mut out, LogLevel::Info, "node\nforged");
    logger.info(format_args!("peer\x1b[2J\r\nUP\u{202e}hidden"));
    let text = String::from_utf8(out).expect("text");
    assert_eq!(text.lines().count(), 1);
    assert!(!text.contains('\x1b'));
    assert!(!text.contains('\r'));
    assert!(!text.contains('\u{202e}'));
    assert!(text.contains("node\\nforged"));
    assert!(text.contains("\\r\\nUP"));
}

#[test]
fn lines_carry_timestamp_level_instance_and_message() {
    let mut out = FailAfter::unlimited();
    let mut logger = Logger::new(&mut out, LogLevel::Debug, "snout");
    log_every_level(&mut logger);
    assert_eq!((logger.skipped(), logger.last_error()), (0, None));
    let text = out.text();
    for line in text.lines() {
        let (timestamp, _) = line.split_once(' ').expect("timestamp then message");
        assert!(is_timestamp(timestamp), "{line}");
    }
    assert_eq!(
        without_timestamps(&text),
        "ERROR snout: e1\nWARN snout: w2\nINFO snout: i3\nDEBUG snout: d4\n"
    );
}

#[test]
fn the_configured_sink_takes_the_lines_the_standard_output_would() {
    let path = temp_dir("logger")
        .expect("temporary directory")
        .join("snout.log");
    let config = Log {
        level: LogLevel::Warn,
        sink: LogSink::File,
        path: path.clone(),
        ..Log::default()
    };
    let mut out = FailAfter::unlimited();
    let mut logger = Logger::open(&config, "snout", &mut out).expect("the file opens");
    log_every_level(&mut logger);
    assert_eq!(
        without_timestamps(&fs::read_to_string(&path).expect("log file")),
        "ERROR snout: e1\nWARN snout: w2\n"
    );
    assert!(out.text().is_empty());

    let mut out = FailAfter::unlimited();
    let mut logger = Logger::open(&Log::default(), "snout", &mut out).expect("stdout opens");
    logger.info(format_args!("on standard output"));
    assert_eq!(
        without_timestamps(&out.text()),
        "INFO snout: on standard output\n"
    );

    let missing = path.with_file_name("missing").join("snout.log");
    let config = Log {
        sink: LogSink::File,
        path: missing.clone(),
        ..Log::default()
    };
    let mut out = FailAfter::unlimited();
    assert_eq!(
        Logger::open(&config, "snout", &mut out).map(|_| ()),
        Err(AppError::Log(format!(
            "cannot open `{}`: No such file or directory (os error 2)",
            missing.display()
        )))
    );
}

#[test]
fn levels_above_the_configured_one_are_silent() {
    for (index, level) in ALL_LEVELS.into_iter().enumerate() {
        let mut out = FailAfter::unlimited();
        let mut logger = Logger::new(&mut out, level, "snout");
        log_every_level(&mut logger);
        let text = out.text();
        assert_eq!(text.lines().count(), index + 1, "{level:?}: {text}");
        assert!(text.starts_with(|c: char| c.is_ascii_digit()));
    }
}

#[test]
fn changing_level_applies_to_subsequent_messages() {
    let mut out = FailAfter::unlimited();
    let mut logger = Logger::new(&mut out, LogLevel::Info, "snout");
    logger.debug(format_args!("before"));
    logger.set_level(LogLevel::Debug);
    logger.debug(format_args!("after"));
    assert_eq!(
        without_timestamps(&out.text()),
        "DEBUG snout: after\n",
        "debug output should only appear after raising the log level"
    );
}

#[test]
fn refused_lines_are_skipped_and_counted_and_silenced_levels_never_write() {
    let mut out = FailAfter::bytes(0);
    let mut logger = Logger::new(&mut out, LogLevel::Error, "snout");
    logger.debug(format_args!("filtered"));
    logger.info(format_args!("filtered"));
    logger.warn(format_args!("filtered"));
    assert_eq!((logger.skipped(), logger.last_error()), (0, None));
    logger.error(format_args!("skipped"));
    logger.error(format_args!("skipped"));
    assert_eq!(
        (logger.skipped(), logger.last_error()),
        (2, Some("writer closed"))
    );
    assert!(out.written().is_empty());
}

#[test]
fn an_output_that_comes_back_is_told_what_it_missed() {
    let out = FailAfter::lines(1);
    let mut sink = out.clone();
    let mut logger = Logger::new(&mut sink, LogLevel::Warn, "snout");
    logger.warn(format_args!("first"));
    logger.warn(format_args!("lost"));
    logger.info(format_args!("filtered, not lost"));
    logger.error(format_args!("lost too"));
    assert_eq!(logger.skipped(), 2);
    out.reopen();
    logger.warn(format_args!("back"));
    logger.warn(format_args!("steady"));
    assert_eq!(
        (logger.skipped(), logger.last_error()),
        (2, Some("writer closed"))
    );
    assert_eq!(
        without_timestamps(&out.text()),
        "WARN snout: first\nWARN snout: back\nWARN snout: log write recovered after 2 skipped lines\nWARN snout: steady\n"
    );
}

#[test]
fn the_announcement_of_a_gap_is_silent_below_warn() {
    let out = FailAfter::lines(1);
    let mut sink = out.clone();
    let mut logger = Logger::new(&mut sink, LogLevel::Error, "snout");
    logger.error(format_args!("first"));
    logger.error(format_args!("lost"));
    out.reopen();
    logger.error(format_args!("back"));
    assert_eq!(logger.skipped(), 1);
    assert_eq!(
        without_timestamps(&out.text()),
        "ERROR snout: first\nERROR snout: back\n"
    );
}
