// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
#[path = "common/output.rs"]
mod output;
#[path = "common/paths.rs"]
mod paths;

use std::fs;
use std::io::{self, ErrorKind};
use std::ops::RangeInclusive;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::time::Duration;

use snoutwire::sink::{IDENTIFIER, JOURNAL_SOCKET, SYSLOG_SOCKET, Sink};
use snoutwire_config::{Facility, Log, LogLevel, LogSink};

use output::FailAfter;
use paths::temp_dir;

const ALL_LEVELS: [LogLevel; 4] = [
    LogLevel::Error,
    LogLevel::Warn,
    LogLevel::Info,
    LogLevel::Debug,
];
const ROTATE_BYTES: u64 = 4096;
// Four lines fit under the rotation size, the fifth starts a new file.
const LINE_LEN: usize = 1000;

fn file_log(path: &Path, rotate_bytes: u64, keep: u8) -> Log {
    Log {
        sink: LogSink::File,
        path: path.to_owned(),
        rotate_bytes,
        keep,
        ..Log::default()
    }
}

fn socket_log(sink: LogSink, address: &Path, facility: Facility) -> Log {
    Log {
        sink,
        address: Some(address.to_owned()),
        facility,
        ..Log::default()
    }
}

fn log_file(label: &str) -> io::Result<PathBuf> {
    Ok(temp_dir(label)?.join("snout.log"))
}

fn numbered(path: &Path, slot: u8) -> PathBuf {
    PathBuf::from(format!("{}.{slot}", path.display()))
}

fn listener(label: &str) -> io::Result<(UnixDatagram, PathBuf)> {
    let address = temp_dir(label)?.join("socket");
    let socket = UnixDatagram::bind(&address)?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    Ok((socket, address))
}

fn receive(socket: &UnixDatagram) -> io::Result<Vec<u8>> {
    let mut buffer = vec![0u8; 4096];
    let len = socket.recv(&mut buffer)?;
    buffer.truncate(len);
    Ok(buffer)
}

fn line(number: usize) -> String {
    format!("{number:04}{}", "x".repeat(LINE_LEN - 4))
}

fn lines(numbers: RangeInclusive<usize>) -> String {
    numbers
        .map(|number| format!("{}\n", line(number)))
        .collect()
}

fn write_lines(sink: &mut Sink<'_>, numbers: RangeInclusive<usize>) -> io::Result<()> {
    numbers
        .into_iter()
        .try_for_each(|number| sink.write_line(LogLevel::Info, &line(number)))
}

fn open_error(log: &Log) -> String {
    let mut out = FailAfter::unlimited();
    match Sink::open(log, &mut out) {
        Ok(_) => "opened".to_owned(),
        Err(error) => error.to_string(),
    }
}

#[test]
fn the_standard_output_sink_terminates_each_line() {
    let mut out = FailAfter::unlimited();
    let mut sink = Sink::open(&Log::default(), &mut out).expect("standard output opens");
    sink.write_line(LogLevel::Info, "first")
        .expect("the output accepts a line");
    sink.write_line(LogLevel::Error, "second")
        .expect("the output accepts a line");
    drop(sink);
    assert_eq!(out.text(), "first\nsecond\n");

    let mut closed = FailAfter::bytes(0);
    let mut sink = Sink::open(&Log::default(), &mut closed).expect("standard output opens");
    let refused = sink
        .write_line(LogLevel::Info, "lost")
        .expect_err("the output refuses the line");
    assert_eq!(refused.to_string(), "writer closed");
}

#[test]
fn the_file_sink_appends_and_leaves_the_standard_output_alone() {
    let path = log_file("append").expect("temporary directory");
    fs::write(&path, "old\n").expect("the file is pre-filled");
    let mut out = FailAfter::unlimited();
    let mut sink = Sink::open(&file_log(&path, 0, 5), &mut out).expect("the file opens");
    sink.write_line(LogLevel::Info, "new")
        .expect("the file accepts a line");
    drop(sink);
    assert_eq!(fs::read_to_string(&path).expect("log file"), "old\nnew\n");
    assert!(out.text().is_empty());
    assert!(!numbered(&path, 1).exists());
}

#[test]
fn the_file_sink_moves_the_file_aside_before_it_would_exceed_the_size() {
    let path = log_file("rotate").expect("temporary directory");
    let mut out = FailAfter::unlimited();
    let mut sink = Sink::open(&file_log(&path, ROTATE_BYTES, 2), &mut out).expect("the file opens");
    write_lines(&mut sink, 1..=13).expect("every line is written");
    drop(sink);
    assert_eq!(fs::read_to_string(&path).expect("log file"), lines(13..=13));
    assert_eq!(
        fs::read_to_string(numbered(&path, 1)).expect("newest file moved aside"),
        lines(9..=12)
    );
    assert_eq!(
        fs::read_to_string(numbered(&path, 2)).expect("oldest file kept"),
        lines(5..=8)
    );
    assert!(!numbered(&path, 3).exists());
}

#[test]
fn the_file_sink_counts_what_the_file_already_holds() {
    let path = log_file("prefilled").expect("temporary directory");
    fs::write(&path, lines(1..=4)).expect("the file is pre-filled");
    let mut out = FailAfter::unlimited();
    let mut sink = Sink::open(&file_log(&path, ROTATE_BYTES, 1), &mut out).expect("the file opens");
    write_lines(&mut sink, 5..=5).expect("the line is written");
    drop(sink);
    assert_eq!(fs::read_to_string(&path).expect("log file"), lines(5..=5));
    assert_eq!(
        fs::read_to_string(numbered(&path, 1)).expect("file moved aside"),
        lines(1..=4)
    );
}

#[test]
fn the_file_sink_without_files_to_keep_starts_over_in_place() {
    let path = log_file("truncate").expect("temporary directory");
    let mut out = FailAfter::unlimited();
    let mut sink = Sink::open(&file_log(&path, ROTATE_BYTES, 0), &mut out).expect("the file opens");
    write_lines(&mut sink, 1..=9).expect("every line is written");
    drop(sink);
    assert_eq!(fs::read_to_string(&path).expect("log file"), lines(9..=9));
    assert!(!numbered(&path, 1).exists());
}

#[test]
fn a_file_that_cannot_be_opened_is_a_start_up_error() {
    let dir = temp_dir("unopenable").expect("temporary directory");
    let missing = dir.join("missing").join("snout.log");
    assert_eq!(
        open_error(&file_log(&missing, 0, 5)),
        format!(
            "log error: cannot open `{}`: No such file or directory (os error 2)",
            missing.display()
        )
    );
    let blocker = dir.join("blocker");
    fs::write(&blocker, "not a directory").expect("blocker file");
    let blocked = blocker.join("snout.log");
    assert_eq!(
        open_error(&file_log(&blocked, 0, 5)),
        format!(
            "log error: cannot open `{}`: Not a directory (os error 20)",
            blocked.display()
        )
    );
}

#[test]
fn a_file_that_refuses_the_bytes_refuses_the_line() {
    let mut out = FailAfter::unlimited();
    let mut sink =
        Sink::open(&file_log(Path::new("/dev/full"), 0, 5), &mut out).expect("the device opens");
    let refused = sink
        .write_line(LogLevel::Info, "lost")
        .expect_err("the device is always full");
    assert_eq!(refused.to_string(), "No space left on device (os error 28)");
}

#[test]
fn a_move_aside_that_fails_is_reported_and_tried_again() {
    let path = log_file("blocked-rotation").expect("temporary directory");
    fs::create_dir(numbered(&path, 1)).expect("a directory in the way");
    let mut out = FailAfter::unlimited();
    let mut sink = Sink::open(&file_log(&path, ROTATE_BYTES, 1), &mut out).expect("the file opens");
    write_lines(&mut sink, 1..=4).expect("the first lines fit");
    let refused = write_lines(&mut sink, 5..=5).expect_err("the file cannot be moved aside");
    assert_eq!(refused.to_string(), "Is a directory (os error 21)");
    assert_eq!(fs::read_to_string(&path).expect("log file"), lines(1..=4));
    fs::remove_dir(numbered(&path, 1)).expect("the way is cleared");
    write_lines(&mut sink, 5..=5).expect("the next line moves the file aside");
    assert_eq!(fs::read_to_string(&path).expect("log file"), lines(5..=5));
    assert_eq!(
        fs::read_to_string(numbered(&path, 1)).expect("file moved aside"),
        lines(1..=4)
    );
    let dir = path.parent().expect("the file has a directory");
    fs::remove_dir_all(dir).expect("the directory is removed");
    let refused = write_lines(&mut sink, 6..=9).expect_err("no directory to start a file in");
    assert_eq!(refused.kind(), ErrorKind::NotFound);
}

#[test]
fn the_syslog_sink_sends_one_datagram_per_line_with_facility_and_severity() {
    let (listener, address) = listener("syslog").expect("listening socket");
    let mut out = FailAfter::unlimited();
    let mut sink = Sink::open(
        &socket_log(LogSink::Syslog, &address, Facility::Local3),
        &mut out,
    )
    .expect("the socket connects");
    for level in ALL_LEVELS {
        sink.write_line(level, "a line")
            .expect("the listener accepts a datagram");
    }
    let pid = std::process::id();
    for severity in [3, 4, 6, 7] {
        assert_eq!(
            receive(&listener).expect("one datagram per line"),
            format!("<{}>{IDENTIFIER}[{pid}]: a line", 19 * 8 + severity).into_bytes()
        );
    }
    assert!(out.text().is_empty());
}

#[test]
fn the_journal_sink_sends_native_entries_with_a_sized_message() {
    let (listener, address) = listener("journal").expect("listening socket");
    let mut out = FailAfter::unlimited();
    let mut sink = Sink::open(
        &socket_log(LogSink::Journal, &address, Facility::Daemon),
        &mut out,
    )
    .expect("the socket connects");
    sink.write_line(LogLevel::Warn, "two\nlines")
        .expect("the listener accepts a datagram");
    let mut expected = b"PRIORITY=4\nSYSLOG_IDENTIFIER=snoutwire\nMESSAGE\n".to_vec();
    expected.extend_from_slice(&9u64.to_le_bytes());
    expected.extend_from_slice(b"two\nlines\n");
    assert_eq!(receive(&listener).expect("the entry"), expected);
    drop(listener);
    let gone = sink
        .write_line(LogLevel::Info, "listener gone")
        .expect_err("nobody listens any more");
    assert_eq!(gone.kind(), ErrorKind::ConnectionRefused);
}

#[test]
fn a_listener_that_stops_reading_refuses_lines_instead_of_stalling() {
    let (listener, address) = listener("stalled").expect("listening socket");
    let mut out = FailAfter::unlimited();
    let mut sink = Sink::open(
        &socket_log(LogSink::Syslog, &address, Facility::User),
        &mut out,
    )
    .expect("the socket connects");
    let refused = (0..4096)
        .filter_map(|number| sink.write_line(LogLevel::Info, &line(number)).err())
        .map(|error| error.kind())
        .collect::<Vec<_>>();
    assert!(!refused.is_empty());
    assert!(refused.iter().all(|kind| *kind == ErrorKind::WouldBlock));
    drop(listener);
    let gone = sink
        .write_line(LogLevel::Info, "listener gone")
        .expect_err("nobody listens any more");
    assert_eq!(gone.kind(), ErrorKind::ConnectionRefused);
}

#[test]
fn a_socket_nobody_listens_on_is_a_start_up_error() {
    let address = temp_dir("unconnected")
        .expect("temporary directory")
        .join("socket");
    let expected = format!(
        "log error: cannot connect to `{}`: No such file or directory (os error 2)",
        address.display()
    );
    for sink in [LogSink::Syslog, LogSink::Journal] {
        assert_eq!(
            open_error(&socket_log(sink, &address, Facility::Daemon)),
            expected
        );
    }
}

#[test]
fn the_default_addresses_are_the_system_sockets() {
    assert_eq!(SYSLOG_SOCKET, "/dev/log");
    assert_eq!(JOURNAL_SOCKET, "/run/systemd/journal/socket");
    // Whether the host runs a syslog daemon is not for this test to decide:
    // either the socket connects or the error names the default address.
    let outcome = open_error(&Log {
        sink: LogSink::Syslog,
        ..Log::default()
    });
    assert!(
        outcome == "opened" || outcome.contains("cannot connect to `/dev/log`"),
        "{outcome}"
    );
}
