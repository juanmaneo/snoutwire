// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::borrow::Cow;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};

use snoutwire_config::{Log, LogLevel, LogSink};

use crate::error::AppError;

pub const SYSLOG_SOCKET: &str = "/dev/log";
pub const JOURNAL_SOCKET: &str = "/run/systemd/journal/socket";
// The name under which a syslog or journal reader files the lines; the
// instance name, which may hold any text, stays inside the line.
pub const IDENTIFIER: &str = "snoutwire";

// Where the lines go. Each line is written in one call, so a datagram sink
// sends one datagram per line.
pub enum Sink<'a> {
    Writer(&'a mut dyn Write),
    File(RotatingFile),
    Syslog {
        socket: UnixDatagram,
        facility: u8,
        pid: u32,
    },
    Journal(UnixDatagram),
}

impl<'a> Sink<'a> {
    pub fn open(config: &Log, out: &'a mut dyn Write) -> Result<Self, AppError> {
        match config.sink {
            LogSink::Stdout => Ok(Self::Writer(out)),
            LogSink::File => RotatingFile::open(&config.path, config.rotate_bytes, config.keep)
                .map(Self::File)
                .map_err(|error| cannot("open", &config.path, &error)),
            LogSink::Syslog => {
                connect(config.address.as_deref(), SYSLOG_SOCKET).map(|socket| Self::Syslog {
                    socket,
                    facility: config.facility.code(),
                    pid: std::process::id(),
                })
            }
            LogSink::Journal => {
                connect(config.address.as_deref(), JOURNAL_SOCKET).map(Self::Journal)
            }
        }
    }

    pub fn write_line(&mut self, level: LogLevel, line: &str) -> io::Result<()> {
        match self {
            Self::Writer(out) => writeln!(out, "{line}"),
            Self::File(file) => file.write_line(line),
            Self::Syslog {
                socket,
                facility,
                pid,
            } => {
                let priority = (*facility << 3) | severity(level);
                socket.send(format!("<{priority}>{IDENTIFIER}[{pid}]: {line}").as_bytes())?;
                Ok(())
            }
            Self::Journal(socket) => {
                socket.send(&journal_entry(level, line))?;
                Ok(())
            }
        }
    }
}

fn cannot(action: &str, path: &Path, error: &io::Error) -> AppError {
    AppError::Log(format!("cannot {action} `{}`: {error}", path.display()))
}

fn connect(address: Option<&Path>, default: &str) -> Result<UnixDatagram, AppError> {
    let address = address.unwrap_or_else(|| Path::new(default));
    UnixDatagram::unbound()
        .and_then(|socket| {
            socket.connect(address)?;
            // A daemon that stops draining its socket must not stall the
            // control thread: the line is skipped like any refused line.
            socket.set_nonblocking(true).map(|()| socket)
        })
        .map_err(|error| cannot("connect to", address, &error))
}

// The syslog severities of the four levels.
fn severity(level: LogLevel) -> u8 {
    match level {
        LogLevel::Error => 3,
        LogLevel::Warn => 4,
        LogLevel::Info => 6,
        LogLevel::Debug => 7,
    }
}

// The journal's native protocol; the size-prefixed form of MESSAGE is the
// one accepted whatever the line contains.
fn journal_entry(level: LogLevel, line: &str) -> Vec<u8> {
    let mut entry = format!(
        "PRIORITY={}\nSYSLOG_IDENTIFIER={IDENTIFIER}\nMESSAGE\n",
        severity(level)
    )
    .into_bytes();
    entry.extend_from_slice(&(line.len() as u64).to_le_bytes());
    entry.extend_from_slice(line.as_bytes());
    entry.push(b'\n');
    entry
}

// Appends to one file and, when a size is set, moves it aside before it would
// exceed that size: `<path>.1` is the newest of the `keep` files moved aside,
// the oldest is overwritten. Each line goes out in one unbuffered write, so
// a refused line is gone rather than kept to reappear after the next one.
pub struct RotatingFile {
    path: PathBuf,
    file: File,
    record: Vec<u8>,
    size: u64,
    rotate_bytes: u64,
    keep: u8,
}

impl RotatingFile {
    pub fn open(path: &Path, rotate_bytes: u64, keep: u8) -> io::Result<Self> {
        let size = match fs::metadata(path) {
            Ok(metadata) => metadata.len(),
            // The first run creates the file.
            Err(error) if error.kind() == ErrorKind::NotFound => 0,
            Err(error) => return Err(error),
        };
        Ok(Self {
            path: path.to_owned(),
            file: open(path, false)?,
            record: Vec::new(),
            size,
            rotate_bytes,
            keep,
        })
    }

    pub fn write_line(&mut self, line: &str) -> io::Result<()> {
        self.record.clear();
        self.record.extend_from_slice(line.as_bytes());
        self.record.push(b'\n');
        let len = self.record.len() as u64;
        if self.rotate_bytes > 0 && self.size + len > self.rotate_bytes {
            self.rotate()?;
        }
        self.file.write_all(&self.record)?;
        self.size += len;
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        for slot in (0..self.keep).rev() {
            shift(&self.numbered(slot), &self.numbered(slot + 1))?;
        }
        // Without a slot to move it to, the file starts over in place.
        self.file = open(&self.path, self.keep == 0)?;
        self.size = 0;
        Ok(())
    }

    fn numbered(&self, slot: u8) -> Cow<'_, Path> {
        if slot == 0 {
            return Cow::Borrowed(&self.path);
        }
        let mut name = self.path.as_os_str().to_owned();
        name.push(format!(".{slot}"));
        Cow::Owned(PathBuf::from(name))
    }
}

fn open(path: &Path, truncate: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true);
    if truncate {
        options.write(true).truncate(true);
    } else {
        options.append(true);
    }
    options.open(path)
}

// A slot that was never filled has nothing to shift.
fn shift(from: &Path, to: &Path) -> io::Result<()> {
    match fs::rename(from, to) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        outcome => outcome,
    }
}
