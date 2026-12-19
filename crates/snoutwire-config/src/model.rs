// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use crate::ConfigError;
use serde::{Deserialize, Serialize};
use snoutwire_fragmenter::DEFAULT_DATAGRAM_SIZE;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

pub const KEY_LEN: usize = 32;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub general: General,
    pub tunnel: Tunnel,
    pub fragmenter: Fragmenter,
    pub encrypt: Encrypt,
    pub heartbeat: Heartbeat,
    pub monitor: Monitor,
    pub log: Log,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct General {
    pub instance: String,
    pub frame_pool: u32,
}
impl Default for General {
    fn default() -> Self {
        Self {
            instance: "snoutwire".into(),
            frame_pool: 4096,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Tunnel {
    pub name: String,
    pub address: IpAddr,
    pub prefix: u8,
    pub listen: SocketAddr,
    pub peer: SocketAddr,
}
impl Default for Tunnel {
    fn default() -> Self {
        Self {
            name: "snout0".into(),
            address: IpAddr::from([10, 77, 0, 1]),
            prefix: 30,
            listen: SocketAddr::from(([0, 0, 0, 0], 7700)),
            peer: SocketAddr::from(([127, 0, 0, 1], 7701)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Fragmenter {
    pub max_datagram: usize,
    pub padding: u8,
}
impl Default for Fragmenter {
    fn default() -> Self {
        Self {
            max_datagram: DEFAULT_DATAGRAM_SIZE,
            padding: 0xAC,
        }
    }
}

/// Provision a fresh shared key and directional stream IDs out of band.
/// No embedded key, fallback cipher, or implicit control-plane provisioning.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Encrypt {
    pub key_file: PathBuf,
    pub stream_id: u32,
    pub peer_stream_id: u32,
    pub replay_window: u32,
}
impl Default for Encrypt {
    fn default() -> Self {
        Self {
            key_file: PathBuf::new(),
            stream_id: 1,
            peer_stream_id: 2,
            replay_window: 4096,
        }
    }
}
impl Encrypt {
    /// Files contain exactly 32 binary bytes; bound reads even for special files.
    pub fn key_bytes(&self) -> Result<[u8; KEY_LEN], ConfigError> {
        if self.key_file.as_os_str().is_empty() {
            return Err(ConfigError::invalid(
                "encrypt.key_file",
                "a provisioned 32-byte binary key file is required",
            ));
        }
        let file =
            std::fs::File::open(&self.key_file).map_err(|e| ConfigError::Io(e.to_string()))?;
        let mut bytes = Vec::with_capacity(KEY_LEN + 1);
        file.take((KEY_LEN + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|e| ConfigError::Io(e.to_string()))?;
        let mut key = [0; KEY_LEN];
        if bytes.len() != KEY_LEN {
            bytes.fill(0);
            return Err(ConfigError::invalid(
                "encrypt.key_file",
                "must contain exactly 32 binary bytes",
            ));
        }
        key.copy_from_slice(&bytes);
        bytes.fill(0);
        Ok(key)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Heartbeat {
    pub period_ms: u32,
    pub timeout_ms: u32,
}
impl Default for Heartbeat {
    fn default() -> Self {
        Self {
            period_ms: 1000,
            timeout_ms: 3000,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Monitor {
    pub snapshot_path: PathBuf,
    pub interval_ms: u32,
}
impl Default for Monitor {
    fn default() -> Self {
        Self {
            snapshot_path: "/run/snoutwire/stats.json".into(),
            interval_ms: 1000,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogSink {
    #[default]
    Stdout,
    File,
    Syslog,
    Journal,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Facility {
    User,
    #[default]
    Daemon,
    Local0,
    Local1,
    Local2,
    Local3,
    Local4,
    Local5,
    Local6,
    Local7,
}
impl Facility {
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::User => 1,
            Self::Daemon => 3,
            Self::Local0 => 16,
            Self::Local1 => 17,
            Self::Local2 => 18,
            Self::Local3 => 19,
            Self::Local4 => 20,
            Self::Local5 => 21,
            Self::Local6 => 22,
            Self::Local7 => 23,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Log {
    pub level: LogLevel,
    pub sink: LogSink,
    pub path: PathBuf,
    pub rotate_bytes: u64,
    pub keep: u8,
    pub address: Option<PathBuf>,
    pub facility: Facility,
}
impl Default for Log {
    fn default() -> Self {
        Self {
            level: LogLevel::default(),
            sink: LogSink::default(),
            path: "/var/log/snoutwire/snoutwire.log".into(),
            rotate_bytes: 0,
            keep: 5,
            address: None,
            facility: Facility::default(),
        }
    }
}
