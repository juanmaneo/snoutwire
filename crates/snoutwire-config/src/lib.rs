// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
pub mod error;
mod load;
pub mod model;
mod validate;
pub use error::ConfigError;
pub use model::{
    Config, Encrypt, Facility, Fragmenter, General, Heartbeat, KEY_LEN, Log, LogLevel, LogSink,
    Monitor, Tunnel,
};
