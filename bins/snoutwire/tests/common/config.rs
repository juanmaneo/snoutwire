// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use super::paths::temp_dir;
use snoutwire_config::Config;
use std::io;
pub fn memory_config() -> io::Result<Config> {
    let mut config = Config::default();
    config.general.instance = "test".into();
    config.general.frame_pool = 1024;
    let dir = temp_dir("tunnel")?;
    config.encrypt.key_file = dir.join("key");
    std::fs::write(&config.encrypt.key_file, [0x71; 32])?;
    config.monitor.snapshot_path = dir.join("stats.json");
    config.monitor.interval_ms = 100;
    Ok(config)
}
