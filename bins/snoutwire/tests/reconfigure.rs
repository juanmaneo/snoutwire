// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
#[path = "common/config.rs"]
mod config;
#[path = "common/paths.rs"]
mod paths;
use snoutwire::{AppError, reconfigure::Reloader};
use snoutwire_config::LogLevel;
#[test]
fn invalid_reload_preserves_the_active_log_level() {
    let mut config = config::memory_config().expect("config");
    let file = paths::temp_dir("invalid-reload")
        .expect("directory")
        .join("config.toml");
    let mut reloader = Reloader::new(&file, config.clone());
    let valid_max = config.fragmenter.max_datagram;
    config.fragmenter.max_datagram = 0;
    config.log.level = LogLevel::Debug;
    std::fs::write(&file, toml::to_string(&config).expect("serialize config"))
        .expect("write invalid config");
    assert!(
        matches!(reloader.reload(), Err(AppError::Config(_))),
        "invalid datagram limits must reject the reload"
    );
    config.fragmenter.max_datagram = valid_max;
    std::fs::write(&file, toml::to_string(&config).expect("serialize config"))
        .expect("write corrected config");
    assert_eq!(
        reloader.reload().expect("reload corrected config").level,
        Some((LogLevel::Info, LogLevel::Debug)),
        "the rejected reload must not change the active log level"
    );
}

#[test]
fn only_log_level_reloads_and_restart_changes_remain_pending() {
    let mut config = config::memory_config().expect("config");
    let file = paths::temp_dir("reload").expect("dir").join("config.toml");
    let mut reloader = Reloader::new(&file, config.clone());
    assert_eq!(reloader.source(), file);
    config.log.level = LogLevel::Debug;
    config.fragmenter.max_datagram = 1280;
    std::fs::write(&file, toml::to_string(&config).expect("toml")).expect("write");
    let change = reloader.reload().expect("reload");
    assert_eq!(change.level, Some((LogLevel::Info, LogLevel::Debug)));
    assert_eq!(change.restart_needed, ["fragmenter"]);
    assert_eq!(
        reloader.reload().expect("reload").restart_needed,
        ["fragmenter"]
    );
}
