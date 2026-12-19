// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
#[path = "common/config.rs"]
mod config;
#[path = "common/paths.rs"]
mod paths;

use snoutwire::{
    AppError, Signals,
    runtime::{run, validate_config},
};
use snoutwire_config::Config;
use std::{net::UdpSocket, path::Path};
#[test]
fn runtime_rejects_missing_key_and_invalid_datagram_limits() {
    let mut config = Config::default();
    assert!(validate_config(&config).is_err());
    config.encrypt.key_file = "/provisioned/session.key".into();
    assert!(validate_config(&config).is_ok());
    config.fragmenter.max_datagram = 65536;
    let error = validate_config(&config).expect_err("invalid datagram limit");
    assert_eq!(
        run(
            &config,
            Path::new("unused"),
            &Signals::default(),
            &mut Vec::new()
        ),
        Err(error)
    );
}

#[test]
fn startup_rejects_an_unreadable_key_before_binding() {
    let mut config = config::memory_config().expect("memory config");
    config.encrypt.key_file.set_extension("missing");
    assert!(matches!(
        run(
            &config,
            Path::new("unused"),
            &Signals::default(),
            &mut Vec::new()
        ),
        Err(AppError::Config(_))
    ));
}

#[test]
fn startup_propagates_a_udp_bind_failure() {
    let mut config = config::memory_config().expect("memory config");
    let socket = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).expect("bind");
    config.tunnel.listen = socket.local_addr().expect("local address");
    assert!(matches!(
        run(
            &config,
            Path::new("unused"),
            &Signals::default(),
            &mut Vec::new()
        ),
        Err(AppError::Io(_))
    ));
}
