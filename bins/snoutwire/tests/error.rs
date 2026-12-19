// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::io;

use snoutwire::AppError;
use snoutwire_config::ConfigError;
use snoutwire_core::CoreError;
use snoutwire_lane::WorkerError;
use snoutwire_monitor::MonitorError;

#[test]
fn sources_without_equality_are_kept_as_text() {
    let config = AppError::from(ConfigError::invalid("general.cores", "empty"));
    assert_eq!(
        config,
        AppError::Config("invalid value for general.cores: empty".to_owned())
    );
    assert_eq!(
        config.to_string(),
        "configuration error: invalid value for general.cores: empty"
    );

    let core = AppError::from(CoreError::PoolExhausted);
    assert_eq!(core, AppError::Core("frame pool exhausted".to_owned()));
    assert_eq!(core.to_string(), "core error: frame pool exhausted");

    let monitor = AppError::from(MonitorError::Io(io::Error::other("disk gone")));
    assert_eq!(
        monitor,
        AppError::Monitor("i/o error: disk gone".to_owned())
    );
    assert_eq!(monitor.to_string(), "monitor error: i/o error: disk gone");
    let format = serde_json::from_str::<u8>("x").expect_err("not a number");
    assert_eq!(
        AppError::from(MonitorError::Format(format)).to_string(),
        "monitor error: snapshot format error: expected value at line 1 column 1"
    );

    let io = AppError::from(io::Error::other("writer closed"));
    assert_eq!(io, AppError::Io("writer closed".to_owned()));
    assert_eq!(io.to_string(), "i/o error: writer closed");
}

#[test]
fn comparable_sources_are_wrapped_as_they_are() {
    let worker = WorkerError::WorkerPanicked {
        worker: "fragmenter",
        message: "boom".to_owned(),
    };
    let wrapped = AppError::from(worker.clone());
    assert_eq!(wrapped, AppError::Worker(worker));
    assert_eq!(
        wrapped.to_string(),
        "worker error: worker fragmenter panicked: boom"
    );
}

#[test]
fn own_variants_name_their_subject() {
    assert_eq!(
        AppError::Function {
            function: "fragmenter",
            reason: "no buffer".to_owned(),
        }
        .to_string(),
        "function fragmenter: no buffer"
    );
    assert_eq!(
        AppError::Heartbeat("peer unreachable".to_owned()).to_string(),
        "heartbeat error: peer unreachable"
    );

    assert_eq!(
        AppError::Log("cannot open `snout.log`: gone".to_owned()).to_string(),
        "log error: cannot open `snout.log`: gone"
    );
    let error = AppError::Config("bad".to_owned());
    assert_eq!(error.clone(), error);
}
