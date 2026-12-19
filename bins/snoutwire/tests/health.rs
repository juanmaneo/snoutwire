// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use snoutwire::health::{Change, Health};

fn failure(reason: &str) -> Result<(), String> {
    Err(reason.to_owned())
}

fn success() -> Result<(), String> {
    Ok(())
}

#[test]
fn the_first_failure_of_a_streak_is_news_and_repeats_are_not() {
    let mut health = Health::default();
    assert_eq!(
        health.record(failure("disk full")),
        Some(Change::Failing("disk full"))
    );
    assert_eq!(health.record(failure("disk full")), None);
    assert_eq!(health.record(failure("disk full")), None);
    assert_eq!(health.failed, 3);
    assert_eq!(health.last_error.as_deref(), Some("disk full"));
}

#[test]
fn a_different_reason_is_news_within_a_streak() {
    let mut health = Health::default();
    assert_eq!(
        health.record(failure("disk full")),
        Some(Change::Failing("disk full"))
    );
    assert_eq!(
        health.record(failure("read-only")),
        Some(Change::Failing("read-only"))
    );
    assert_eq!(health.record(failure("read-only")), None);
    assert_eq!(health.failed, 3);
    assert_eq!(health.last_error.as_deref(), Some("read-only"));
}

#[test]
fn recovery_is_news_once_and_reports_the_streak_length() {
    let mut health = Health::default();
    assert_eq!(health.record(success()), None);
    assert_eq!(
        health.record(failure("gone")),
        Some(Change::Failing("gone"))
    );
    assert_eq!(health.record(failure("gone")), None);
    assert_eq!(
        health.record(success()),
        Some(Change::Recovered { after: 2 })
    );
    assert_eq!(health.record(success()), None);
    assert_eq!(health.failed, 2);
    assert_eq!(health.last_error.as_deref(), Some("gone"));
}

#[test]
fn a_failure_after_recovery_is_news_again_even_with_the_same_reason() {
    let mut health = Health::default();
    assert_eq!(
        health.record(failure("gone")),
        Some(Change::Failing("gone"))
    );
    assert_eq!(
        health.record(success()),
        Some(Change::Recovered { after: 1 })
    );
    assert_eq!(
        health.record(failure("gone")),
        Some(Change::Failing("gone"))
    );
    assert_eq!(health.failed, 2);
    assert!(format!("{health:?}").contains("failed: 2"));
}
