// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use snoutwire_monitor::format_timestamp;

const NS_PER_SEC: u64 = 1_000_000_000;

#[test]
fn epoch() {
    assert_eq!(format_timestamp(0), "19700101-00:00:00.000000000");
}

#[test]
fn leap_day_of_a_leap_year() {
    assert_eq!(
        format_timestamp(1_709_210_096 * NS_PER_SEC + 789_000_000),
        "20240229-12:34:56.789000000"
    );
    assert_eq!(
        format_timestamp(951_782_400 * NS_PER_SEC),
        "20000229-00:00:00.000000000"
    );
}

#[test]
fn century_without_leap_day() {
    assert_eq!(
        format_timestamp(4_107_542_400 * NS_PER_SEC),
        "21000301-00:00:00.000000000"
    );
    assert_eq!(
        format_timestamp((4_107_542_400 - 1) * NS_PER_SEC),
        "21000228-23:59:59.000000000"
    );
}

#[test]
fn end_of_year() {
    assert_eq!(
        format_timestamp(1_704_067_199 * NS_PER_SEC + 999_999_999),
        "20231231-23:59:59.999999999"
    );
    assert_eq!(
        format_timestamp(946_684_799 * NS_PER_SEC),
        "19991231-23:59:59.000000000"
    );
    assert_eq!(
        format_timestamp(1_704_067_200 * NS_PER_SEC),
        "20240101-00:00:00.000000000"
    );
}

#[test]
fn every_nanosecond_is_kept() {
    assert_eq!(format_timestamp(1), "19700101-00:00:00.000000001");
    assert_eq!(format_timestamp(999_999), "19700101-00:00:00.000999999");
    assert_eq!(format_timestamp(1_000_000), "19700101-00:00:00.001000000");
    assert_eq!(
        format_timestamp(NS_PER_SEC - 1),
        "19700101-00:00:00.999999999"
    );
    assert_eq!(format_timestamp(NS_PER_SEC), "19700101-00:00:01.000000000");
}

#[test]
fn beyond_32_bit_seconds_and_at_the_u64_limit() {
    assert_eq!(
        format_timestamp(2_147_483_648 * NS_PER_SEC),
        "20380119-03:14:08.000000000"
    );
    assert_eq!(format_timestamp(u64::MAX), "25540721-23:34:33.709551615");
}
