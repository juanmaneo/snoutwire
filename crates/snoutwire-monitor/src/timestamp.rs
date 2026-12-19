// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use snoutwire_core::NS_PER_SEC;

const SECS_PER_DAY: u64 = 86_400;
const SECS_PER_HOUR: u64 = 3_600;
const SECS_PER_MINUTE: u64 = 60;
const DAYS_FROM_CIVIL_ORIGIN_TO_UNIX_EPOCH: u64 = 719_468;
const DAYS_PER_ERA: u64 = 146_097;

// Every nanosecond of the input is kept: the text must order and merge with
// the `physical_ns` of the snapshot stamps and with hardware stamps without loss.
#[must_use]
pub fn format_timestamp(unix_ns: u64) -> String {
    let seconds = unix_ns / NS_PER_SEC;
    let nanos = unix_ns % NS_PER_SEC;
    let (year, month, day) = civil_from_days(seconds / SECS_PER_DAY);
    let second_of_day = seconds % SECS_PER_DAY;
    format!(
        "{year:04}{month:02}{day:02}-{:02}:{:02}:{:02}.{nanos:09}",
        second_of_day / SECS_PER_HOUR,
        second_of_day % SECS_PER_HOUR / SECS_PER_MINUTE,
        second_of_day % SECS_PER_MINUTE
    )
}

// Howard Hinnant's civil_from_days on a year that starts in March, so leap
// days fall at the end of the year; unix nanoseconds are never negative, so
// the era needs no floor division.
fn civil_from_days(days_since_epoch: u64) -> (u64, u64, u64) {
    let days = days_since_epoch + DAYS_FROM_CIVIL_ORIGIN_TO_UNIX_EPOCH;
    let era = days / DAYS_PER_ERA;
    let day_of_era = days - era * DAYS_PER_ERA;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    (year, month, day)
}
