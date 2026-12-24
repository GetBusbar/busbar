// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! S5: `date`, the SDK's calendar maths over the host's `now_s`, so no plugin keeps its own civil-date code.
//! The goldens are the plugins' own tests at origin/dev: busbar-auth-sigv4 9439196 (`amz_stamps`,
//! `parse_amz_date`), busbar-auth-oauth 9761243 (`retry_after_at` and its three HTTP-date forms) and
//! busbar-export-splunk (`rfc3339`, `parse_rfc3339_secs`).
#![cfg(feature = "date")]

use busbar_plugin_sdk::date::{
    self, DateTime, amz_date, civil_from_days, days_from_civil, imf_fixdate, parse_amz_date,
    parse_http_date, parse_rfc3339, retry_after, rfc3339, rfc3339_millis,
};

/// busbar-auth-sigv4 `amz_time_writes_what_format_wrote`.
#[test]
fn amz_date_writes_what_sigv4_wrote() {
    for (epoch, expected) in [
        (0_u64, "19700101T000000Z"),
        (59, "19700101T000059Z"),
        (86_399, "19700101T235959Z"),
        (951_782_400, "20000229T000000Z"),
        (4_102_444_800, "21000101T000000Z"),
        (253_402_300_799, "99991231T235959Z"),
        (253_402_300_800, "100000101T000000Z"),
    ] {
        let amz = amz_date(epoch);
        assert_eq!(amz, expected, "{epoch}");
        assert_eq!(
            date::amz_day(epoch),
            &expected[..expected.len() - 8],
            "{epoch}"
        );
    }
}

/// busbar-auth-sigv4 `parse_amz_date_refuses_every_non_digit_field`.
#[test]
fn parse_amz_date_refuses_what_sigv4_refused() {
    for bad in [
        "+0240101T000000Z",
        "-0240101T000000Z",
        " 0240101T000000Z",
        "2024010 T000000Z",
        "20240101T+00000Z",
        "20240101T00000 Z",
        "20240101T240000Z",
        "20240101T236000Z",
        "20240101T235960Z",
        "20240100T000000Z",
        "20240001T000000Z",
        "19691231T235959Z",
        "00000101T000000Z",
        "20240101t000000Z",
        "20240101T000000z",
        "20240101T000000Z ",
        "2024\u{e9}101T00000Z",
    ] {
        assert_eq!(parse_amz_date(bad), None, "{bad:?}");
    }
    assert_eq!(parse_amz_date("99991231T235959Z"), Some(253_402_300_799));
    assert_eq!(parse_amz_date("19700101T000001Z"), Some(1));
    for epoch in [0_u64, 951_782_400, 1_780_000_000, 253_402_300_799] {
        assert_eq!(parse_amz_date(&amz_date(epoch)), Some(epoch), "{epoch}");
    }
}

/// busbar-auth-oauth `retry_after_accepts_the_obsolete_http_date_forms`.
#[test]
fn retry_after_reads_the_three_http_date_forms_as_oauth_did() {
    let at = 784_111_777;
    for text in [
        "Sun, 06 Nov 1994 08:49:37 GMT",
        "Sunday, 06-Nov-94 08:49:37 GMT",
        "Sun Nov  6 08:49:37 1994",
    ] {
        assert_eq!(retry_after(text.as_bytes(), at - 7), Some(7), "{text}");
        assert_eq!(parse_http_date(text, at), Some(at), "{text}");
    }
    let in_2026 = 1_780_000_000;
    assert_eq!(
        retry_after(b"Saturday, 01-Jan-77 00:00:00 GMT", in_2026),
        Some(0)
    );
    assert_eq!(
        retry_after(b"Friday, 01-Jan-27 00:00:00 GMT", in_2026),
        Some(1_798_761_600 - in_2026)
    );
    for text in [
        "Sun, 06-Nov-94 08:49:37 GMT",
        "Sunday, 6-Nov-94 08:49:37 GMT",
        "Sunday, 06-Nov-1994 08:49:37 GMT",
        "Sunday, 06-Xxx-94 08:49:37 GMT",
        "Sun Nov 06 08:49:37 94",
        "Sun Feb 30 08:49:37 1994",
        "Xyz Nov  6 08:49:37 1994",
    ] {
        assert_eq!(retry_after(text.as_bytes(), 0), None, "{text}");
    }
}

/// busbar-auth-oauth `retry_after_dates_require_a_four_digit_year` and
/// `retry_after_dates_require_valid_calendar_and_syntax`.
#[test]
fn retry_after_checks_the_calendar_and_syntax_as_oauth_did() {
    assert_eq!(
        retry_after(b"Sat, 01 Jan 2000 00:00:00 GMT", 0),
        Some(946_684_800)
    );
    assert_eq!(retry_after(b"Sat, 01 Jan 10000 00:00:00 GMT", 0), None);
    for (text, now, delay) in [
        ("Tue, 29 Feb 2000 00:00:00 GMT", 951_782_399, 1),
        ("Sat, 31 Dec 2016 23:59:60 GMT", 1_483_228_799, 1),
        ("Wed, 31 Dec 1969 23:59:59 GMT", 1, 0),
    ] {
        assert_eq!(retry_after(text.as_bytes(), now), Some(delay), "{text}");
    }
    for text in [
        "Thu, 29 Feb 1900 00:00:00 GMT",
        "Wed, 29 Feb 2023 00:00:00 GMT",
        "Sat, 31 Apr 2021 00:00:00 GMT",
        "Sat, 01 Xxx 2000 00:00:00 GMT",
        "Day, 01 Jan 2000 00:00:00 GMT",
        "Sat 01 Jan 2000 00:00:00 GMT",
        "Sat, 1 Jan 2000 00:00:00 GMT",
        "Sat, 01 Jan 2000\t00:00:00 GMT",
        "Sat, 01 Jan 2000 0:00:00 GMT",
        "Sat, 01 Jan 2000 00:00:00:00 GMT",
        "Sat, 01 Jan 2000 00:00:00 GMT extra",
    ] {
        assert_eq!(retry_after(text.as_bytes(), 0), None, "{text}");
    }
    // delay-seconds as stated; one past u64 is the most there is.
    assert_eq!(retry_after(b" 120 ", 5), Some(120));
    assert_eq!(retry_after(b"99999999999999999999999", 0), Some(u64::MAX));
    assert_eq!(retry_after(b"-1", 0), None);
    assert_eq!(retry_after(b"", 0), None);
}

#[test]
fn imf_fixdate_writes_what_parse_http_date_reads() {
    assert_eq!(imf_fixdate(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT");
    assert_eq!(imf_fixdate(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert_eq!(imf_fixdate(951_782_400), "Tue, 29 Feb 2000 00:00:00 GMT");
    for secs in [0_u64, 59, 86_399, 951_782_400, 1_780_000_000, 4_102_444_800] {
        assert_eq!(parse_http_date(&imf_fixdate(secs), 0), Some(secs), "{secs}");
    }
}

/// busbar-export-splunk `rfc3339_round_trips_through_the_parser`, and the millisecond form it writes.
#[test]
fn rfc3339_writes_and_reads_utc_seconds() {
    for ts in [0, 1, 59, 86_399, 951_782_400, 1_700_000_000, 4_102_444_800] {
        assert_eq!(parse_rfc3339(&rfc3339(ts)), Some((ts, 0)), "{ts}");
        assert_eq!(
            parse_rfc3339(&rfc3339_millis(ts * 1000)),
            Some((ts, 0)),
            "{ts}"
        );
    }
    assert_eq!(rfc3339(1_700_000_000), "2023-11-14T22:13:20Z");
    assert_eq!(
        rfc3339_millis(1_700_000_000_123),
        "2023-11-14T22:13:20.123Z"
    );
    assert_eq!(
        rfc3339_millis(1_700_000_000_000),
        "2023-11-14T22:13:20.000Z"
    );
    assert_eq!(rfc3339(-1), "1969-12-31T23:59:59Z");
    assert!(rfc3339(i64::MAX).len() > 20);
    assert_eq!(parse_rfc3339("garbage"), None);
    assert_eq!(parse_rfc3339("2023-13-14T22:13:20.000Z"), None);
    assert_eq!(parse_rfc3339("2023-02-29T00:00:00Z"), None);
    assert_eq!(parse_rfc3339("2023-11-14T22:13:20Z junk"), None);
    assert_eq!(parse_rfc3339("2023-11-14T22:13:20.1234567891Z"), None);
    assert_eq!(
        parse_rfc3339("2023-11-14t23:13:20.5+01:00"),
        Some((1_700_000_000, 500_000_000))
    );
    assert_eq!(
        parse_rfc3339("2023-11-14T21:13:20.000000001-01:00"),
        Some((1_700_000_000, 1))
    );
}

#[test]
fn civil_days_round_trip_across_eras() {
    assert_eq!(civil_from_days(0), (1970, 1, 1));
    assert_eq!(civil_from_days(-1), (1969, 12, 31));
    assert_eq!(civil_from_days(11_016), (2000, 2, 29));
    assert_eq!(days_from_civil(2000, 3, 1), 11_017);
    assert_eq!(days_from_civil(1600, 1, 1), -135_140);
    for days in (-1_000_000_i64..1_000_000).step_by(997) {
        let (y, m, d) = civil_from_days(days);
        assert_eq!(days_from_civil(y, m, d), days, "{days}");
    }
    assert!(date::is_leap_year(2000) && !date::is_leap_year(1900) && date::is_leap_year(2024));
    assert_eq!(date::days_in_month(2023, 2), Some(28));
    assert_eq!(date::days_in_month(2024, 2), Some(29));
    assert_eq!(date::days_in_month(2024, 13), None);
    let t = DateTime::from_unix(1_700_000_000);
    assert_eq!(
        (t.year, t.month, t.day, t.hour, t.minute, t.second),
        (2023, 11, 14, 22, 13, 20)
    );
    assert_eq!(t.unix(), 1_700_000_000);
    assert!(t.is_valid(false));
    let leap = DateTime { second: 60, ..t };
    assert!(!leap.is_valid(false) && leap.is_valid(true));
}

/// The month before March of the first year there is saturates; it never overflows.
#[test]
fn the_first_year_saturates() {
    for month in [1, 2, 3, 12] {
        assert!(days_from_civil(i64::MIN, month, 1) < 0);
    }
}
