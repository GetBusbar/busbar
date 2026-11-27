// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Calendar maths over the host's clock (S5): the host hands a plugin `now_s` (Unix seconds) and nothing
//! else, so the proleptic-Gregorian date, the wire stamps a plugin writes (SigV4 `x-amz-date`, RFC 3339,
//! the HTTP IMF-fixdate) and the ones it reads (`Retry-After`, HTTP-date in its three RFC 9110 forms) live
//! here once instead of in every plugin. Pure arithmetic: no clock read, no dependency, no record.
//!
//! The day maths is Howard Hinnant's public-domain `days_from_civil` / `civil_from_days`. The parsers keep
//! the exact accept sets of the plugin code they replace (named on each), so a plugin that moves to them
//! keeps its behaviour byte for byte.

use std::fmt::Write as _;

/// Seconds in a civil day (no leap seconds: Unix time).
pub const SECS_PER_DAY: i64 = 86_400;

/// Days from 0000-03-01 to 1970-01-01 in the March-based era count.
const EPOCH_SHIFT: i64 = 719_468;
/// Days in a 400-year era.
const ERA_DAYS: i64 = 146_097;

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const WEEKDAYS_LONG: [&str; 7] = [
    "Sunday,",
    "Monday,",
    "Tuesday,",
    "Wednesday,",
    "Thursday,",
    "Friday,",
    "Saturday,",
];

/// Whether `year` is a Gregorian leap year.
#[must_use]
pub fn is_leap_year(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

/// The days of `month` (1-12) in `year`; `None` for a month out of range.
#[must_use]
pub fn days_in_month(year: i64, month: u32) -> Option<u32> {
    Some(match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 28 + u32::from(is_leap_year(year)),
        _ => return None,
    })
}

/// Days since 1970-01-01 to the civil date (`month` 1-12, `day` 1-31; not checked: see
/// [`days_in_month`]). Negative before the epoch. Saturates far outside any calendar a plugin reads.
#[must_use]
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let (month, day) = (i64::from(month), i64::from(day));
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era.saturating_mul(ERA_DAYS)
        .saturating_add(doe)
        .saturating_sub(EPOCH_SHIFT)
}

/// The civil date (year, month 1-12, day 1-31) of `days` since 1970-01-01.
#[must_use]
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days.saturating_add(EPOCH_SHIFT);
    let era = z.div_euclid(ERA_DAYS);
    let doe = z.rem_euclid(ERA_DAYS);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    // `month` is 1..=12 and `day` 1..=31 by construction.
    (
        year,
        u32::try_from(month).unwrap_or(1),
        u32::try_from(day).unwrap_or(1),
    )
}

/// A UTC civil date and time of day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DateTime {
    /// The proleptic-Gregorian year.
    pub year: i64,
    /// 1-12.
    pub month: u32,
    /// 1-31.
    pub day: u32,
    /// 0-23.
    pub hour: u32,
    /// 0-59.
    pub minute: u32,
    /// 0-59, or 60 for a leap second where the caller admits one ([`DateTime::is_valid`]).
    pub second: u32,
}

impl DateTime {
    /// The UTC date and time of Unix second `secs`.
    #[must_use]
    pub fn from_unix(secs: i64) -> Self {
        let days = secs.div_euclid(SECS_PER_DAY);
        let sod = u32::try_from(secs.rem_euclid(SECS_PER_DAY)).unwrap_or(0);
        let (year, month, day) = civil_from_days(days);
        Self {
            year,
            month,
            day,
            hour: sod / 3_600,
            minute: sod % 3_600 / 60,
            second: sod % 60,
        }
    }

    /// Its Unix second, by arithmetic alone (a second of 60 counts as the next minute's first). Check
    /// [`DateTime::is_valid`] first for a date that was read.
    #[must_use]
    pub fn unix(&self) -> i64 {
        days_from_civil(self.year, self.month, self.day)
            .saturating_mul(SECS_PER_DAY)
            .saturating_add(
                i64::from(self.hour) * 3_600 + i64::from(self.minute) * 60 + i64::from(self.second),
            )
    }

    /// A real calendar date and clock time; a second of 60 only when `leap_second`.
    #[must_use]
    pub fn is_valid(&self, leap_second: bool) -> bool {
        days_in_month(self.year, self.month).is_some_and(|n| (1..=n).contains(&self.day))
            && self.hour <= 23
            && self.minute <= 59
            && (self.second <= 59 || (leap_second && self.second == 60))
    }
}

/// Exactly `width` ASCII digits as a number; `None` for anything else (no sign, no space).
fn fixed_digits(text: &str, width: usize) -> Option<u32> {
    if text.len() == width && text.bytes().all(|b| b.is_ascii_digit()) {
        text.parse().ok()
    } else {
        None
    }
}

// --- SigV4 `x-amz-date` (ISO 8601 basic, UTC) ---

/// Append the SigV4 `x-amz-date` of `secs`: `YYYYMMDD'T'HHMMSS'Z'`. A year past 9999 widens (as
/// `{year:04}` does). Byte for byte busbar-auth-sigv4's `amz_stamps`.
pub fn push_amz_date(out: &mut String, secs: u64) {
    let t = DateTime::from_unix(i64::try_from(secs).unwrap_or(i64::MAX));
    let _ = write!(
        out,
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        t.year, t.month, t.day, t.hour, t.minute, t.second
    );
}

/// [`push_amz_date`] into a new `String`.
#[must_use]
pub fn amz_date(secs: u64) -> String {
    let mut out = String::with_capacity(16);
    push_amz_date(&mut out, secs);
    out
}

/// The SigV4 credential-scope date of `secs`: `YYYYMMDD`, the first field of [`amz_date`].
#[must_use]
pub fn amz_day(secs: u64) -> String {
    let t = DateTime::from_unix(i64::try_from(secs).unwrap_or(i64::MAX));
    let mut out = String::with_capacity(8);
    let _ = write!(out, "{:04}{:02}{:02}", t.year, t.month, t.day);
    out
}

/// An `x-amz-date` (`YYYYMMDD'T'HHMMSS'Z'`, exactly 16 ASCII bytes, every field plain digits) as Unix
/// seconds. `None` for any other shape, an impossible date, a second of 60, or a date before 1970.
/// The accept set of busbar-auth-sigv4's inbound `parse_amz_date`.
#[must_use]
pub fn parse_amz_date(text: &str) -> Option<u64> {
    let b = text.as_bytes();
    if b.len() != 16 || b[8] != b'T' || b[15] != b'Z' || !text.is_ascii() {
        return None;
    }
    let field = |from: usize, to: usize| fixed_digits(text.get(from..to)?, to - from);
    let t = DateTime {
        year: i64::from(field(0, 4)?),
        month: field(4, 6)?,
        day: field(6, 8)?,
        hour: field(9, 11)?,
        minute: field(11, 13)?,
        second: field(13, 15)?,
    };
    if t.year < 1970 || !t.is_valid(false) {
        return None;
    }
    u64::try_from(t.unix()).ok()
}

// --- RFC 3339 (UTC) ---

/// Append `secs` as RFC 3339 UTC: `YYYY-MM-DD'T'HH:MM:SS'Z'`.
pub fn push_rfc3339(out: &mut String, secs: i64) {
    let t = DateTime::from_unix(secs);
    let _ = write!(
        out,
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        t.year, t.month, t.day, t.hour, t.minute, t.second
    );
}

/// [`push_rfc3339`] into a new `String`.
#[must_use]
pub fn rfc3339(secs: i64) -> String {
    let mut out = String::with_capacity(20);
    push_rfc3339(&mut out, secs);
    out
}

/// Append Unix milliseconds `millis` as RFC 3339 UTC with three fraction digits:
/// `YYYY-MM-DD'T'HH:MM:SS.mmm'Z'` (busbar-export-splunk's event `ts` when given whole seconds × 1000).
pub fn push_rfc3339_millis(out: &mut String, millis: i64) {
    let t = DateTime::from_unix(millis.div_euclid(1_000));
    let _ = write!(
        out,
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        t.year,
        t.month,
        t.day,
        t.hour,
        t.minute,
        t.second,
        millis.rem_euclid(1_000)
    );
}

/// [`push_rfc3339_millis`] into a new `String`.
#[must_use]
pub fn rfc3339_millis(millis: i64) -> String {
    let mut out = String::with_capacity(24);
    push_rfc3339_millis(&mut out, millis);
    out
}

/// An RFC 3339 date-time (`YYYY-MM-DD'T'HH:MM:SS[.f{1,9}](Z|+HH:MM|-HH:MM)`, `T` and `Z` in either
/// case) as (Unix seconds, nanoseconds) in UTC. Strict: no leap second, no trailing bytes, at most nine
/// fraction digits.
#[must_use]
pub fn parse_rfc3339(text: &str) -> Option<(i64, u32)> {
    let b = text.as_bytes();
    if !text.is_ascii()
        || b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let t = DateTime {
        year: i64::from(fixed_digits(&text[0..4], 4)?),
        month: fixed_digits(&text[5..7], 2)?,
        day: fixed_digits(&text[8..10], 2)?,
        hour: fixed_digits(&text[11..13], 2)?,
        minute: fixed_digits(&text[14..16], 2)?,
        second: fixed_digits(&text[17..19], 2)?,
    };
    if !t.is_valid(false) {
        return None;
    }
    let mut rest = &text[19..];
    let mut nanos = 0_u32;
    if let Some(frac) = rest.strip_prefix('.') {
        let digits = frac.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 || digits > 9 {
            return None;
        }
        nanos = frac[..digits].parse::<u32>().ok()? * 10_u32.pow(9 - u32::try_from(digits).ok()?);
        rest = &frac[digits..];
    }
    let offset = match rest.as_bytes() {
        [b'Z' | b'z'] => 0,
        [sign @ (b'+' | b'-'), _, _, b':', _, _] => {
            let (hours, minutes) = (fixed_digits(&rest[1..3], 2)?, fixed_digits(&rest[4..6], 2)?);
            if hours > 23 || minutes > 59 {
                return None;
            }
            let offset = i64::from(hours * 3_600 + minutes * 60);
            if *sign == b'-' { -offset } else { offset }
        }
        _ => return None,
    };
    Some((t.unix() - offset, nanos))
}

// --- HTTP-date (RFC 9110 section 5.6.7) ---

/// Append `secs` as an IMF-fixdate: `Sun, 06 Nov 1994 08:49:37 GMT`.
pub fn push_imf_fixdate(out: &mut String, secs: u64) {
    let secs = i64::try_from(secs).unwrap_or(i64::MAX);
    let t = DateTime::from_unix(secs);
    let weekday = (secs.div_euclid(SECS_PER_DAY) + 4).rem_euclid(7);
    let _ = write!(
        out,
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        WEEKDAYS[usize::try_from(weekday).unwrap_or(0)],
        t.day,
        MONTHS[usize::try_from(t.month - 1).unwrap_or(0)],
        t.year,
        t.hour,
        t.minute,
        t.second
    );
}

/// [`push_imf_fixdate`] into a new `String`.
#[must_use]
pub fn imf_fixdate(secs: u64) -> String {
    let mut out = String::with_capacity(29);
    push_imf_fixdate(&mut out, secs);
    out
}

fn month_of(name: &str) -> Option<u32> {
    let at = MONTHS.iter().position(|m| *m == name)?;
    u32::try_from(at + 1).ok()
}

/// A checked date and `HH:MM:SS` clock (a second of 60 admitted) as Unix seconds, clamped to 0 before 1970.
fn http_epoch(year: u32, month: u32, day: u32, clock: &str) -> Option<u64> {
    let mut clock = clock.split(':');
    let t = DateTime {
        year: i64::from(year),
        month,
        day,
        hour: fixed_digits(clock.next()?, 2)?,
        minute: fixed_digits(clock.next()?, 2)?,
        second: fixed_digits(clock.next()?, 2)?,
    };
    if clock.next().is_some() || !t.is_valid(true) {
        return None;
    }
    if days_from_civil(t.year, t.month, t.day) < 0 {
        return Some(0);
    }
    u64::try_from(t.unix()).ok()
}

/// `Sun, 06 Nov 1994 08:49:37 GMT`.
fn imf(text: &str) -> Option<u64> {
    let mut parts = text.split(' ');
    let weekday = parts.next()?.strip_suffix(',')?;
    if !WEEKDAYS.contains(&weekday) {
        return None;
    }
    let day = fixed_digits(parts.next()?, 2)?;
    let month = month_of(parts.next()?)?;
    let year = fixed_digits(parts.next()?, 4)?;
    let clock = parts.next()?;
    if parts.next()? != "GMT" || parts.next().is_some() {
        return None;
    }
    http_epoch(year, month, day, clock)
}

/// `Sunday, 06-Nov-94 08:49:37 GMT`: a two-digit year more than 50 years ahead of `now_s` is the last
/// century's (RFC 9110 section 5.6.7).
fn rfc850(text: &str, now_s: u64) -> Option<u64> {
    let mut parts = text.split(' ');
    if !WEEKDAYS_LONG.contains(&parts.next()?) {
        return None;
    }
    let mut date = parts.next()?.split('-');
    let day = fixed_digits(date.next()?, 2)?;
    let month = month_of(date.next()?)?;
    let yy = fixed_digits(date.next()?, 2)?;
    if date.next().is_some() {
        return None;
    }
    let clock = parts.next()?;
    if parts.next()? != "GMT" || parts.next().is_some() {
        return None;
    }
    let this_year = DateTime::from_unix(i64::try_from(now_s).unwrap_or(i64::MAX)).year;
    let mut year = this_year - this_year % 100 + i64::from(yy);
    if year > this_year + 50 {
        year -= 100;
    }
    http_epoch(u32::try_from(year).ok()?, month, day, clock)
}

/// `Sun Nov  6 08:49:37 1994`: the day of the month space-padded to two characters.
fn asctime(text: &str) -> Option<u64> {
    let b = text.as_bytes();
    if !text.is_ascii() || b[3] != b' ' || b[7] != b' ' || b[10] != b' ' || b[19] != b' ' {
        return None;
    }
    if !WEEKDAYS.contains(&&text[..3]) {
        return None;
    }
    let month = month_of(&text[4..7])?;
    let day = match &b[8..10] {
        [b' ', d] if d.is_ascii_digit() => u32::from(d - b'0'),
        [a, d] if a.is_ascii_digit() && d.is_ascii_digit() => {
            u32::from(a - b'0') * 10 + u32::from(d - b'0')
        }
        _ => return None,
    };
    let year = fixed_digits(&text[20..], 4)?;
    http_epoch(year, month, day, &text[11..19])
}

/// An HTTP-date in any of RFC 9110's three forms (IMF-fixdate, obsolete RFC 850, asctime) as Unix seconds,
/// clamped to 0 before 1970; `now_s` places an RFC 850 two-digit year. A second of 60 is admitted. The
/// accept set of busbar-auth-oauth's `http_date` (origin/dev 9761243).
#[must_use]
pub fn parse_http_date(text: &str, now_s: u64) -> Option<u64> {
    match text.len() {
        29 => imf(text),
        24 => asctime(text),
        _ => rfc850(text, now_s),
    }
}

/// A `Retry-After` value (RFC 9110 section 10.2.3) as seconds from `now_s`: `delay-seconds` as stated
/// (saturating at `u64::MAX`), or an HTTP-date's distance from now (0 once passed). Surrounding
/// whitespace is ignored. busbar-auth-oauth's `retry_after_at`.
#[must_use]
pub fn retry_after(value: &[u8], now_s: u64) -> Option<u64> {
    let text = std::str::from_utf8(value).ok()?.trim();
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        return Some(text.parse().unwrap_or(u64::MAX));
    }
    parse_http_date(text, now_s).map(|at| at.saturating_sub(now_s))
}
