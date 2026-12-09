// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

const T0: u64 = 1_800_000_000;

#[test]
fn one_source_spraying_many_accounts_is_refused_after_twenty() {
    let policy = LoginLimitsPolicy::default();
    let mut t = SourceTable::default();
    for i in 0..20 {
        // 20 failures spread over 20 minutes would roll; keep them inside one window.
        t.reserve(ip("203.0.113.1"), &policy, false, T0 + i * 40)
            .expect("under the source ceiling");
    }
    assert_eq!(
        t.reserve(ip("203.0.113.1"), &policy, false, T0 + 800),
        Err(SourceRefusal::Failures(SourceBucket::V4(
            "203.0.113.1".parse().unwrap()
        )))
    );
    assert!(
        t.reserve(ip("203.0.113.2"), &policy, false, T0 + 800)
            .is_ok(),
        "another address is its own source"
    );
    assert!(
        t.reserve(ip("203.0.113.1"), &policy, false, T0 + 900 + 1)
            .is_ok(),
        "the window slides: the oldest failure aged out"
    );
}

#[test]
fn a_refunded_reservation_is_not_a_failure() {
    let policy = LoginLimitsPolicy::default();
    let mut t = SourceTable::default();
    for i in 0..40 {
        let ticket = t
            .reserve(ip("198.51.100.4"), &policy, false, T0 + i * 3)
            .expect("refunded attempts never accumulate");
        t.refund(&ticket);
    }
}

#[test]
fn the_submission_rate_is_capped_whatever_the_outcome() {
    let policy = LoginLimitsPolicy::default();
    let mut t = SourceTable::default();
    for _ in 0..30 {
        let ticket = t.reserve(ip("192.0.2.9"), &policy, false, T0).unwrap();
        t.refund(&ticket);
    }
    assert!(matches!(
        t.reserve(ip("192.0.2.9"), &policy, false, T0 + 30),
        Err(SourceRefusal::Submissions(_))
    ));
    assert!(t.reserve(ip("192.0.2.9"), &policy, false, T0 + 60).is_ok());
}

#[test]
fn ipv6_aggregates_cap_a_48_spread_over_many_64s() {
    let policy = LoginLimitsPolicy::default();
    let mut t = SourceTable::default();
    // 100 failures across 100 distinct /64s inside one /48: each /64 is far under 20.
    for i in 0..100u32 {
        let a = format!("2001:db8:1:{:x}::1", i);
        t.reserve(ip(&a), &policy, false, T0 + u64::from(i))
            .expect("under the /48 aggregate");
    }
    assert!(matches!(
        t.reserve(ip("2001:db8:1:ffff::1"), &policy, false, T0 + 200),
        Err(SourceRefusal::Failures(SourceBucket::V6(48, _)))
    ));
    assert!(
        t.reserve(ip("2001:db8:2::1"), &policy, false, T0 + 200)
            .is_ok(),
        "another /48 in the same /32 is still under the /32 aggregate"
    );
}

#[test]
fn the_tripped_alarm_tightens_source_limits() {
    let policy = LoginLimitsPolicy::default();
    let mut t = SourceTable::default();
    for _ in 0..5 {
        t.reserve(ip("203.0.113.50"), &policy, true, T0).unwrap();
    }
    assert!(
        matches!(
            t.reserve(ip("203.0.113.50"), &policy, true, T0),
            Err(SourceRefusal::Failures(_))
        ),
        "a quarter of 20 while the global alarm is tripped"
    );
    let mut s = SourceTable::default();
    for _ in 0..10 {
        let ticket = s.reserve(ip("203.0.113.51"), &policy, true, T0).unwrap();
        s.refund(&ticket);
    }
    assert!(
        matches!(
            s.reserve(ip("203.0.113.51"), &policy, true, T0),
            Err(SourceRefusal::Submissions(_))
        ),
        "a third of 30 submissions per minute"
    );
}

#[test]
fn key_table_is_bounded_and_never_evicts_a_throttled_key_first() {
    let policy = LoginLimitsPolicy::default();
    let mut t = SourceTable::default();
    for _ in 0..20 {
        t.reserve(ip("\x310.0.0.1"), &policy, false, T0).unwrap();
    }
    let mut refused = 0;
    // Enough newcomers that more than the shared bucket's submission budget arrive past the bound
    // (MAX_TRACKED - 2 own buckets beside 10.0.0.1 and the shared one's place).
    let past_bound = policy.source.submissions_per_minute + 10;
    for i in 0..(MAX_TRACKED as u32 + past_bound) {
        let a = std::net::Ipv4Addr::from(0x0b00_0000 + i);
        match t.reserve(IpAddr::V4(a), &policy, false, T0 + 1) {
            Ok(ticket) => t.refund(&ticket),
            // Past a table full of live sources, newcomers share one bucket (and its budget).
            Err(SourceRefusal::Submissions(SourceBucket::Shared)) => refused += 1,
            Err(e) => panic!("{a}: {e:?}"),
        }
    }
    assert!(refused > 0, "the newcomers past the bound share one budget");
    assert!(t.tracked() <= MAX_TRACKED);
    assert!(
        t.reserve(ip("\x310.0.0.1"), &policy, false, T0 + 2)
            .is_err(),
        "the throttled source survived the eviction"
    );
}

#[test]
fn the_global_alarm_trips_once_and_clears() {
    let mut g = GlobalAlarm::default();
    let mut changes = Vec::new();
    for i in 0..700 {
        if let Some(c) = g.failure(600, T0 + i / 20) {
            changes.push(c);
        }
    }
    assert_eq!(
        changes.len(),
        1,
        "one trip, not one per failure: {changes:?}"
    );
    assert!(matches!(changes[0], AlarmChange::Tripped(n) if n >= 600));
    assert_eq!(g.poll(600, T0 + 36), (true, None));
    assert_eq!(
        g.poll(600, T0 + 200),
        (false, Some(AlarmChange::Cleared)),
        "a quiet minute clears it"
    );
    assert_eq!(g.poll(600, T0 + 201), (false, None));
}

#[test]
fn the_outage_breaker_opens_after_five_outages_in_a_minute_for_thirty_seconds() {
    let mut b = Breaker::default();
    for i in 0..4 {
        assert!(!b.outage(T0 + i));
    }
    assert!(!b.open(T0 + 4));
    assert!(b.outage(T0 + 4), "the fifth outage opens it");
    assert!(b.open(T0 + 4 + 29));
    assert!(!b.open(T0 + 4 + 30));
    let mut slow = Breaker::default();
    for i in 0..10 {
        assert!(
            !slow.outage(T0 + i * 20),
            "spread over minutes it never opens"
        );
    }
}

#[test]
fn admin_door_counts_per_source_and_reports_the_real_retry_after() {
    let limit = LoginLimitsPolicy::default().admin;
    let mut a = AdminTable::default();
    let mut firsts = 0;
    for i in 0..50 {
        assert_eq!(a.throttled(ip("203.0.113.8"), limit, T0 + i), None);
        if a.refused(ip("203.0.113.8"), limit, T0 + i) {
            firsts += 1;
        }
    }
    assert_eq!(
        firsts, 1,
        "the refusal that spent the budget is reported once"
    );
    assert_eq!(
        a.throttled(ip("203.0.113.8"), limit, T0 + 100),
        Some(300 - 100),
        "Retry-After is when the oldest refusal leaves the window, not a fixed constant"
    );
    assert_eq!(a.throttled(ip("203.0.113.9"), limit, T0 + 100), None);
    assert_eq!(a.throttled(ip("203.0.113.8"), limit, T0 + 300), None);
}

#[test]
fn audit_is_first_in_window_within_a_budget_and_summarises_what_it_suppressed() {
    let mut g = AuditGate::default();
    let now = T0 - T0 % 60;
    assert!(
        g.admit("auth.login_throttled", "fp1", 900, AuditBudget::Shared, now)
            .record
    );
    assert!(
        !g.admit(
            "auth.login_throttled",
            "fp1",
            900,
            AuditBudget::Shared,
            now + 1
        )
        .record,
        "latched for the window"
    );
    for i in 0..59 {
        assert!(
            g.admit(
                "auth.login_throttled",
                &format!("k{i}"),
                900,
                AuditBudget::Shared,
                now + 2
            )
            .record
        );
    }
    let over = g.admit(
        "auth.login_throttled",
        "fresh",
        900,
        AuditBudget::Shared,
        now + 3,
    );
    assert!(!over.record, "the per-node budget is spent");
    let next = g.admit(
        "auth.login_failed",
        "fresh",
        900,
        AuditBudget::Shared,
        now + 61,
    );
    assert!(next.record);
    assert_eq!(
        next.summary,
        Some(2),
        "nothing goes silent: the suppressed count is written"
    );
}

/// The login audit budget is the rejections': sixty distinct rejection and throttle records in a
/// minute spend it, and a success record in that minute is still written.
#[test]
fn a_success_record_is_never_budgeted_against_rejections() {
    let mut g = AuditGate::default();
    let now = T0 - T0 % 60;
    for i in 0..30 {
        assert!(
            g.admit(
                "auth.login_throttled",
                &format!("t{i}"),
                60,
                AuditBudget::Shared,
                now
            )
            .record
        );
        assert!(
            g.admit(
                "auth.login_failed",
                &format!("f{i}"),
                60,
                AuditBudget::Shared,
                now
            )
            .record
        );
    }
    assert!(
        !g.admit(
            "auth.login_failed",
            "one-more",
            60,
            AuditBudget::Shared,
            now
        )
        .record,
        "the rejections' budget is spent"
    );
    assert!(
        g.admit(
            "auth.login_succeeded",
            "login:idp:alice",
            60,
            AuditBudget::Subject,
            now + 1
        )
        .record,
        "a success is written whatever the rejections spent"
    );
}

#[test]
fn an_account_throttled_for_more_than_four_consecutive_windows_is_sustained() {
    let mut s = Sustained::default();
    let w = 900;
    let mut fired = Vec::new();
    for window in 0..7u64 {
        for _ in 0..3 {
            if s.throttled("fp", w, T0 + window * w) {
                fired.push(window);
            }
        }
    }
    assert_eq!(fired.len(), 3, "once per window from the fifth: {fired:?}");
    let mut gap = Sustained::default();
    for window in [0u64, 1, 2, 4, 5, 6] {
        assert!(
            !gap.throttled("fp", w, T0 + window * w),
            "a gap resets the run"
        );
    }
}

#[test]
fn retry_after_is_the_method_window_in_whole_minutes_whichever_limiter_tripped() {
    let mut p = LoginLimitsPolicy::default();
    assert_eq!(p.retry_after_secs("any"), 900);
    p.per_method.insert(
        "short".into(),
        Limit {
            max: 2,
            window_secs: 61,
        },
    );
    p.per_method.insert(
        "long".into(),
        Limit {
            max: 2,
            window_secs: 86_400,
        },
    );
    assert_eq!(p.retry_after_secs("short"), 120);
    assert_eq!(p.retry_after_secs("long"), 900);
}

/// CODES-C4 (designer 2A): what the gate suppressed is written with no further record. The gate's
/// minute summary is taken once its minute has passed, by a sweep, with no other record admitted;
/// and only once.
#[test]
fn an_owed_summary_is_taken_without_another_record() {
    let mut g = AuditGate::default();
    let now = T0 - T0 % 60;
    assert!(
        g.admit("auth.login_throttled", "fp1", 900, AuditBudget::Shared, now)
            .record
    );
    assert!(
        !g.admit(
            "auth.login_throttled",
            "fp1",
            900,
            AuditBudget::Shared,
            now + 1
        )
        .record
    );
    assert_eq!(
        g.take_owed(now + 59).summary,
        None,
        "inside its minute nothing is owed yet"
    );
    assert_eq!(
        g.take_owed(now + 60).summary,
        Some(1),
        "the minute passed: the suppressed count is taken by the sweep"
    );
    assert_eq!(g.take_owed(now + 300).summary, None, "taken once");
}

/// CODES-C4 (designer 2A): a key's repeats are counted on its latch; once the key's window has
/// passed, a sweep takes the count (and the latch) with no further record of that key, once.
#[test]
fn a_keys_owed_count_is_taken_once_its_window_has_passed() {
    let mut g = AuditGate::default();
    let now = T0 - T0 % 60;
    for at in [now, now + 1, now + 2] {
        g.admit("exchange:idp#unbound", "alice", 60, AuditBudget::Shared, at);
    }
    assert!(
        g.take_owed(now + 59).keys.is_empty(),
        "a window still open owes nothing yet"
    );
    assert_eq!(
        g.take_owed(now + 60).keys,
        vec![("exchange:idp#unbound".to_string(), "alice".to_string(), 2)],
        "the expired window's two repeats are taken"
    );
    assert_eq!(g.latched, 0, "the expired latch left the gate");
    assert!(g.take_owed(now + 300).keys.is_empty(), "taken once");
}

/// CODES-C4 (designer 2A): a flood of distinct subjects never turns the gate's eviction into
/// unlimited rows or unlimited latches. With the gate full of open latches, every new subject is
/// counted under its action's one subject-less latch: fifty new subjects write one record, add one
/// latch, and count the other forty-nine.
#[test]
fn a_full_gate_counts_new_subjects_in_one_bucket_never_unlimited() {
    let mut g = AuditGate::default();
    // One window that outlasts the test; one seed record a minute, so the budget never holds one back.
    let window = 1 << 40;
    let start = T0 - T0 % 60;
    for n in 0..MAX_TRACKED as u64 {
        assert!(
            g.admit(
                "seed",
                &format!("s{n}"),
                window,
                AuditBudget::Shared,
                start + n * 60
            )
            .record
        );
    }
    assert_eq!(g.latched, MAX_TRACKED);
    let now = start + MAX_TRACKED as u64 * 60;
    let written = (0..50)
        .filter(|n| {
            g.admit(
                "flood",
                &format!("new-{n}"),
                window,
                AuditBudget::Shared,
                now + 1,
            )
            .record
        })
        .count();
    assert_eq!(written, 1, "one record for fifty new subjects");
    assert_eq!(
        g.latched,
        MAX_TRACKED + 1,
        "past the cap only the action's subject-less latch is added"
    );
    assert!(
        g.take_owed(u64::MAX)
            .keys
            .contains(&("flood".to_string(), String::new(), 49)),
        "the other forty-nine are counted in it"
    );
}

/// CODES-C4 (designer 2A, 14:55 point 1): a spent budget counts a key's refusal WITHOUT moving
/// that key's latch into the current window, so a flood of other subjects cannot buy a delay of
/// the row about the key under attack: once the budget returns, the key's next refusal writes its
/// row, carrying the count.
#[test]
fn an_attacked_keys_row_is_not_delayed_by_a_flood_of_other_subjects() {
    let mut g = AuditGate::default();
    let window = 900;
    let start = T0 - T0 % window + window;
    assert!(
        g.admit(
            "auth.login_throttled",
            "fp:b",
            window,
            AuditBudget::Shared,
            start - 60
        )
        .record,
        "the key's row in the window before"
    );
    for n in 0..60 {
        assert!(
            g.admit(
                "auth.login_throttled",
                &format!("fp:flood-{n}"),
                window,
                AuditBudget::Shared,
                start
            )
            .record
        );
    }
    assert!(
        !g.admit(
            "auth.login_throttled",
            "fp:b",
            window,
            AuditBudget::Shared,
            start
        )
        .record,
        "the budget is spent: counted, no row"
    );
    let next = g.admit(
        "auth.login_throttled",
        "fp:b",
        window,
        AuditBudget::Shared,
        start + 60,
    );
    assert!(next.record, "the budget returned: the key's row is written");
    assert_eq!(next.carried, 1, "carrying the refusal the budget held back");
}

/// CODES-C4 (designer 2A, 14:55 point 2): a latch never owns an unbounded subject. A subject longer
/// than 256 bytes is counted on its action's subject-less latch (never truncated into a key), so
/// 65,536 long subjects hold bounded bytes.
#[test]
fn long_subjects_hold_bounded_bytes() {
    let mut g = AuditGate::default();
    let window = 1 << 40;
    let start = T0 - T0 % 60;
    let long = "x".repeat(1_000);
    for n in 0..MAX_TRACKED as u64 {
        g.admit(
            "auth.login_failed",
            &format!("{long}{n}"),
            window,
            AuditBudget::Shared,
            start + n * 60,
        );
    }
    assert_eq!(
        g.latched, 1,
        "every long subject shares the subject-less latch"
    );
    assert!(
        g.latches
            .values()
            .flat_map(|subjects| subjects.keys())
            .all(|subject| subject.len() <= 256),
        "no latch owns a subject past 256 bytes"
    );
    assert!(
        g.take_owed(u64::MAX).keys.contains(&(
            "auth.login_failed".to_string(),
            String::new(),
            MAX_TRACKED as u64 - 1
        )),
        "the other long subjects are counted, never dropped"
    );
}

/// RATCHET-AUTH-LOCK (designer 1B, 17:16, ENFORCE-WORK-COUNTERS.md section 2): the node's audit
/// gates sit under ONE lock. The login gate and the token-exchange gate are two AuditGate values
/// (each its own latches, MAX_TRACKED and budget) inside the one Mutex the login guard holds; no
/// second Mutex of a gate, and no gate lock handed to `auth::exchange` as a parameter. Counted like
/// the request-path ratchet: production lines only (stop at the first `#[cfg(test)]`, skip `//`).
#[test]
fn the_audit_gates_sit_under_one_lock() {
    let mut named = Vec::new();
    for (file, text) in [
        (
            "auth/login_limits/mod.rs",
            include_str!("../login_limits/mod.rs"),
        ),
        (
            "auth/login_limits/node.rs",
            include_str!("../login_limits/node.rs"),
        ),
        ("auth/exchange.rs", include_str!("../exchange.rs")),
    ] {
        for (n, line) in text.lines().enumerate() {
            let t = line.trim_start();
            if t.starts_with("#[cfg(test)]") {
                break;
            }
            if t.starts_with("//") {
                continue;
            }
            if line.contains("Mutex<") && line.contains("AuditGate") {
                named.push(format!("{file}:{}", n + 1));
            }
        }
    }
    assert_eq!(
        named.len(),
        1,
        "one lock holds every audit gate of the node: {named:?}"
    );
}

// ---- FINISH-g4-plugin-login point 7: the source table is bounded hard --------------------------

/// The source table never holds more than `MAX_TRACKED` buckets, even when every new source is an
/// IPv6 address that would add three (its /64, /48 and /32).
#[test]
fn the_source_table_never_exceeds_its_bound() {
    let policy = LoginLimitsPolicy::default();
    let mut t = SourceTable::default();
    for i in 0..(MAX_TRACKED as u32 + 10) {
        // Every source in its own /32, so each brings three new buckets.
        let v6 = std::net::Ipv6Addr::from((u128::from(0x2001_0000u32 + i) << 96) | 1);
        let _ = t.reserve(IpAddr::V6(v6), &policy, false, T0);
        assert!(
            t.tracked() <= MAX_TRACKED,
            "source {i}: {} buckets tracked",
            t.tracked()
        );
    }
}

/// Eviction never yields an unlimited source: a source that spent its begin budget stays spent
/// while the table fills with live sources, and once the table is full a NEW source is judged in
/// the one shared bucket (so a flood of fresh addresses shares one budget) instead of evicting a
/// live one.
#[test]
fn a_full_source_table_never_evicts_a_live_source_and_judges_newcomers_together() {
    let policy = LoginLimitsPolicy::default();
    let budget = policy.source.submissions_per_minute;
    let mut t = SourceTable::default();
    let spent = ip("198.51.100.77");
    for _ in 0..budget {
        assert!(
            !t.begin(Some(spent), &policy, false, T0),
            "inside the budget"
        );
    }
    assert!(t.begin(Some(spent), &policy, false, T0), "spent");
    let fresh = |i: u32| Some(IpAddr::V4(std::net::Ipv4Addr::from(0x0b00_0000 + i)));
    for i in 0..(MAX_TRACKED as u32) {
        t.begin(fresh(i), &policy, false, T0 + 1);
    }
    assert!(t.tracked() <= MAX_TRACKED);
    assert!(
        t.begin(Some(spent), &policy, false, T0 + 2),
        "the spent source was not evicted into a fresh budget"
    );
    let newcomers = (0..(budget * 4))
        .filter(|&i| !t.begin(fresh(MAX_TRACKED as u32 + i), &policy, false, T0 + 2))
        .count();
    assert!(
        newcomers <= budget as usize,
        "{newcomers} newcomers admitted past a full table: they share one budget"
    );
}

/// FIX ROUND 6 A: with the shared budget spent, an exempt (node-wide) row is still written, an
/// account throttle row is latched per account and spends no shared count, and a record over its
/// budget is still the first of its window (it latches and is counted, so its warn is never hidden and never repeated).
#[test]
fn the_shared_budget_hides_no_exempt_or_account_row_and_the_first_still_latches() {
    let mut g = AuditGate::default();
    let now = T0 - T0 % 60;
    for i in 0..60 {
        assert!(
            g.admit(
                "auth.login_failed",
                &format!("s{i}"),
                60,
                AuditBudget::Shared,
                now
            )
            .record
        );
    }
    let over = g.admit(
        "auth.login_throttled",
        "source:203.0.113.9",
        60,
        AuditBudget::Shared,
        now,
    );
    assert!(!over.record, "the shared budget is spent");
    assert!(
        over.first,
        "but it is the first of its window: its warn follows"
    );
    let again = g.admit(
        "auth.login_throttled",
        "source:203.0.113.9",
        60,
        AuditBudget::Shared,
        now,
    );
    assert_eq!(
        (again.record, again.first),
        (false, false),
        "latched: counted, no second warn"
    );

    let node = g.admit(
        "auth.login_throttled",
        "source:node",
        60,
        AuditBudget::Exempt(ExemptSubject::Node),
        now,
    );
    assert_eq!(
        (node.record, node.first),
        (true, true),
        "a node ceiling's row is outside every budget"
    );
    // 2B-features 19:02 R2: an account lockout's row spends no count shared with other accounts:
    // its latch is per account, so the thirty-first (or any later) account's row is written too.
    for i in 0..31u32 {
        assert!(
            g.admit(
                "auth.login_throttled",
                &format!("fp:{i:08}"),
                900,
                AuditBudget::Subject,
                now
            )
            .record,
            "account row {i} is written: no other account's row hides it"
        );
    }
    let repeat = g.admit(
        "auth.login_throttled",
        "fp:00000000",
        900,
        AuditBudget::Subject,
        now,
    );
    assert_eq!(
        (repeat.record, repeat.first),
        (false, false),
        "one row per account per window: its latch"
    );
    let next = g.admit(
        "auth.login_failed",
        "s-next",
        60,
        AuditBudget::Shared,
        now + 60,
    );
    assert!(next.record, "a new minute renews the budget");
    assert_eq!(
        next.summary,
        Some(3),
        "every record held back is summarised"
    );
}

/// 2B-features 19:02 R1: THE LATCH TABLE IS BOUNDED. 70,000 distinct failing subjects in one
/// window (more than [`MAX_TRACKED`]) leave the gate's latch table at or under [`MAX_TRACKED`],
/// and a node row (exempt) of that window is still written, once.
#[test]
fn seventy_thousand_failing_subjects_in_one_window_keep_the_latch_table_bounded() {
    let mut g = AuditGate::default();
    let now = T0 - T0 % 900;
    for i in 0..70_000u32 {
        let _ = g.admit(
            "auth.login_failed",
            &format!("fp:{i:08x}"),
            900,
            AuditBudget::Shared,
            now,
        );
    }
    assert!(
        g.latched <= MAX_TRACKED,
        "the latch table holds {} latches, over {MAX_TRACKED}",
        g.latched
    );
    let tracked: usize = g.latches.values().map(|s| s.len()).sum();
    assert!(
        tracked <= MAX_TRACKED,
        "the latch maps hold {tracked} latches, over {MAX_TRACKED}"
    );
    let node = g.admit(
        "auth.login_throttled",
        "source:node",
        60,
        AuditBudget::Exempt(ExemptSubject::Node),
        now + 1,
    );
    assert!(node.record && node.first, "the node row is written");
    let again = g.admit(
        "auth.login_throttled",
        "source:node",
        60,
        AuditBudget::Exempt(ExemptSubject::Node),
        now + 2,
    );
    assert!(!again.record, "and once a minute");
}

/// 2B-features 19:02 R1 and R2 on dev's gate (20:15 P1): a gate full of live latches holds a new
/// rejection under its action's subject-less latch, but holds back neither a node-wide row (its
/// subjects are a fixed set: it latches) nor an account row (it spends no shared count: written
/// unlatched, and warned).
#[test]
fn a_full_gate_holds_back_no_node_row_and_no_account_row() {
    let mut g = AuditGate::default();
    let now = T0 - T0 % 900;
    for i in 0..MAX_TRACKED {
        assert!(
            g.admit(
                "auth.login_succeeded",
                &format!("p:{i:08x}"),
                900,
                AuditBudget::Subject,
                now
            )
            .record
        );
    }
    assert_eq!(g.latched, MAX_TRACKED, "the gate is full of live latches");
    let first = g.admit(
        "auth.login_throttled",
        "source:203.0.113.9",
        60,
        AuditBudget::Shared,
        now,
    );
    assert!(
        first.record && first.bucketed,
        "a rejection is held under the action's latch"
    );
    let held = g.admit(
        "auth.login_throttled",
        "source:203.0.113.10",
        60,
        AuditBudget::Shared,
        now,
    );
    assert!(!held.record && held.bucketed, "and counted there");
    let node = g.admit(
        "auth.login_throttled",
        "source:node",
        60,
        AuditBudget::Exempt(ExemptSubject::Node),
        now,
    );
    assert_eq!(
        (node.record, node.first, node.bucketed),
        (true, true, false),
        "the node row latches of its own though the gate is full"
    );
    let latched = g.latched;
    let account = g.admit(
        "auth.login_throttled",
        "fp:real",
        900,
        AuditBudget::Subject,
        now,
    );
    assert_eq!(
        (account.record, account.first, account.bucketed),
        (true, true, false),
        "the account row is written and warned"
    );
    assert_eq!(g.latched, latched, "unlatched: the table does not grow");
}

/// 2A-sec 21:44 g1: AN EXEMPT CALLER WITH A CALLER-DERIVED SUBJECT IS REFUSED. The exemption
/// (always latch, outside every budget) holds only because its subjects are a fixed set; a gate
/// full of live latches judges an exempt record about any other subject as a shared rejection:
/// held under its action's subject-less latch, so made-up subjects never grow the latch table.
#[test]
fn an_exempt_record_with_a_made_up_subject_is_bucketed_and_grows_no_latch() {
    let mut g = AuditGate::default();
    let now = T0 - T0 % 900;
    for i in 0..MAX_TRACKED {
        let _ = g.admit(
            "auth.login_succeeded",
            &format!("p:{i:08x}"),
            900,
            AuditBudget::Subject,
            now,
        );
    }
    let first = g.admit(
        "auth.login_throttled",
        "source:203.0.113.9",
        60,
        AuditBudget::Shared,
        now,
    );
    assert!(first.bucketed, "the action's subject-less latch is taken");
    let latched = g.latched;
    for i in 0..100u32 {
        let made_up = g.admit(
            "auth.login_throttled",
            &format!("source:198.51.100.{i}"),
            60,
            AuditBudget::Exempt(ExemptSubject::Node),
            now,
        );
        assert!(
            made_up.bucketed && !made_up.record,
            "exempt record {i} about a made-up subject was not judged as a shared rejection"
        );
    }
    assert_eq!(
        g.latched, latched,
        "exempt records about made-up subjects grew the latch table"
    );
}

/// 2A-sec 21:44 g1: the node begin ceiling's row names `source_principal("node")` and is latched
/// under its exempt subject: the two are one text, so the exemption holds for that row.
#[test]
fn the_node_ceiling_principal_is_its_exempt_subject() {
    assert_eq!(
        crate::cold::auth::login::source_principal("node"),
        ExemptSubject::Node.subject()
    );
}

/// 2B-features G2: A FULL GATE EVICTS EXPIRED LATCHES EVEN WHEN THE SUBJECT-LESS LATCH EXISTS. A
/// gate filled in one minute, whose action's subject-less latch was taken then, meets a new subject
/// two minutes later with every latch expired: the expired latches go and the new subject latches
/// under its own key, instead of being held under the subject-less latch until a sweep.
#[test]
fn a_full_gate_evicts_expired_latches_though_the_subject_less_latch_exists() {
    let mut g = AuditGate::default();
    let now = T0 - T0 % 60;
    for i in 0..MAX_TRACKED {
        let _ = g.admit(
            "auth.login_succeeded",
            &format!("p:{i:08x}"),
            60,
            AuditBudget::Subject,
            now,
        );
    }
    let held = g.admit(
        "auth.login_throttled",
        "source:203.0.113.9",
        60,
        AuditBudget::Shared,
        now,
    );
    assert!(
        held.bucketed,
        "full of live latches: held under the action's latch"
    );
    assert!(
        g.holds("auth.login_throttled", ""),
        "the subject-less latch exists"
    );
    let later = g.admit(
        "auth.login_throttled",
        "source:203.0.113.10",
        60,
        AuditBudget::Shared,
        now + 120,
    );
    assert!(
        later.record && !later.bucketed,
        "every latch expired: the new subject latches under its own key"
    );
    assert!(
        g.latched < MAX_TRACKED,
        "the expired latches were evicted: {} held",
        g.latched
    );
}

/// MAX_SUBJECT (256): a subject of exactly 256 bytes owns its own latch; one of 257 bytes, on a
/// fresh gate with budget to spare, is counted on its action's subject-less latch instead.
#[test]
fn an_audit_subject_of_max_subject_bytes_owns_a_latch_and_one_byte_more_is_bucketed() {
    assert_eq!(MAX_SUBJECT, 256);
    let now = T0 - T0 % 60;
    let at = "s".repeat(MAX_SUBJECT);
    let mut g = AuditGate::default();
    let decision = g.admit("auth.login_throttled", &at, 900, AuditBudget::Shared, now);
    assert!(decision.record && !decision.bucketed, "256 bytes are keyed");
    let held = &g.latches["auth.login_throttled"];
    assert!(
        held.contains_key(&at),
        "the 256-byte subject owns its latch"
    );
    assert!(!held.contains_key(""));

    let over = "s".repeat(MAX_SUBJECT + 1);
    let mut g = AuditGate::default();
    let decision = g.admit("auth.login_throttled", &over, 900, AuditBudget::Shared, now);
    assert!(decision.record, "still recorded, never dropped");
    assert!(decision.bucketed, "257 bytes go to the subject-less latch");
    let held = &g.latches["auth.login_throttled"];
    assert!(
        !held.contains_key(&over),
        "the 257-byte subject owns no latch"
    );
    assert!(held.contains_key(""), "the subject-less latch holds it");
}

/// LIM-BREAKER_OUTAGES: four plugin outages inside a minute leave the method's breaker closed; the
/// fifth opens it.
#[test]
fn breaker_outages_four_do_not_open_and_the_fifth_does() {
    assert_eq!(BREAKER_OUTAGES, 5);
    let mut b = Breaker::default();
    for i in 0..4 {
        assert!(!b.outage(T0 + i), "outage {} does not open it", i + 1);
    }
    assert!(!b.open(T0 + 4), "four outages: still closed");
    assert!(b.outage(T0 + 4), "the fifth outage opens it");
    assert!(b.open(T0 + 5));
}

/// LIM-BREAKER_WINDOW_SECS: outages count toward the breaker for exactly 60 seconds: a fifth at 59
/// seconds after the first opens it; a fifth at 60 seconds does not (the first has aged out).
#[test]
fn breaker_window_secs_counts_outages_inside_exactly_sixty_seconds() {
    let four = |b: &mut Breaker| {
        for at in [T0, T0 + 15, T0 + 30, T0 + 45] {
            assert!(!b.outage(at));
        }
    };
    let mut inside = Breaker::default();
    four(&mut inside);
    assert!(
        inside.outage(T0 + 59),
        "five outages inside 60 seconds open the breaker"
    );
    let mut outside = Breaker::default();
    four(&mut outside);
    assert!(
        !outside.outage(T0 + 60),
        "at 60 seconds the first outage has left the window: four, still closed"
    );
    assert!(!outside.open(T0 + 60));
}

/// LIM-DEFAULT_AGGREGATE_32: by default one IPv6 /32 admits 500 reserved failures across its /48s
/// and refuses the 501st as the /32 aggregate's.
#[test]
fn default_aggregate_32_admits_500_and_refuses_the_501st() {
    let policy = LoginLimitsPolicy::default();
    assert_eq!(policy.source.aggregate_32, 500);
    let mut t = SourceTable::default();
    // Ten /48s of 2001:db8::/32, fifty /64s each: one failure per /64, fifty per /48.
    for slash48 in 0..10u32 {
        for slash64 in 0..50u32 {
            let ip = ip(&format!("2001:db8:{slash48:x}:{slash64:x}::1"));
            t.reserve(ip, &policy, false, T0)
                .expect("under every ceiling of the hierarchy");
        }
    }
    let refused = t.reserve(ip("2001:db8:a:0::1"), &policy, false, T0);
    assert!(
        matches!(
            refused,
            Err(SourceRefusal::Failures(SourceBucket::V6(32, net)))
                if net == "2001:db8::".parse::<std::net::Ipv6Addr>().unwrap()
        ),
        "the 501st from a fresh /48 of the same /32 is refused by the /32 aggregate: {refused:?}"
    );
}

/// LIM-MAX_SUBJECT: a 256-byte subject owns its own audit latch; a 257-byte one is counted on its
/// action's subject-less latch, never truncated into a key.
#[test]
fn max_subject_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_SUBJECT, 256);
    let mut g = AuditGate::default();
    let at = T0 - T0 % 60;
    let fits = "s".repeat(256);
    let long = "s".repeat(257);
    let kept = g.admit("auth.login_failed", &fits, 60, AuditBudget::Shared, at);
    assert!(
        kept.record && !kept.bucketed,
        "a 256-byte subject is its own key"
    );
    assert!(g.latches["auth.login_failed"].contains_key(fits.as_str()));
    let shared = g.admit("auth.login_failed", &long, 60, AuditBudget::Shared, at);
    assert!(
        shared.bucketed,
        "a 257-byte subject is counted under the subject-less latch"
    );
    assert!(g.latches["auth.login_failed"].contains_key(""));
    assert!(!g.latches["auth.login_failed"].contains_key(long.as_str()));
}

/// LIM-SUSTAINED_WINDOWS: an account throttled in four consecutive windows is not yet sustained; in
/// the fifth it is.
#[test]
fn sustained_windows_holds_at_its_boundary() {
    assert_eq!(SUSTAINED_WINDOWS, 4);
    let mut s = Sustained::default();
    let w = 900;
    let start = T0 - T0 % w;
    for window in 0..4u64 {
        assert!(
            !s.throttled("fp", w, start + window * w),
            "window {}: not yet sustained",
            window + 1
        );
    }
    assert!(
        s.throttled("fp", w, start + 4 * w),
        "the fifth consecutive window is sustained"
    );
}

/// LIM-DEFAULT_GLOBAL_PER_MINUTE: by default (and with `auth.login_limits` absent) the node's global
/// alarm trips at 600 failures a minute: 599 do not trip it, the 600th does.
#[test]
fn default_global_per_minute_is_600() {
    let policy = LoginLimitsPolicy::default();
    assert_eq!(policy.global.failures_per_minute, 600);
    let resolved = crate::auth::login_limits::policy::resolve(
        None,
        &Default::default(),
        &crate::config::ClientAddressCfg::default(),
    )
    .expect("absent config resolves");
    assert_eq!(resolved.global.failures_per_minute, 600);
    let threshold = resolved.global.failures_per_minute;
    let mut alarm = GlobalAlarm::default();
    for n in 0..599u64 {
        assert_eq!(
            alarm.failure(threshold, T0 + n / 10),
            None,
            "failure {} in the minute does not trip it",
            n + 1
        );
    }
    assert_eq!(
        alarm.failure(threshold, T0 + 59),
        Some(AlarmChange::Tripped(600)),
        "the 600th failure in the minute trips it"
    );
}

/// LIM-RETRY_AFTER_MIN_SECS: a throttled sign-in's `Retry-After` is never under 60 seconds: a
/// method window of 0 or 1 second answers 60, 60 answers 60, and 61 rounds up to 120.
#[test]
fn retry_after_min_secs_holds_at_its_boundary() {
    let mut p = LoginLimitsPolicy::default();
    for (method, window_secs, want) in [
        ("zero", 0, 60),
        ("one", 1, 60),
        ("under", 59, 60),
        ("minute", 60, 60),
        ("over", 61, 120),
    ] {
        p.per_method.insert(
            method.into(),
            Limit {
                max: 3,
                window_secs,
            },
        );
        assert_eq!(
            p.retry_after_secs(method),
            want,
            "a {window_secs} s window answers Retry-After {want}"
        );
    }
}
