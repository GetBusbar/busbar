// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

const S: Duration = Duration::from_secs(1);

#[test]
fn full_jitter_doubles_to_the_cap_and_never_waits_under_the_floor() {
    let b = Backoff::new(S, 8 * S);
    assert_eq!(b.ceiling(1), S);
    assert_eq!(b.ceiling(2), 2 * S);
    assert_eq!(b.ceiling(3), 4 * S);
    assert_eq!(b.ceiling(4), 8 * S, "the cap");
    assert_eq!(b.ceiling(40), 8 * S, "no overflow past the cap");
    for n in 1..8 {
        assert_eq!(
            b.delay(n, 0.0),
            FLOOR,
            "a zero draw waits the floor, never spins"
        );
        assert_eq!(b.delay(n, 1.0), b.ceiling(n));
        let mid = b.delay(n, 0.5);
        assert!(mid >= FLOOR && mid <= b.ceiling(n), "{mid:?}");
    }
}

#[test]
fn full_jitter_preserves_the_ceiling_at_the_largest_draw() {
    let backoff = Backoff::new(S, Duration::MAX);
    assert_eq!(backoff.delay(u32::MAX, 1.0), Duration::MAX);
    assert_eq!(backoff.delay(u32::MAX, 2.0), Duration::MAX);
    assert_eq!(backoff.delay(u32::MAX, 0.0), FLOOR);
    assert_eq!(backoff.delay(u32::MAX, f64::NAN), FLOOR);
    assert_eq!(backoff.delay(4, 0.5), 4 * S);

    let cap = Duration::from_secs(u64::MAX);
    assert_eq!(Backoff::new(cap, cap).delay(1, 1.0), cap);
}

#[test]
fn a_steady_retry_is_uniform_in_half_the_cap_to_the_cap() {
    let b = Backoff::new(S, 30 * S);
    assert_eq!(b.steady(0.0), 15 * S);
    assert_eq!(b.steady(1.0), 30 * S);
    assert!(b.steady(f64::NAN) >= 15 * S, "a broken draw stays bounded");
}

#[test]
fn a_spread_cadence_stays_within_its_band() {
    let every = 30 * S;
    assert_eq!(spread(every, 0.1, 0.0), 27 * S);
    assert_eq!(spread(every, 0.1, 1.0), 33 * S);
    assert_eq!(spread(every, 0.1, 0.5), every);
    assert_eq!(
        spread(Duration::ZERO, 0.1, 0.5),
        FLOOR,
        "never under the floor"
    );
}

#[test]
fn a_spread_cadence_saturates_at_the_duration_limit() {
    assert_eq!(spread(Duration::MAX, 0.0, 1.0), Duration::MAX);
    assert_eq!(spread(Duration::MAX, 1.5, 1.0), Duration::MAX);
    assert_eq!(spread(Duration::MAX, 1.5, 0.0), FLOOR);
    assert_eq!(spread(S, 1.5, 1.0), Duration::from_millis(2500));
    assert_eq!(spread(Duration::ZERO, f64::MAX, 1.0), FLOOR);
    assert_eq!(spread(S, f64::MAX, 0.5), S);
    assert_eq!(spread(S, f64::NAN, 0.5), FLOOR);
    assert_eq!(spread(30 * S, 0.1, f64::NAN), 27 * S);

    let every = Duration::from_secs(u64::MAX);
    assert_eq!(spread(every, 0.0, 0.5), every);
}

#[test]
fn the_os_draw_is_a_unit() {
    for _ in 0..64 {
        let u = unit();
        assert!((0.0..1.0).contains(&u), "{u}");
    }
}

#[test]
fn wide_ratio_backoff_keeps_doubling_until_its_cap() {
    let backoff = Backoff::new(Duration::from_nanos(1), Duration::from_secs(10));
    assert_eq!(backoff.ceiling(33), Duration::from_nanos(1_u64 << 32));
    assert_eq!(backoff.ceiling(35), backoff.cap);
    assert_eq!(backoff.ceiling(u32::MAX), backoff.cap);
    assert_eq!(
        Backoff::new(Duration::ZERO, Duration::MAX).ceiling(u32::MAX),
        FLOOR
    );
}
