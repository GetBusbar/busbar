// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The outcome window's counts against a direct scan of occupied seconds.

use std::collections::BTreeMap;

use super::{OutcomeBucket, OutcomeCounts, OutcomeWindow};

/// Counts per second without cumulative totals.
struct Model {
    by_second: BTreeMap<u64, (usize, usize)>,
    capacity: usize,
}

impl Model {
    fn push(&mut self, second: u64, is_error: bool) {
        let second = self
            .by_second
            .last_key_value()
            .map_or(second, |(&newest, _)| second.max(newest));
        let (total, errors) = self.by_second.entry(second).or_default();
        *total += 1;
        *errors += usize::from(is_error);
        if self.by_second.len() > self.capacity {
            self.by_second.pop_first();
        }
    }

    fn outcomes_in_window(&self, now: u64, window_s: u64) -> (usize, usize) {
        let start = now.saturating_sub(window_s);
        let (mut total, mut errors) = (0, 0);
        for (_, (second_total, second_errors)) in self.by_second.range(start..) {
            total += second_total;
            errors += second_errors;
        }
        (total, errors)
    }
}

/// A fixed pseudo-random sequence (xorshift): no clock, no entropy.
fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn counts_equal_the_per_second_walk() {
    // More than 1,024 distinct seconds occur, so the oldest buckets are evicted.
    let mut window = OutcomeWindow::new(1024);
    let mut model = Model {
        by_second: BTreeMap::new(),
        capacity: 1024,
    };
    let (mut state, mut second) = (0x9E37_79B9_7F4A_7C15_u64, 1_000_u64);
    for step in 0..5_000 {
        let roll = next(&mut state);
        // Several outcomes in one second, and now and then a pause.
        second += (roll >> 8) % 3 / 2 + u64::from(roll.is_multiple_of(97)) * 40;
        let recorded_second = if roll.is_multiple_of(17) {
            second - 5
        } else {
            second
        };
        let is_error = roll % 5 < 2;
        window.push(recorded_second, is_error);
        model.push(recorded_second, is_error);
        if step % 7 == 0 {
            for window_s in [0, 1, 30, 60, 600, u64::MAX] {
                assert_eq!(
                    window.outcomes_in_window(second, window_s),
                    model.outcomes_in_window(second, window_s),
                    "step {step}, window {window_s}"
                );
                // A read a little later than the newest outcome, and one far later.
                for later in [3, 1_000] {
                    assert_eq!(
                        window.outcomes_in_window(second + later, window_s),
                        model.outcomes_in_window(second + later, window_s),
                        "step {step}, window {window_s}, later {later}"
                    );
                }
            }
        }
    }
}

#[test]
fn clear_forgets_every_outcome_and_the_counts_start_again() {
    let mut window = OutcomeWindow::new(8);
    for second in 0..20u64 {
        window.push(second, second.is_multiple_of(2));
    }
    window.clear();
    assert_eq!(window.outcomes_in_window(20, 600), (0, 0));
    window.push(21, true);
    window.push(21, false);
    assert_eq!(window.outcomes_in_window(21, 600), (2, 1));
    assert_eq!(window.outcomes_in_window(21, 0), (2, 1));
}

#[test]
fn an_outcome_stamped_earlier_counts_in_the_newest_bucket_at_capacity() {
    let mut window = OutcomeWindow::new(2);
    window.push(80, false);
    window.push(100, false);
    window.push(90, true);
    assert_eq!(window.outcomes_in_window(100, 0), (2, 1));
    assert_eq!(window.outcomes_in_window(100, 20), (3, 1));
    assert_eq!(window.buckets.len(), 2);

    window.push(101, true);
    assert_eq!(window.outcomes_in_window(101, 21), (3, 2));
    assert_eq!(window.buckets.len(), 2);
}

#[test]
fn cumulative_counter_rollover_preserves_window_counts() {
    let mut window = OutcomeWindow::new(2);
    window.before_oldest = OutcomeCounts {
        total: u64::MAX - 1,
        errors: u64::MAX - 1,
    };
    window.buckets.push_back(OutcomeBucket {
        second: 10,
        through: OutcomeCounts {
            total: u64::MAX,
            errors: u64::MAX,
        },
    });

    window.push(10, true);
    assert_eq!(window.outcomes_in_window(10, 0), (2, 2));
    window.push(11, false);
    assert_eq!(window.outcomes_in_window(11, 1), (3, 2));
    assert_eq!(window.outcomes_in_window(11, 0), (1, 0));
    window.push(12, true);
    assert_eq!(window.outcomes_in_window(12, 2), (2, 1));
}

#[test]
fn a_failure_queued_during_recovery_applies_its_window_sample_after_recovery() {
    use super::{BreakerCell, BreakerCfg, BreakerState, FailureEffect};

    let cell = BreakerCell::new();
    let mut cfg = BreakerCfg::default();
    cfg.trip.min_requests = 1;
    cfg.trip.threshold = 1.0;
    let now = 100;
    assert!(cell.hard_down(now - 1, 1));
    let transition = cell.transition_guard();

    std::thread::scope(|scope| {
        let failure = scope.spawn(|| cell.record_failure(now, &cfg, None, 3600));
        let start = std::time::Instant::now();
        while cell.err_count() == 0 && start.elapsed() < std::time::Duration::from_secs(2) {
            std::thread::yield_now();
        }
        let counted = cell.err_count() == 1;
        cell.close_locked();
        drop(transition);

        assert!(counted, "the worker did not report the failure");
        assert_eq!(
            failure.join().expect("worker panicked"),
            FailureEffect::Tripped
        );
        assert!(matches!(cell.state(), BreakerState::Open { .. }));
        assert_eq!(cell.outcomes_in_window(now, 1), (1, 1));
    });
}

/// OUTCOME_WINDOW_BUCKET_CAPACITY is 1024: a cell that saw one outcome in each of 1024 distinct
/// seconds counts all 1024 in a window reaching back past the first; one more occupied second
/// drops the oldest, so the same unbounded window counts 1024, not 1025.
#[test]
fn a_cell_keeps_exactly_the_bucket_capacity_of_occupied_seconds() {
    assert_eq!(super::OUTCOME_WINDOW_BUCKET_CAPACITY, 1024);
    let capacity = u64::try_from(super::OUTCOME_WINDOW_BUCKET_CAPACITY).expect("fits");
    let at = super::BreakerCell::new();
    for second in 1..=capacity {
        at.record_success(second);
    }
    assert_eq!(at.outcomes_in_window(capacity, u64::MAX), (1024, 0));
    assert_eq!(
        at.outcomes_in_window(capacity, capacity - 1),
        (1024, 0),
        "the window from second 1 holds every outcome"
    );
    let over = super::BreakerCell::new();
    for second in 1..=capacity + 1 {
        over.record_success(second);
    }
    assert_eq!(
        over.outcomes_in_window(capacity + 1, u64::MAX),
        (1024, 0),
        "the 1025th occupied second evicts the first"
    );
    assert_eq!(
        over.outcomes_in_window(capacity + 1, capacity),
        (1024, 0),
        "second 1 is inside the window but no longer retained"
    );
}
