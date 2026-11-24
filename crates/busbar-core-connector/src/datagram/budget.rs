// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Row "unproven-path caps": the send budget of one path that is not verified.

use std::time::Instant;

use super::SendBudget;

/// The send budget of ONE unverified path.
pub struct UnprovenBudget {
    _private: (),
}

impl SendBudget for UnprovenBudget {
    fn allow(&mut self, _len: usize, _now: Instant) -> bool {
        false
    }
}

/// A fresh budget for a path made at `now` (the session's `Deps::new_budget`).
#[must_use]
pub fn new_budget(_now: Instant) -> Box<dyn SendBudget> {
    Box::new(UnprovenBudget { _private: () })
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::new_budget;
    use crate::datagram::{UNPROVEN_MAX_DATAGRAM, UNPROVEN_PER_SECOND};

    #[test]
    fn an_oversize_datagram_is_refused_and_not_counted() {
        let t0 = Instant::now();
        let mut b = new_budget(t0);
        assert!(!b.allow(UNPROVEN_MAX_DATAGRAM + 1, t0));
        assert!(!b.allow(usize::MAX, t0));
        // The refusals took nothing: the full per-second budget is still there, at exactly the cap size.
        for _ in 0..UNPROVEN_PER_SECOND {
            assert!(b.allow(UNPROVEN_MAX_DATAGRAM, t0));
        }
    }

    #[test]
    fn the_datagram_past_the_per_second_cap_within_one_second_is_refused() {
        let t0 = Instant::now();
        let mut b = new_budget(t0);
        let step = Duration::from_millis(10);
        let mut at = t0;
        for _ in 0..UNPROVEN_PER_SECOND {
            assert!(b.allow(1, at));
            at += step;
        }
        // Still inside one second of the first send: the (N+1)th is refused, and so is every retry.
        assert!(!b.allow(1, at));
        assert!(!b.allow(1, t0 + Duration::from_millis(999)));
    }

    #[test]
    fn after_the_window_passes_sends_are_allowed_again() {
        let t0 = Instant::now();
        let mut b = new_budget(t0);
        for _ in 0..UNPROVEN_PER_SECOND {
            assert!(b.allow(1, t0));
        }
        assert!(!b.allow(1, t0 + Duration::from_millis(500)));
        let t1 = t0 + Duration::from_secs(1);
        for _ in 0..UNPROVEN_PER_SECOND {
            assert!(b.allow(1, t1));
        }
        // The window rolled, it did not reset to a fresh burst on top: the new second is capped too.
        assert!(!b.allow(1, t1));
    }

    #[test]
    fn a_refused_send_does_not_consume_budget() {
        let t0 = Instant::now();
        let mut b = new_budget(t0);
        for _ in 0..UNPROVEN_PER_SECOND - 1 {
            assert!(b.allow(1, t0));
        }
        // Refusals (oversize) in between count for nothing ...
        for _ in 0..5 {
            assert!(!b.allow(UNPROVEN_MAX_DATAGRAM + 1, t0));
        }
        // ... so exactly one more send fits, then the cap holds.
        assert!(b.allow(1, t0));
        assert!(!b.allow(1, t0));
        // Refusals at the cap do not push the window either: one second after the first sends it opens.
        for _ in 0..5 {
            assert!(!b.allow(1, t0 + Duration::from_millis(900)));
        }
        assert!(b.allow(1, t0 + Duration::from_secs(1)));
    }
}
