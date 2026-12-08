// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Row "unproven-path caps": the send budget of one path that is not verified.
//!
//! Why: a path is only an address a session named (PATH_TARGET) or one a datagram claimed to come from, and
//! nothing yet shows that anyone at that address wants traffic. Without a cap a session (or whoever drives
//! its far side) could point core's UDP port at an address that never answered and have core send it large
//! datagrams as fast as it likes: core would be the amplifier and its address the one the victim sees. Until
//! core itself has heard from the path and the session's proof was accepted (PATH_VERIFIED), every datagram
//! to it is at most [`UNPROVEN_MAX_DATAGRAM`] bytes and at most [`UNPROVEN_PER_SECOND`] of them leave in any
//! rolling second: enough for a reachability check, never enough to flood. The window is exact (no burst
//! beyond the cap, no reset that lets a second full burst ride on the first), it reads only the `now` it is
//! handed (no clock of its own), and a refused send costs nothing.

use std::time::{Duration, Instant};

use super::{SESSION_UNPROVEN_PER_SECOND, UNPROVEN_MAX_DATAGRAM, UNPROVEN_PER_SECOND};

/// How many sends the window holds: one slot per allowed send in the rolling second.
const SLOTS: usize = UNPROVEN_PER_SECOND as usize;

/// The rolling window.
const WINDOW: Duration = Duration::from_secs(1);

/// The send budget of ONE unverified path: a ring of the times of the last [`UNPROVEN_PER_SECOND`] allowed
/// sends. A send is allowed only when the oldest of them (the slot it would overwrite) is at least one second
/// old, so no rolling second ever holds more than the cap. Fixed size; no allocation per send.
pub struct UnprovenBudget {
    /// The time of each of the last `SLOTS` allowed sends (`None` = the slot was never used).
    sent: [Option<Instant>; SLOTS],
    /// The slot the next allowed send writes: the oldest one.
    next: usize,
}

impl UnprovenBudget {
    /// An empty budget: the full cap is available.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sent: [None; SLOTS],
            next: 0,
        }
    }
}

impl Default for UnprovenBudget {
    fn default() -> Self {
        Self::new()
    }
}

impl UnprovenBudget {
    /// May a datagram of `len` bytes go to this unverified path now? Counts it when it answers true. A verified
    /// path is not budgeted (its sends are the transport's congestion control's); a secured datagram is never
    /// sent to a path that is not the bound one, whatever the budget says.
    pub fn allow(&mut self, len: usize, now: Instant) -> bool {
        if len > UNPROVEN_MAX_DATAGRAM {
            return false;
        }
        let Some(slot) = self.sent.get_mut(self.next) else {
            return false;
        };
        // A `now` earlier than the recorded send saturates to zero elapsed: refused, never a free slot.
        if let Some(at) = *slot {
            if now.saturating_duration_since(at) < WINDOW {
                return false;
            }
        }
        *slot = Some(now);
        self.next = (self.next + 1) % SLOTS;
        true
    }
}

/// How many sends the session's window holds.
const SESSION_SLOTS: usize = SESSION_UNPROVEN_PER_SECOND as usize;

/// The send window of ONE session across all its unverified paths: at most [`SESSION_UNPROVEN_PER_SECOND`]
/// datagrams to unverified paths in any rolling second, on top of each path's own budget. The same exact ring
/// as [`UnprovenBudget`]; the caller asks [`Self::room`] before a path's budget counts the datagram and
/// [`Self::take`] once it is sent, so a datagram refused anywhere costs nothing here.
pub struct SessionWindow {
    /// The time of each of the last `SESSION_SLOTS` sends (`None` = never used).
    sent: [Option<Instant>; SESSION_SLOTS],
    /// The slot the next send writes: the oldest one.
    next: usize,
}

impl SessionWindow {
    /// An empty window: the full cap is available.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sent: [None; SESSION_SLOTS],
            next: 0,
        }
    }

    /// May one more datagram go to an unverified path at `now`? Counts nothing.
    #[must_use]
    pub fn room(&self, now: Instant) -> bool {
        match self.sent.get(self.next) {
            Some(Some(at)) => now.saturating_duration_since(*at) >= WINDOW,
            Some(None) => true,
            None => false,
        }
    }

    /// One datagram went to an unverified path at `now` (after [`Self::room`] said yes).
    pub fn take(&mut self, now: Instant) {
        if let Some(slot) = self.sent.get_mut(self.next) {
            *slot = Some(now);
            self.next = (self.next + 1) % SESSION_SLOTS;
        }
    }
}

impl Default for SessionWindow {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::UnprovenBudget;
    use crate::datagram::{UNPROVEN_MAX_DATAGRAM, UNPROVEN_PER_SECOND};

    #[test]
    fn an_oversize_datagram_is_refused_and_not_counted() {
        let t0 = Instant::now();
        let mut b = UnprovenBudget::new();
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
        let mut b = UnprovenBudget::new();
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
        let mut b = UnprovenBudget::new();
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

    /// The published rolling window is 1 s: with the cap spent at `t0`, a send one nanosecond short of a second
    /// later is refused and the send at exactly one second is allowed.
    #[test]
    fn window_is_exactly_its_published_value() {
        assert_eq!(super::WINDOW, Duration::from_secs(1));
        let t0 = Instant::now();
        let mut b = UnprovenBudget::new();
        for _ in 0..UNPROVEN_PER_SECOND {
            assert!(b.allow(1, t0));
        }
        assert!(
            !b.allow(1, t0 + Duration::from_secs(1) - Duration::from_nanos(1)),
            "one tick short of the window"
        );
        assert!(
            b.allow(1, t0 + Duration::from_secs(1)),
            "at exactly one second"
        );
    }

    #[test]
    fn a_refused_send_does_not_consume_budget() {
        let t0 = Instant::now();
        let mut b = UnprovenBudget::new();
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
