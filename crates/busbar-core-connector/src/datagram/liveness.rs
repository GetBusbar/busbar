// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Liveness of a datagram session (D-MEDIA-GENERIC-PATH G3): the bound path silent for [`SILENCE_LIMIT`] ends
//! the session. Generic: core counts only when it last received a datagram from the bound path's address on the
//! session's own port; it reads no packet and runs no check of its own. Pure state: every time is the caller's
//! `now`, no clock is read here.

use std::time::Instant;

use super::SILENCE_LIMIT;

/// The silence clock of one session's bound path. Starts at [`Liveness::new`], restarts on
/// [`rebound`](Liveness::rebound), is reset by every datagram [`heard`](Liveness::heard) from the bound path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Liveness {
    /// The last time the clock was (re)started: made, rebound, or a datagram heard from the bound path.
    last: Instant,
}

impl Liveness {
    /// A clock started at `now` (the session's own, from its creation).
    #[must_use]
    pub fn new(now: Instant) -> Self {
        Self { last: now }
    }

    /// A datagram from the bound path arrived.
    pub fn heard(&mut self, now: Instant) {
        // A datagram stamped earlier than the clock (a late hand-off) never winds it back.
        if now > self.last {
            self.last = now;
        }
    }

    /// The bound path changed (bind or rebind): the clock restarts.
    pub fn rebound(&mut self, now: Instant) {
        self.last = now;
    }

    /// The bound path has been silent past [`SILENCE_LIMIT`]: the session ends (close reason "liveness").
    #[must_use]
    pub fn expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last) >= SILENCE_LIMIT
    }

    /// When to look again (the session's next wake).
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        self.last.checked_add(SILENCE_LIMIT)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::Liveness;
    use crate::datagram::SILENCE_LIMIT;

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn red_a_bound_path_silent_past_the_limit_expires() {
        let t0 = Instant::now();
        let s = Liveness::new(t0);
        assert!(!s.expired(t0), "not expired when started");
        assert!(
            !s.expired(t0 + SILENCE_LIMIT - MS),
            "not expired just before the limit"
        );
        assert!(s.expired(t0 + SILENCE_LIMIT), "expired at the limit");
        assert!(s.expired(t0 + SILENCE_LIMIT * 4), "stays expired");
    }

    #[test]
    fn red_a_datagram_heard_just_before_the_limit_keeps_the_session_alive() {
        let t0 = Instant::now();
        let mut s = Liveness::new(t0);
        let heard = t0 + SILENCE_LIMIT - MS;
        s.heard(heard);
        assert!(!s.expired(t0 + SILENCE_LIMIT), "heard resets the clock");
        assert!(
            !s.expired(heard + SILENCE_LIMIT - MS),
            "alive until a full limit after the datagram"
        );
        assert!(
            s.expired(heard + SILENCE_LIMIT),
            "silent a full limit after the datagram expires"
        );
    }

    #[test]
    fn red_a_rebind_restarts_the_clock() {
        let t0 = Instant::now();
        let mut s = Liveness::new(t0);
        let bound = t0 + Duration::from_secs(20);
        s.rebound(bound);
        assert!(
            !s.expired(t0 + SILENCE_LIMIT),
            "the old path's silence does not count"
        );
        assert!(!s.expired(bound + SILENCE_LIMIT - MS));
        assert!(
            s.expired(bound + SILENCE_LIMIT),
            "the new path silent past the limit expires"
        );
    }

    #[test]
    fn red_the_deadline_is_the_last_heard_plus_the_limit() {
        let t0 = Instant::now();
        let mut s = Liveness::new(t0);
        assert_eq!(s.deadline(), Some(t0 + SILENCE_LIMIT), "from the start");
        let heard = t0 + Duration::from_secs(7);
        s.heard(heard);
        assert_eq!(
            s.deadline(),
            Some(heard + SILENCE_LIMIT),
            "after a datagram"
        );
        let bound = t0 + Duration::from_secs(9);
        s.rebound(bound);
        assert_eq!(s.deadline(), Some(bound + SILENCE_LIMIT), "after a rebind");
    }
}
