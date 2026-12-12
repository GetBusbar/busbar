// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The issuer's throttle (rc1's `serve::Throttle`, #359 SEC-L7): the library's fixed-window limiter for every
//! attempt but a registration, and the node's registration budget per source, so one anonymous caller spending its
//! share cannot close registration for every other one. A source is the peer's IPv4 address or IPv6 /48; a request
//! a proxy forwards (there is no trusted proxy to believe) and one with no peer share one budget. A refused
//! registration spends nothing.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Instant;

use oauth_as::{Attempt, AttemptOutcome, FixedWindowRateLimiter, RateLimitDecision, RateLimiter};

/// Registrations a window admits from one source: a real client registers once per install.
const PER_SOURCE: u64 = 10;
/// Registrations a window admits from the callers busbar cannot tell apart: the library's own default.
const UNATTRIBUTED: u64 = oauth_as::rate_limit::DEFAULT_CLIENT_REGISTRATION_CAPACITY;
/// The sources one window tracks; a new one is refused once this many are, until the window turns.
const SOURCES: usize = 4096;

/// Who a registration is charged to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Source {
    Unattributed,
    V4([u8; 4]),
    V6([u8; 6]),
}

impl Source {
    /// The source of a request from `peer`; `forwarded` when it carries a proxy's forwarding fields.
    pub(super) fn of(peer: Option<IpAddr>, forwarded: bool) -> Self {
        match peer.filter(|_| !forwarded) {
            Some(IpAddr::V4(v4)) => Self::V4(v4.octets()),
            Some(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
                Some(v4) => Self::V4(v4.octets()),
                None => {
                    let o = v6.octets();
                    Self::V6([o[0], o[1], o[2], o[3], o[4], o[5]])
                }
            },
            None => Self::Unattributed,
        }
    }

    fn ceiling(self) -> u64 {
        match self {
            Self::Unattributed => UNATTRIBUTED,
            Self::V4(_) | Self::V6(_) => PER_SOURCE,
        }
    }
}

/// The node's registration budget, one across the issuer's life.
#[derive(Default)]
pub(super) struct Registrations {
    state: Mutex<Window>,
}

#[derive(Default)]
struct Window {
    index: u64,
    admitted: BTreeMap<Source, u64>,
    in_flight: BTreeMap<Source, u64>,
}

impl Registrations {
    fn window(&self) -> std::sync::MutexGuard<'_, Window> {
        static START: OnceLock<Instant> = OnceLock::new();
        let mut w = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let elapsed = START.get_or_init(Instant::now).elapsed().as_secs();
        let index = elapsed / oauth_as::rate_limit::DEFAULT_WINDOW.as_secs().max(1);
        if w.index != index {
            w.index = index;
            w.admitted.clear();
        }
        w
    }

    fn check(&self) -> RateLimitDecision {
        let source = REGISTERING
            .try_with(|a| a.source)
            .unwrap_or(Source::Unattributed);
        let mut w = self.window();
        let admitted = w.admitted.get(&source).copied().unwrap_or(0);
        let in_flight = w.in_flight.get(&source).copied().unwrap_or(0);
        if admitted + in_flight >= source.ceiling() {
            return RateLimitDecision::Deny;
        }
        let untracked = admitted == 0 && in_flight == 0;
        if untracked && w.admitted.len() + w.in_flight.len() >= SOURCES {
            return RateLimitDecision::Deny;
        }
        match REGISTERING.try_with(|a| a.held.replace(true)) {
            Ok(false) => *w.in_flight.entry(source).or_insert(0) += 1,
            Ok(true) => {}
            Err(_) => *w.admitted.entry(source).or_insert(0) += 1,
        }
        RateLimitDecision::Allow
    }

    fn admitted(&self) {
        if let Ok(source) = REGISTERING.try_with(|a| a.source) {
            *self.window().admitted.entry(source).or_insert(0) += 1;
        }
    }

    fn release(&self, source: Source) {
        let mut w = self.window();
        if let Some(count) = w.in_flight.get_mut(&source) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                w.in_flight.remove(&source);
            }
        }
    }
}

/// The limiter the server asks.
pub(super) struct Throttle {
    pub(super) limiter: FixedWindowRateLimiter,
    pub(super) registrations: Arc<Registrations>,
}

impl RateLimiter for Throttle {
    fn check(&self, attempt: Attempt<'_>) -> RateLimitDecision {
        if let Attempt::ClientRegistration = attempt {
            return self.registrations.check();
        }
        self.limiter.check(attempt)
    }

    fn record(&self, attempt: Attempt<'_>, outcome: AttemptOutcome) {
        if let Attempt::ClientRegistration = attempt {
            if outcome == AttemptOutcome::Succeeded {
                self.registrations.admitted();
            }
            return;
        }
        self.limiter.record(attempt, outcome);
    }
}

tokio::task_local! {
    static REGISTERING: Answering;
}

/// One registration being answered: its source, and whether it holds an in-flight place (freed when it ends).
struct Answering {
    budget: Arc<Registrations>,
    source: Source,
    held: Cell<bool>,
}

impl Drop for Answering {
    fn drop(&mut self) {
        if self.held.get() {
            self.budget.release(self.source);
        }
    }
}

/// `answer` run as one registration from `source`, charged to `budget`.
pub(super) async fn registering<F: std::future::Future>(
    budget: &Arc<Registrations>,
    source: Source,
    answer: F,
) -> F::Output {
    let answering = Answering {
        budget: Arc::clone(budget),
        source,
        held: Cell::new(false),
    };
    REGISTERING.scope(answering, answer).await
}
