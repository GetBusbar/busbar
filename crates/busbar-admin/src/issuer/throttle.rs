// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Per-source registration rate limiting and fixed-window issuer throttling.
//!
//! Sources are keyed by peer IPv4 or IPv6 `/48`; forwarded or peerless requests share one
//! unattributed bucket so no anonymous caller can exhaust global registration capacity.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Instant;

use oauth_as::{Attempt, AttemptOutcome, FixedWindowRateLimiter, RateLimitDecision, RateLimiter};

const PER_SOURCE: u64 = 10;
const UNATTRIBUTED: u64 = oauth_as::rate_limit::DEFAULT_CLIENT_REGISTRATION_CAPACITY;
/// Max distinct sources tracked per window before new sources are rejected until window rollover.
const SOURCES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Source {
    Unattributed,
    V4([u8; 4]),
    V6([u8; 6]),
}

/// Whether `peer` is a loopback, private or link-local IPv4 address, or a loopback or unique-local IPv6 one.
fn is_near(peer: IpAddr) -> bool {
    match peer.to_canonical() {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
    }
}

impl Source {
    /// Only a peer on this host or network can be a proxy: any other peer is counted by its own address.
    pub(super) fn of(peer: Option<IpAddr>, forwarded: bool) -> Self {
        match peer.filter(|peer| !forwarded || !is_near(*peer)) {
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

impl Window {
    fn admits(&self, source: Source) -> bool {
        let admitted = self.admitted.get(&source).copied().unwrap_or(0);
        let in_flight = self.in_flight.get(&source).copied().unwrap_or(0);
        let tracked = admitted != 0 || in_flight != 0;
        admitted + in_flight < source.ceiling()
            && (tracked || self.admitted.len() + self.in_flight.len() < SOURCES)
    }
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
        if !w.admits(source) {
            return RateLimitDecision::Deny;
        }
        match REGISTERING.try_with(|a| a.held.replace(true)) {
            Ok(false) => *w.in_flight.entry(source).or_insert(0) += 1,
            Ok(true) => {}
            Err(_) => *w.admitted.entry(source).or_insert(0) += 1,
        }
        RateLimitDecision::Allow
    }

    /// Counts a client named by a new metadata document against `source`, as a registration is; `false` at its limit.
    pub(super) fn charge(&self, source: Source) -> bool {
        let mut w = self.window();
        let admits = w.admits(source);
        if admits {
            *w.admitted.entry(source).or_insert(0) += 1;
        }
        admits
    }

    busbar_engine::impl_one! {
        fn admitted(&self) { if let Ok(source) = REGISTERING.try_with(|a| a.source) { *self.window().admitted.entry(source).or_insert(0) += 1; } }
        fn release(&self, source: Source) { let mut w = self.window(); if let Some(count) = w.in_flight.get_mut(&source) { *count = count.saturating_sub(1); if *count == 0 { w.in_flight.remove(&source); } } }
    }
}

pub(super) struct Throttle {
    pub(super) limiter: FixedWindowRateLimiter,
    pub(super) registrations: Arc<Registrations>,
}

impl RateLimiter for Throttle {
    busbar_engine::impl_one! {
        fn check(&self, attempt: Attempt<'_>) -> RateLimitDecision { if let Attempt::ClientRegistration = attempt { return self.registrations.check(); } self.limiter.check(attempt) }
        fn record(&self, attempt: Attempt<'_>, outcome: AttemptOutcome) { if let Attempt::ClientRegistration = attempt { if outcome == AttemptOutcome::Succeeded { self.registrations.admitted(); } return; } self.limiter.record(attempt, outcome); }
    }
}

tokio::task_local! {
    static REGISTERING: Answering;
}

struct Answering {
    budget: Arc<Registrations>,
    source: Source,
    held: Cell<bool>,
}

impl Drop for Answering {
    busbar_engine::impl_one! { fn drop(&mut self) { if self.held.get() { self.budget.release(self.source); } } }
}

/// Runs `answer` under task-local registration attribution charged to `budget`.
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

#[cfg(test)]
mod fix1_source_tests {
    use super::Source;

    #[test]
    fn fix1_only_a_near_peer_is_taken_as_a_proxy() {
        let of = |peer: [u8; 4]| Source::of(Some(peer.into()), true);
        assert_eq!(of([203, 0, 113, 7]), Source::V4([203, 0, 113, 7]));
        assert_eq!(of([10, 0, 0, 1]), Source::Unattributed);
    }
}
