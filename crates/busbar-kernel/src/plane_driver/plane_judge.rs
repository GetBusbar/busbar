// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! JUDGE (IF §8.6 round 16, §12.1 `PlaneJudge`): "judge this destination for me". One process-wide judge over the
//! deployment's one [`DestJudge`] (the same guard every dial is judged by), without `DEST_EXPLAIN` and the address list:
//! no plane dials, so no pin set is handed back, and the
//! plane never learns a resolved address, the matched rule or another destination's state.
//!
//! A plane's JUDGE in the operator-infrastructure class never gets here: the session refuses it (BUSBAR-6014,
//! `port_session.rs`). A JUDGE that makes core resolve a name is the one thing a plane can do to the network
//! through JUDGE (a DNS lookup, never a connection), so each plane instance's lookups are rate limited: at most
//! [`LOOKUPS_PER_SECOND`] a second, in bursts of [`LOOKUP_BURST`], on top of the resolver's own bound on
//! lookups in flight. A lookup past the allowance is answered `DEST_UNRESOLVABLE` without asking the resolver,
//! counted ([`PlaneJudge::rate_refused`]) and reported as BUSBAR-7114.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use busbar_plugin_abi::plane::{
    DEST_ALLOWED, DEST_INTERNAL, DEST_NO_HOST, DEST_UNRESOLVABLE, JUDGE_REFUSE_PRIVATE,
    JUDGE_RESOLVE,
};

use crate::diagnostics::{PLANE_JUDGE_RATE_LIMITED, PLANE_JUDGE_UNAVAILABLE};
use crate::host_services::{Admitted, DestJudge};

/// The longest destination text a plane may ask about; longer answers `DEST_NO_HOST` without a lookup.
const MAX_DESTINATION: usize = 2_048;

/// The name lookups one plane instance may start each second, once its burst is spent.
pub const LOOKUPS_PER_SECOND: u32 = 64;

/// The name lookups one plane instance may start at once from a full allowance.
pub const LOOKUP_BURST: u32 = 128;

/// The plane instances whose allowance is tracked before idle ones (full again) are forgotten.
const MAX_TRACKED_INSTANCES: usize = 1_024;

/// One plane instance's lookup allowance: a token bucket refilled at [`LOOKUPS_PER_SECOND`].
struct Allowance {
    tokens: f64,
    at: Instant,
}

impl Allowance {
    /// The tokens held at `now`, never more than the burst.
    fn held(&self, now: Instant) -> f64 {
        let refill =
            now.saturating_duration_since(self.at).as_secs_f64() * f64::from(LOOKUPS_PER_SECOND);
        (self.tokens + refill).min(f64::from(LOOKUP_BURST))
    }
}

/// The judge of a plane's JUDGE intents.
#[derive(Clone)]
pub struct PlaneJudge {
    judge: Option<Arc<dyn DestJudge>>,
    /// BUSBAR-7108 latch, shared by clones: the deployment's one judge warns once.
    warned: Arc<AtomicBool>,
    /// Each plane instance's lookup allowance, by its runtime instance id.
    allowances: Arc<Mutex<HashMap<u64, Allowance>>>,
    /// The lookups refused for being past an allowance, shared by clones.
    refused: Arc<AtomicU64>,
    /// BUSBAR-7114 latch, shared by clones: warns once, later refusals log at debug.
    rate_warned: Arc<AtomicBool>,
}

impl PlaneJudge {
    #[must_use]
    pub fn new(judge: Arc<dyn DestJudge>) -> Self {
        Self::with(Some(judge))
    }

    /// No `DestJudge` installed: every destination answers `DEST_INTERNAL` (fail closed).
    #[must_use]
    pub fn unavailable() -> Self {
        Self::with(None)
    }

    fn with(judge: Option<Arc<dyn DestJudge>>) -> Self {
        Self {
            judge,
            warned: Arc::new(AtomicBool::new(false)),
            allowances: Arc::new(Mutex::new(HashMap::new())),
            refused: Arc::new(AtomicU64::new(0)),
            rate_warned: Arc::new(AtomicBool::new(false)),
        }
    }

    /// The lookups refused so far for being past a plane instance's allowance.
    #[must_use]
    pub fn rate_refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    /// Spends one lookup of `instance`'s allowance at `now`; `false` when it holds none.
    fn admit_lookup(&self, instance: u64, now: Instant) -> bool {
        let mut allowances = self
            .allowances
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if allowances.len() >= MAX_TRACKED_INSTANCES && !allowances.contains_key(&instance) {
            // An instance holding its full burst is indistinguishable from a new one: forget it.
            allowances.retain(|_, a| a.held(now) < f64::from(LOOKUP_BURST));
        }
        let allowance = allowances.entry(instance).or_insert(Allowance {
            tokens: f64::from(LOOKUP_BURST),
            at: now,
        });
        let held = allowance.held(now);
        allowance.at = now;
        if held >= 1.0 {
            allowance.tokens = held - 1.0;
            true
        } else {
            allowance.tokens = held;
            false
        }
    }

    /// The `JudgeAns` verdict (`DEST_*`) for `dest` in egress `class` under `flags` (`JUDGE_RESOLVE`,
    /// `JUDGE_REFUSE_PRIVATE`), with no lookup allowance applied. Pends only on DNS (`JUDGE_RESOLVE`), bounded by
    /// `deadline`: past it the answer is `DEST_UNRESOLVABLE`. Never fails.
    pub async fn judge(&self, dest: &str, class: u32, flags: u32, deadline: Instant) -> u32 {
        self.judged(None, dest, class, flags, deadline).await
    }

    /// [`judge`](Self::judge) for plane instance `instance`: a judgement that has to resolve a name spends one
    /// lookup of that instance's allowance, and past it answers `DEST_UNRESOLVABLE` without asking the resolver
    /// (counted, BUSBAR-7114). A judgement the name alone decides costs none.
    pub async fn judge_as(
        &self,
        instance: u64,
        dest: &str,
        class: u32,
        flags: u32,
        deadline: Instant,
    ) -> u32 {
        self.judged(Some(instance), dest, class, flags, deadline)
            .await
    }

    async fn judged(
        &self,
        instance: Option<u64>,
        dest: &str,
        class: u32,
        flags: u32,
        deadline: Instant,
    ) -> u32 {
        let Some(judge) = &self.judge else {
            warn_unavailable(&self.warned);
            return DEST_INTERNAL;
        };
        if dest.len() > MAX_DESTINATION {
            return DEST_NO_HOST;
        }
        let refuse_private = flags & JUDGE_REFUSE_PRIVATE != 0;
        match judge.judge_name(dest, class, refuse_private) {
            Err(verdict) => return verdict_of(verdict),
            Ok(()) if flags & JUDGE_RESOLVE == 0 => return DEST_ALLOWED,
            Ok(()) => {}
        }
        if let Some(instance) = instance {
            if !self.admit_lookup(instance, super::timing::traced_now()) {
                self.refused.fetch_add(1, Ordering::Relaxed);
                metrics::counter!(crate::snapshot::PLANE_JUDGE_RATE_LIMITED_TOTAL).increment(1);
                warn_rate_limited(&self.rate_warned);
                return DEST_UNRESOLVABLE;
            }
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        let done = Box::new(move |admitted: Admitted| {
            let _ = tx.send(admitted);
        });
        let admitted = match judge.judge(dest, class, refuse_private, done) {
            Some(admitted) => admitted,
            None => {
                let wait = deadline.saturating_duration_since(super::timing::traced_now());
                match tokio::time::timeout(wait, rx).await {
                    Ok(Ok(admitted)) => admitted,
                    _ => return DEST_UNRESOLVABLE,
                }
            }
        };
        match admitted {
            Ok(_) => DEST_ALLOWED,
            Err(refused) => verdict_of(refused.verdict),
        }
    }
}

/// BUSBAR-7114, once per judge (one per process): later refusals are the same condition and log at debug.
fn warn_rate_limited(logged: &AtomicBool) {
    if logged.swap(true, Ordering::Relaxed) {
        busbar_contract::diag_debug!(
            PLANE_JUDGE_RATE_LIMITED,
            "a plane instance is past its JUDGE lookup rate: lookup refused"
        );
    } else {
        busbar_contract::diag_warn!(
            PLANE_JUDGE_RATE_LIMITED,
            "a plane instance is past its JUDGE lookup rate ({LOOKUPS_PER_SECOND} a second, bursts of {LOOKUP_BURST}): lookups past it are refused (logged once per process)"
        );
    }
}

/// BUSBAR-7108, once per judge (one per process): later answers are the same condition and log at debug.
fn warn_unavailable(logged: &AtomicBool) {
    if logged.swap(true, Ordering::Relaxed) {
        busbar_contract::diag_debug!(
            PLANE_JUDGE_UNAVAILABLE,
            "no destination judge is installed: JUDGE answers internal"
        );
    } else {
        busbar_contract::diag_warn!(
            PLANE_JUDGE_UNAVAILABLE,
            "no destination judge is installed: every plane JUDGE answers internal"
        );
    }
}

/// A verdict this wire does not number is refused as internal, never allowed.
fn verdict_of(verdict: u64) -> u32 {
    u32::try_from(verdict).unwrap_or(DEST_INTERNAL)
}

#[cfg(test)]
#[path = "tests/plane_judge_tests.rs"]
mod tests;
