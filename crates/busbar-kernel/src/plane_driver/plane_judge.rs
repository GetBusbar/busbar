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
//! counted ([`PlaneJudge::rate_refused`], `busbar_plane_judge_rate_limited_total`), reported as BUSBAR-7114 and
//! audited as [`ACTION_RATE_LIMITED`] at most once a minute per instance, the row stating the repeats it held.
//! The allowance and its audit window are the instance's own atomics ([`JudgeAllowance`], made at instance
//! open): no lock and no map is taken on a JUDGE.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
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

/// The audit action of a JUDGE lookup refused past a plane instance's allowance (BUSBAR-7114).
pub const ACTION_RATE_LIMITED: &str = "plane_judge_rate_limited";

/// The monotonic nanoseconds one lookup of the allowance stands for.
const LOOKUP_NS: u64 = 1_000_000_000 / LOOKUPS_PER_SECOND as u64;

/// How far ahead of now the allowance may be spent: the burst, less the lookup being admitted.
const BURST_NS: u64 = (LOOKUP_BURST as u64 - 1) * LOOKUP_NS;

/// How often one plane instance writes a rate-limited audit row.
const AUDIT_EVERY_NS: u64 = 60_000_000_000;

/// ONE PLANE INSTANCE'S JUDGE lookup allowance and its audit window, made once at instance open and held by
/// that instance alone. The allowance is one word (a generic cell rate: the monotonic time by which every
/// lookup admitted so far is paid for), spent by compare-exchange; the audit window is two more. No lock.
pub struct JudgeAllowance {
    /// The monotonic nanoseconds by which the lookups admitted so far are paid for.
    paid_until: AtomicU64,
    /// The monotonic nanoseconds of the last audit row, plus one (0: none written yet).
    audited: AtomicU64,
    /// The refusals held (counted, no row) since the last audit row.
    held: AtomicU64,
    /// The audit row's resource head, `plane:<instance>`: operator configuration, never a destination.
    resource: Box<str>,
}

impl JudgeAllowance {
    /// A full allowance for the configured plane instance `instance`.
    #[must_use]
    pub fn new(instance: &str) -> Self {
        Self {
            paid_until: AtomicU64::new(0),
            audited: AtomicU64::new(0),
            held: AtomicU64::new(0),
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_macros,
                    reason = "construction: once per configured plane instance, sized by its configured name"
                )
            )]
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "construction: once per configured plane instance, sized by its configured name"
                )
            )]
            resource: format!("plane:{instance}").into_boxed_str(),
        }
    }

    /// Spends one lookup at monotonic `now_ns`; `false` when the allowance holds none (nothing is spent).
    fn admit(&self, now_ns: u64) -> bool {
        let mut seen = self.paid_until.load(Ordering::Relaxed);
        loop {
            let from = seen.max(now_ns);
            if from - now_ns > BURST_NS {
                return false;
            }
            match self.paid_until.compare_exchange_weak(
                seen,
                from + LOOKUP_NS,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(now_seen) => seen = now_seen,
            }
        }
    }

    /// A refusal at monotonic `now_ns`: `Some(n)` when its audit row is due, `n` the refusals held since the
    /// last row; `None` when this one is held (counted for the next row).
    fn audit_due(&self, now_ns: u64) -> Option<u64> {
        let last = self.audited.load(Ordering::Relaxed);
        let due = last == 0 || now_ns.saturating_sub(last - 1) >= AUDIT_EVERY_NS;
        if due
            && self
                .audited
                .compare_exchange(
                    last,
                    now_ns.saturating_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
        {
            return Some(self.held.swap(0, Ordering::Relaxed));
        }
        self.held.fetch_add(1, Ordering::Relaxed);
        None
    }
}

/// The judge of a plane's JUDGE intents.
#[derive(Clone)]
pub struct PlaneJudge {
    judge: Option<Arc<dyn DestJudge>>,
    /// BUSBAR-7108 latch, shared by clones: the deployment's one judge warns once.
    warned: Arc<AtomicBool>,
    /// The lookups refused for being past an allowance, shared by clones.
    refused: Arc<AtomicU64>,
    /// BUSBAR-7114 latch, shared by clones: warns once, later refusals log at debug.
    rate_warned: Arc<AtomicBool>,
    /// The writer of a rate-limited refusal's audit row, handed the row's resource.
    audit: fn(&str),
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
            refused: Arc::new(AtomicU64::new(0)),
            rate_warned: Arc::new(AtomicBool::new(false)),
            audit: audit_rate_limited,
        }
    }

    /// The rate-limited refusal's audit rows go to `audit` instead of the admin audit (a test's reader).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_audit(mut self, audit: fn(&str)) -> Self {
        self.audit = audit;
        self
    }

    /// The lookups refused so far for being past a plane instance's allowance.
    #[must_use]
    pub fn rate_refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    /// The `JudgeAns` verdict (`DEST_*`) for `dest` in egress `class` under `flags` (`JUDGE_RESOLVE`,
    /// `JUDGE_REFUSE_PRIVATE`), with no lookup allowance applied. Pends only on DNS (`JUDGE_RESOLVE`), bounded by
    /// `deadline`: past it the answer is `DEST_UNRESOLVABLE`. Never fails.
    pub async fn judge(&self, dest: &str, class: u32, flags: u32, deadline: Instant) -> u32 {
        self.judged(None, dest, class, flags, deadline).await
    }

    /// [`judge`](Self::judge) for the plane instance whose allowance is `allowance`, at the intent's monotonic
    /// reading `now_ns`: a judgement that has to resolve a name spends one lookup of it, and past it answers
    /// `DEST_UNRESOLVABLE` without asking the resolver (counted, BUSBAR-7114, audited at most once a minute per
    /// instance). A judgement the name alone decides costs none.
    pub async fn judge_as(
        &self,
        allowance: &JudgeAllowance,
        now_ns: u64,
        dest: &str,
        class: u32,
        flags: u32,
        deadline: Instant,
    ) -> u32 {
        self.judged(Some((allowance, now_ns)), dest, class, flags, deadline)
            .await
    }

    async fn judged(
        &self,
        allowance: Option<(&JudgeAllowance, u64)>,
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
        if let Some((allowance, now_ns)) = allowance {
            if !allowance.admit(now_ns) {
                self.rate_limited(allowance, now_ns);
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

    /// A lookup refused past `allowance` at `now_ns`, out of line: counted always, logged (BUSBAR-7114), and
    /// audited when the instance's audit window is due, the row stating the refusals held since its last.
    #[cold]
    fn rate_limited(&self, allowance: &JudgeAllowance, now_ns: u64) {
        self.refused.fetch_add(1, Ordering::Relaxed);
        metrics::counter!(crate::snapshot::PLANE_JUDGE_RATE_LIMITED_TOTAL).increment(1);
        warn_rate_limited(&self.rate_warned);
        if let Some(held) = allowance.audit_due(now_ns) {
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_macros,
                    reason = "cold refusal: at most one audit row per instance audit window, sized by the configured instance name and one counter"
                )
            )]
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "cold refusal: at most one audit row per instance audit window, sized by the configured instance name and one counter"
                )
            )]
            (self.audit)(&format!(
                "{}:BUSBAR-7114:suppressed={held}",
                allowance.resource
            ));
        }
    }
}

/// The admin audit row of a rate-limited JUDGE refusal: `resource` names the plane instance and the code,
/// never the destination it asked about.
fn audit_rate_limited(resource: &str) {
    crate::audit_ring::AUDIT.record_by(
        ACTION_RATE_LIMITED,
        resource,
        crate::audit_ring::OUTCOME_REJECTED,
        "system",
    );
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
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/plane_judge_tests.rs"]
mod tests;
