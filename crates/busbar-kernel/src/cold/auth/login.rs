// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold code for `auth::login` and `auth::login_limits`: refusal and audit text, the first sight of
//! a name the limiter keys once and then shares, and the capacity sweeps of the per-node limiter
//! tables, which run only when a table is full (the audit gate's also by the guard's sweep, once a
//! minute, and at shutdown).

use crate::auth::login_limits::node::{AdminTable, AuditGate, Latch, SourceTable, Sustained};
use crate::auth::login_limits::source::SourceBucket;

/// A name owned once, on its first sight: a self-serve key's provider, a method's outage breaker,
/// an audit latch or a throttled account.
#[cold]
pub(crate) fn owned_name(name: &str) -> String {
    name.to_owned()
}

/// How a per-source bucket is named in logs and audit (an address or `net/len`), spelled only when
/// a source is throttled.
#[cold]
pub(crate) fn source_label(bucket: &SourceBucket) -> String {
    match bucket {
        SourceBucket::V4(v4) => v4.to_string(),
        SourceBucket::V6(len, net) => format!("{net}/{len}"),
        SourceBucket::Shared => String::from("unattributed"),
    }
}

/// The audit principal of a throttled source.
#[cold]
pub(crate) fn source_principal(label: &str) -> String {
    format!("source:{label}")
}

/// The first outage of credential method `method` on this node: its breaker, keyed once by the
/// method's name and then shared, records the outage. Whether the breaker opened.
#[cold]
pub(crate) fn first_outage(
    breakers: &mut foldhash::HashMap<String, crate::auth::login_limits::node::Breaker>,
    method: &str,
    now: u64,
) -> bool {
    breakers.entry(owned_name(method)).or_default().outage(now)
}

/// A login step ran past core's deadline and was dropped, its offload permit released
/// (BUSBAR-4069: a login plugin is wedged and not returning).
#[cold]
pub(crate) fn step_deadline_passed(method: &str, op: &'static str, deadline: std::time::Duration) {
    crate::diagnostics::diag_warn!(
        crate::diagnostics::LOGIN_PLUGIN_DEADLINE_EXCEEDED,
        method = %method, op,
        "a login plugin did not answer within {deadline:?}; the step is dropped and its offload \
         permit released, and the sign-in is refused (503, retryable) rather than completed"
    );
}

/// `busbar_login_throttled_total{method,limiter}`: one throttled submission.
#[cold]
pub(crate) fn throttled_metric(method: &str, limiter: &'static str) {
    metrics::counter!(
        crate::auth::login_limits::LOGIN_THROTTLED_TOTAL,
        "method" => method.to_owned(),
        "limiter" => limiter
    )
    .increment(1);
}

impl SourceTable {
    /// The full table's sweep: drop the idle buckets (nothing is counted in them any more). A
    /// live bucket is never dropped: that would hand its source a fresh budget.
    #[cold]
    pub(crate) fn evict(&mut self, now: u64, window: u64) {
        self.buckets.retain(|_, b| {
            b.prune(now, window);
            !b.idle()
        });
    }
}

impl AdminTable {
    /// The full table's sweep: drop every source with no refusal inside the window.
    #[cold]
    pub(crate) fn evict(&mut self, now: u64, window_secs: u64) {
        self.buckets.retain(|_, b| {
            b.back()
                .is_some_and(|t| now.saturating_sub(*t) < window_secs)
        });
    }
}

impl AuditGate {
    /// The gate's sweep: remove every latch whose window has passed at `now`; answer those that
    /// owed a count, as `(action, subject, count)`.
    #[cold]
    pub(crate) fn take_expired(&mut self, now: u64) -> Vec<(String, String, u64)> {
        let mut owed = Vec::new();
        // The earliest end of a keyed latch kept: the gate's next sweep is due then (`evict_at`).
        let mut evict_at = u64::MAX;
        for (action, subjects) in &mut self.latches {
            subjects.retain(|subject, latch| {
                let open = now / latch.secs <= latch.window;
                if !open && latch.owed > 0 {
                    owed.push((action.clone(), subject.clone(), latch.owed));
                }
                if open && !subject.is_empty() {
                    evict_at = evict_at.min(latch.ends());
                }
                open
            });
        }
        self.latches.retain(|_, subjects| !subjects.is_empty());
        self.latched = self.latches.values().map(|subjects| subjects.len()).sum();
        self.evict_at = evict_at;
        owed
    }

    /// The first latch of `subject` under `action`.
    #[cold]
    pub(crate) fn first_latch(&mut self, action: &str, subject: &str, latch: Latch) {
        if !subject.is_empty() {
            self.evict_at = self.evict_at.min(latch.ends());
        }
        match self.latches.get_mut(action) {
            Some(subjects) => {
                subjects.insert(owned_name(subject), latch);
            }
            None => {
                let mut subjects = foldhash::HashMap::default();
                subjects.insert(owned_name(subject), latch);
                self.latches.insert(owned_name(action), subjects);
            }
        }
        self.latched += 1;
    }
}

impl Sustained {
    /// The full table's sweep: keep the accounts throttled in this window or the one before.
    #[cold]
    pub(crate) fn evict(&mut self, window: u64) {
        self.accounts
            .retain(|_, (w, _, _)| window.saturating_sub(*w) <= 1);
    }

    /// The first throttle of `fingerprint` in this table.
    #[cold]
    pub(crate) fn first_throttle(&mut self, fingerprint: &str, window: u64) {
        self.accounts
            .insert(owned_name(fingerprint), (window, 0, false));
    }
}
