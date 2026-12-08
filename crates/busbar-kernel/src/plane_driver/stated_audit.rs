// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PLANE-STATED AUDIT LIMITER (FINISH-g5-agui, designer 2 binding point 1; designer 2B point 1).
//!
//! A plane states its refusals as AUDIT_REJECTED rows, and some of them are stated before any credential is
//! judged (a browser line's unlisted Origin, a body that does not parse): anyone who can reach the listener
//! would write one audit row per request. Every plane instance's stated rejected rows therefore pass the
//! kernel's AUDIT GATE (`auth::login_limits::node::AuditGate`, the login limiter's own, with its
//! per-minute budget and its hard bound on tracked latches): the first row of an identical (action, resource,
//! principal) in its window is written, outcome rejected, within the gate's budget of rows per minute; every
//! other is suppressed and counted, and the count is written as one [`ACTION_STATED_SUPPRESSED`] row (the
//! count's decimal text, under the gate's [`limiter_principal`]) once its minute has passed, ahead of the
//! gate's next stated rejected row, when the instance closes (its driver is dropped: a reload that retires it)
//! or at the node's stop ([`write_open_counts`], ahead of the stop's audit flushes), whichever comes first.
//! Nothing goes silent on a graceful close or stop: the rows written and the counts add up to the rows stated.
//! A kill (SIGKILL, a crash, an out-of-memory end) runs neither and loses the open counts: at most one minute
//! of repeats per gate, never a first row, which is written when it is stated.
//!
//! TWO GATES PER INSTANCE, chosen by one fact already in hand, whether the session has a verified principal:
//! [`BUDGET_ANONYMOUS`] for rows stated before any credential is judged or under the anonymous principal an open
//! chain admits a caller as (`native_chain::ANONYMOUS`), [`BUDGET_VERIFIED`] for rows about a verified principal.
//! Each has its own budget, latches and count, so an anonymous caller cycling resources and actions spends only
//! the anonymous budget and can never turn a verified principal's rejected row into a bare count.
//!
//! Kind-level: [`Stated`] wraps the books of every session the driver drives (`drive_session`), whatever the
//! plane, and only the rows the plane stated in its answers reach it ([`Books::stated`]). Applied and degraded
//! rows are not limited, nor is any row core writes about an admitted session. No row is dropped, stated or
//! core's own: before a pending admission is granted (its books hold no unit) a row the limiter lets through,
//! and every row core writes about the session ([`Books::audit`] on [`Stated`]: a media refusal, a walk that
//! failed after the answer, a media session's end), is written through the audit-only path, as an unbilled
//! request's is: one path (`write`) for both. A rejected row core writes before the grant (a media refusal)
//! costs the caller nothing, as a stated one does, so it passes the same limiter (`StatedAudits::stated`);
//! its lifecycle rows (opened, closed, walk failed: applied) pass through it unlimited.

use std::sync::{Arc, Mutex, PoisonError, Weak};

use busbar_plugin_sdk::plane::AUDIT_REJECTED;

use super::port_money::{write_audit, AuditRow};
use super::port_serve::Books;
use super::usage::{Ending, SessionUsage, UsageInvalid};
use super::{AuditSink, Checkpoint};
use crate::auth::login_limits::node::{AuditBudget, AuditGate};
use crate::auth::native_chain::ANONYMOUS;

/// The window an identical stated rejected row is written once in: the audit gate's minute.
pub const STATED_WINDOW_SECS: u64 = 60;

/// The action of the row that counts the stated rejected rows a gate suppressed.
pub const ACTION_STATED_SUPPRESSED: &str = "plane_audit_suppressed";

/// The limiter's name, the head of the count row's principal ([`limiter_principal`]): never a request's.
pub const LIMITER_PRINCIPAL: &str = "plane-audit-limiter";

/// The gate of rows stated with no verified principal (before any credential is judged).
pub const BUDGET_ANONYMOUS: &str = "anonymous";

/// The gate of rows stated about a verified principal.
pub const BUDGET_VERIFIED: &str = "verified";

/// The principal of the count row of `instance`'s `budget` gate: `plane-audit-limiter/<instance>/<budget>`,
/// the limiter's name as the login limiter's count row carries `login-limiter`.
#[must_use]
pub fn limiter_principal(instance: &str, budget: &str) -> String {
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_macros,
            reason = "cold: one String per suppressed-count row (at most one per gate per minute), sized by the configured instance name; the row owns its principal"
        )
    )]
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "cold: one String per suppressed-count row (at most one per gate per minute), sized by the configured instance name; the row owns its principal"
        )
    )]
    let principal = format!("{LIMITER_PRINCIPAL}/{instance}/{budget}");
    principal
}

/// One plane instance's stated-audit limiter: held by its driver for every request it serves.
pub struct StatedAudits {
    /// The instance's configured name: what the count rows name.
    instance: Arc<str>,
    /// The instance's audit chain: where the count rows go.
    sink: Arc<dyn AuditSink>,
    /// Rows stated with no verified principal ([`BUDGET_ANONYMOUS`]).
    anonymous: Mutex<AuditGate>,
    /// Rows stated about a verified principal ([`BUDGET_VERIFIED`]).
    verified: Mutex<AuditGate>,
    /// The node's clock in whole seconds.
    clock: fn() -> u64,
}

impl std::fmt::Debug for StatedAudits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StatedAudits")
            .field("instance", &self.instance)
            .finish_non_exhaustive()
    }
}

/// The node's monotonic clock in whole seconds.
fn monotonic_secs() -> u64 {
    crate::store::monotonic_ns() / 1_000_000_000
}

impl StatedAudits {
    /// The limiter of instance `instance`, writing its counts to `sink`, on the node's monotonic clock.
    #[must_use]
    pub fn new(instance: Arc<str>, sink: Arc<dyn AuditSink>) -> Self {
        Self::with_clock(instance, sink, monotonic_secs)
    }

    /// [`Self::new`] on `clock` (whole seconds; tests step it).
    #[must_use]
    pub fn with_clock(instance: Arc<str>, sink: Arc<dyn AuditSink>, clock: fn() -> u64) -> Self {
        Self {
            instance,
            sink,
            anonymous: Mutex::new(AuditGate::default()),
            verified: Mutex::new(AuditGate::default()),
            clock,
        }
    }

    /// One row the plane stated, under `principal` (`None` or `native_chain::ANONYMOUS` = anonymous): written to
    /// `books` unless it is a rejected row its gate suppresses; a count the gate hands back is written to `sink`
    /// first.
    fn stated(
        &self,
        books: &dyn Books,
        sink: &dyn AuditSink,
        row: &AuditRow,
        principal: Option<&str>,
    ) {
        if row.verdict != AUDIT_REJECTED {
            write(books, sink, row, principal);
            return;
        }
        // The one place a stated row's gate is chosen: no principal, or the anonymous subject every caller of an
        // open chain is admitted as (`native_chain::ANONYMOUS`, which `drive_session` hands on as `Some`), is the
        // anonymous gate; any other subject is a verified principal's.
        let (gate, budget, who) = match principal {
            Some(who) if who != ANONYMOUS => (&self.verified, BUDGET_VERIFIED, who),
            _ => (&self.anonymous, BUDGET_ANONYMOUS, ANONYMOUS),
        };
        let subject = crate::cold::plane_driver::stated_audit_subject(&row.resource, who);
        let now = (self.clock)();
        let decision = gate.lock().unwrap_or_else(PoisonError::into_inner).admit(
            &row.action,
            &subject,
            STATED_WINDOW_SECS,
            AuditBudget::Shared,
            now,
        );
        if let Some(count) = decision.summary {
            crate::cold::plane_driver::stated_audit_suppressed(
                &*self.sink,
                &self.instance,
                budget,
                count,
            );
        }
        if decision.record {
            write(books, sink, row, principal);
        }
    }
}

/// Every limiter a driver holds, weakly: what the node's stop walks ([`write_open_counts`]).
static OPEN: Mutex<Vec<Weak<StatedAudits>>> = Mutex::new(Vec::new());

impl StatedAudits {
    /// This limiter, registered where the node's stop finds it ([`write_open_counts`]): what a driver holds.
    #[must_use]
    pub fn register(self) -> Arc<Self> {
        let limiter = Arc::new(self);
        let mut open = OPEN.lock().unwrap_or_else(PoisonError::into_inner);
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "construction: once per driver open; the sweep is bounded by the configured plane instance count"
            )
        )]
        open.retain(|held| held.strong_count() > 0);
        open.push(Arc::downgrade(&limiter));
        limiter
    }

    /// Each gate's open count, taken and written as one count row per gate (none for a gate that suppressed
    /// nothing).
    fn write_counts(&self) {
        for (gate, budget) in [
            (&self.anonymous, BUDGET_ANONYMOUS),
            (&self.verified, BUDGET_VERIFIED),
        ] {
            let count = gate
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take_suppressed();
            if count > 0 {
                crate::cold::plane_driver::stated_audit_suppressed(
                    &*self.sink,
                    &self.instance,
                    budget,
                    count,
                );
            }
        }
    }
}

/// THE NODE'S STOP (`crates/busbar/src/root/shutdown.rs`, phase [3], after the settle cut and before the audit
/// queue's drain): the node is a process static and never drops its drivers, so every registered limiter's
/// open counts are written here, ahead of the stop's audit flushes. A limiter's own close then has nothing left
/// to write. A kill (SIGKILL, a crash, an out-of-memory end) runs neither: it loses the open counts, at most
/// one minute of repeats per gate.
pub fn write_open_counts() {
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "off-path: once per node stop, bounded by the configured plane instance count; the snapshot lets no lock be held while rows are written"
        )
    )]
    let open: Vec<Arc<StatedAudits>> = OPEN
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter_map(Weak::upgrade)
        .collect();
    for limiter in open {
        limiter.write_counts();
    }
}

/// THE CLOSE: the instance's limiter goes with its driver (a reload that retires the instance); the repeats
/// each gate still holds are written then as one count row per gate, so a burst followed by silence leaves no
/// count unwritten.
impl Drop for StatedAudits {
    fn drop(&mut self) {
        self.write_counts();
    }
}

/// A session's row, never dropped (a stated row the limiter let through, or one core writes): to `books` when
/// they write a row now; else (a pending admission not yet admitted: no unit, no money) through the audit-only
/// path, to `sink` under `principal`, as an unbilled request's row is written.
fn write(books: &dyn Books, sink: &dyn AuditSink, row: &AuditRow, principal: Option<&str>) {
    if books.holds_audit() {
        books.audit(row);
    } else if write_audit(sink, row, principal).is_err() {
        tracing::warn!(action = &*row.action, "a plane audit row was not accepted");
    }
}

/// The books a driven session runs on: `books`, with every row the plane states passed through its instance's
/// `limiter`; a row the books hold no unit for goes to `sink`, the instance's audit chain. `principal` is the
/// session's principal (`None`, or an open chain's `native_chain::ANONYMOUS`, = anonymous): rows of distinct
/// principals are distinct.
pub struct Stated<'a> {
    pub books: &'a dyn Books,
    pub limiter: &'a StatedAudits,
    pub sink: &'a dyn AuditSink,
    pub principal: Option<&'a str>,
}

impl Books for Stated<'_> {
    fn ended(&self, ending: Ending, usage: &SessionUsage) {
        self.books.ended(ending, usage);
    }

    /// A row core writes about the session, never dropped: on an admitted session's books, not limited; before
    /// the grant (no unit, the caller has paid nothing) through the instance's limiter, which bounds a rejected
    /// row as it bounds a stated one and writes every other row as stated (`write`).
    fn audit(&self, row: &AuditRow) {
        if self.books.holds_audit() {
            self.books.audit(row);
        } else {
            self.limiter
                .stated(self.books, self.sink, row, self.principal);
        }
    }

    /// [`Self::audit`] for a row the chain takes at once: on an admitted session's books, written now;
    /// before the grant, as [`Self::audit`] writes it (the audit-only path writes it now).
    fn audit_now(&self, row: &AuditRow) {
        if self.books.holds_audit() {
            self.books.audit_now(row);
        } else {
            self.audit(row);
        }
    }

    fn holds_audit(&self) -> bool {
        self.books.holds_audit()
    }

    fn stated(&self, row: &AuditRow) {
        self.limiter
            .stated(self.books, self.sink, row, self.principal);
    }

    fn end_user(&self, user: &str) {
        self.books.end_user(user);
    }

    fn running(&self, usage: &SessionUsage) -> Option<Checkpoint> {
        self.books.running(usage)
    }

    fn closed(&self, ending: Ending, usage: &SessionUsage, taken: Option<Checkpoint>) {
        self.books.closed(ending, usage, taken);
    }

    fn refused(&self, why: UsageInvalid, usage: &SessionUsage) {
        self.books.refused(why, usage);
    }

    fn dialled(&self) {
        self.books.dialled();
    }

    fn live(&self) {
        self.books.live();
    }

    fn far_end_failed(&self) {
        self.books.far_end_failed();
    }
}
