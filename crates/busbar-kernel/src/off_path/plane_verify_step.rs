// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `plane_driver::verify_step`'s off-path code: a seat's Verify, made once as the composition
//! root composes the seat's walk (`busbar::root::plane_seats`), never per request. Every walk of
//! the seat shares what it made. And a refusal's durable row, written only when Verify refuses.

use std::sync::{Arc, LazyLock, Mutex, OnceLock, PoisonError};

use crate::auth::login_limits::node::{AuditBudget, AuditGate};
use crate::plane_driver::verify_step::{SeatVerify, Unverified, AUDIT_DESTINATION_UNVERIFIED};
use crate::trust::book::TrustBook;
use crate::trust::plane_book::TrustAudit;

/// The principal of a `destination_unverified` row: the kernel refused, not the caller.
const UNVERIFIED_PRINCIPAL: &str = "kernel";

impl SeatVerify {
    /// The Verify of plane instance `plane` over the kernel's trust judge `book`.
    #[must_use]
    pub fn new(book: Option<Arc<TrustBook>>, plane: &str) -> Self {
        Self {
            book,
            audit: Arc::new(TrustAudit::tracing()),
            plane: Arc::from(plane),
        }
    }
}

/// One `destination_unverified` row per (plane, destination, why) per this window; the repeats
/// are counted.
const UNVERIFIED_WINDOW_SECS: u64 = 60;

/// The gate over `destination_unverified` rows: the login audit gate's latch
/// (`auth::login_limits::node::AuditGate`), with its per-minute budget and its bound on latches.
pub(crate) type UnverifiedGate = Mutex<AuditGate>;

/// The node's gate over `destination_unverified` rows.
static UNVERIFIED: LazyLock<UnverifiedGate> = LazyLock::new(Default::default);

/// The gate's clock: the node's monotonic clock in whole seconds.
fn now_secs() -> u64 {
    crate::store::monotonic_ns() / 1_000_000_000
}

/// Verify refused `subject` of plane instance `plane` for `why`: one `destination_unverified` row,
/// outcome rejected, on the kernel's audit chain the operator reads (`GET /audit`), for a subject
/// the trust book holds and distrusts only. It is a unit row, queued or held in order and never
/// dropped (PERF-1-AUDIT C.2). Core text only: the instance, the destination name the book holds
/// (a name the operator configured) and the static why; never approval material or a byte of the
/// request.
#[cold]
pub(crate) fn unverified_row(plane: &str, subject: &str, why: Unverified) {
    keep_sweep();
    unverified_into(&UNVERIFIED, unit_row, plane, subject, why, now_secs());
}

/// [`unverified_row`] through `gate` at `now` (the gate's clock), writing each row's resource to
/// `sink`. An unregistered subject (no record names it) is whatever the request named:
/// never-dropped rows of caller text would be unbounded, and a full outbox refuses traffic, so its
/// refusal stays the log line `judged` writes (2A-sec a1).
///
/// A book-held refusal is latched as the login audit gate latches its rows (2A-sec a2): the first
/// refusal of a (plane, destination, why) in its window is written, within the gate's per-minute
/// budget; every other is held back and counted, never dropped: on its latch, written with the
/// key's next row (`;suppressed=<n>`) or by the sweep once its window has passed. A destination
/// the budget or a full gate holds back is counted under its (plane, why) latch, so neither rows
/// nor latches grow with a flood.
pub(crate) fn unverified_into(
    gate: &UnverifiedGate,
    sink: fn(&str),
    plane: &str,
    subject: &str,
    why: Unverified,
    now: u64,
) {
    if !matches!(why, Unverified::Distrusted(_)) {
        return;
    }
    // The latch's action is the row's resource without its destination; its subject the
    // destination.
    let key = format!("plane={plane} why={}", why.word());
    let decision = gate.lock().unwrap_or_else(PoisonError::into_inner).admit(
        &key,
        subject,
        UNVERIFIED_WINDOW_SECS,
        AuditBudget::Shared,
        now,
    );
    // Rows are written outside the gate's lock.
    write_owed(sink, decision.owed);
    if decision.record {
        let subject = if decision.bucketed { "" } else { subject };
        sink(&resource(&key, subject, decision.carried));
    }
}

/// The resource of a row of latch `key` (`plane=<instance> why=<word>`) about `subject`:
/// `plane=<instance> destination=<name> why=<word>`, or the key alone for the latch that counts
/// destinations the gate held back without a latch of their own (an empty `subject`); with
/// `;suppressed=<n>` when it carries `n` held-back repeats.
fn resource(key: &str, subject: &str, suppressed: u64) -> String {
    let resource = match key.rsplit_once(" why=") {
        Some((plane, why)) if !subject.is_empty() => {
            format!("{plane} destination={subject} why={why}")
        }
        _ => key.to_owned(),
    };
    if suppressed == 0 {
        resource
    } else {
        format!("{resource};suppressed={suppressed}")
    }
}

/// Write each count `owed`, `(key, subject, count)`, as one row: a latch whose window passed while
/// it held back repeats.
fn write_owed(sink: fn(&str), owed: Vec<(String, String, u64)>) {
    for (key, subject, suppressed) in owed {
        sink(&resource(&key, &subject, suppressed));
    }
}

/// Write what `gate` owes at `now` to `sink`: every latch whose window has passed with the repeats
/// it held back (`u64::MAX`, the shutdown write, takes everything). Every held-back refusal is
/// counted on a latch, so the gate's minute summary is the same count again and is not written.
pub(crate) fn write_owed_into(gate: &UnverifiedGate, sink: fn(&str), now: u64) {
    let owed = gate
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take_owed(now)
        .keys;
    write_owed(sink, owed);
}

/// The `destination_unverified` row on `resource`: outcome rejected, principal kernel.
fn unit_row(resource: &str) {
    crate::audit::auditlog::emit_unit_row_now(
        AUDIT_DESTINATION_UNVERIFIED,
        resource,
        crate::audit_ring::OUTCOME_REJECTED,
        UNVERIFIED_PRINCIPAL,
    );
}

/// The node's gate kept in the host's refresher: its sweep writes the owed counts once a minute
/// and its last pass at the drain (`refresh::last_pass`) writes what is left, so a held-back
/// refusal is never dropped. Kept on the first refusal.
struct UnverifiedSweep;

const UNVERIFIED_SWEEP: std::time::Duration = std::time::Duration::from_secs(60);

impl crate::refresh::Refreshable for UnverifiedSweep {
    fn refresh(&self, now: std::time::Instant) -> std::time::Instant {
        write_owed_into(&UNVERIFIED, unit_row, now_secs());
        now + UNVERIFIED_SWEEP
    }

    fn last(&self) {
        write_owed_into(&UNVERIFIED, unit_row, u64::MAX);
    }
}

fn keep_sweep() {
    static KEPT: OnceLock<Arc<UnverifiedSweep>> = OnceLock::new();
    KEPT.get_or_init(|| {
        let sweep = Arc::new(UnverifiedSweep);
        let kept = Arc::downgrade(&sweep) as std::sync::Weak<dyn crate::refresh::Refreshable>;
        if let Err(why) = crate::refresh::keep(kept, std::time::Instant::now() + UNVERIFIED_SWEEP) {
            tracing::error!(
                reason = why,
                "the destination_unverified sweep is not running: held-back refusal counts are \
                 written only with a later refusal of their destination"
            );
        }
        sweep
    });
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
mod limit_bounds {
    use super::*;
    use crate::refresh::Refreshable;
    use crate::trust::book::Distrust;

    std::thread_local! {
        static ROWS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    fn row(resource: &str) {
        ROWS.with(|rows| rows.borrow_mut().push(resource.to_owned()));
    }

    fn rows() -> Vec<String> {
        ROWS.with(std::cell::RefCell::take)
    }

    #[test]
    fn unverified_window_secs_holds_at_its_boundary() {
        assert_eq!(UNVERIFIED_WINDOW_SECS, 60);
        let gate = Mutex::new(AuditGate::default());
        let why = Unverified::Distrusted(Distrust::Unsighted);
        rows();
        unverified_into(&gate, row, "alpha", "cp", why, 60);
        assert_eq!(
            rows(),
            vec!["plane=alpha destination=cp why=unsighted".to_owned()],
            "the first refusal of the window is written"
        );
        unverified_into(&gate, row, "alpha", "cp", why, 119);
        assert_eq!(
            rows(),
            Vec::<String>::new(),
            "one second before the window ends the repeat is held back"
        );
        unverified_into(&gate, row, "alpha", "cp", why, 120);
        assert_eq!(
            rows(),
            vec!["plane=alpha destination=cp why=unsighted;suppressed=1".to_owned()],
            "at exactly 60 s the next window writes its row with the held-back repeat"
        );
    }

    #[test]
    fn unverified_sweep_is_exactly_its_published_value() {
        assert_eq!(UNVERIFIED_SWEEP, std::time::Duration::from_secs(60));
        let now = std::time::Instant::now();
        assert_eq!(
            UnverifiedSweep.refresh(now),
            now + std::time::Duration::from_secs(60),
            "the sweep asks to run again one UNVERIFIED_SWEEP later"
        );
    }
}
