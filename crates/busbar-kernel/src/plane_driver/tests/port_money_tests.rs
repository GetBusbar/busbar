// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! IF §12.4 over the plane port: a session's cumulative USAGE becomes the unit's counts, a checkpoint asks the
//! budget, and the session's end posts what the cancel table says (never more), through the existing money seam.

use std::sync::{Arc, Mutex};

use busbar_contract::caps::{OriginKind, ReasonCode};
use busbar_contract::measurement::UnitCount;
use busbar_contract::measurement::{UNITS_REPORTED, UNITS_REPORTED_MICROS};
use busbar_contract::plane::codes::{CANCEL_ABORTED, CANCEL_OK_PARTIAL};
use busbar_contract::UnitKey;
use busbar_plugin_sdk::plane::{AUDIT_APPLIED, AUDIT_REJECTED};

use super::{unit_counts, AuditRow, PortMoney};
use crate::plane_driver::cancel::{CancelBill, Checkpoint, MoneySeam};
use crate::plane_driver::usage::{Ending, SessionUsage};
use crate::plane_driver::AuditSink;
use crate::registry::Generation;
use crate::teller::{Ended, UnitCtx};

fn ctx() -> UnitCtx {
    UnitCtx {
        call: busbar_contract::caps::CallId::UNBOUND,
        key: UnitKey::new(9),
        origin: OriginKind::Client,
        session: None,
        generation: Generation::FIRST,
        admin_listener: false,
        kernel_verb_only: false,
    }
}

fn classes() -> Arc<[String]> {
    Arc::from(vec!["requests".to_string(), "tokens".to_string()])
}

/// A session whose plane stated each row's total so far in WHOLE units (kept as `whole * 1_000_000` micros).
fn usage(rows: &[(&str, u64)]) -> SessionUsage {
    let micros: Vec<(&str, u64)> = rows
        .iter()
        .map(|&(class, whole)| (class, whole * 1_000_000))
        .collect();
    usage_micros(&micros)
}

/// A session whose plane stated each row as its LEDGER total so far, in millionths of a unit (the wire form).
fn usage_micros(rows: &[(&str, u64)]) -> SessionUsage {
    // The plane described every class these rows name (NEEDS 142); the unit's class list is the
    // money's own second check.
    let described: Vec<&str> = rows.iter().map(|row| row.0).collect();
    let mut u = SessionUsage::declaring(&described);
    for &(class, total_micros) in rows {
        u.ledger(class, total_micros).unwrap();
    }
    u
}

#[derive(Default)]
struct Seam {
    log: Mutex<Vec<String>>,
    counts: Mutex<Vec<Vec<(u32, u32, u64)>>>,
    bills: Mutex<Vec<CancelBill>>,
    answer: Option<Checkpoint>,
}

impl MoneySeam for Seam {
    fn checkpoint(&self, _: &UnitCtx, units: &[UnitCount]) -> Checkpoint {
        self.log.lock().unwrap().push("checkpoint".into());
        self.counts.lock().unwrap().push(
            units
                .iter()
                .map(|u| (u.class, u.source, u.amount))
                .collect(),
        );
        self.answer.unwrap_or(Checkpoint::Continue)
    }

    fn cancelled(&self, _: &UnitCtx, bill: &CancelBill) {
        self.log.lock().unwrap().push("cancelled".into());
        self.bills.lock().unwrap().push(bill.clone());
    }

    fn finished(&self, _: &UnitCtx) {
        self.log.lock().unwrap().push("finished".into());
    }

    fn abandoned(&self, _: &UnitCtx, _: Ended) {
        self.log.lock().unwrap().push("abandoned".into());
    }
}

#[derive(Default)]
struct Audits(Mutex<Vec<(String, String, &'static str, String)>>);

impl AuditSink for Audits {
    fn record(&self, action: &str, resource: &str, outcome: &'static str, principal: &str) {
        self.0
            .lock()
            .unwrap()
            .push((action.into(), resource.into(), outcome, principal.into()));
    }
}

fn money(seam: Arc<Seam>, audits: Arc<Audits>) -> PortMoney {
    PortMoney::new(seam, classes(), audits)
}

#[test]
fn a_usage_becomes_a_count_at_its_class_index_and_source() {
    let counted = unit_counts(&usage(&[("tokens", 120), ("requests", 1)]), &classes());
    let got: Vec<(u32, u32, u64)> = counted
        .counts
        .iter()
        .map(|u| (u.class, u.source, u.amount))
        .collect();
    assert_eq!(got, vec![(1, UNITS_REPORTED, 120), (0, UNITS_REPORTED, 1)]);
    assert!(counted.dropped.is_empty());
}

#[test]
fn a_whole_count_is_stated_whole_a_fraction_in_micro_units_and_nothing_is_rounded() {
    let counted = unit_counts(&usage(&[("tokens", 1_234_567)]), &classes());
    assert_eq!(counted.counts[0].amount, 1_234_567);
    assert_eq!(counted.counts[0].source, UNITS_REPORTED);
    assert!(counted.rounded.is_empty());
    // 1.500001 tokens: a LEDGER total is in millionths, so the count is stated in micro-units, exactly.
    let counted = unit_counts(&usage_micros(&[("tokens", 1_500_001)]), &classes());
    assert_eq!(counted.counts[0].amount, 1_500_001);
    assert_eq!(counted.counts[0].source, UNITS_REPORTED_MICROS);
    assert!(
        counted.rounded.is_empty(),
        "a LEDGER total is never finer than a micro-unit, so nothing is rounded"
    );
}

#[test]
fn a_class_the_plane_never_declared_is_dropped_and_named() {
    let counted = unit_counts(&usage(&[("images", 2)]), &classes());
    assert!(counted.counts.is_empty());
    assert_eq!(&*counted.dropped[0], "images");
}

#[test]
fn a_checkpoint_hands_the_budget_the_cumulative_counts_and_returns_its_verdict() {
    let seam = Arc::new(Seam {
        answer: Some(Checkpoint::Cut),
        ..Seam::default()
    });
    let m = money(Arc::clone(&seam), Arc::default());
    let mut held = usage(&[("tokens", 10)]);
    let verdict = m.checkpoint(&ctx(), &held, None);
    assert_eq!(verdict, Checkpoint::Cut);
    assert_eq!(
        seam.counts.lock().unwrap()[0],
        vec![(1, UNITS_REPORTED, 10)]
    );
    // A later, lower total corrects the session's figure: the next checkpoint hands the budget 4, not 14.
    held.ledger("tokens", 4_000_000).unwrap();
    assert_eq!(m.checkpoint(&ctx(), &held, None), Checkpoint::Cut);
    assert_eq!(
        seam.counts.lock().unwrap()[1],
        vec![(1, UNITS_REPORTED, 4)],
        "the latest total, never a sum"
    );
}

#[test]
fn a_dropped_class_is_audited_degraded_under_the_principal_once_per_checkpoint() {
    let audits = Arc::new(Audits::default());
    let m = money(Arc::new(Seam::default()), Arc::clone(&audits));
    m.checkpoint(&ctx(), &usage(&[("images", 2)]), None);
    let rows = audits.0.lock().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, super::ACTION_UNDECLARED);
    assert_eq!(rows[0].0, "plane_usage_undeclared");
    assert!(rows[0].1.contains("images"));
    assert_eq!(rows[0].2, busbar_contract::vocab::OUTCOME_DEGRADED);
}

#[test]
fn an_end_posts_the_final_counts_then_finishes_and_an_end_with_no_usage_only_finishes() {
    let seam = Arc::new(Seam::default());
    let m = money(Arc::clone(&seam), Arc::default());
    m.ended(&ctx(), Ending::End, &usage(&[("tokens", 5)]), None);
    assert_eq!(*seam.log.lock().unwrap(), vec!["checkpoint", "finished"]);
    let seam = Arc::new(Seam::default());
    let m = money(Arc::clone(&seam), Arc::default());
    m.ended(&ctx(), Ending::End, &SessionUsage::default(), None);
    assert_eq!(*seam.log.lock().unwrap(), vec!["finished"]);
}

#[test]
fn a_cancel_bills_reported_units_only_when_the_far_end_answered_and_a_byte_streamed() {
    let cancel = |answered, streamed| Ending::Cancel {
        cause: ReasonCode::ClientGone,
        far_end_answered: answered,
        streamed,
    };
    // INTERFACE-MOVE row 20 (doctor-authorised): a plane states reported usage only; no estimate is held.
    let held = usage(&[("tokens", 5)]);
    for (answered, streamed, billed) in [
        (true, true, 1),
        (true, false, 0),
        (false, true, 0),
        (false, false, 0),
    ] {
        let seam = Arc::new(Seam::default());
        money(Arc::clone(&seam), Arc::default()).ended(
            &ctx(),
            cancel(answered, streamed),
            &held,
            None,
        );
        let bills = seam.bills.lock().unwrap();
        assert_eq!(bills.len(), 1, "{answered} {streamed}");
        assert_eq!(bills[0].billed.len(), billed, "{answered} {streamed}");
        assert_eq!(bills[0].cause, ReasonCode::ClientGone);
        assert_eq!(bills[0].far_end_answered, answered);
        assert_eq!(bills[0].streamed, streamed);
        let disposition = if billed == 1 {
            CANCEL_OK_PARTIAL
        } else {
            CANCEL_ABORTED
        };
        assert_eq!(bills[0].disposition, disposition);
    }
}

/// The cancel table's failed row (owner decision P087B): a failed session bills exactly the usage
/// it accepted, once, at its owner's settlement: its billing sources reach the money as one
/// checkpoint, the unit is finished, and it is no cancel (no CANCEL_FAILED bill of nothing).
#[test]
fn a_failed_session_bills_its_accepted_usage_once_and_no_cancel() {
    let seam = Arc::new(Seam::default());
    // INTERFACE-MOVE row 20 (doctor-authorised): a plane states reported usage only; no estimate is held.
    let held = usage(&[("tokens", 5)]);
    money(Arc::clone(&seam), Arc::default()).ended(&ctx(), Ending::Failed, &held, None);
    assert_eq!(*seam.log.lock().unwrap(), vec!["checkpoint", "finished"]);
    assert_eq!(
        *seam.counts.lock().unwrap(),
        vec![vec![(1, UNITS_REPORTED, 5)]],
        "the reported 5"
    );
    assert!(seam.bills.lock().unwrap().is_empty(), "no cancel bill");
    let seam = Arc::new(Seam::default());
    money(Arc::clone(&seam), Arc::default()).ended(
        &ctx(),
        Ending::Failed,
        &SessionUsage::default(),
        None,
    );
    assert_eq!(
        *seam.log.lock().unwrap(),
        vec!["finished"],
        "nothing accepted: nothing asked"
    );
}

#[test]
fn an_audit_row_goes_to_the_chain_under_the_principal_and_an_unknown_verdict_is_refused() {
    let audits = Arc::new(Audits::default());
    let m = money(Arc::new(Seam::default()), Arc::clone(&audits));
    let applied = AuditRow {
        verdict: AUDIT_APPLIED,
        action: "plane.thing".into(),
        resource: "r1".into(),
    };
    let rejected = AuditRow {
        verdict: AUDIT_REJECTED,
        action: "plane.thing".into(),
        resource: String::new().into(),
    };
    assert!(m.audit(&applied, Some("ada")).is_ok());
    assert!(m.audit(&rejected, None).is_ok());
    let rows = audits.0.lock().unwrap();
    assert_eq!(
        rows[0],
        (
            "plane.thing".into(),
            "r1".into(),
            busbar_contract::vocab::OUTCOME_APPLIED,
            "ada".into()
        )
    );
    assert_eq!(rows[1].2, busbar_contract::vocab::OUTCOME_REJECTED);
    drop(rows);
    let unknown = AuditRow {
        verdict: 77,
        action: "a".into(),
        resource: "b".into(),
    };
    assert!(m.audit(&unknown, None).is_err());
    assert_eq!(audits.0.lock().unwrap().len(), 2);
}

#[test]
fn the_usage_audit_actions_are_registered_diagnostics_named_by_their_slug() {
    use crate::diagnostics::{PLANE_USAGE_ROUNDED, PLANE_USAGE_UNDECLARED, REGISTRY};
    for (action, diag) in [
        (super::ACTION_UNDECLARED, &PLANE_USAGE_UNDECLARED),
        (super::ACTION_ROUNDED, &PLANE_USAGE_ROUNDED),
    ] {
        assert_eq!(action, diag.slug.replace('-', "_"));
        assert!(
            REGISTRY.iter().any(|d| d.code == diag.code),
            "{action} is in the catalog"
        );
    }
    assert_eq!(
        PLANE_USAGE_UNDECLARED.class,
        busbar_contract::diagnostic::Class::Plane
    );
}

#[test]
fn a_ledger_total_is_never_audited_rounded() {
    let audits = Arc::new(Audits::default());
    let m = money(Arc::new(Seam::default()), Arc::clone(&audits));
    m.checkpoint(&ctx(), &usage(&[("tokens", 1_234_567)]), Some("alice"));
    m.checkpoint(
        &ctx(),
        &usage_micros(&[("tokens", 1_234_567_891)]),
        Some("alice"),
    );
    assert!(
        audits.0.lock().unwrap().is_empty(),
        "a LEDGER total is in millionths (scale 6), so no row is rounded"
    );
}

/// MONEY-DECLARED-UNITS: a unit bound to its route's charges counts only those classes. A class the
/// plane declares but the route does not charge is dropped and audited as undeclared; a counted unit
/// (its route charges none) hands the budget no count at all, so it settles at nothing.
#[test]
fn a_unit_counts_only_the_classes_its_route_charges() {
    use crate::auth::route_record::Charges;
    let seam = Arc::new(Seam::default());
    let audits = Arc::new(Audits::default());
    let mut m = money(Arc::clone(&seam), Arc::clone(&audits));
    m.bind_charges(Charges::Only(Arc::from([Box::<str>::from("tokens")])));
    let reported = usage(&[("tokens", 10), ("requests", 1)]);
    m.checkpoint(&ctx(), &reported, Some("k1"));
    assert_eq!(
        seam.counts.lock().unwrap()[0],
        vec![(1, UNITS_REPORTED, 10)],
        "only the charged class is counted"
    );
    let rows = audits.0.lock().unwrap().clone();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, super::ACTION_UNDECLARED);
    assert!(rows[0].1.ends_with("class:requests"), "{rows:?}");

    let counted = Arc::new(Seam::default());
    let mut m = money(Arc::clone(&counted), Arc::default());
    m.bind_charges(Charges::Only(Arc::from([])));
    m.checkpoint(&ctx(), &reported, None);
    m.running(&ctx(), &reported);
    assert!(
        counted.counts.lock().unwrap().iter().all(Vec::is_empty),
        "a counted unit hands the budget nothing"
    );
}

// ---------------------------------------------------------------------------------------------
// X4U-UNREAD point 2 (reviewer 1 RULING X4 Q-A): the money reads row 11's LEDGER_UNREAD. A session
// whose plane stated it marks its unit unread at its end, once (one `plane-usage-unread` row naming
// core's word for the reason), BEFORE the unit is finished or its cancel is ledgered, so an open
// unit's terminal record carries the mark. The mark is not a usage figure: the unit bills exactly
// what the plane stated (LEDGER-PLANE-DECIDES), and nothing when it stated nothing.
// ---------------------------------------------------------------------------------------------

/// A seam that also logs each unread statement, telling the unit once (as the real seam does).
#[derive(Default)]
struct Marks(Seam);

impl MoneySeam for Marks {
    fn checkpoint(&self, ctx: &UnitCtx, units: &[UnitCount]) -> Checkpoint {
        self.0.checkpoint(ctx, units)
    }

    fn cancelled(&self, ctx: &UnitCtx, bill: &CancelBill) {
        self.0.cancelled(ctx, bill);
    }

    fn finished(&self, ctx: &UnitCtx) {
        self.0.finished(ctx);
    }

    fn abandoned(&self, ctx: &UnitCtx, ended: Ended) {
        self.0.abandoned(ctx, ended);
    }

    fn unread(&self, _: &UnitCtx, _: ReasonCode) -> bool {
        let mut log = self.0.log.lock().unwrap();
        let first = !log.iter().any(|step| step == "unread");
        log.push("unread".into());
        first
    }
}

fn unread_rows(audits: &Audits) -> Vec<(String, String, &'static str, String)> {
    audits
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|row| row.0 == "plane-usage-unread")
        .cloned()
        .collect()
}

#[test]
fn a_plane_stated_unread_marks_the_unit_once_and_bills_only_what_it_stated() {
    use busbar_plugin_sdk::records::ledger::LU_TRUNCATED;
    let mut held = usage(&[("tokens", 5)]);
    held.state_unread(LU_TRUNCATED);
    let seam = Arc::new(Marks::default());
    let audits = Arc::new(Audits::default());
    PortMoney::new(Arc::clone(&seam) as _, classes(), Arc::clone(&audits) as _).ended(
        &ctx(),
        Ending::End,
        &held,
        Some("k"),
    );
    assert_eq!(
        *seam.0.log.lock().unwrap(),
        ["checkpoint", "unread", "finished"],
        "billed as stated, marked before it is finished"
    );
    assert_eq!(
        *seam.0.counts.lock().unwrap(),
        vec![vec![(1, UNITS_REPORTED, 5)]],
        "the stated 5, nothing invented"
    );
    assert_eq!(
        unread_rows(&audits),
        [(
            "plane-usage-unread".to_string(),
            "unit:9 lane: reason:unpriced unread:truncated".to_string(),
            busbar_contract::vocab::OUTCOME_DEGRADED,
            "k".to_string(),
        )]
    );
}

#[test]
fn a_plane_stated_unread_with_no_usage_is_marked_and_bills_nothing() {
    use busbar_plugin_sdk::records::ledger::LU_UNREADABLE;
    for ending in [Ending::End, Ending::Failed] {
        let mut held = SessionUsage::default();
        held.state_unread(LU_UNREADABLE);
        let seam = Arc::new(Marks::default());
        let audits = Arc::new(Audits::default());
        PortMoney::new(Arc::clone(&seam) as _, classes(), Arc::clone(&audits) as _).ended(
            &ctx(),
            ending,
            &held,
            None,
        );
        assert_eq!(
            *seam.0.log.lock().unwrap(),
            ["unread", "finished"],
            "{ending:?}: no count asked, marked"
        );
        let rows = unread_rows(&audits);
        assert_eq!(rows.len(), 1, "{ending:?}: {rows:?}");
        assert_eq!(rows[0].1, "unit:9 lane: reason:unpriced unread:unreadable");
    }
}

#[test]
fn a_cancelled_session_the_plane_stated_unread_is_marked_before_its_cancel_is_ledgered() {
    use busbar_plugin_sdk::records::ledger::LU_TRUNCATED;
    let mut held = usage(&[("tokens", 5)]);
    held.state_unread(LU_TRUNCATED);
    let seam = Arc::new(Marks::default());
    let audits = Arc::new(Audits::default());
    PortMoney::new(Arc::clone(&seam) as _, classes(), Arc::clone(&audits) as _).ended(
        &ctx(),
        Ending::Cancel {
            cause: ReasonCode::ClientGone,
            far_end_answered: true,
            streamed: true,
        },
        &held,
        None,
    );
    assert_eq!(*seam.0.log.lock().unwrap(), ["unread", "cancelled"]);
    let bills = seam.0.bills.lock().unwrap();
    assert_eq!(
        bills[0].billed.len(),
        1,
        "the stated usage bills as the cancel table says"
    );
    assert_eq!(unread_rows(&audits).len(), 1);
}

/// A session refused a report after the plane stated LEDGER_UNREAD: the refusal's row is the unit's
/// one row and names the plane's word too; its `Failed` end writes no second row.
#[test]
fn a_refused_report_after_a_stated_unread_is_still_one_row_naming_both() {
    use crate::plane_driver::usage::UsageInvalid;
    use busbar_plugin_sdk::records::ledger::LU_TRUNCATED;
    let mut held = usage(&[("tokens", 5)]);
    held.state_unread(LU_TRUNCATED);
    let seam = Arc::new(Marks::default());
    let audits = Arc::new(Audits::default());
    let m = PortMoney::new(Arc::clone(&seam) as _, classes(), Arc::clone(&audits) as _);
    m.refused(&ctx(), UsageInvalid::Class, &held, None);
    m.ended(&ctx(), Ending::Failed, &held, None);
    let rows = unread_rows(&audits);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(
        rows[0].1,
        "unit:9 lane: reason:unpriced refused:class unread:truncated"
    );
}
