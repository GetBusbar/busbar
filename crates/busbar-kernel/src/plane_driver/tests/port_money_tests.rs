// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! IF §12.4 over the plane port: a session's cumulative USAGE becomes the unit's counts, a checkpoint asks the
//! budget, and the session's end posts what the cancel table says (never more), through the existing money seam.

use std::sync::{Arc, Mutex};

use busbar_contract::caps::{OriginKind, ReasonCode};
use busbar_contract::measurement::UnitCount;
use busbar_contract::measurement::{UNITS_ESTIMATED, UNITS_FLOOR, UNITS_REPORTED};
use busbar_contract::plane::codes::{CANCEL_ABORTED, CANCEL_OK_PARTIAL};
use busbar_contract::UnitKey;
use busbar_plugin_abi::plane::{
    UsageRec, AUDIT_APPLIED, AUDIT_REJECTED, SRC_ESTIMATED, SRC_FLOOR, SRC_REPORTED,
};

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

fn usage(rows: &[(&str, u64, u32, u32)]) -> SessionUsage {
    // The plane described every class these rows name (NEEDS 142); the unit's class list is the
    // money's own second check.
    let described: Vec<&str> = rows.iter().map(|row| row.0).collect();
    let mut u = SessionUsage::declaring(&described);
    for &(class, amount, scale, source) in rows {
        u.answer(
            class,
            UsageRec {
                amount,
                scale,
                source,
            },
        )
        .unwrap();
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
    let counted = unit_counts(
        &usage(&[
            ("tokens", 120, 0, SRC_REPORTED),
            ("requests", 1, 0, SRC_ESTIMATED),
            ("tokens", 3, 0, SRC_FLOOR),
        ]),
        &classes(),
    );
    let got: Vec<(u32, u32, u64)> = counted
        .counts
        .iter()
        .map(|u| (u.class, u.source, u.amount))
        .collect();
    assert_eq!(
        got,
        vec![
            (1, UNITS_REPORTED, 120),
            (0, UNITS_ESTIMATED, 1),
            (1, UNITS_FLOOR, 3)
        ]
    );
    assert!(counted.dropped.is_empty());
}

#[test]
fn a_fractional_usage_is_stated_in_micro_units_and_a_deep_scale_is_rounded_and_named() {
    let counted = unit_counts(
        &usage(&[("tokens", 1_500_000, 6, SRC_REPORTED)]),
        &classes(),
    );
    assert_eq!(counted.counts[0].amount, 1_500_000);
    assert_eq!(counted.counts[0].source, UNITS_REPORTED + 3);
    let counted = unit_counts(
        &usage(&[("tokens", 1_500_000_001, 9, SRC_REPORTED)]),
        &classes(),
    );
    assert_eq!(counted.rounded.len(), 1);
    assert_eq!(&*counted.rounded[0], "tokens");
}

#[test]
fn a_class_the_plane_never_declared_is_dropped_and_named() {
    let counted = unit_counts(&usage(&[("images", 2, 0, SRC_REPORTED)]), &classes());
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
    let verdict = m.checkpoint(&ctx(), &usage(&[("tokens", 10, 0, SRC_REPORTED)]), None);
    assert_eq!(verdict, Checkpoint::Cut);
    assert_eq!(
        seam.counts.lock().unwrap()[0],
        vec![(1, UNITS_REPORTED, 10)]
    );
}

#[test]
fn a_dropped_class_is_audited_degraded_under_the_principal_once_per_checkpoint() {
    let audits = Arc::new(Audits::default());
    let m = money(Arc::new(Seam::default()), Arc::clone(&audits));
    m.checkpoint(&ctx(), &usage(&[("images", 2, 0, SRC_REPORTED)]), None);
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
    m.ended(
        &ctx(),
        Ending::End,
        &usage(&[("tokens", 5, 0, SRC_REPORTED)]),
        None,
    );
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
    let held = usage(&[
        ("tokens", 5, 0, SRC_REPORTED),
        ("requests", 1, 0, SRC_ESTIMATED),
    ]);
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
    let held = usage(&[
        ("tokens", 5, 0, SRC_REPORTED),
        ("requests", 1, 0, SRC_ESTIMATED),
    ]);
    money(Arc::clone(&seam), Arc::default()).ended(&ctx(), Ending::Failed, &held, None);
    assert_eq!(*seam.log.lock().unwrap(), vec!["checkpoint", "finished"]);
    assert_eq!(
        *seam.counts.lock().unwrap(),
        vec![vec![(1, UNITS_REPORTED, 5)]],
        "the reported 5, never the estimate"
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
fn a_fraction_past_micro_units_is_audited_rounded_degraded_once_per_class() {
    let audits = Arc::new(Audits::default());
    let m = money(Arc::new(Seam::default()), Arc::clone(&audits));
    m.checkpoint(
        &ctx(),
        &usage(&[("tokens", 1_234_567_891, 9, SRC_REPORTED)]),
        Some("alice"),
    );
    let rows = audits.0.lock().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, super::ACTION_ROUNDED);
    assert!(rows[0].1.contains("tokens"));
    assert_eq!(rows[0].2, busbar_contract::vocab::OUTCOME_DEGRADED);
    assert_eq!(rows[0].3, "alice");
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
    let reported = usage(&[
        ("tokens", 10, 0, SRC_REPORTED),
        ("requests", 1, 0, SRC_REPORTED),
    ]);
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
