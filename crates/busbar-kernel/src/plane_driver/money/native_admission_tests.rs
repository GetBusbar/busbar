// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::BTreeMap;
use std::sync::Arc;

use busbar_contract::records::VirtualKey;
use busbar_contract::UnitKey;

use super::{PendingAdmission, *};
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric};
use crate::cost::CostBasis;
use crate::governance::{GovState, WINDOW_TOTAL};

const NOW: u64 = 1_700_000_000;

struct Post;
impl EndPost for Post {
    fn post(&self, _: &crate::teller::UnitCtx, _: crate::teller::Ended) {}
}

async fn fixture() -> (Arc<GovState>, PlaneMoney, UnitMoney) {
    let gov = Arc::new(
        GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .unwrap(),
    );
    let groups = BTreeMap::from([(
        "g".into(),
        GroupCfg {
            enabled: true,
            limits: vec![LimitCfg {
                of: None,
                metric: LimitMetric::Concurrent,
                amount: 8,
                per: None,
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: None,
            }],
            ..Default::default()
        },
    )]);
    let cost = Arc::new(CostBasis::resolve_parts(None, 5, &groups));
    let key = Arc::new(VirtualKey {
        id: "native-pending".into(),
        enabled: true,
        group: Some("g".into()),
        ..Default::default()
    });
    let money = PlaneMoney::new(gov.clone(), Arc::new(Post));
    let unit = UnitMoney {
        key,
        cost,
        member_set: "p".into(),
        lane: "m".into(),
        classes: Arc::from(Vec::<String>::new()),
        arrived: NOW,
        fee: FeeRefund::CallerStatus,
        charge: Default::default(),
    };
    (gov, money, unit)
}

fn pending(gov: &Arc<GovState>, unit: &UnitMoney) -> PendingAdmission {
    let plan = unit.cost.plan_chain(&unit.key).unwrap();
    let grant = gov
        .try_admit_planned(
            &unit.cost,
            &unit.key,
            &unit.member_set,
            unit.arrived,
            Some(&plan),
        )
        .unwrap();
    PendingAdmission::new(gov.clone(), unit.clone(), grant)
}

async fn totals(gov: &GovState, unit: &UnitMoney) -> (u64, i64) {
    let usage = gov
        .derived_bucket_usage_async(&unit.cost, &unit.key.id, WINDOW_TOTAL, true, NOW)
        .await
        .unwrap();
    (usage.requests, usage.spend_cents)
}

#[tokio::test]
async fn cancelled_pending_admission_returns_only_its_actual_charge_and_hold() {
    let (gov, money, unit) = fixture().await;
    let first = pending(&gov, &unit);
    let second = pending(&gov, &unit);
    assert_eq!(totals(&gov, &unit).await, (2, 10));
    assert_eq!(gov.concurrent_in_flight("g"), 2);
    drop(second);
    assert_eq!(totals(&gov, &unit).await, (1, 5));
    assert_eq!(gov.concurrent_in_flight("g"), 1);
    drop(first);
    assert_eq!(totals(&gov, &unit).await, (0, 0));
    assert_eq!(gov.concurrent_in_flight("g"), 0);
    assert_eq!(money.open_units(), 0);
}

#[tokio::test]
async fn occupied_native_install_preserves_existing_open_and_refunds_new_admission() {
    let (gov, money, unit) = fixture().await;
    let first = pending(&gov, &unit);
    money
        .install_native_pending(UnitKey::new(1), first, |_, _, _| Ok(()))
        .unwrap();
    let original = money.shard(UnitKey::new(1))[&UnitKey::new(1)]
        .identity
        .clone();
    let second = pending(&gov, &unit);
    let result: Result<(), NativeAdmissionError> =
        money.install_native_pending(UnitKey::new(1), second, |_, _, _| {
            panic!("occupied insertion must not activate another receipt")
        });
    assert!(matches!(result, Err(NativeAdmissionError::Occupied)));
    assert!(Arc::ptr_eq(
        &original,
        &money.shard(UnitKey::new(1))[&UnitKey::new(1)].identity,
    ));
    assert_eq!(totals(&gov, &unit).await, (1, 5));
    assert_eq!(gov.concurrent_in_flight("g"), 1);
    money.settle_end(UnitKey::new(1), 200);
    assert_eq!(totals(&gov, &unit).await, (1, 5));
    assert_eq!(gov.concurrent_in_flight("g"), 0);
}

#[tokio::test]
async fn failed_phase_activation_removes_only_the_new_open_and_rolls_back_once() {
    let (gov, money, unit) = fixture().await;
    let pending = pending(&gov, &unit);
    let result: Result<(), NativeAdmissionError> =
        money.install_native_pending(UnitKey::new(1), pending, |_, _, _| {
            Err(NativeAdmissionError::NotLive)
        });
    assert!(matches!(result, Err(NativeAdmissionError::NotLive)));
    assert_eq!(money.open_units(), 0);
    assert_eq!(totals(&gov, &unit).await, (0, 0));
    assert_eq!(gov.concurrent_in_flight("g"), 0);
    money.settle_end(UnitKey::new(1), 499);
    assert_eq!(totals(&gov, &unit).await, (0, 0));
}

#[tokio::test]
async fn the_fee_completion_observer_neither_participates_nor_retains_the_admission_hold() {
    use crate::governance::unit_checkpoint::partitions::FeeResult;

    for child_incurred in [false, true] {
        let (gov, money, unit) = fixture().await;
        money
            .install_native_pending(UnitKey::new(1), pending(&gov, &unit), |_, _, _| Ok(()))
            .unwrap();
        let parent = money.parent_money(UnitKey::new(1), &unit.key).unwrap();
        money
            .open_child(
                &parent,
                UnitKey::new(2),
                "other\u{1f}model".into(),
                unit.classes.clone(),
                FeeRefund::CallerStatus,
            )
            .unwrap();
        // The fee account's completion observer (what the native ordinary terminal reads): the
        // child shares the owner's one account and is not its owner.
        let observer = Arc::clone(
            &money.shard(UnitKey::new(1))[&UnitKey::new(1)]
                .fee
                .account
                .completion,
        );
        assert!(money.shard(UnitKey::new(1))[&UnitKey::new(1)].fee.owner);
        assert!(
            observer.observe().is_none(),
            "the fee is pending while its owner runs"
        );
        {
            let shard = money.shard(UnitKey::new(2));
            let child = &shard[&UnitKey::new(2)].fee;
            assert!(!child.owner);
            assert!(Arc::ptr_eq(&child.account.completion, &observer));
        }
        drop(parent);

        money.settle_end(UnitKey::new(1), 503);
        assert!(
            observer.observe().is_none(),
            "actual child still participates"
        );
        assert_eq!(gov.concurrent_in_flight("g"), 1);
        money.settle_end(UnitKey::new(2), if child_incurred { 200 } else { 503 });
        assert_eq!(
            observer.observe(),
            Some(if child_incurred {
                FeeResult::Charged
            } else {
                FeeResult::Refunded
            }),
        );
        assert_eq!(
            totals(&gov, &unit).await,
            (1, if child_incurred { 5 } else { 0 })
        );
        assert_eq!(
            gov.concurrent_in_flight("g"),
            0,
            "observer retains no grant"
        );
        money.settle_end(UnitKey::new(1), 503);
        money.settle_end(UnitKey::new(2), 503);
        assert_eq!(
            totals(&gov, &unit).await,
            (1, if child_incurred { 5 } else { 0 })
        );
    }
}

#[tokio::test]
async fn child_activation_refusal_does_not_mark_original_fee_incurred() {
    for child in [2, 17] {
        let (gov, money, unit) = fixture().await;
        money
            .install_native_pending(UnitKey::new(1), pending(&gov, &unit), |_, _, _| Ok(()))
            .unwrap();
        let parent = money.parent_money(UnitKey::new(1), &unit.key).unwrap();
        let result: Result<(), NativeAdmissionError> = money.install_child_with(
            &parent,
            UnitKey::new(child),
            "child\u{1f}model".into(),
            unit.classes.clone(),
            FeeRefund::CallerStatus,
            |_, _, _| Err(NativeAdmissionError::NotLive),
        );
        assert!(matches!(result, Err(NativeAdmissionError::NotLive)));
        assert_eq!(money.open_units(), 1);
        assert_eq!(totals(&gov, &unit).await, (1, 5));
        assert_eq!(gov.concurrent_in_flight("g"), 1);
        drop(parent);
        money.settle_end(UnitKey::new(1), 503);
        assert_eq!(totals(&gov, &unit).await, (1, 0));
        assert_eq!(gov.concurrent_in_flight("g"), 0);
    }
}

/// What each cell a charge reached holds, as the tail's cell keys spell it: the requests and the
/// fee segments (flat base by cohort) under the cell's window. Zero rows left out.
fn charged_cells(
    gov: &GovState,
    charge: &crate::governance::FeeCharge,
) -> BTreeMap<crate::governance::batch::CellKey, i128> {
    use crate::governance::batch::build::era_tag;
    use crate::governance::batch::{CellKey, Segment};
    let mut out = BTreeMap::new();
    for (bucket, _) in charge.cells_for_test() {
        let cells = gov.budget.read_for_test(bucket.as_str());
        let Some(cell) = cells.get(bucket.as_str()) else {
            continue;
        };
        let mut add = |segment: Segment, n: i128| {
            if n != 0 {
                *out.entry(CellKey {
                    bucket: String::from(bucket.as_str()),
                    window: cell.window_start,
                    segment,
                })
                .or_default() += n;
            }
        };
        add(Segment::Requests, i128::from(cell.requests));
        let mut dated = 0i128;
        for (era, n) in cell.fee_eras.dated() {
            add(Segment::Fee { era: era_tag(*era) }, i128::from(*n));
            dated += i128::from(*n);
        }
        add(
            Segment::Fee { era: None },
            i128::from(cell.billable_requests) - dated,
        );
    }
    out
}

/// `after` less `before`, per cell key (zero left out).
fn moved_cells(
    before: &BTreeMap<crate::governance::batch::CellKey, i128>,
    after: &BTreeMap<crate::governance::batch::CellKey, i128>,
) -> BTreeMap<crate::governance::batch::CellKey, i128> {
    let mut delta = after.clone();
    for (key, n) in before {
        *delta.entry(key.clone()).or_default() -= *n;
    }
    delta.retain(|_, n| *n != 0);
    delta
}

/// M10 B2c, under the designer's ruling (M10-RT-FINDINGS point B: a tail is appended when its unit
/// FINISHES and carries its NET result; an admission-time fee is in memory only): a pending
/// admission builds no tail, and its rollback before its unit opened gives back, CELL KEY BY CELL
/// KEY, exactly what the admission's own tail states it charged (`build::admitted`: the request
/// and the fee on every cell, at the window and cohort it landed on), in the same step that ends
/// the admission, so it nets to nothing and builds no tail. A crash at any point bills nothing.
/// Uncaptured, the counts are the old path's literal totals.
#[tokio::test]
async fn a_rolled_back_pending_admission_nets_to_nothing_and_builds_no_tail() {
    use crate::governance::batch::{build, seam, MoneyTail};
    let (gov, _money, unit) = fixture().await;
    // The cells an admission reaches, and what they hold before this one.
    let probe = pending(&gov, &unit);
    let reached = probe.facts().1.charge().clone();
    drop(probe);
    let before = charged_cells(&gov, &reached);

    let capture = seam::capture();
    let admitted = pending(&gov, &unit);
    let charge = admitted.facts().1.charge().clone();
    assert_eq!(
        charge.cells_for_test(),
        reached.cells_for_test(),
        "the same cells"
    );
    assert!(
        capture.take().is_empty(),
        "an admission is in memory only: nothing before its end"
    );
    let after_admission = charged_cells(&gov, &charge);
    assert_eq!(totals(&gov, &unit).await, (1, 5), "charged in memory");
    drop(admitted);
    assert!(
        capture.take().is_empty(),
        "the rollback nets the charge to nothing: no tail"
    );
    let after_rollback = charged_cells(&gov, &charge);
    // What the admission's own tail states it charged, cell key by cell key.
    let mut stated = MoneyTail::new();
    build::admitted(&mut stated, &charge).expect("the admission's tail");
    let stated: BTreeMap<_, i128> = stated.cells().map(|(key, n)| (key.clone(), *n)).collect();
    assert!(!stated.is_empty(), "the admission charged its cells");
    let charged = moved_cells(&before, &after_admission);
    let given_back = moved_cells(&after_rollback, &after_admission);
    assert_eq!(
        charged, stated,
        "the cells moved by the admission are its tail's"
    );
    assert_eq!(
        given_back, charged,
        "the rollback gave back exactly what was charged, cell key by cell key"
    );
    assert_eq!(totals(&gov, &unit).await, (0, 0));
    drop(capture);

    // Uncaptured (the switch has no dark mode to turn off: the seam always reports, and with no
    // capture or sink a finished tail is kept by nobody), the same admission and rollback leave
    // the old path's literal totals: (1, 5) admitted, (0, 0) rolled back.
    assert_eq!(
        charged_cells(&gov, &charge),
        before,
        "the rollback left the cells as they were before the admission"
    );
    let dark = pending(&gov, &unit);
    assert_eq!(totals(&gov, &unit).await, (1, 5));
    drop(dark);
    assert_eq!(totals(&gov, &unit).await, (0, 0), "today's rollback");
    let capture = seam::capture();
    assert!(capture.take().is_empty(), "nothing was built uncaptured");
}
