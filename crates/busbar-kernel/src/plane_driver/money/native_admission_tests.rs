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
                selected: None,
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
async fn selected_fee_observer_neither_participates_nor_retains_the_admission_hold() {
    use crate::governance::unit_checkpoint::partitions::{CapturedFee, FeeResult};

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
        let (captured, observer) = money.shard(UnitKey::new(1))[&UnitKey::new(1)]
            .fee
            .selected_fee();
        let observer = observer.expect("original fee owner has a nonparticipating observer");
        assert!(matches!(captured, CapturedFee::PendingOwner { .. }));
        assert!(
            captured.basis().lane.is_none(),
            "original flat fee, not child lane"
        );
        let (child_fee, child_observer) = money.shard(UnitKey::new(2))[&UnitKey::new(2)]
            .fee
            .selected_fee();
        assert!(matches!(child_fee, CapturedFee::NotOwner { .. }));
        assert_eq!(child_fee.basis(), captured.basis());
        assert!(child_observer.is_none());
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

#[tokio::test]
async fn attempt_owned_scope_class_refuses_before_paid_observation_create_or_attach() {
    use crate::governance::unit_checkpoint::partitions::{
        Disposition, PartitionedUsageV1, SessionOrigin,
    };
    use crate::governance::unit_checkpoint::UnitCheckpoint;
    use crate::plane_driver::money::native_attempt::NativeMoney;
    use crate::plane_driver::{ObservationPolicy, ObservationRuntimeError};
    use std::collections::BTreeSet;

    let (gov, money, mut unit) = fixture().await;
    unit.classes = Arc::from(vec!["tokens.in".to_owned()]);
    money
        .install_native_pending(UnitKey::new(1), pending(&gov, &unit), |_, _, _| Ok(()))
        .unwrap();
    {
        let mut shard = money.shard(UnitKey::new(1));
        let open = shard.get_mut(&UnitKey::new(1)).unwrap();
        let (fee, _) = open.fee.selected_fee();
        let checkpoint = UnitCheckpoint {
            id: open.checkpoint_id,
            revision: 0,
            unit: 1,
            principal: unit.key.id.clone(),
            group: "g".into(),
            arrived: NOW,
            lane: String::new(),
            provider: None,
            era_at: open.money.charge.raw_era().effective_from,
            era_entry: open.money.charge.raw_era().entry_id.map(|id| id.0),
            budget_by_arrival_day: true,
            units: BTreeMap::new(),
            targets: Vec::new(),
            metered: false,
            ended: false,
            terminal: None,
            audit: None,
            measurement: None,
            unread: None,
            partitions: Some(PartitionedUsageV1 {
                version: 1,
                request_set: unit.member_set.as_str().into(),
                routing_generation: 0,
                attempt_limit: 1,
                declared_classes: BTreeSet::from(["tokens.in".into()]),
                attempt_classes: BTreeSet::from(["tokens.in".into()]),
                physical_classes: BTreeSet::from(["tokens.in".into()]),
                session_origin: SessionOrigin {
                    instance: "native".into(),
                    lane: "native\u{1f}".into(),
                    provider: None,
                },
                fee,
                session: None,
                attempts: Vec::new(),
                far_end_answered: false,
                caller_bytes_committed: false,
                disposition: Disposition::Running,
                final_target: None,
            }),
        };
        // Frozen ownership facts, with no accepted usage and no synthetic selection authority.
        open.native = Some(NativeMoney::from_accepted(Arc::new(checkpoint)));
    }
    let policy = ObservationPolicy {
        instance: "native".into(),
        destination: "provider".into(),
        serving_subject: "native\u{1f}m0".into(),
        accounting_namespace: "usage".into(),
        classes: vec![0],
        rated_subjects: Vec::new(),
        reserve_nanos: 1,
        ordered_revisions: true,
    };
    assert!(matches!(
        money
            .issue_observation_scope(UnitKey::new(1), &policy)
            .await,
        Err(ObservationRuntimeError::LegacyOverlap),
    ));
    assert!(matches!(
        money
            .attach_observation_scope(UnitKey::new(1), &policy, [0; 32])
            .await,
        Err(ObservationRuntimeError::LegacyOverlap),
    ));
    assert!(money.observation_scope(UnitKey::new(1)).is_none());
    assert_eq!(totals(&gov, &unit).await, (1, 5));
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
/// Dark, the counts are today's.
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

    assert!(!seam::building());
    let dark = pending(&gov, &unit);
    assert_eq!(totals(&gov, &unit).await, (1, 5));
    drop(dark);
    assert_eq!(totals(&gov, &unit).await, (0, 0), "today's rollback");
    let capture = seam::capture();
    assert!(capture.take().is_empty(), "nothing was built while dark");
}
