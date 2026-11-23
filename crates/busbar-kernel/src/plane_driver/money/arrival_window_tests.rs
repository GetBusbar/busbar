// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OWED P095-22 (cut-root 323 and 504, MONEY): a native unit is admitted against the budget window
//! of its ARRIVAL reading — the instant its request snapshot took (`RequestSnapshot::now_s`, the
//! `arrived` `RequestAllocation::new` is given) — and never against the clock as it stands when
//! the admission runs.

use std::collections::BTreeMap;
use std::sync::Arc;

use busbar_contract::records::VirtualKey;

use super::*;
use crate::config::groups::{ExhaustionMode, GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostModel;
use crate::governance::{GovState, LimitBlocked, SECS_PER_DAY};
use crate::plane_driver::money::{EndPost, FeeRefund, PlaneMoney};
use crate::plane_driver::request_admission::{CommittingRequest, RequestAllocation, RequestRoutes};
use crate::plane_driver::NativeAdmissionError;

/// The group's whole day budget is one flat fee: one request spends a window to its cap.
const FEE_CENTS: i64 = 1;
/// A past day's arrival (14 Nov 2023): never today's window.
const PAST_DAY: u64 = 1_700_000_000;

struct Posted;
impl EndPost for Posted {
    fn post(&self, _: &crate::teller::UnitCtx, _: crate::teller::Ended) {}
}

fn payer() -> Arc<VirtualKey> {
    Arc::new(VirtualKey {
        id: "arrival-payer".into(),
        enabled: true,
        group: Some("team".into()),
        ..Default::default()
    })
}

/// The native unit `unit`'s pre-money request, its arrival read at `arrived`, committing.
fn arriving(
    unit: u64,
    cost: &Arc<CostModel>,
    arrived: u64,
) -> (
    CommittingRequest,
    InvocationContext,
    NativeInvocationAdmission,
) {
    let (context, lease) = context_with_key(unit, payer());
    let routes = RequestRoutes::new("seat", None, None, None).unwrap();
    let request = RequestAllocation::new(context.clone(), Arc::clone(cost), arrived)
        .unwrap()
        .local(&routes)
        .unwrap()
        .begin()
        .unwrap();
    (request, context, lease)
}

#[tokio::test]
async fn the_admission_check_reads_the_arrival_window_and_not_the_clock() {
    let today = crate::store::now();
    assert_ne!(
        PAST_DAY / SECS_PER_DAY,
        today / SECS_PER_DAY,
        "precondition: the arrival day is not today"
    );
    let groups = BTreeMap::from([(
        "team".to_string(),
        GroupCfg {
            enabled: true,
            limits: vec![LimitCfg {
                selected: None,
                metric: LimitMetric::Budget,
                amount: FEE_CENTS.unsigned_abs(),
                per: Some(LimitWindow::Day),
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: None,
            }],
            ..Default::default()
        },
    )]);
    let cost = Arc::new(CostModel::resolve_parts(None, FEE_CENTS, &groups));
    let gov = Arc::new(
        GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .unwrap(),
    );
    let money = PlaneMoney::new(Arc::clone(&gov), Arc::new(Posted));

    // The arrival day's window is spent to its cap; today's is empty.
    let _spent = gov
        .try_admit(&cost, &payer(), "", PAST_DAY)
        .expect("the first request of that day fits the cap exactly");

    // A native unit that ARRIVED that day is admitted now, a later day by the clock: it is judged
    // against the window it arrived in, where the spend lives, and refused on its budget.
    let (late, _late_context, _late_lease) = arriving(1, &cost, PAST_DAY);
    let refused = money.admit_existing(
        late,
        Arc::from([]),
        FeeRefund::CallerStatus,
        ExhaustionMode::FinishUnit,
    );
    assert!(
        matches!(
            refused,
            Err(NativeAdmissionError::Blocked(LimitBlocked::Limit {
                metric: "budget",
                ..
            }))
        ),
        "a native unit is refused against the window it arrived in, not today's: {:?}",
        refused.as_ref().err()
    );
    assert_eq!(money.open_units(), 0, "the refused unit opened no money");

    // A native unit arriving now, in today's empty window, is admitted.
    let (now, _now_context, _now_lease) = arriving(2, &cost, today);
    let _admitted = money
        .admit_existing(
            now,
            Arc::from([]),
            FeeRefund::CallerStatus,
            ExhaustionMode::FinishUnit,
        )
        .expect("today's window is empty, so a unit arriving now is admitted");
    assert_eq!(money.open_units(), 1, "the admitted unit opened its money");
}
