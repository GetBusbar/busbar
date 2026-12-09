// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use busbar_contract::caps::{OriginKind, ReasonCode};
use busbar_contract::measurement::UnitCount;
use busbar_contract::measurement::{UNITS_ESTIMATED, UNITS_FLOOR, UNITS_REPORTED};
use busbar_contract::plane::codes::CANCEL_OK_PARTIAL;
use busbar_contract::records::VirtualKey;
use busbar_contract::{Count, UnitKey};

use super::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::governance::WINDOW_TOTAL;
use crate::plane_driver::CancelBill;
use crate::registry::Generation;

const NOW: u64 = 1_700_000_000;
const INPUT: u32 = 0;

fn ctx(key: u64) -> UnitCtx {
    UnitCtx {
        call: busbar_contract::caps::CallId::UNBOUND,
        key: UnitKey::new(key),
        origin: OriginKind::Client,
        session: None,
        generation: Generation::FIRST,
        admin_listener: false,
        kernel_verb_only: false,
    }
}

fn cost(budget_cents: Option<u64>, fee: i64) -> Arc<CostBasis> {
    Arc::new(cost_model(budget_cents, fee))
}

fn cost_model(budget_cents: Option<u64>, fee: i64) -> CostBasis {
    let limits = budget_cents
        .map(|amount| {
            vec![LimitCfg {
                of: None,
                metric: LimitMetric::Budget,
                amount,
                per: Some(LimitWindow::Month),
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: None,
            }]
        })
        .unwrap_or_default();
    let groups = BTreeMap::from([(
        "g".to_string(),
        GroupCfg {
            enabled: true,
            limits,
            ..Default::default()
        },
    )]);
    let rate = || {
        crate::config::RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 1000),
            (busbar_contract::test_units::UNIT_OUTPUT, 1000),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 1000),
        ])
    };

    let card = BTreeMap::from([("m".to_string(), rate()), ("m2".to_string(), rate())]);
    CostBasis::resolve_parts(Some(&card), fee, &groups)
}

fn key() -> Arc<VirtualKey> {
    Arc::new(VirtualKey {
        id: "k".into(),
        generation_hash: "h:k".into(),
        name: "k".into(),
        enabled: true,
        group: Some("g".into()),
        revision: 1,
        ..Default::default()
    })
}

#[derive(Default)]
struct Posted(AtomicU64);
impl EndPost for Posted {
    fn checkpoint_facts(&self, _key: busbar_contract::caps::UnitKey, out: &mut Vec<u8>) -> bool {
        // Root audit facts are opaque to the kernel; supply a capture for signed custody.
        out.extend_from_slice(b"{}");
        true
    }
    fn post(&self, _: &UnitCtx, _: Ended) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

struct Rig {
    gov: Arc<GovState>,
    money: PlaneMoney,
    posted: Arc<Posted>,
    cost: Arc<CostBasis>,
    key: Arc<VirtualKey>,

    unit: UnitMoney,
    /// THE COLD COMMIT (FX-B8; the shared-cell flushes were no-ops since the switch and are
    /// deleted): this thread's tails, committed by the money writer as journal node 1's rows.
    cold: tokio::sync::Mutex<crate::governance::cold_commit::ColdNode>,
}

fn admit(r: &Rig) {
    let grant = (r.gov.try_admit(&r.cost, &r.key, "", NOW)).expect("admitted, the fee charged");
    let unit = UnitMoney {
        charge: grant.charge().clone(),
        ..r.unit.clone()
    };
    r.money.open(UnitKey::new(1), unit);
}

async fn rig(budget_cents: Option<u64>, fee: i64) -> Rig {
    rig_with(budget_cents, fee, FeeRefund::CallerStatus).await
}

async fn rig_with(budget_cents: Option<u64>, fee: i64, rule: FeeRefund) -> Rig {
    let store = crate::real_store::core().await;
    let cold = crate::governance::cold_commit::ColdNode::open(&store, 1).await;
    let gov = Arc::new(
        GovState::new_with_core(store, None, None)
            .await
            .expect("gov"),
    );
    let posted = Arc::new(Posted::default());
    let money = PlaneMoney::new(gov.clone(), posted.clone());
    let (cost, key) = (cost(budget_cents, fee), key());
    let unit = UnitMoney {
        key: key.clone(),
        cost: cost.clone(),
        member_set: Default::default(),
        lane: "m".into(),
        classes: Arc::from(vec![
            "input".to_string(),
            "output".to_string(),
            busbar_contract::plane::PER_REQUEST.to_string(),
        ]),
        arrived: NOW,
        fee: rule,
        charge: Default::default(),
    };
    money.open(UnitKey::new(1), unit.clone());
    Rig {
        gov,
        money,
        posted,
        cost,
        key,
        unit,
        cold: tokio::sync::Mutex::new(cold),
    }
}

fn reported(amount: u64) -> [UnitCount; 1] {
    [UnitCount {
        class: INPUT,
        source: UNITS_REPORTED,
        amount,
    }]
}

/// M10 B2b (designer 1A-switch RULING 20:29: the cold path owns it): a held session's accepted
/// report publishes its delta at once in exactly ONE tail-only Running tail of `unit`, stating
/// `input` more whole units on every bucket of its chain.
fn one_running(capture: &crate::governance::batch::seam::Capture, unit: u64, input: u64) {
    use crate::governance::batch::seam::{Built, TailEvent};
    let built = capture.take();
    assert_eq!(built.len(), 1, "one tail per accepted report: {built:?}");
    let Built { event, tail } = built.into_iter().next().expect("one tail");
    assert_eq!(event, TailEvent::Running { unit }, "tail-only, its unit's");
    let tail = tail.expect("the tail was built");
    let stated = crate::governance::batch::build::unit_counts(&tail);
    assert!(!stated.is_empty(), "the report's delta on its chain");
    for (cell, units) in stated {
        assert_eq!(
            units,
            BTreeMap::from([("input".to_string(), i128::from(input) * 1_000_000)]),
            "the report's delta on {cell:?}"
        );
    }
}

async fn usage(r: &Rig) -> (Count, i64) {
    let u = r
        .gov
        .derived_bucket_usage_async(&r.cost, &r.key.id, WINDOW_TOTAL, true, NOW)
        .await
        .expect("usage");
    (u.unit_count("tokens"), u.spend_cents)
}

#[tokio::test]
async fn the_end_ledgers_the_last_reported_counts_once() {
    let r = rig(None, 0).await;
    for n in [10, 60, 100] {
        assert_eq!(
            r.money.checkpoint(&ctx(1), &reported(n)),
            Checkpoint::Continue
        );
    }
    assert_eq!(
        usage(&r).await.0,
        Count::from(0u64),
        "a running report is a checkpoint, never a ledger line"
    );
    r.money.settle_end(UnitKey::new(1), 200);
    assert_eq!(
        usage(&r).await.0,
        Count::from(100u64),
        "the last cumulative count, once"
    );
    r.money.settle_end(UnitKey::new(1), 200);
    assert_eq!(
        usage(&r).await.0,
        Count::from(100u64),
        "a closed unit ledgers nothing again"
    );
}

#[tokio::test]
async fn an_estimate_never_bills() {
    let r = rig(None, 0).await;
    let estimated = [UnitCount {
        class: INPUT,
        source: UNITS_ESTIMATED,
        amount: 500,
    }];
    let _ = r.money.checkpoint(&ctx(1), &estimated);
    r.money.settle_end(UnitKey::new(1), 200);
    assert_eq!(usage(&r).await.0, Count::from(0u64));
}

#[tokio::test]
async fn a_cancel_bill_is_ledgered_and_the_end_adds_nothing() {
    let r = rig(None, 0).await;
    let _ = r.money.checkpoint(&ctx(1), &reported(80));
    r.money.cancelled(
        &ctx(1),
        &CancelBill {
            cause: ReasonCode::ClientGone,
            disposition: CANCEL_OK_PARTIAL,
            far_end_answered: true,
            streamed: true,
            billed: vec![(INPUT, Count::from(70u64))],
            unread: None,
        },
    );
    assert_eq!(usage(&r).await.0, Count::from(70u64), "the bill's counts");
    r.money.settle_end(UnitKey::new(1), 200);
    assert_eq!(
        usage(&r).await.0,
        Count::from(70u64),
        "the end does not ledger the unit a second time"
    );
}

#[tokio::test]
async fn an_undelivered_end_refunds_the_flat_fee() {
    let r = rig(None, 5).await;
    admit(&r);
    assert_eq!(usage(&r).await.1, 5);
    r.money.settle_end(UnitKey::new(1), 503);
    assert_eq!(
        usage(&r).await.1,
        0,
        "1.5.5's non-2xx refund of the request fee"
    );
}

#[tokio::test]
async fn a_delivered_end_keeps_the_flat_fee() {
    let r = rig(None, 5).await;
    admit(&r);
    r.money.settle_end(UnitKey::new(1), 200);
    assert_eq!(usage(&r).await.1, 5);
}

/// An upgraded session is answered by its 101: it is delivered, as a 2xx answer is, so its flat
/// fee is kept (the same fact that meters it as one request).
#[tokio::test]
async fn an_upgrade_answered_101_keeps_the_flat_fee() {
    let r = rig(None, 5).await;
    admit(&r);
    r.money.settle_end(UnitKey::new(1), 101);
    assert_eq!(
        usage(&r).await.1,
        5,
        "a 101 is a delivered answer: the request fee stays"
    );
}

const FEE_UNIT: u32 = 2;

fn plane_fees() -> FeeRefund {
    FeeRefund::PlaneFeeUnits(Arc::from(vec![FEE_UNIT]))
}

fn fee_reported(amount: u64) -> UnitCount {
    UnitCount {
        class: FEE_UNIT,
        source: UNITS_REPORTED,
        amount,
    }
}

async fn requests(r: &Rig) -> u64 {
    r.gov
        .derived_bucket_usage_async(&r.cost, &r.key.id, WINDOW_TOTAL, true, NOW)
        .await
        .expect("usage")
        .requests
}

fn ended(caller_status: u32, refused_unspent: bool) -> UnitEnd {
    UnitEnd {
        caller_status,
        cut: false,
        refused_unspent,
    }
}

#[tokio::test]
async fn a_refused_unspent_end_releases_its_request_count() {
    let r = rig_with(None, 5, plane_fees()).await;
    admit(&r);
    assert_eq!(requests(&r).await, 1, "admission counted the request");
    r.money.settle_end_as(UnitKey::new(1), ended(403, true));
    assert_eq!(requests(&r).await, 0, "the refusal counts against no cap");
    assert_eq!(usage(&r).await.1, 0, "and its fee came back");
}

#[tokio::test]
async fn a_failed_end_keeps_its_request_count() {
    for rule in [FeeRefund::CallerStatus, plane_fees()] {
        let r = rig_with(None, 5, rule).await;
        admit(&r);
        r.money.settle_end_as(UnitKey::new(1), ended(503, false));
        assert_eq!(requests(&r).await, 1, "a failure is counted");
        assert_eq!(usage(&r).await.1, 0, "its fee refunded, as before");
    }
}

#[tokio::test]
async fn a_failed_plane_end_refunds_a_reported_fee_and_keeps_the_request() {
    use crate::plane_driver::port_money::PortMoney;
    use crate::plane_driver::usage::{Ending, SessionUsage};
    use crate::plane_driver::CoreAudit;
    use busbar_contract::plane::PER_REQUEST;

    let r = rig_with(None, 5, plane_fees()).await;
    admit(&r);
    assert_eq!(usage(&r).await.1, 5, "admission charged the fee");
    let money = Arc::new(r.money);
    let port = PortMoney::new(money.clone(), r.unit.classes, Arc::new(CoreAudit));
    let ctx = ctx(1);
    let mut report = SessionUsage::declaring(&[PER_REQUEST]);
    report.ledger(PER_REQUEST, 1_000_000).unwrap();
    assert_eq!(port.running(&ctx, &report), Checkpoint::Continue);
    port.ended(&ctx, Ending::Failed, &report, Some(&r.key.id));
    money.settle_end_as(ctx.key, ended(502, true));

    let settled = r
        .gov
        .derived_bucket_usage_async(&r.cost, &r.key.id, WINDOW_TOTAL, true, NOW)
        .await
        .expect("settled usage");
    assert_eq!(
        settled.requests, 1,
        "the positive report keeps the request counted"
    );
    assert_eq!(settled.spend_cents, 0, "the failed session earns no fee");
}

#[tokio::test]
async fn a_core_ended_session_keeps_its_reported_fee_and_its_request() {
    use crate::plane_driver::port_money::PortMoney;
    use crate::plane_driver::usage::{Ending, SessionUsage};
    use crate::plane_driver::CoreAudit;
    use busbar_contract::plane::PER_REQUEST;

    let r = rig_with(None, 5, plane_fees()).await;
    admit(&r);
    assert_eq!(usage(&r).await.1, 5, "admission charged the fee");
    let money = Arc::new(r.money);
    let port = PortMoney::new(money.clone(), r.unit.classes, Arc::new(CoreAudit));
    let ctx = ctx(1);
    let mut report = SessionUsage::declaring(&[PER_REQUEST]);
    report.ledger(PER_REQUEST, 1_000_000).unwrap();
    assert_eq!(port.running(&ctx, &report), Checkpoint::Continue);
    // Core ended it (a budget cut, a withdrawn admission): not the plane's failure.
    port.ended(&ctx, Ending::CoreEnded, &report, Some(&r.key.id));
    money.settle_end_as(ctx.key, ended(502, true));

    let settled = r
        .gov
        .derived_bucket_usage_async(&r.cost, &r.key.id, WINDOW_TOTAL, true, NOW)
        .await
        .expect("settled usage");
    assert_eq!(
        settled.requests, 1,
        "the positive report keeps the request counted"
    );
    assert_eq!(
        settled.spend_cents, 5,
        "the fee the plane reported stays charged when core ended the session"
    );
}

#[tokio::test]
async fn a_refused_end_that_reported_units_keeps_its_request_count() {
    let r = rig_with(None, 5, plane_fees()).await;
    admit(&r);
    let _ = r.money.checkpoint(&ctx(1), &reported(10));
    r.money.settle_end_as(UnitKey::new(1), ended(403, true));
    assert_eq!(
        requests(&r).await,
        1,
        "units were reported: the unit was not unspent"
    );
}

#[tokio::test]
async fn a_plane_that_reports_no_fee_unit_has_its_fee_refunded() {
    let r = rig_with(None, 5, plane_fees()).await;
    admit(&r);
    let _ = r.money.checkpoint(&ctx(1), &[fee_reported(0)]);
    r.money.settle_end(UnitKey::new(1), 200);
    assert_eq!(
        usage(&r).await.1,
        0,
        "the plane decides: no fee unit, no fee"
    );
}

#[tokio::test]
async fn a_plane_that_reports_its_fee_unit_keeps_the_fee() {
    let r = rig_with(None, 5, plane_fees()).await;
    admit(&r);
    let _ = r.money.checkpoint(&ctx(1), &[fee_reported(1)]);
    r.money.settle_end(UnitKey::new(1), 503);
    assert_eq!(usage(&r).await.1, 5, "the plane reported its fee unit");
}

#[tokio::test]
async fn a_fee_unit_count_is_never_ledgered_as_usage() {
    let r = rig_with(None, 5, plane_fees()).await;
    admit(&r);
    let report = [
        UnitCount {
            class: INPUT,
            source: UNITS_REPORTED,
            amount: 40,
        },
        fee_reported(1),
    ];
    let _ = r.money.checkpoint(&ctx(1), &report);
    r.money.settle_end(UnitKey::new(1), 200);
    assert_eq!(
        usage(&r).await,
        (Count::from(40u64), 5),
        "the input counts and the admission's fee, nothing else"
    );
}

async fn group_month(r: &Rig, at: u64) -> (Count, i64) {
    let u = r
        .gov
        .derived_bucket_usage_async(
            &r.cost,
            "group:g@month",
            crate::governance::WINDOW_MONTH,
            true,
            at,
        )
        .await
        .expect("usage");
    (u.unit_count("tokens"), u.spend_cents)
}

fn a_later_window() -> u64 {
    let today = crate::store::now();
    assert_ne!(
        crate::governance::budget_window(crate::governance::WINDOW_MONTH, NOW),
        crate::governance::budget_window(crate::governance::WINDOW_MONTH, today),
        "test precondition: the arrival must be a different window than now"
    );
    today
}

#[tokio::test]
async fn test_flat_fee_charge_and_refund_use_charged_at_window() {
    let r = rig_with(Some(1_000_000), 30, plane_fees()).await;
    let today = a_later_window();
    admit(&r);
    assert_eq!(
        group_month(&r, NOW).await.1,
        30,
        "admission charged the flat fee into the charged_at window"
    );
    assert_eq!(usage(&r).await.1, 30, "and onto the key");
    assert_eq!(
        group_month(&r, today).await.1,
        0,
        "nothing in the now window"
    );

    r.money.settle_end(UnitKey::new(1), 503);
    assert_eq!(
        group_month(&r, NOW).await.1,
        0,
        "non-2xx refund must land in the charged_at window (net 0)"
    );
    assert_eq!(usage(&r).await.1, 0);
    assert_eq!(
        group_month(&r, today).await.1,
        0,
        "neither charge nor refund may leak into the wall-clock 'now' window (#29)"
    );
}

#[tokio::test]
async fn test_nonstream_token_fee_uses_charged_at_window_not_clock() {
    let r = rig_with(Some(1_000_000), 0, plane_fees()).await;
    let today = a_later_window();
    let report = [
        UnitCount {
            class: INPUT,
            source: UNITS_REPORTED,
            amount: 600,
        },
        UnitCount {
            class: 1,
            source: UNITS_REPORTED,
            amount: 400,
        },
        fee_reported(1),
    ];
    let _ = r.money.checkpoint(&ctx(1), &report);
    r.money.settle_end(UnitKey::new(1), 200);
    assert_eq!(
        group_month(&r, NOW).await.0,
        Count::from(1000u64),
        "token accrual must be attributed to the charged_at (header-arrival) window"
    );
    assert_eq!(
        group_month(&r, today).await.0,
        Count::from(0u64),
        "token accrual must NOT leak into the wall-clock 'now' window (the #29 split bug)"
    );
    assert_eq!(
        usage(&r).await.0,
        Count::from(1000u64),
        "the key's all-time bucket sees the tokens"
    );
}

#[tokio::test]
async fn the_fee_unit_is_one_per_delivered_request_that_routed_upstream() {
    for (status, report, fee, why) in [
        (200u32, Some(1u64), 5i64, "delivered and routed upstream"),
        (200, Some(0), 0, "delivered, but no upstream leg"),
        (502, Some(0), 0, "routed upstream, but undelivered (502)"),
        (404, Some(0), 0, "routed upstream, but undelivered (404)"),
        (503, None, 0, "neither delivered nor routed"),
    ] {
        let r = rig_with(None, 5, plane_fees()).await;
        admit(&r);
        assert_eq!(usage(&r).await.1, 5, "{why}: the admission charged the fee");
        if let Some(n) = report {
            let _ = r.money.checkpoint(&ctx(1), &[fee_reported(n)]);
        }
        r.money.settle_end(UnitKey::new(1), status);
        assert_eq!(usage(&r).await.1, fee, "{why}");
    }
}

/// The day's metering rows once this rig's tails are committed (the one reader).
async fn metering_rows(r: &Rig) -> Vec<busbar_contract::records::MeteringRow> {
    r.cold.lock().await.commit().await;
    r.gov
        .metering_for_async(crate::governance::metering_bucket(NOW))
        .await
        .expect("metering read")
}

/// The stored count of `class` on a metering row (the row carries every count by class).
fn metered(row: &busbar_contract::records::MeteringRow, class: &str) -> i128 {
    row.usage_units.get(class).copied().unwrap_or(0)
}

#[tokio::test]
async fn a_delivered_zero_token_unit_meters_one_request() {
    let r = rig(None, 0).await;
    r.money.served(&ctx(1), "m", "acme");
    r.money.settle_end(UnitKey::new(1), 200);
    let rows = metering_rows(&r).await;
    assert_eq!(rows.len(), 1, "one metering row");
    let row = &rows[0];
    assert_eq!(
        (row.lane.as_str(), row.provider.as_str(), row.requests),
        ("m", "acme", 1)
    );
    assert_eq!((metered(row, "input"), metered(row, "output")), (0, 0));
}

/// An upgraded (WebSocket) session's caller head is its 101 Switching Protocols: the caller was
/// given its answer, so the unit is one metered request, as a 2xx answer is (a live session that
/// ran and billed its usage files its request too).
#[tokio::test]
async fn an_upgrade_answered_101_meters_one_request() {
    let r = rig(None, 0).await;
    r.money.served(&ctx(1), "m", "acme");
    r.money.settle_end(UnitKey::new(1), 101);
    let rows = metering_rows(&r).await;
    assert_eq!(
        rows.len(),
        1,
        "a 101 is a delivered answer: one metering row"
    );
    let row = &rows[0];
    assert_eq!(
        (row.lane.as_str(), row.provider.as_str(), row.requests),
        ("m", "acme", 1)
    );
}

#[tokio::test]
async fn a_door_unit_arriving_at_a_bucket_boundary_is_metered_in_the_bucket_it_arrived_in() {
    use crate::governance::metering_bucket;
    let r = rig(None, 0).await;
    let arrived = metering_bucket(NOW) - 1;
    assert_ne!(
        metering_bucket(arrived),
        metering_bucket(arrived + 1),
        "one second later is a different bucket, which is what makes this a straddle"
    );
    assert_ne!(
        metering_bucket(arrived),
        metering_bucket(crate::store::now()),
        "and the clock is in neither"
    );
    r.money.open(
        UnitKey::new(1),
        UnitMoney {
            arrived,
            ..r.unit.clone()
        },
    );
    let _ = r.money.checkpoint(&ctx(1), &reported(40));
    r.money.served(&ctx(1), "m", "acme");
    r.money.settle_end(UnitKey::new(1), 200);
    r.cold.lock().await.commit().await;
    let rows_in = async |bucket| {
        r.gov
            .metering_for_async(bucket)
            .await
            .expect("metering read")
            .into_iter()
            .filter(|row| row.key_id == r.key.id)
            .count()
    };
    assert_eq!(
        rows_in(metering_bucket(arrived)).await,
        1,
        "the unit's figures land in the bucket it arrived in"
    );
    assert_eq!(
        rows_in(metering_bucket(arrived + 1)).await,
        0,
        "and nothing leaked into the bucket the clock was about to roll into"
    );
}

#[tokio::test]
async fn a_stream_cut_by_its_far_end_bills_and_meters_what_its_plane_ledgered() {
    let r = rig_with(None, 5, plane_fees()).await;
    admit(&r);
    let report = [
        UnitCount {
            class: INPUT,
            source: UNITS_REPORTED,
            amount: 40,
        },
        fee_reported(1),
    ];
    let _ = r.money.checkpoint(&ctx(1), &report);
    r.money.served(&ctx(1), "m", "acme");
    r.money.settle_end_as(
        UnitKey::new(1),
        UnitEnd {
            caller_status: 200,
            cut: true,
            refused_unspent: false,
        },
    );
    let rows = metering_rows(&r).await;
    assert_eq!(rows.len(), 1, "a cut stream meters what it spent: {rows:?}");
    let row = &rows[0];
    assert_eq!(
        (row.lane.as_str(), row.provider.as_str(), row.requests),
        ("m", "acme", 1)
    );
    assert_eq!(
        (metered(row, "input"), metered(row, "output")),
        (40_000_000, 0),
        "the row carries the tokens the plane ledgered"
    );
    let (tokens, spend) = usage(&r).await;
    assert_eq!(
        tokens,
        Count::from(40u64),
        "every token the plane ledgered bills"
    );
    assert_eq!(spend, 5, "the reported fee is charged exactly once");
    assert_eq!(
        metered(row, busbar_contract::plane::PER_REQUEST),
        0,
        "the fee unit is charged as the fee, never metered"
    );
    let u = r
        .gov
        .derived_bucket_usage_async(&r.cost, &r.key.id, WINDOW_TOTAL, true, NOW)
        .await
        .expect("usage");
    assert_eq!(u.requests, 1, "the request unit counts once");
}

#[tokio::test]
async fn a_failed_over_unit_ledgers_and_meters_under_the_serving_member() {
    let r = rig(None, 0).await;
    let _ = r.money.checkpoint(&ctx(1), &reported(40));
    r.money.served(&ctx(1), "m2", "fallback");
    r.money.settle_end(UnitKey::new(1), 200);
    let rows = metering_rows(&r).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (
            rows[0].lane.as_str(),
            rows[0].provider.as_str(),
            rows[0].requests,
            metered(&rows[0], "input")
        ),
        ("m2", "fallback", 1, 40_000_000)
    );
    let models: Vec<String> = r
        .gov
        .bucket_lane_tokens_async(&r.key.id, WINDOW_TOTAL, NOW)
        .await
        .unwrap()
        .into_iter()
        .map(|(model, _)| model)
        .collect();
    assert_eq!(
        models,
        vec!["m2".to_string()],
        "ledgered under the serving model"
    );
}

#[tokio::test]
async fn a_plane_lane_unit_meters_on_the_planes_row() {
    let r = rig(None, 0).await;
    r.money.served(&ctx(1), "tp\u{1f}srv_read", "unused");
    r.money.settle_end(UnitKey::new(1), 200);
    let rows = metering_rows(&r).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (
            rows[0].lane.as_str(),
            rows[0].provider.as_str(),
            rows[0].requests
        ),
        ("tp\u{1f}srv_read", "unused", 1)
    );
}

#[tokio::test]
async fn a_plane_named_lane_is_the_units_ledger_lane_not_its_route_entry() {
    let r = rig(None, 0).await;
    r.money.open(
        UnitKey::new(1),
        UnitMoney {
            lane: "tp\u{1f}srv".into(),
            ..r.unit.clone()
        },
    );
    let _ = r.money.checkpoint(&ctx(1), &reported(5));
    r.money.laned(&ctx(1), "other\u{1f}x");
    assert_eq!(
        r.money.serving(UnitKey::new(1), str::to_owned).as_deref(),
        Some("tp\u{1f}srv"),
        "a lane carrying the separator names nothing"
    );
    r.money.laned(&ctx(1), "srv_read");
    r.money.served(&ctx(1), "tp\u{1f}srv", "srv");
    assert_eq!(
        r.money.serving(UnitKey::new(1), str::to_owned).as_deref(),
        Some("tp\u{1f}srv_read"),
        "the plane's lane, qualified by its own key, holds over the serving member"
    );
    r.money.settle_end(UnitKey::new(1), 200);
    let rows = metering_rows(&r).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(
        (
            rows[0].lane.as_str(),
            rows[0].provider.as_str(),
            rows[0].requests
        ),
        ("tp\u{1f}srv_read", "srv", 1)
    );
    let models: Vec<String> = r
        .gov
        .bucket_lane_tokens_async(&r.key.id, WINDOW_TOTAL, NOW)
        .await
        .unwrap()
        .into_iter()
        .map(|(model, _)| model)
        .collect();
    assert_eq!(
        models,
        vec!["tp\u{1f}srv_read".to_string()],
        "ledgered under the lane"
    );
}

#[tokio::test]
async fn a_plane_units_declared_class_counts_reach_its_metering_row() {
    const CALLS: u32 = 0;
    const BYTES: u32 = 1;
    let r = rig_with(None, 0, plane_fees()).await;
    r.money.open(
        UnitKey::new(1),
        UnitMoney {
            lane: "tp\u{1f}srv".into(),
            classes: Arc::from(vec![
                "calls".to_string(),
                "bytes".to_string(),
                busbar_contract::plane::PER_REQUEST.to_string(),
            ]),
            ..r.unit.clone()
        },
    );
    let report = [
        fee_reported(1),
        UnitCount {
            class: CALLS,
            source: UNITS_REPORTED,
            amount: 1,
        },
        UnitCount {
            class: BYTES,
            source: UNITS_REPORTED,
            amount: 37,
        },
    ];
    let _ = r.money.checkpoint(&ctx(1), &report);
    r.money.laned(&ctx(1), "srv_read");
    r.money.settle_end(UnitKey::new(1), 200);
    let rows = metering_rows(&r).await;
    let counts: Vec<_> = rows
        .iter()
        .map(|row| {
            (
                row.lane.as_str(),
                row.provider.as_str(),
                row.requests,
                row.usage_units.clone(),
            )
        })
        .collect();
    assert_eq!(
        counts,
        vec![(
            "srv_read",
            "tp",
            1,
            BTreeMap::from([
                ("bytes".to_string(), 37_000_000),
                ("calls".to_string(), 1_000_000)
            ]),
        )],
        "one request on the plane's row, carrying every declared class it reported and no fee unit"
    );
}

#[tokio::test]
async fn a_unit_naming_no_lane_keeps_its_route_entry() {
    let r = rig(None, 0).await;
    r.money.laned(&ctx(1), "");
    r.money.served(&ctx(1), "tp\u{1f}srv", "srv");
    assert_eq!(
        r.money.serving(UnitKey::new(1), str::to_owned).as_deref(),
        Some("tp\u{1f}srv")
    );
}

/// G:52 (MONEY). Billing off (no `rate_card:` at all) is a free proxy, never an ungoverned one: a
/// native unit is admitted and served, writes exactly the metering counts row the same unit writes
/// on a billed deployment, its spend reads zero, and its group's limit still refuses the next one.
#[tokio::test]
async fn billing_off_serves_free_writes_its_metering_row_reading_zero_yet_still_governs() {
    const TOKENS: u64 = 1_000_000;
    let groups = BTreeMap::from([(
        "g".to_string(),
        GroupCfg {
            enabled: true,
            limits: vec![LimitCfg {
                of: None,
                metric: LimitMetric::Requests,
                amount: 1,
                per: Some(LimitWindow::Month),
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: None,
            }],
            ..Default::default()
        },
    )]);
    let card = BTreeMap::from([(
        "m".to_string(),
        crate::config::RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 1000),
            (busbar_contract::test_units::UNIT_OUTPUT, 1000),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 1000),
        ]),
    )]);
    let mut counts = Vec::new();
    for (billed, cost) in [
        (false, CostBasis::resolve_parts(None, 0, &groups)),
        (true, CostBasis::resolve_parts(Some(&card), 0, &groups)),
    ] {
        let mut r = rig(None, 0).await;
        assert_eq!(cost.pricing_enabled(), billed);
        r.cost = Arc::new(cost);
        r.unit.cost = r.cost.clone();
        admit(&r);
        assert_eq!(
            r.money.checkpoint(&ctx(1), &reported(TOKENS)),
            Checkpoint::Continue,
            "billed={billed}: the unit runs"
        );
        r.money.served(&ctx(1), "m", "acme");
        r.money.settle_end(UnitKey::new(1), 200);
        let rows = metering_rows(&r).await;
        assert_eq!(rows.len(), 1, "billed={billed}: one metering row: {rows:?}");
        let row = &rows[0];
        counts.push((
            row.key_id.clone(),
            row.lane.clone(),
            row.provider.clone(),
            row.scale,
            row.requests,
            row.billable_requests,
            row.key_group_at_use.clone(),
            row.usage_units.clone(),
        ));
        let (tokens, spend) = usage(&r).await;
        assert_eq!(
            tokens,
            Count::from(TOKENS),
            "billed={billed}: every token is ledgered"
        );
        if billed {
            assert!(spend > 0, "the billed deployment prices the unit: {spend}");
        } else {
            assert_eq!(spend, 0, "billing off: the unit's spend reads zero");
        }
        assert!(
            r.gov.try_admit(&r.cost, &r.key, "", NOW).is_err(),
            "billed={billed}: the group's one request a month is spent: the next is refused"
        );
    }
    assert_eq!(
        counts[0], counts[1],
        "billing off writes exactly the counts row a billed deployment writes"
    );
    assert_eq!(counts[0].4, 1, "one request on the row");
}

#[tokio::test]
async fn an_undelivered_end_meters_nothing() {
    let r = rig(None, 0).await;
    r.money.served(&ctx(1), "m", "acme");
    r.money.settle_end(UnitKey::new(1), 503);
    assert!(metering_rows(&r).await.is_empty());
}

#[tokio::test]
async fn a_cancelled_stream_meters_only_a_reported_bill() {
    let bill = |billed: Vec<(u32, u64)>| CancelBill {
        cause: ReasonCode::ClientGone,
        disposition: CANCEL_OK_PARTIAL,
        far_end_answered: true,
        streamed: true,
        billed: billed
            .into_iter()
            .map(|(class, count)| (class, count.into()))
            .collect(),
        unread: None,
    };
    // ONE TAIL PER ORDINARY UNIT (designer ruling, M10 net at end, finding 1): the cancel bills in
    // memory and its tail is held until the unit's settlement carries it, so each unit is settled
    // (the client went: 499) before its committed metering is read.
    let r = rig(None, 0).await;
    r.money.served(&ctx(1), "m", "acme");
    r.money.cancelled(&ctx(1), &bill(vec![(INPUT, 0)]));
    r.money.settle_end(UnitKey::new(1), 499);
    assert!(
        metering_rows(&r).await.is_empty(),
        "a zero bill meters nothing"
    );
    let r = rig(None, 0).await;
    r.money.served(&ctx(1), "m", "acme");
    r.money.cancelled(&ctx(1), &bill(vec![(INPUT, 30)]));
    r.money.settle_end(UnitKey::new(1), 499);
    let rows = metering_rows(&r).await;
    assert_eq!((rows.len(), metered(&rows[0], "input")), (1, 30_000_000));
}

#[tokio::test]
async fn unit_spend_ceiling_cuts_independently_and_preserves_incurred_usage() {
    let r = rig(None, 0).await;
    r.money.limit_unit_spend(UnitKey::new(1), 50).unwrap();
    assert!(r.money.limit_unit_spend(UnitKey::new(1), 100).is_err());
    assert_eq!(
        r.money.checkpoint(&ctx(1), &reported(49)),
        Checkpoint::Continue
    );
    assert_eq!(r.money.checkpoint(&ctx(1), &reported(51)), Checkpoint::Cut);
    assert_eq!(
        r.money.last_counts(UnitKey::new(1)).unwrap()[0].1,
        51,
        "ceiling never rewrites the actual provider obligation"
    );
}

#[tokio::test]
async fn unit_spend_ceiling_includes_request_fee() {
    let r = rig(None, 1).await;
    // The ceiling counts the fee the unit's admission CHARGED (designer 1A 04:59 / 05:19 a1: the
    // spend ceiling reads the route's admission fee, from the charge's fee units): the unit is
    // admitted, so its request fee is charged. A unit opened with no admission was charged none.
    admit(&r);
    r.money.limit_unit_spend(UnitKey::new(1), 10_050).unwrap();
    assert_eq!(
        r.money.checkpoint(&ctx(1), &reported(49)),
        Checkpoint::Continue
    );
    assert_eq!(r.money.checkpoint(&ctx(1), &reported(50)), Checkpoint::Cut);
}

#[tokio::test]
async fn finish_unit_never_cuts() {
    let r = rig(Some(1), 0).await;
    assert_eq!(
        r.money.checkpoint(&ctx(1), &reported(1_000_000)),
        Checkpoint::Continue
    );
}

#[tokio::test]
async fn a_committed_live_session_cuts_at_the_dry_budget_where_a_request_unit_finishes() {
    let r = rig(Some(1), 0).await;
    assert_eq!(
        r.money.checkpoint(&ctx(1), &reported(10_000)),
        Checkpoint::Continue,
        "a request unit finishes"
    );
    r.money.session_live(&ctx(1));
    assert_eq!(
        r.money.checkpoint(&ctx(1), &reported(10_000)),
        Checkpoint::Cut,
        "the port driver's committed live session is cut at the dry budget"
    );
}

#[tokio::test]
async fn cut_stream_cuts_at_the_tightest_budget() {
    let r = rig(Some(1), 0).await;
    assert_eq!(r.money.session_opened(&ctx(1)), Ok(()));
    assert_eq!(
        r.money.checkpoint(&ctx(1), &reported(9_999)),
        Checkpoint::Continue
    );
    assert_eq!(
        r.money.checkpoint(&ctx(1), &reported(10_000)),
        Checkpoint::Cut
    );
    let estimated = [UnitCount {
        class: INPUT,
        source: UNITS_ESTIMATED,
        amount: 1_000_000,
    }];
    let r = rig(Some(1), 0).await;
    assert_eq!(r.money.session_opened(&ctx(1)), Ok(()));
    assert_eq!(
        r.money.checkpoint(&ctx(1), &estimated),
        Checkpoint::Continue,
        "an estimate never cuts"
    );
}

#[tokio::test]
async fn cut_stream_without_a_budget_never_cuts() {
    let r = rig(None, 0).await;
    assert_eq!(
        r.money
            .checkpoint(&ctx(1), &reported(i64::MAX as u64 / 1_000_000)),
        Checkpoint::Continue
    );
}

#[tokio::test]
async fn an_abandoned_end_goes_to_the_roots_posting_site() {
    let r = rig(None, 0).await;
    r.money.abandoned(&ctx(1), Ended::AlreadySettled);
    assert_eq!(r.posted.0.load(Ordering::SeqCst), 1);
    assert_eq!(
        r.money.open_units(),
        0,
        "a unit with no count closes at once"
    );
}

fn bill(cause: ReasonCode, amount: u64) -> CancelBill {
    CancelBill {
        cause,
        disposition: CANCEL_OK_PARTIAL,
        far_end_answered: true,
        streamed: true,
        billed: vec![(INPUT, amount.into())],
        unread: None,
    }
}

#[tokio::test]
async fn a_report_that_overflows_is_unpriced_and_never_kept() {
    let r = rig(None, 0).await;
    let _ = r.money.checkpoint(&ctx(1), &reported(40));
    let twice = [
        UnitCount {
            class: INPUT,
            source: UNITS_REPORTED,
            amount: u64::MAX,
        },
        UnitCount {
            class: INPUT,
            source: UNITS_REPORTED,
            amount: 2,
        },
    ];
    assert_eq!(
        r.money.checkpoint(&ctx(1), &twice),
        Checkpoint::Unpriced,
        "a request unit"
    );
    r.money.settle_end(UnitKey::new(1), 200);
    assert_eq!(
        usage(&r).await.0,
        Count::from(40u64),
        "the last report that added up"
    );
}

#[tokio::test]
async fn class_sums_are_checked_without_a_saturating_fallback() {
    let classes = ["input".to_string()];
    let counts = [
        (INPUT, Count::from_micros(i128::MAX)),
        (INPUT, Count::EPSILON),
    ];
    assert_eq!(super::named(&classes, counts), None);
    assert_eq!(
        super::named(
            &classes,
            [(INPUT, Count::from(3u64)), (INPUT, Count::from(4u64))]
        )
        .unwrap()["input"],
        Count::from(7u64)
    );
}

#[tokio::test]
async fn every_path_ledgers_a_unit_exactly_once_and_closes_it() {
    let r = rig(None, 0).await;
    let _ = r.money.checkpoint(&ctx(1), &reported(10));
    r.money.finished(&ctx(1));
    r.money.settle_end(UnitKey::new(1), 200);
    r.money.settle_end(UnitKey::new(1), 200);
    assert_eq!(
        (usage(&r).await.0, r.money.open_units()),
        (Count::from(10u64), 0),
        "complete"
    );

    let r = rig(None, 0).await;
    let _ = r.money.checkpoint(&ctx(1), &reported(20));
    r.money.finished(&ctx(1));
    r.money.abandoned(&ctx(1), Ended::AlreadySettled);
    r.money.settle_end(UnitKey::new(1), 200);
    assert_eq!(
        (usage(&r).await.0, r.money.open_units()),
        (Count::from(20u64), 0),
        "abandon after finish"
    );

    let r = rig(None, 0).await;
    let _ = r.money.checkpoint(&ctx(1), &reported(30));
    r.money.abandoned(&ctx(1), Ended::AlreadySettled);
    assert_eq!(
        r.money.open_units(),
        1,
        "the unit waits for its cancel bill"
    );
    r.money
        .cancelled(&ctx(1), &bill(ReasonCode::ClientGone, 25));
    r.money
        .cancelled(&ctx(1), &bill(ReasonCode::ClientGone, 25));
    assert_eq!(
        (usage(&r).await.0, r.money.open_units()),
        (Count::from(25u64), 0),
        "abandon then bill"
    );

    let r = rig(None, 0).await;
    let _ = r.money.checkpoint(&ctx(1), &reported(30));
    r.money
        .cancelled(&ctx(1), &bill(ReasonCode::ClientGone, 25));
    r.money.abandoned(&ctx(1), Ended::AlreadySettled);
    assert_eq!(
        (usage(&r).await.0, r.money.open_units()),
        (Count::from(25u64), 0),
        "bill then abandon"
    );

    let r = rig(None, 0).await;
    let _ = r.money.checkpoint(&ctx(1), &reported(30));
    r.money
        .cancelled(&ctx(1), &bill(ReasonCode::DeadlineExceeded, 5));
    r.money.settle_end(UnitKey::new(1), 504);
    assert_eq!(
        (usage(&r).await.0, r.money.open_units()),
        (Count::from(5u64), 0),
        "cancel then end"
    );
}

#[tokio::test]
async fn a_cancelled_undelivered_unit_is_refunded_once_and_an_abandoned_one_never() {
    let r = rig(None, 5).await;
    admit(&r);
    r.money.cancelled(
        &ctx(1),
        &CancelBill {
            cause: ReasonCode::DeadlineExceeded,
            disposition: CANCEL_OK_PARTIAL,
            far_end_answered: false,
            streamed: false,
            billed: Vec::new(),
            unread: None,
        },
    );
    r.money.settle_end(UnitKey::new(1), 504);
    assert_eq!(usage(&r).await.1, 0, "the fee refunded");
    r.money.settle_end(UnitKey::new(1), 504);
    assert_eq!(usage(&r).await.1, 0, "and once");

    let r = rig(None, 5).await;
    admit(&r);
    r.money.abandoned(&ctx(1), Ended::AlreadySettled);
    assert_eq!(
        usage(&r).await.1,
        5,
        "a caller that went away keeps the fee charged"
    );
}

fn floor(class: u32, amount: u64) -> UnitCount {
    UnitCount {
        class,
        source: UNITS_FLOOR,
        amount,
    }
}

#[tokio::test]
async fn a_floor_count_bills_like_a_reported_one() {
    let r = rig(None, 0).await;
    let _ = r.money.checkpoint(&ctx(1), &[floor(INPUT, 51)]);
    r.money.settle_end(UnitKey::new(1), 200);
    assert_eq!(
        usage(&r).await.0,
        Count::from(51u64),
        "the floor bills, once"
    );
}

#[tokio::test]
async fn a_cancel_bill_carries_the_floor_counts_and_never_an_estimate() {
    let facts = crate::plane_driver::cancel::Facts {
        far_end_answered: true,
        streamed: true,
        plane_done: false,
        unread: None,
        units: vec![
            floor(INPUT, 40),
            UnitCount {
                class: FEE_UNIT,
                source: UNITS_ESTIMATED,
                amount: 9,
            },
        ],
    };
    let bill = CancelBill::new(ReasonCode::ClientGone, Some(CANCEL_OK_PARTIAL), &facts);
    assert_eq!(bill.billed, vec![(INPUT, Count::from(40u64))]);
}

#[tokio::test]
async fn a_fee_unit_floor_count_keeps_the_fee() {
    let r = rig_with(None, 5, plane_fees()).await;
    admit(&r);
    let _ = r.money.checkpoint(&ctx(1), &[floor(FEE_UNIT, 1)]);
    r.money.settle_end(UnitKey::new(1), 503);
    assert_eq!(usage(&r).await.1, 5, "a floor fee unit keeps the fee");
}

#[tokio::test]
async fn a_session_on_a_unit_with_no_money_facts_is_refused() {
    let r = rig(None, 5).await;
    assert_eq!(r.money.session_opened(&ctx(2)), Err(ReasonCode::Unpriced));
}

#[tokio::test]
async fn a_session_writes_one_line_of_its_last_cumulative_counts_at_its_end() {
    let r = rig(None, 0).await;
    assert_eq!(r.money.session_opened(&ctx(1)), Ok(()));
    let capture = crate::governance::batch::seam::capture();
    for (n, delta) in [(30, 30), (75, 45), (120, 45)] {
        assert_eq!(
            r.money.checkpoint(&ctx(1), &reported(n)),
            Checkpoint::Continue
        );
        one_running(&capture, 1, delta);
    }
    assert_eq!(
        usage(&r).await.0,
        Count::from(120u64),
        "a turn is no line, but each accepted running report is in the cells at once (B2b)"
    );
    r.money.session_ended(&ctx(1));
    assert_eq!(
        usage(&r).await.0,
        Count::from(120u64),
        "the session's one line"
    );
    r.money.session_ended(&ctx(1));
    r.money.settle_end(UnitKey::new(1), 200);
    assert_eq!(
        usage(&r).await.0,
        Count::from(120u64),
        "nothing is ledgered twice"
    );
    assert_eq!(r.money.open_units(), 0, "the unit's end closes it");
}

#[tokio::test]
async fn a_cancelled_side_does_not_replace_the_sessions_line() {
    for cause in [ReasonCode::ClientGone, ReasonCode::OverBudget] {
        let r = rig(None, 0).await;
        assert_eq!(r.money.session_opened(&ctx(1)), Ok(()));
        let capture = crate::governance::batch::seam::capture();
        let _ = r.money.checkpoint(&ctx(1), &reported(90));
        one_running(&capture, 1, 90);
        r.money.cancelled(
            &ctx(1),
            &CancelBill {
                cause,
                disposition: CANCEL_OK_PARTIAL,
                far_end_answered: false,
                streamed: false,
                billed: Vec::new(),
                unread: None,
            },
        );
        r.money.cancelled(&ctx(1), &bill(cause, 40));
        assert_eq!(
            usage(&r).await.0,
            Count::from(90u64),
            "{cause:?}: a side's bill is not the line; the published report is in the cells (B2b)"
        );
        r.money.session_ended(&ctx(1));
        assert_eq!(
            usage(&r).await.0,
            Count::from(90u64),
            "{cause:?}: what the session served"
        );
    }
}

#[tokio::test]
async fn an_abandoned_session_is_billed_by_its_cleanup_and_closes() {
    let r = rig(None, 0).await;
    assert_eq!(r.money.session_opened(&ctx(1)), Ok(()));
    let capture = crate::governance::batch::seam::capture();
    let _ = r.money.checkpoint(&ctx(1), &reported(55));
    one_running(&capture, 1, 55);
    r.money.abandoned(&ctx(1), Ended::AlreadySettled);
    assert_eq!(r.posted.0.load(Ordering::SeqCst), 1);
    assert_eq!(
        usage(&r).await.0,
        Count::from(55u64),
        "the published report is in the cells at once (B2b)"
    );
    r.money.session_ended(&ctx(1));
    assert_eq!(usage(&r).await.0, Count::from(55u64));
    assert_eq!(r.money.open_units(), 0);
}

#[tokio::test]
async fn a_sessions_line_carries_reported_and_floor_counts_never_an_estimate() {
    let r = rig(None, 0).await;
    assert_eq!(r.money.session_opened(&ctx(1)), Ok(()));
    let _ = r.money.checkpoint(
        &ctx(1),
        &[
            UnitCount {
                class: INPUT,
                source: UNITS_ESTIMATED,
                amount: 500,
            },
            floor(1, 7),
        ],
    );
    r.money.session_ended(&ctx(1));
    assert_eq!(usage(&r).await.0, Count::from(7u64));
}

/// The spend, in cents, of the key's total window.
async fn spent(gov: &GovState, cost: &CostBasis, key: &VirtualKey) -> i64 {
    gov.derived_bucket_usage_async(cost, &key.id, WINDOW_TOTAL, true, NOW)
        .await
        .expect("usage")
        .spend_cents
}

/// R11-FEE r1 (reviewer 1, with designer 1A CHANGE (a)): the fee refund is per LEG. A route that
/// states no charges is charged every fee unit (`per_request` 3 + `per_session` 40); a unit of it
/// that reports `per_request` alone keeps the 3 it reported and is refunded the 40 it did not.
#[tokio::test]
async fn an_every_route_that_reports_per_request_alone_keeps_3_and_is_refunded_40() {
    use busbar_contract::plane::{PER_REQUEST, PER_SESSION};
    use busbar_kernel_ledger::cost::{plane_fee_lane, PlaneFees};
    let fees = crate::config::PlaneFeesMap::from([(
        "sp".to_string(),
        PlaneFees {
            per_request: 3,
            per_session: 40,
        },
    )]);
    let cost = Arc::new(cost_model(None, 0).with_plane_fees(&fees));
    let pool = plane_fee_lane("sp");
    let key = key();
    let gov = Arc::new(
        GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .expect("gov"),
    );
    let money = PlaneMoney::new(gov.clone(), Arc::new(Posted::default()));
    let grant = gov
        .try_admit(&cost, &key, &pool, NOW)
        .expect("a route stating no charges is admitted");
    assert_eq!(
        spent(&gov, &cost, &key).await,
        3 + 40,
        "admission charges every fee unit"
    );
    money.open_admitted(
        UnitKey::new(1),
        UnitMoney {
            key: key.clone(),
            cost: cost.clone(),
            member_set: pool.clone().into(),
            lane: "m".into(),
            classes: Arc::from(vec![
                "input".to_string(),
                PER_REQUEST.to_string(),
                PER_SESSION.to_string(),
            ]),
            arrived: NOW,
            fee: FeeRefund::PlaneFeeUnits(Arc::from(vec![1, 2])),
            charge: grant.charge().clone(),
        },
        Arc::new(grant),
    );
    let _ = money.checkpoint(
        &ctx(1),
        &[UnitCount {
            class: 1,
            source: UNITS_REPORTED,
            amount: 1,
        }],
    );
    money.settle_end(UnitKey::new(1), 200);
    assert_eq!(
        spent(&gov, &cost, &key).await,
        3,
        "the reported per_request is kept; the unreported per_session is refunded"
    );
}

#[tokio::test]
async fn a_delayed_session_refunds_only_the_fee_its_admission_charged() {
    use busbar_contract::plane::PER_SESSION;
    use busbar_kernel_ledger::cost::{plane_fee_lane, PlaneFees};
    let fees = crate::config::PlaneFeesMap::from([(
        "sp".to_string(),
        PlaneFees {
            per_request: 3,
            per_session: 40,
        },
    )]);
    let cost = Arc::new(cost_model(Some(10_000), 0).with_plane_fees(&fees));
    let pool = plane_fee_lane("sp");
    let one = BTreeMap::from([(PER_SESSION.to_string(), 1)]);
    // The last second of November and the first of December, in UTC.
    let next = 1_701_388_800;
    let arrived = next - 1;
    for answered in [false, true] {
        // THE COLD COMMIT (FX-B8; was `flush_budgets`, a no-op since the switch): the rolled month
        // is read from the store's committed rows, so this thread's tails are committed first.
        let store = crate::real_store::core().await;
        let mut cold = crate::governance::cold_commit::ColdNode::open(&store, 1).await;
        let gov = Arc::new(
            GovState::new_with_core(store, None, None)
                .await
                .expect("gov"),
        );
        let money = PlaneMoney::new(gov.clone(), Arc::new(Posted::default()));
        let grant = gov.try_admit(&cost, &key(), &pool, arrived).unwrap();
        let raw = grant.charge().raw_era();
        money.open_admitted(
            UnitKey::new(1),
            UnitMoney {
                key: key(),
                cost: cost.clone(),
                member_set: pool.clone().into(),
                lane: "m".into(),
                classes: Arc::from(vec![
                    "input".to_string(),
                    "output".to_string(),
                    PER_SESSION.to_string(),
                ]),
                arrived,
                fee: plane_fees(),
                charge: Default::default(),
            },
            Arc::new(grant),
        );
        assert_eq!(money.session_opened(&ctx(1)), Ok(()));
        // Both independent charges use the very same rate and fee lane. An aggregate lookup
        // in the total wallet would find the old one; the group's original wallet has rolled.
        for at in [arrived, next] {
            gov.record_usage_served_in_era(&cost, &key(), "", &pool, None, &one, at, raw);
        }
        if answered {
            let _ = money.checkpoint(&ctx(1), &[fee_reported(1)]);
        }
        money.session_ended(&ctx(1));
        money.settle_end(UnitKey::new(1), 101);
        cold.commit().await;
        // Charged both fee units (3 + 40), the answered session reports per_session alone: its
        // per_request 3 is given back (per leg, reviewer 1 r1).
        let old_spend = if answered { 40 + 40 } else { 40 };
        for (bucket, period, at, expected) in [
            ("k", WINDOW_TOTAL, next, old_spend + 40),
            ("group:g@month", "month", arrived, old_spend),
            ("group:g@month", "month", next, 40),
        ] {
            let usage = gov
                .derived_bucket_usage_async(&cost, bucket, period, true, at)
                .await
                .unwrap();
            assert_eq!(
                usage.spend_cents, expected,
                "answered={answered}, {bucket} at {at}"
            );
        }
    }
}

/// R12-TICKET (reviewer 1 RULED 06:27 (2)): a held session on a plane whose fee unit is
/// `per_session`, admitted on a one-cent budget its own one-cent session fee leaves at nothing
/// (the e2e realtime ticket's call). Returns the governor, the money seam with unit 1 open on the
/// admission and the session opened, the cost and the key.
async fn a_session_whose_fee_dries_its_budget(
) -> (Arc<GovState>, PlaneMoney, Arc<CostBasis>, Arc<VirtualKey>) {
    use busbar_contract::plane::PER_SESSION;
    use busbar_kernel_ledger::cost::{plane_fee_lane, PlaneFees};
    let fees = crate::config::PlaneFeesMap::from([(
        "sp".to_string(),
        PlaneFees {
            per_request: 0,
            per_session: 1,
        },
    )]);
    let cost = Arc::new(cost_model(Some(1), 0).with_plane_fees(&fees));
    let pool = plane_fee_lane("sp");
    let key = key();
    let gov = Arc::new(
        GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .expect("gov"),
    );
    let money = PlaneMoney::new(gov.clone(), Arc::new(Posted::default()));
    let grant = gov
        .try_admit(&cost, &key, &pool, NOW)
        .expect("a fee that fits the budget exactly is admitted");
    assert_eq!(
        spent(&gov, &cost, &key).await,
        1,
        "the session fee leaves the one-cent budget nothing"
    );
    money.open_admitted(
        UnitKey::new(1),
        UnitMoney {
            key: key.clone(),
            cost: cost.clone(),
            member_set: pool.clone().into(),
            lane: "m".into(),
            classes: Arc::from(vec![
                "input".to_string(),
                "output".to_string(),
                PER_SESSION.to_string(),
            ]),
            arrived: NOW,
            fee: plane_fees(),
            charge: Default::default(),
        },
        Arc::new(grant),
    );
    assert_eq!(money.session_opened(&ctx(1)), Ok(()));
    (gov, money, cost, key)
}

/// R12-TICKET, first half of reviewer 1 RULED 06:27 (2): "A fee leaving 0 remaining is no cut by
/// itself". Before its far end accepts, the session's plane reports no fee unit and no priced
/// usage: its checkpoints run on, so the call is not cut before the provider accepts. Its fee is
/// still the session's to give back: ended so, it is refunded (the fee follows the session).
#[tokio::test]
async fn a_session_fee_leaving_nothing_remaining_is_no_cut_by_itself() {
    let (gov, money, cost, key) = a_session_whose_fee_dries_its_budget().await;
    let nothing_yet = [
        UnitCount {
            class: INPUT,
            source: UNITS_REPORTED,
            amount: 0,
        },
        fee_reported(0),
    ];
    for _ in 0..2 {
        assert_eq!(
            money.checkpoint(&ctx(1), &nothing_yet),
            Checkpoint::Continue,
            "the admission's fee alone cuts nothing: the session has incurred nothing yet"
        );
    }
    money.session_ended(&ctx(1));
    money.settle_end(UnitKey::new(1), 101);
    assert_eq!(
        spent(&gov, &cost, &key).await,
        0,
        "a session its plane never reported keeps no fee"
    );
}

/// R12-TICKET, second half of reviewer 1 RULED 06:27 (2): "It is kept only if the plane reports
/// per_session (the session opened)". Once the far end accepts, the plane reports `per_session` 1:
/// the session has spent the budget its fee dried, so that checkpoint cuts it, and its sealed end
/// states `per_session` 1 and keeps the fee: spend equal to the fee, nothing beyond.
#[tokio::test]
async fn a_session_its_plane_reported_is_cut_and_keeps_its_per_session_fee() {
    let (gov, money, cost, key) = a_session_whose_fee_dries_its_budget().await;
    assert_eq!(
        money.checkpoint(&ctx(1), &[fee_reported(0)]),
        Checkpoint::Continue,
        "not cut before the provider accepts"
    );
    assert_eq!(
        money.checkpoint(&ctx(1), &[fee_reported(1)]),
        Checkpoint::Cut,
        "the session opened on a budget its fee dried: the report of it cuts"
    );
    assert_eq!(
        money.last_counts(UnitKey::new(1)),
        Some(vec![(FEE_UNIT, Count::from(1u64))]),
        "the cut end states per_session 1"
    );
    money.session_ended(&ctx(1));
    money.settle_end(UnitKey::new(1), 101);
    assert_eq!(
        spent(&gov, &cost, &key).await,
        1,
        "the reported session keeps its fee: spend equal to the fee"
    );
}

/// R12-FILED (e2e_realtime_ticket :418 "usage never filed", CI 40821): the session fee a cut call
/// keeps is filed where `/admin/usage` reads spend, not only in the budget book. The day's metering
/// rows carry the kept `per_session` on the plane's fee lane (lane `""`, provider the plane: the
/// row the usage page prices at the plane's fee), so the usage page states spend equal to the fee,
/// as the budget book does.
#[tokio::test]
async fn a_cut_sessions_kept_per_session_fee_is_metered_on_its_planes_fee_lane() {
    use busbar_contract::plane::PER_SESSION;
    use busbar_kernel_ledger::cost::{plane_fee_lane, PlaneFees};
    let fees = crate::config::PlaneFeesMap::from([(
        "sp".to_string(),
        PlaneFees {
            per_request: 0,
            per_session: 1,
        },
    )]);
    let cost = Arc::new(cost_model(Some(1), 0).with_plane_fees(&fees));
    let pool = plane_fee_lane("sp");
    let key = key();
    let store = crate::real_store::core().await;
    let mut cold = crate::governance::cold_commit::ColdNode::open(&store, 1).await;
    let gov = Arc::new(
        GovState::new_with_core(store, None, None)
            .await
            .expect("gov"),
    );
    let money = PlaneMoney::new(gov.clone(), Arc::new(Posted::default()));
    let grant = gov
        .try_admit(&cost, &key, &pool, NOW)
        .expect("a fee that fits the budget exactly is admitted");
    money.open_admitted(
        UnitKey::new(1),
        UnitMoney {
            key: key.clone(),
            cost: cost.clone(),
            member_set: pool.clone().into(),
            lane: "m".into(),
            classes: Arc::from(vec![
                "input".to_string(),
                "output".to_string(),
                PER_SESSION.to_string(),
            ]),
            arrived: NOW,
            fee: plane_fees(),
            charge: Default::default(),
        },
        Arc::new(grant),
    );
    assert_eq!(money.session_opened(&ctx(1)), Ok(()));
    assert_eq!(
        money.checkpoint(&ctx(1), &[fee_reported(1)]),
        Checkpoint::Cut,
        "the session opened on a budget its fee dried: the report of it cuts"
    );
    money.session_ended(&ctx(1));
    money.settle_end(UnitKey::new(1), 201);
    assert_eq!(
        spent(&gov, &cost, &key).await,
        1,
        "the budget book keeps the fee"
    );

    cold.commit().await;
    let rows = gov
        .metering_for_async(crate::governance::metering_bucket(NOW))
        .await
        .expect("metering read");
    let filed: Vec<_> = rows
        .iter()
        .filter(|row| row.provider == "sp" && row.lane.is_empty())
        .map(|row| metered(row, PER_SESSION))
        .collect();
    assert_eq!(
        filed,
        vec![1_000_000],
        "the kept session fee is metered once, on the plane's fee lane: {rows:?}"
    );
    assert!(
        rows.iter()
            .filter(|row| !(row.provider == "sp" && row.lane.is_empty()))
            .all(|row| metered(row, PER_SESSION) == 0),
        "the fee is never a usage class of the session's own lane: {rows:?}"
    );
}

/// R12-FILED (reviewer 1 CHANGE c2): "kept" is decided ONCE per admission, so the kept session fee
/// is metered once, however many of the admission's participants report it. The owner and a child
/// sharing its admission both report `per_session` 1: the admission charged one session fee and
/// keeps one, and the plane's fee lane carries exactly one `per_session`, not one per unit end.
/// Executor: `#[tokio::test]` (a current-thread tokio runtime with its reactor: the real store and
/// the cold commit run on it), never a bare `block_on`.
#[tokio::test]
async fn an_owner_and_a_child_both_keeping_per_session_meter_it_once() {
    use busbar_contract::plane::PER_SESSION;
    use busbar_kernel_ledger::cost::{plane_fee_lane, PlaneFees};
    let fees = crate::config::PlaneFeesMap::from([(
        "sp".to_string(),
        PlaneFees {
            per_request: 0,
            per_session: 1,
        },
    )]);
    let cost = Arc::new(cost_model(None, 0).with_plane_fees(&fees));
    let pool = plane_fee_lane("sp");
    let key = key();
    let store = crate::real_store::core().await;
    let mut cold = crate::governance::cold_commit::ColdNode::open(&store, 1).await;
    let gov = Arc::new(
        GovState::new_with_core(store, None, None)
            .await
            .expect("gov"),
    );
    let money = PlaneMoney::new(gov.clone(), Arc::new(Posted::default()));
    let grant = gov
        .try_admit(&cost, &key, &pool, NOW)
        .expect("an unbudgeted admission is admitted");
    let classes: Arc<[String]> = Arc::from(vec![
        "input".to_string(),
        "output".to_string(),
        PER_SESSION.to_string(),
    ]);
    money.open_admitted(
        UnitKey::new(1),
        UnitMoney {
            key: key.clone(),
            cost: cost.clone(),
            member_set: pool.clone().into(),
            lane: "m".into(),
            classes: classes.clone(),
            arrived: NOW,
            fee: plane_fees(),
            charge: Default::default(),
        },
        Arc::new(grant),
    );
    let parent = money
        .parent_money(UnitKey::new(1), &key)
        .expect("live admitted parent");
    money
        .open_child(
            &parent,
            UnitKey::new(2),
            "m".into(),
            classes.clone(),
            plane_fees(),
        )
        .expect("a child shares the owner's admission");
    drop(parent);
    for unit in [1, 2] {
        let _ = money.checkpoint(&ctx(unit), &[fee_reported(1)]);
    }
    // The owner ends first; the child, ending last, is the admission's last participant.
    money.settle_end(UnitKey::new(1), 200);
    money.settle_end(UnitKey::new(2), 200);
    assert_eq!(
        spent(&gov, &cost, &key).await,
        1,
        "the admission charged one session fee and keeps it"
    );

    cold.commit().await;
    let rows = gov
        .metering_for_async(crate::governance::metering_bucket(NOW))
        .await
        .expect("metering read");
    let filed: Vec<_> = rows
        .iter()
        .filter(|row| row.provider == "sp" && row.lane.is_empty())
        .map(|row| metered(row, PER_SESSION))
        .collect();
    assert_eq!(
        filed,
        vec![1_000_000],
        "the one kept session fee is metered once, not once per participant: {rows:?}"
    );
}

/// R12-FILED-REQ: what `/admin/usage` prices the day's metering rows at, in micro-units: each row
/// as `price_metering_row` (busbar-core-admin `service_operations.rs`) prices an unselected row, a
/// `MeteredRow` of its lane, its request count and its classes at the current rate card. Every row
/// here is plane `sp`'s: with the plane installed `metering_lane` names it `"sp\u{1f}<lane>"`
/// (spelled out here, as no plane registry is loaded in this crate's tests).
fn usage_page_micros(rows: &[busbar_contract::records::MeteringRow], cost: &CostBasis) -> i64 {
    use crate::cost::{MeteredRow, PLANE_LANE_SEP};
    rows.iter()
        .map(|row| {
            assert_eq!(row.provider, "sp", "every row is the plane's: {row:?}");
            assert!(row.pricing.is_none(), "an unselected row: {row:?}");
            assert!(
                row.usage_units.is_empty() || row.scale == 6,
                "counts at micro scale: {row:?}"
            );
            let lane = format!("sp{PLANE_LANE_SEP}{}", row.lane);
            let classes = row
                .usage_units
                .iter()
                .map(|(class, n)| (class.clone(), Count::from_micros(*n)))
                .collect();
            MeteredRow::exact(
                cost.resolve_lane_alias(&lane),
                BTreeMap::new(),
                row.requests,
                classes,
            )
            .spend_micros_at_rate_card(cost.rate_card())
            .expect("the plane's rows price")
        })
        .sum()
}

/// R12-FILED-REQ (reviewer 1 08:25, direction (a)): a `per_request` the admission KEEPS is priced on
/// `/admin/usage` even where its end meters no request. Plane `sp` charges `per_request` 3 and its
/// unit reports `per_request` 1, so under the plane's fee-unit rule the fee is kept whatever the
/// caller status: the budget book holds 3. Two ends meter no request: an undelivered (503) end, and
/// a session whose end bill carries only the fee unit (`session_ended` meters a request only for
/// usage beyond fee units; its settle skips the ledgered bill). The usage page must price the kept
/// fee once: 3 cents, as the budget book does. Executor: `#[tokio::test]` (a current-thread tokio
/// runtime with its reactor: the real store and the cold commit run on it), never a bare `block_on`.
#[tokio::test]
async fn a_kept_per_request_on_an_end_that_meters_no_request_is_priced_once_on_usage() {
    use busbar_contract::plane::PER_REQUEST;
    use busbar_kernel_ledger::cost::{plane_fee_lane, PlaneFees, MICROS_PER_CENT};
    for session in [false, true] {
        let why = if session {
            "a session whose end bill is its fee unit alone"
        } else {
            "an undelivered (503) end"
        };
        let fees = crate::config::PlaneFeesMap::from([(
            "sp".to_string(),
            PlaneFees {
                per_request: 3,
                per_session: 0,
            },
        )]);
        let cost = Arc::new(cost_model(None, 0).with_plane_fees(&fees));
        let pool = plane_fee_lane("sp");
        let key = key();
        let store = crate::real_store::core().await;
        let mut cold = crate::governance::cold_commit::ColdNode::open(&store, 1).await;
        let gov = Arc::new(
            GovState::new_with_core(store, None, None)
                .await
                .expect("gov"),
        );
        let money = PlaneMoney::new(gov.clone(), Arc::new(Posted::default()));
        let grant = gov
            .try_admit(&cost, &key, &pool, NOW)
            .expect("an unbudgeted admission is admitted");
        money.open_admitted(
            UnitKey::new(1),
            UnitMoney {
                key: key.clone(),
                cost: cost.clone(),
                member_set: pool.clone().into(),
                lane: "sp\u{1f}m".into(),
                classes: Arc::from(vec![
                    "input".to_string(),
                    "output".to_string(),
                    PER_REQUEST.to_string(),
                ]),
                arrived: NOW,
                fee: plane_fees(),
                charge: Default::default(),
            },
            Arc::new(grant),
        );
        if session {
            assert_eq!(money.session_opened(&ctx(1)), Ok(()), "{why}");
        }
        let _ = money.checkpoint(&ctx(1), &[fee_reported(1)]);
        if session {
            money.session_ended(&ctx(1));
            money.settle_end(UnitKey::new(1), 200);
        } else {
            money.settle_end(UnitKey::new(1), 503);
        }
        assert_eq!(
            spent(&gov, &cost, &key).await,
            3,
            "{why}: the reported per_request is kept in the budget book"
        );

        cold.commit().await;
        let rows = gov
            .metering_for_async(crate::governance::metering_bucket(NOW))
            .await
            .expect("metering read");
        assert_eq!(
            usage_page_micros(&rows, &cost),
            3 * MICROS_PER_CENT,
            "{why}: /admin/usage prices the kept per_request once, as the budget book holds it: \
             {rows:?}"
        );
    }
}

/// R12-FILED-REQ (reviewer 1 08:25, direction (b)): `/admin/usage` never prices a plane row's
/// request count as `per_request`; it prices exactly the fee units the admission kept. Two
/// admissions on plane `sp` (`per_request` 3, `per_session` 40), every end delivered (200):
/// - an owner and a child sharing one admission, both reporting `per_request`: the admission
///   charged and kept ONE `per_request` (3), yet each end meters a request (two on the plane row);
/// - a route charging `per_session` alone: the admission charged and kept 40 and no `per_request`,
///   yet its delivered end meters a request.
///
/// The usage page must price what the budget book holds: 3 and 40, not 6 and 43. Executor:
/// `#[tokio::test]`, never a bare `block_on`.
#[tokio::test]
async fn usage_prices_a_plane_admission_at_the_fee_units_it_kept_not_per_metered_request() {
    use busbar_contract::plane::{PER_REQUEST, PER_SESSION};
    use busbar_kernel_ledger::cost::{plane_fee_lane, FeeUnits, PlaneFees, MICROS_PER_CENT};
    for (units, fee_class, child, kept, why) in [
        (
            FeeUnits::EVERY,
            PER_REQUEST,
            true,
            3,
            "an owner and a child keeping one per_request",
        ),
        (
            FeeUnits::SESSION,
            PER_SESSION,
            false,
            40,
            "a route charging per_session alone",
        ),
    ] {
        let fees = crate::config::PlaneFeesMap::from([(
            "sp".to_string(),
            PlaneFees {
                per_request: 3,
                per_session: 40,
            },
        )]);
        let cost = Arc::new(cost_model(None, 0).with_plane_fees(&fees));
        let pool = plane_fee_lane("sp");
        let key = key();
        let store = crate::real_store::core().await;
        let mut cold = crate::governance::cold_commit::ColdNode::open(&store, 1).await;
        let gov = Arc::new(
            GovState::new_with_core(store, None, None)
                .await
                .expect("gov"),
        );
        let money = PlaneMoney::new(gov.clone(), Arc::new(Posted::default()));
        let grant = gov
            .try_admit_route(&cost, &key, &pool, NOW, None, units, true, &[])
            .expect("an unbudgeted admission is admitted");
        let classes: Arc<[String]> = Arc::from(vec![
            "input".to_string(),
            "output".to_string(),
            fee_class.to_string(),
        ]);
        money.open_admitted(
            UnitKey::new(1),
            UnitMoney {
                key: key.clone(),
                cost: cost.clone(),
                member_set: pool.clone().into(),
                lane: "sp\u{1f}m".into(),
                classes: classes.clone(),
                arrived: NOW,
                fee: plane_fees(),
                charge: Default::default(),
            },
            Arc::new(grant),
        );
        let mut units_open = vec![1];
        if child {
            let parent = money
                .parent_money(UnitKey::new(1), &key)
                .expect("live admitted parent");
            money
                .open_child(
                    &parent,
                    UnitKey::new(2),
                    "sp\u{1f}m".into(),
                    classes.clone(),
                    plane_fees(),
                )
                .expect("a child shares the owner's admission");
            drop(parent);
            units_open.push(2);
        }
        for &unit in &units_open {
            let _ = money.checkpoint(&ctx(unit), &[fee_reported(1)]);
        }
        for &unit in &units_open {
            money.settle_end(UnitKey::new(unit), 200);
        }
        assert_eq!(
            spent(&gov, &cost, &key).await,
            kept,
            "{why}: the budget book holds what the admission kept"
        );

        cold.commit().await;
        let rows = gov
            .metering_for_async(crate::governance::metering_bucket(NOW))
            .await
            .expect("metering read");
        assert_eq!(
            rows.iter().map(|row| row.requests).sum::<u64>(),
            units_open.len() as u64,
            "{why}: every delivered end still meters its request: {rows:?}"
        );
        assert_eq!(
            usage_page_micros(&rows, &cost),
            kept * MICROS_PER_CENT,
            "{why}: /admin/usage prices what the admission kept, not one per_request per \
             metered request: {rows:?}"
        );
    }
}

#[tokio::test]
async fn red_a_book_with_no_signing_key_lends_every_principal_its_own_reference() {
    let node = async |material: Option<[u8; 32]>| {
        let gov = Arc::new(
            GovState::new_with_core(crate::real_store::core().await, None, None)
                .await
                .expect("gov"),
        );
        let money = PlaneMoney::new(Arc::clone(&gov), Arc::new(Posted::default()));
        let slot = money.caller_refs().expect("the book lends a slot");
        if let Some(m) = material {
            gov.bind_deployment_caller_ref(m.into());
        }
        let lent = |p: &str| {
            slot.read()
                .unwrap()
                .as_ref()
                .map(|k| k.caller_ref(p))
                .unwrap_or_default()
        };
        (lent("example:alice"), lent("example:bob"))
    };

    let (boot_alice, boot_bob) = node(None).await;
    assert!(!boot_alice.is_empty() && !boot_bob.is_empty());
    assert_ne!(boot_alice, boot_bob);
    let keyset = [7u8; 32];
    let (alice, bob) = node(Some(keyset)).await;
    assert!(
        !alice.is_empty() && !bob.is_empty(),
        "a verified principal was lent nothing"
    );
    assert_ne!(alice, bob, "two principals share one reference");

    assert_eq!(node(Some(keyset)).await, (alice.clone(), bob));

    assert_ne!(node(Some([8u8; 32])).await.0, alice);
    assert_ne!(
        boot_alice, alice,
        "the keyset, once bound, keys the reference"
    );
}

#[tokio::test]
async fn red_a_node_with_no_signing_key_and_no_signing_chain_lends_two_principals_two_references() {
    let gov = Arc::new(
        GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .expect("gov"),
    );
    let money = PlaneMoney::new(Arc::clone(&gov), Arc::new(Posted::default()));
    let slot = money.caller_refs().expect("the book lends a slot");
    let lent = |p: &str| {
        slot.read()
            .unwrap()
            .as_ref()
            .map(|k| k.caller_ref(p))
            .unwrap_or_default()
    };
    let (alice, bob) = (lent("example:alice"), lent("example:bob"));
    assert!(
        !alice.is_empty() && !bob.is_empty(),
        "a verified principal was lent the empty reference"
    );
    assert_ne!(alice, bob, "two verified principals share one reference");
    assert_eq!(lent("example:alice"), alice, "one principal, one reference");
}

#[tokio::test]
async fn the_signing_material_keys_the_reference_and_the_keyset_backs_it() {
    let gov = Arc::new(
        GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .expect("gov"),
    );
    let slot = gov.caller_ref_slot();
    gov.bind_deployment_caller_ref([7u8; 32].into());
    let by_keyset = slot.read().unwrap().as_ref().unwrap().caller_ref("p");
    gov.set_signing_key(Some(
        crate::governance::signing::TokenSigner::from_secret_bytes(&[9u8; 32], "k"),
    ));
    let by_signer = slot.read().unwrap().as_ref().unwrap().caller_ref("p");
    assert_ne!(
        by_signer, by_keyset,
        "the signing material did not key the reference"
    );
    gov.set_signing_key(None);
    assert_eq!(
        slot.read().unwrap().as_ref().unwrap().caller_ref("p"),
        by_keyset
    );
}

fn signer_nine() -> Option<crate::governance::signing::TokenSigner> {
    use crate::governance::signing::TokenSigner;
    Some(TokenSigner::from_secret_bytes(&[9u8; 32], "k"))
}

fn lent_to_p(gov: &GovState) -> String {
    gov.caller_ref_slot()
        .read()
        .unwrap()
        .as_ref()
        .map(|k| k.caller_ref("p"))
        .unwrap_or_default()
}

async fn booted(signer: Option<crate::governance::signing::TokenSigner>) -> GovState {
    let store: Arc<crate::persistence::facade::CoreStore> = crate::real_store::core().await;
    GovState::new_with_core(store, None, signer)
        .await
        .expect("gov")
}

#[tokio::test]
async fn a_node_built_with_a_signer_keys_the_reference_by_it_not_by_the_boot_key() {
    let first_boot = booted(signer_nine()).await;
    let second_boot = booted(signer_nine()).await;
    let by_signer = lent_to_p(&first_boot);
    assert!(!by_signer.is_empty());
    assert_eq!(
        lent_to_p(&second_boot),
        by_signer,
        "a per-boot key keyed a node built with a signer"
    );
    let keyless = booted(None).await;
    let by_boot = lent_to_p(&keyless);
    assert_ne!(by_boot, by_signer);
    keyless.set_signing_key(signer_nine());
    assert_eq!(lent_to_p(&keyless), by_signer);
}

#[tokio::test]
async fn dropping_the_signer_with_no_keyset_falls_back_to_the_boot_key_never_to_nothing() {
    let gov = booted(None).await;
    let by_boot = lent_to_p(&gov);
    assert!(!by_boot.is_empty());
    gov.set_signing_key(signer_nine());
    assert_ne!(
        lent_to_p(&gov),
        by_boot,
        "the signer did not key the reference"
    );
    gov.set_signing_key(None);
    assert!(
        gov.caller_ref_slot().read().unwrap().is_some(),
        "dropping the signer emptied the slot"
    );
    assert_eq!(
        lent_to_p(&gov),
        by_boot,
        "dropping the signer did not fall back to the boot key"
    );
}

#[tokio::test]
async fn the_checkpoint_check_agrees_with_the_checked_sums() {
    let unit = |class: u32, amount: u64| UnitCount {
        class,
        source: UNITS_REPORTED,
        amount,
    };
    let one = ["input".to_string(), "output".to_string()];
    let twice = ["input".to_string(), "input".to_string()];
    let cases: [(&[String], Vec<UnitCount>); 8] = [
        (&one[..], vec![]),
        (&one[..], vec![unit(0, 3), unit(1, 4)]),
        (&one[..], vec![unit(0, u64::MAX), unit(1, u64::MAX)]),
        (&one[..], vec![unit(0, u64::MAX), unit(0, 1)]),
        (&one[..], vec![unit(1, 1), unit(0, 2), unit(1, u64::MAX)]),
        (&one[..], vec![unit(7, u64::MAX), unit(7, u64::MAX)]),
        (&twice[..], vec![unit(0, u64::MAX), unit(1, 1)]),
        (
            &twice[..],
            vec![unit(0, u64::MAX / 2), unit(1, u64::MAX / 2)],
        ),
    ];
    for (classes, units) in &cases {
        let counts: Vec<(u32, Count)> = units
            .iter()
            .map(|u| (u.class, u.count().unwrap()))
            .collect();
        assert_eq!(
            super::adds_up(classes, units),
            super::named(classes, &counts)
                .is_some_and(|counts| counts.values().all(|n| n.fits_a_64_bit_column())),
            "{classes:?} {counts:?}"
        );
    }
}

#[tokio::test]
async fn units_over_every_shard_are_counted_and_closed() {
    let r = rig(None, 0).await;
    let money = PlaneMoney::new(r.gov.clone(), r.posted.clone());
    let keys: Vec<u64> = (1..=3 * super::SHARDS as u64).collect();
    for k in &keys {
        money.open(UnitKey::new(*k), r.unit.clone());
    }
    assert_eq!(money.open_units(), keys.len());
    for k in &keys {
        assert_eq!(
            money.checkpoint(&ctx(*k), &reported(*k)),
            Checkpoint::Continue
        );
    }
    for k in &keys {
        money.settle_end(UnitKey::new(*k), 200);
    }
    assert_eq!(money.open_units(), 0, "every end closes its unit");
}

#[tokio::test]
async fn served_requests_keep_each_units_pinned_group_until_settlement() {
    let r = rig(None, 0).await;
    let mut later_key = (*r.key).clone();
    later_key.group = Some("later".into());
    r.money.open(
        UnitKey::new(2),
        UnitMoney {
            key: Arc::new(later_key),
            ..r.unit.clone()
        },
    );
    r.money.served(&ctx(1), "m", "acme");
    r.money.served(&ctx(2), "m", "acme");
    r.money.settle_end(UnitKey::new(2), 200);
    r.money.settle_end(UnitKey::new(1), 200);
    let rows = metering_rows(&r).await;
    assert_eq!(
        rows.len(),
        2,
        "same key and serving lane retain both historical groups"
    );
    let counts: BTreeMap<_, _> = rows
        .into_iter()
        .map(|row| {
            assert!(row.pricing_version.is_empty());
            (row.key_group_at_use, row.requests)
        })
        .collect();
    assert_eq!(counts, [("g".into(), 1), ("later".into(), 1)].into());
}

fn admit_parent(r: &Rig) -> ParentMoney {
    let grant = Arc::new(
        r.gov
            .try_admit(&r.cost, &r.key, "", NOW)
            .expect("real admission"),
    );
    r.money
        .open_admitted(UnitKey::new(1), r.unit.clone(), grant);
    r.money
        .parent_money(UnitKey::new(1), &r.key)
        .expect("live admitted parent")
}

fn child(r: &Rig, parent: &ParentMoney, id: u64) -> Result<(), ReasonCode> {
    r.money.open_child(
        parent,
        UnitKey::new(id),
        "m".into(),
        r.unit.classes.clone(),
        r.unit.fee.clone(),
    )
}

#[tokio::test]
async fn admitted_child_prices_nonzero_usage_under_exactly_one_real_fee() {
    let baseline = rig_with(None, 0, plane_fees()).await;
    let _ = baseline.money.checkpoint(&ctx(1), &reported(1_000_000));
    baseline.money.settle_end(UnitKey::new(1), 200);
    let priced = usage(&baseline).await.1;
    assert!(priced > 0, "the media control has a real nonzero price");

    let r = rig_with(None, 5, plane_fees()).await;
    let parent = admit_parent(&r);
    child(&r, &parent, 2).expect("borrow real admission");
    assert_eq!(
        usage(&r).await.1,
        5,
        "registration cannot charge a second fee"
    );
    assert_eq!(r.money.session_opened(&ctx(2)), Ok(()));
    let _ = r
        .money
        .checkpoint(&ctx(2), &[reported(1_000_000)[0], fee_reported(1)]);
    r.money.settle_end(UnitKey::new(1), 503);
    assert_eq!(
        usage(&r).await.1,
        priced + 5,
        "parent refund waits for the actual child; the held child session's accepted report is in \
         the cells at once (B2b)"
    );
    r.money.session_ended(&ctx(2));
    r.money.settle_end(UnitKey::new(2), 200);
    r.money.session_ended(&ctx(2));
    r.money.settle_end(UnitKey::new(2), 200);
    assert_eq!(
        usage(&r).await,
        (Count::from(1_000_000u64), priced + 5),
        "one fee and one priced media line"
    );
    assert_eq!(r.money.open_units(), 0);
    let totals = r
        .gov
        .derived_bucket_usage_async(&r.cost, &r.key.id, WINDOW_TOTAL, true, NOW)
        .await
        .unwrap();
    assert_eq!(
        totals.requests, 1,
        "the real governor admitted exactly one request"
    );
}

#[tokio::test]
async fn parent_and_all_children_must_finish_refundable_before_the_single_refund() {
    for child_first in [false, true] {
        let r = rig_with(None, 5, plane_fees()).await;
        let parent = admit_parent(&r);
        child(&r, &parent, 2).unwrap();
        child(&r, &parent, 3).unwrap();
        if child_first {
            r.money.settle_end(UnitKey::new(2), 503);
        } else {
            r.money.settle_end(UnitKey::new(1), 503);
        }
        assert_eq!(usage(&r).await.1, 5);
        if child_first {
            r.money.settle_end(UnitKey::new(1), 503);
        } else {
            r.money.settle_end(UnitKey::new(2), 503);
        }
        assert_eq!(
            usage(&r).await.1,
            5,
            "the second child still owns participation"
        );
        r.money.settle_end(UnitKey::new(3), 503);
        assert_eq!(
            usage(&r).await.1,
            0,
            "all participants refundable: one refund"
        );
        r.money.settle_end(UnitKey::new(1), 503);
        r.money.settle_end(UnitKey::new(2), 503);
        r.money.settle_end(UnitKey::new(3), 503);
        assert_eq!(
            usage(&r).await.1,
            0,
            "repeated terminal calls cannot refund again"
        );
    }
}

#[tokio::test]
async fn child_cancellation_bills_its_actual_media_once_and_keeps_an_incurred_fee() {
    let r = rig_with(None, 5, plane_fees()).await;
    let parent = admit_parent(&r);
    child(&r, &parent, 2).unwrap();
    let _ = r
        .money
        .checkpoint(&ctx(2), &[reported(90)[0], fee_reported(1)]);
    r.money
        .cancelled(&ctx(2), &bill(ReasonCode::ClientGone, 70));
    r.money
        .cancelled(&ctx(2), &bill(ReasonCode::ClientGone, 70));
    r.money.settle_end(UnitKey::new(1), 503);
    r.money.settle_end(UnitKey::new(2), 499);
    assert_eq!(usage(&r).await, (Count::from(70u64), 5));
    assert_eq!(r.money.open_units(), 0);
}

#[tokio::test]
async fn abandoned_child_closes_fee_participation_once_without_inventing_a_refund() {
    let r = rig_with(None, 5, plane_fees()).await;
    let parent = admit_parent(&r);
    child(&r, &parent, 2).unwrap();
    let _ = r.money.checkpoint(&ctx(2), &reported(55));
    r.money.abandoned(&ctx(2), Ended::AlreadySettled);
    r.money.settle_end(UnitKey::new(1), 503);
    r.money
        .cancelled(&ctx(2), &bill(ReasonCode::ClientGone, 40));
    r.money
        .cancelled(&ctx(2), &bill(ReasonCode::ClientGone, 40));
    r.money.settle_end(UnitKey::new(2), 503);
    assert_eq!(usage(&r).await, (Count::from(40u64), 5));
    assert_eq!(r.money.open_units(), 0);
}

#[tokio::test]
async fn parent_money_requires_the_actual_live_governor_registration() {
    let r = rig(None, 5).await;
    assert!(
        r.money.parent_money(UnitKey::new(1), &r.key).is_err(),
        "ordinary open is not an admission"
    );
    assert!(
        r.money.parent_money(UnitKey::new(99), &r.key).is_err(),
        "missing parent"
    );
    let parent = admit_parent(&r);
    let mut foreign = r.key.as_ref().clone();
    foreign.generation_hash = "another-generation".into();
    assert!(
        r.money.parent_money(UnitKey::new(1), &foreign).is_err(),
        "foreign billing key"
    );
    let other = rig(None, 5).await;
    let _other_parent = admit_parent(&other);
    assert!(
        child(&other, &parent, 2).is_err(),
        "foreign book's genuine parent"
    );
    assert!(
        child(&r, &parent, 1).is_err(),
        "parent cannot overwrite itself"
    );
    child(&r, &parent, 2).unwrap();
    assert!(
        child(&r, &parent, 2).is_err(),
        "cannot replace a registered child"
    );
    r.money.finished(&ctx(1));
    assert!(
        r.money.parent_money(UnitKey::new(1), &r.key).is_err(),
        "finished parent"
    );
    assert!(
        child(&r, &parent, 3).is_err(),
        "held token cannot revive finished parent"
    );
    r.money.settle_end(UnitKey::new(1), 200);
    assert!(child(&r, &parent, 3).is_err(), "closed parent");
    let _replacement = admit_parent(&r);
    assert!(
        child(&r, &parent, 3).is_err(),
        "same key reused by another real registration"
    );
}

#[tokio::test]
async fn selecting_a_parent_lane_does_not_invalidate_real_admission_provenance() {
    let r = rig(None, 5).await;
    let parent = admit_parent(&r);
    r.money.served(&ctx(1), "m2", "provider");
    r.money.laned(&ctx(1), "m");
    child(&r, &parent, 17).expect("same-shard child after parent Arc changed");
    assert_eq!(
        r.money.serving(UnitKey::new(17), str::to_owned).as_deref(),
        Some("m")
    );
    let _ = r.money.checkpoint(&ctx(17), &reported(31));
    r.money.settle_end(UnitKey::new(1), 200);
    r.money.settle_end(UnitKey::new(17), 200);
    assert_eq!(usage(&r).await, (Count::from(31u64), 5));
}

#[tokio::test]
async fn child_exit_authority_requires_a_real_matching_live_child_even_after_parent_closes() {
    let r = rig(None, 5).await;
    let parent = admit_parent(&r);
    assert_eq!(r.money.validate_parent(&parent, &r.key), Ok(()));
    assert!(r
        .money
        .validate_child(&parent, UnitKey::new(2), &r.key)
        .is_err());
    child(&r, &parent, 2).unwrap();
    assert_eq!(
        r.money.validate_child(&parent, UnitKey::new(2), &r.key),
        Ok(())
    );
    let mut foreign = r.key.as_ref().clone();
    foreign.generation_hash = "foreign".into();
    assert!(r.money.validate_parent(&parent, &foreign).is_err());
    assert!(r
        .money
        .validate_child(&parent, UnitKey::new(2), &foreign)
        .is_err());
    assert!(r
        .money
        .validate_child(&parent, UnitKey::new(1), &r.key)
        .is_err());
    let other = rig(None, 5).await;
    let other_parent = admit_parent(&other);
    child(&other, &other_parent, 2).unwrap();
    assert!(r
        .money
        .validate_child(&other_parent, UnitKey::new(2), &r.key)
        .is_err());
    r.money.settle_end(UnitKey::new(1), 200);
    assert!(r.money.validate_parent(&parent, &r.key).is_err());
    assert_eq!(
        r.money.validate_child(&parent, UnitKey::new(2), &r.key),
        Ok(())
    );
    r.money.finished(&ctx(2));
    assert_eq!(
        r.money.validate_child(&parent, UnitKey::new(2), &r.key),
        Ok(()),
        "driver finished precedes teller terminal: retain the real child's exit authority"
    );
    r.money.settle_end(UnitKey::new(2), 200);
    assert!(r
        .money
        .validate_child(&parent, UnitKey::new(2), &r.key)
        .is_err());
    r.money.open(UnitKey::new(2), r.unit.clone());
    assert!(
        r.money
            .validate_child(&parent, UnitKey::new(2), &r.key)
            .is_err(),
        "a new ordinary registration cannot impersonate the actual child"
    );
}

#[tokio::test]
async fn the_real_governor_concurrency_grant_lives_through_every_unit_and_frees_at_the_last_settlement(
) {
    let mut r = rig(None, 5).await;
    let groups = BTreeMap::from([(
        "g".to_string(),
        GroupCfg {
            enabled: true,
            limits: vec![LimitCfg {
                of: None,
                metric: LimitMetric::Concurrent,
                amount: 1,
                per: None,
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: None,
            }],
            ..Default::default()
        },
    )]);
    r.cost = Arc::new(CostBasis::resolve_parts(None, 5, &groups));
    r.unit.cost = r.cost.clone();
    let parent = admit_parent(&r);
    assert_eq!(parent.grant.held(), 1, "an actual concurrent hold exists");
    child(&r, &parent, 2).unwrap();
    assert!(r.gov.try_admit(&r.cost, &r.key, "", NOW).is_err());
    r.money.settle_end(UnitKey::new(1), 200);
    assert!(
        r.gov.try_admit(&r.cost, &r.key, "", NOW).is_err(),
        "the child's real grant holds the cap"
    );
    r.money.settle_end(UnitKey::new(2), 200);
    // SESSION-SLOT-ORDER: the last unit's settlement frees the gauge in its own step. A parent
    // authority still held cannot open anything more (its Open is gone), so it holds no slot.
    assert!(
        r.money.validate_parent(&parent, &r.key).is_err(),
        "the settled parent authority admits nothing more"
    );
    assert!(
        child(&r, &parent, 3).is_err(),
        "nor opens another child under the freed slot"
    );
    assert!(
        r.gov.try_admit(&r.cost, &r.key, "", NOW).is_ok(),
        "the last unit's settlement releases the actual gauge"
    );
    drop(parent);
}

#[tokio::test]
async fn a_units_own_exit_authority_requires_its_actual_registered_governor_grant() {
    let r = rig(None, 5).await;
    let grant = Arc::new(r.gov.try_admit(&r.cost, &r.key, "", NOW).unwrap());
    assert!(
        r.money
            .validate_admitted(UnitKey::new(1), &r.key, &grant)
            .is_err(),
        "ordinary open is not admitted custody"
    );
    r.money
        .open_admitted(UnitKey::new(1), r.unit.clone(), grant.clone());
    let wrong = Arc::new(r.gov.try_admit(&r.cost, &r.key, "", NOW).unwrap());
    assert!(
        r.money
            .validate_admitted(UnitKey::new(1), &r.key, &wrong)
            .is_err(),
        "another actual grant for the same billing key is not this admission"
    );
    assert!(r
        .money
        .validate_admitted(UnitKey::new(99), &r.key, &grant)
        .is_err());
    let mut foreign = r.key.as_ref().clone();
    foreign.generation_hash = "foreign".into();
    assert!(r
        .money
        .validate_admitted(UnitKey::new(1), &foreign, &grant)
        .is_err());
    let parent = r.money.parent_money(UnitKey::new(1), &r.key).unwrap();
    child(&r, &parent, 2).unwrap();
    assert!(
        r.money
            .validate_admitted(UnitKey::new(2), &r.key, &grant)
            .is_err(),
        "shared child cannot impersonate its own governor admission"
    );
    assert_eq!(
        r.money.validate_admitted(UnitKey::new(1), &r.key, &grant),
        Ok(())
    );
    r.money.finished(&ctx(1));
    assert_eq!(
        r.money.validate_admitted(UnitKey::new(1), &r.key, &grant),
        Ok(()),
        "finished precedes the teller's terminal authority check"
    );
    r.money.settle_end(UnitKey::new(1), 200);
    assert!(r
        .money
        .validate_admitted(UnitKey::new(1), &r.key, &grant)
        .is_err());
    r.money
        .open_admitted(UnitKey::new(1), r.unit.clone(), wrong);
    assert!(
        r.money
            .validate_admitted(UnitKey::new(1), &r.key, &grant)
            .is_err(),
        "reused unit key cannot revive the settled authority"
    );
}

fn reserve_parent(r: &Rig) -> ReservationMoney {
    let grant = Arc::new(
        r.gov
            .try_admit(&r.cost, &r.key, "", NOW)
            .expect("real admission"),
    );
    r.money
        .open_admitted(UnitKey::new(1), r.unit.clone(), grant);
    r.money
        .reserve_admission(UnitKey::new(1), &r.key)
        .expect("reserve actual live admission")
}

fn adopt(r: &Rig, reservation: ReservationMoney, id: u64) -> Result<(), ReturnedReservation> {
    r.money.adopt_reserved(
        reservation,
        UnitKey::new(id),
        "m".into(),
        r.unit.classes.clone(),
        r.unit.fee.clone(),
        &r.key,
    )
}

#[tokio::test]
async fn reserved_admission_becomes_priced_media_after_the_original_mint_has_settled() {
    let baseline = rig_with(None, 0, plane_fees()).await;
    let _ = baseline.money.checkpoint(&ctx(1), &reported(1_000_000));
    baseline.money.settle_end(UnitKey::new(1), 200);
    let priced = usage(&baseline).await.1;
    assert!(priced > 0);

    let r = rig_with(None, 5, plane_fees()).await;
    let reservation = reserve_parent(&r);
    let parent = r.money.parent_money(UnitKey::new(1), &r.key).unwrap();
    let _ = r.money.checkpoint(&ctx(1), &[fee_reported(1)]);
    r.money.settle_end(UnitKey::new(1), 200);
    assert_eq!(
        r.money.open_units(),
        0,
        "the mint's actual registration has ended"
    );
    assert!(
        child(&r, &parent, 2).is_err(),
        "a live-parent token cannot revive the closed mint"
    );
    drop(parent);

    let classes = Arc::from(vec![
        busbar_contract::plane::PER_REQUEST.to_string(),
        "input".into(),
        "output".into(),
    ]);
    assert!(r
        .money
        .adopt_reserved(
            reservation,
            UnitKey::new(2),
            "m".into(),
            classes,
            FeeRefund::PlaneFeeUnits(Arc::from(vec![0])),
            &r.key
        )
        .is_ok());
    assert_eq!(
        usage(&r).await.1,
        5,
        "adoption never asks the governor for a second fee"
    );
    assert_eq!(r.money.session_opened(&ctx(2)), Ok(()));
    let _ = r.money.checkpoint(
        &ctx(2),
        &[UnitCount {
            class: 1,
            source: UNITS_REPORTED,
            amount: 1_000_000,
        }],
    );
    r.money.session_ended(&ctx(2));
    r.money.settle_end(UnitKey::new(2), 200);
    r.money.settle_end(UnitKey::new(2), 200);
    assert_eq!(usage(&r).await, (Count::from(1_000_000u64), priced + 5));
    let totals = r
        .gov
        .derived_bucket_usage_async(&r.cost, &r.key.id, WINDOW_TOTAL, true, NOW)
        .await
        .unwrap();
    assert_eq!(
        totals.requests, 1,
        "settled mint plus media is still one actual admission"
    );
    assert_eq!(r.money.open_units(), 0);
}

#[tokio::test]
async fn unused_reservation_expiry_preserves_the_original_parents_fee_decision() {
    for incurred in [false, true] {
        let r = rig_with(None, 5, plane_fees()).await;
        let reservation = reserve_parent(&r);
        let _ = r
            .money
            .checkpoint(&ctx(1), &[fee_reported(u64::from(incurred))]);
        r.money.settle_end(UnitKey::new(1), 200);
        assert_eq!(
            usage(&r).await.1,
            5,
            "the real reservation keeps settlement pending"
        );
        assert_eq!(
            r.money.open_units(),
            0,
            "reservation is not a synthetic unit"
        );
        drop(reservation);
        assert_eq!(
            usage(&r).await.1,
            if incurred { 5 } else { 0 },
            "expiry incurs no fee of its own"
        );
        let totals = r
            .gov
            .derived_bucket_usage_async(&r.cost, &r.key.id, WINDOW_TOTAL, true, NOW)
            .await
            .unwrap();
        assert_eq!(
            totals.requests, 1,
            "expiry neither adds nor refunds a request"
        );
    }
}

#[tokio::test]
async fn rejected_reserved_adoption_returns_the_unchanged_real_token_for_retry_or_cleanup() {
    for retry in [false, true] {
        let r = rig_with(None, 5, plane_fees()).await;
        let reservation = reserve_parent(&r);
        r.money.settle_end(UnitKey::new(1), 503);
        let mut foreign_key = r.key.as_ref().clone();
        foreign_key.generation_hash = "foreign".into();
        let returned = match r.money.adopt_reserved(
            reservation,
            UnitKey::new(2),
            "m".into(),
            r.unit.classes.clone(),
            r.unit.fee.clone(),
            &foreign_key,
        ) {
            Err(returned) => returned,
            Ok(()) => panic!("foreign key must return custody"),
        };
        let (reason, reservation) = returned.into_parts();
        assert_eq!(reason, ReasonCode::Unpriced);
        assert_eq!((r.money.open_units(), usage(&r).await.1), (0, 5));
        let other = PlaneMoney::new(r.gov.clone(), Arc::new(Posted::default()));
        let returned = match other.adopt_reserved(
            reservation,
            UnitKey::new(2),
            "m".into(),
            r.unit.classes.clone(),
            r.unit.fee.clone(),
            &r.key,
        ) {
            Err(returned) => returned,
            Ok(()) => {
                panic!("even the same governor and full key cannot substitute a foreign book")
            }
        };
        let (_, reservation) = returned.into_parts();
        assert_eq!(
            (other.open_units(), r.money.open_units(), usage(&r).await.1),
            (0, 0, 5)
        );
        r.money.open(UnitKey::new(2), r.unit.clone());
        let existing_report = [UnitCount {
            class: INPUT,
            source: UNITS_ESTIMATED,
            amount: 17,
        }];
        let _ = r.money.checkpoint(&ctx(2), &existing_report);
        let existing_checkpoint = exit_evidence(&r)
            .into_iter()
            .find(|open| open.unit == UnitKey::new(2))
            .unwrap()
            .checkpoint;
        let returned = match adopt(&r, reservation, 2) {
            Err(returned) => returned,
            Ok(()) => panic!("existing destination must not be replaced"),
        };
        let (_, reservation) = returned.into_parts();
        let preserved = exit_evidence(&r)
            .into_iter()
            .find(|open| open.unit == UnitKey::new(2))
            .unwrap();
        assert_eq!(preserved.checkpoint, existing_checkpoint);
        assert_eq!(
            preserved
                .reported
                .iter()
                .map(|count| (count.class, count.source, count.amount))
                .collect::<Vec<_>>(),
            [(INPUT, UNITS_ESTIMATED, 17)],
            "rejection preserves the occupied unit's facts"
        );
        assert_eq!(
            r.money.serving(UnitKey::new(2), str::to_owned).as_deref(),
            Some("m")
        );
        assert_eq!((r.money.open_units(), usage(&r).await.1), (1, 5));
        r.money.settle_end(UnitKey::new(2), 503);
        if retry {
            assert!(adopt(&r, reservation, 3).is_ok());
            let _ = r
                .money
                .checkpoint(&ctx(3), &[reported(7)[0], fee_reported(1)]);
            r.money.settle_end(UnitKey::new(3), 503);
            assert_eq!(
                usage(&r).await,
                (Count::from(7u64), 5),
                "returned authority genuinely adopts once and bills"
            );
        } else {
            drop(reservation);
            assert_eq!(
                usage(&r).await,
                (Count::from(0u64), 0),
                "returned unused authority cleans up and refunds once"
            );
        }
        assert_eq!(r.money.open_units(), 0);
        let totals = r
            .gov
            .derived_bucket_usage_async(&r.cost, &r.key.id, WINDOW_TOTAL, true, NOW)
            .await
            .unwrap();
        assert_eq!(totals.requests, 1);
    }
}

#[tokio::test]
async fn reserving_requires_the_actual_live_original_admission() {
    let r = rig(None, 5).await;
    assert!(
        r.money.reserve_admission(UnitKey::new(1), &r.key).is_err(),
        "ordinary open has no actual grant"
    );
    assert!(
        r.money.reserve_admission(UnitKey::new(99), &r.key).is_err(),
        "missing parent"
    );
    let parent = admit_parent(&r);
    let mut foreign_key = r.key.as_ref().clone();
    foreign_key.generation_hash = "foreign".into();
    assert!(r
        .money
        .reserve_admission(UnitKey::new(1), &foreign_key)
        .is_err());
    child(&r, &parent, 2).unwrap();
    assert!(
        r.money.reserve_admission(UnitKey::new(2), &r.key).is_err(),
        "a shared child is not an original admission"
    );
    r.money.finished(&ctx(1));
    assert!(
        r.money.reserve_admission(UnitKey::new(1), &r.key).is_err(),
        "finished original cannot create new authority"
    );
    r.money.settle_end(UnitKey::new(1), 200);
    assert!(
        r.money.reserve_admission(UnitKey::new(1), &r.key).is_err(),
        "closed original cannot create new authority"
    );
}

#[tokio::test]
async fn the_actual_reservation_grant_holds_concurrency_across_settled_mint_and_adoption() {
    for consume in [false, true] {
        let mut r = rig_with(None, 5, plane_fees()).await;
        let groups = BTreeMap::from([(
            "g".to_string(),
            GroupCfg {
                enabled: true,
                limits: vec![LimitCfg {
                    of: None,
                    metric: LimitMetric::Concurrent,
                    amount: 1,
                    per: None,
                    scope: None,
                    on_exhaust: None,
                    downgrade_to: None,
                    on_exhaustion: None,
                }],
                ..Default::default()
            },
        )]);
        r.cost = Arc::new(CostBasis::resolve_parts(None, 5, &groups));
        r.unit.cost = r.cost.clone();
        let reservation = reserve_parent(&r);
        assert_eq!(
            reservation.grant.held(),
            1,
            "the reserved governor grant is real"
        );
        r.money.settle_end(UnitKey::new(1), 503);
        assert!(
            r.gov.try_admit(&r.cost, &r.key, "", NOW).is_err(),
            "reservation alone retains the actual concurrent hold"
        );
        if consume {
            assert!(adopt(&r, reservation, 2).is_ok());
            assert!(
                r.gov.try_admit(&r.cost, &r.key, "", NOW).is_err(),
                "adoption transfers the same real hold to its child"
            );
            r.money.settle_end(UnitKey::new(2), 503);
        } else {
            drop(reservation);
        }
        assert_eq!(
            usage(&r).await.1,
            0,
            "one pending parent fee refunded after its refundable child or unused expiry"
        );
        assert!(
            r.gov.try_admit(&r.cost, &r.key, "", NOW).is_ok(),
            "last child or unused expiry releases the actual concurrent hold"
        );
    }
}

#[tokio::test]
async fn reserved_ticket_adoption_checks_receiving_authority_and_binding() {
    for mismatch in 0..13 {
        let r = rig(None, 7).await;
        let kernel = crate::teller::Kernel::new();
        let source_call = kernel.next_call();
        let store: Arc<crate::persistence::facade::CoreStore> = crate::real_store::core().await;
        let identity = VerifiedTicketIdentity {
            id: "ticket-test".into(),
            principal: r.key.clone(),
            expires_at: NOW + 60,
            store: store.clone(),
            prefix: "test".into(),
            credential: String::from("redacted").into(),
        };
        drop(reserve_parent(&r));
        let node = Arc::new(());
        let instance = Arc::new(());
        let reservation = r
            .money
            .reserve_ticket_admission(
                UnitKey::new(1),
                source_call,
                &r.key,
                &identity,
                node.clone(),
                instance.clone(),
            )
            .expect("actual source");
        assert!(reservation.matches(&identity));
        let spent = match SpentTicketReservation::after_redemption(reservation, &r.key) {
            Ok(spent) => spent,
            Err(_) => panic!("matching redeemed principal"),
        };
        r.money.settle_end(UnitKey::new(1), 200);
        let mut receiving = ctx(2);
        receiving.call = kernel.next_call();
        let grant = if mismatch == 1 {
            kernel.admit_token()
        } else {
            kernel.admit_token_for(receiving.call)
        };
        if mismatch == 2 {
            receiving.call = kernel.next_call();
        }
        if mismatch == 3 {
            receiving.key = UnitKey::new(1);
        }
        let principal = PrincipalId::new(if mismatch == 4 { "foreign" } else { "k" });
        let mut expected = r.key.as_ref().clone();
        if mismatch == 5 {
            expected.generation_hash.push('x');
        }
        let other_node = Arc::new(());
        let other_instance = Arc::new(());
        let other_store: Arc<crate::persistence::facade::CoreStore> =
            crate::real_store::core().await;
        let other_money = PlaneMoney::new(r.gov.clone(), r.posted.clone());
        let outcome = spent.adopt(
            &crate::plane_driver::TicketAdoption {
                money: if mismatch == 9 {
                    &other_money
                } else {
                    &r.money
                },
                ctx: &receiving,
                admit: &grant,
                principal: &principal,
                expected_key: &expected,
                node_nonce: if mismatch == 6 { &other_node } else { &node },
                instance_nonce: if mismatch == 7 {
                    &other_instance
                } else {
                    &instance
                },
                store: if mismatch == 8 { &other_store } else { &store },
            },
            "m".into(),
            r.unit.classes.clone(),
            r.unit.fee.clone(),
        );
        if (1..=9).contains(&mismatch) {
            assert!(outcome.is_err(), "mismatch {mismatch} must fail closed");
            drop(outcome);
        } else {
            let lineage = match outcome {
                Ok(lineage) => lineage,
                Err(_) => panic!("valid adoption"),
            };
            if mismatch == 10 {
                receiving.call = kernel.next_call();
            }
            if mismatch == 11 {
                receiving.key = UnitKey::new(3);
            }
            let terminal_principal = if mismatch == 12 {
                PrincipalId::new("foreign")
            } else {
                principal
            };
            let drawn = crate::settlement::requests_drawn_with_lineage(
                &receiving,
                &terminal_principal,
                true,
                Some(lineage),
            );
            if mismatch == 0 {
                assert_eq!(drawn, Ok(0), "real Client posting draws no second request");
            } else {
                assert!(drawn.is_err(), "stale terminal lineage {mismatch}");
            }
            assert_eq!(
                r.money.checkpoint(&ctx(2), &reported(1_000_000)),
                Checkpoint::Continue
            );
            r.money.settle_end(UnitKey::new(2), 200);
            assert_eq!(
                usage(&r).await.0,
                Count::from(1_000_000u64),
                "actual adopted usage priced once"
            );
            let total = r
                .gov
                .derived_bucket_usage_async(&r.cost, &r.key.id, WINDOW_TOTAL, true, NOW)
                .await
                .expect("actual ledger totals");
            assert_eq!(total.requests, 1, "mint one, reservation and signal zero");
        }
    }
}

#[tokio::test]
async fn reserved_ticket_holder_clones_share_one_financial_token() {
    let r = rig(None, 7).await;
    let kernel = crate::teller::Kernel::new();
    let identity = VerifiedTicketIdentity {
        id: "one-take".into(),
        principal: r.key.clone(),
        expires_at: NOW + 60,
        store: crate::real_store::core().await,
        prefix: "test".into(),
        credential: String::from("redacted").into(),
    };
    drop(reserve_parent(&r));
    let reservation = r
        .money
        .reserve_ticket_admission(
            UnitKey::new(1),
            kernel.next_call(),
            &r.key,
            &identity,
            Arc::new(()),
            Arc::new(()),
        )
        .expect("reserve");
    let spent = match SpentTicketReservation::after_redemption(reservation, &r.key) {
        Ok(spent) => spent,
        Err(_) => panic!("redeemed principal"),
    };
    let holder = crate::host_services::HostTicketAdmission::new(spent);
    let clone = holder.clone();
    r.money.settle_end(UnitKey::new(1), 500);
    let token = holder.take().expect("sole token");
    assert!(clone.take().is_none());
    assert_eq!(
        usage(&r).await.1,
        7,
        "reservation retains original fee decision"
    );
    drop(token);
    assert_eq!(
        usage(&r).await.1,
        0,
        "one final participation refunds exactly once"
    );
    drop(holder);
    drop(clone);
    assert_eq!(usage(&r).await.1, 0);
}

#[tokio::test]
async fn exact_decimal_checkpoints_survive_settlement_flush_and_governor_reopen() {
    use crate::cost::{MeteredRow, Tally, STANDARD_TIER_BP};
    let mut r = rig(None, 0).await;
    let rates = BTreeMap::from([(
        "m".into(),
        crate::config::RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 10000000),
            (busbar_contract::test_units::UNIT_OUTPUT, 0),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 10000000),
        ]),
    )]);
    r.cost = Arc::new(CostBasis::resolve_parts(Some(&rates), 0, &BTreeMap::new()));
    r.unit.cost = Arc::clone(&r.cost);
    let mut total = Count::ZERO;
    let mut tally = Tally::at_rate_card(r.cost.rate_card());
    for (index, spelling) in ["27.5", "27.1", "27.0", "1e3"].into_iter().enumerate() {
        let id = index as u64 + 1;
        r.money.open(UnitKey::new(id), r.unit.clone());
        let quantity = Count::parse(spelling).unwrap();
        let report = UnitCount::from_count(INPUT, UNITS_REPORTED, quantity).unwrap();
        assert_eq!(report.count().unwrap(), quantity);
        assert_eq!(
            r.money.checkpoint(&ctx(id), &[report]),
            Checkpoint::Continue
        );
        assert_eq!(
            usage(&r).await.0,
            total,
            "checkpoint has not settled {spelling}"
        );
        r.money.served(&ctx(id), "m", "acme");
        r.money.settle_end(UnitKey::new(id), 200);
        r.money.settle_end(UnitKey::new(id), 200);
        total = total.checked_add(quantity).unwrap();
        tally
            .row("m", 0, STANDARD_TIER_BP, [("input", quantity)], Count::ZERO)
            .unwrap();
        assert_eq!(
            usage(&r).await,
            (total, tally.money().unwrap().minor_i64().unwrap())
        );
    }
    assert_eq!(total, Count::parse("1081.6").unwrap());
    let expected = tally.money().unwrap();
    let metering = metering_rows(&r).await;
    assert_eq!(metering.len(), 1);
    let row = &metering[0];
    assert_eq!(row.scale, 6);
    assert_eq!(metered(row, "input"), 1_081_600_000);
    assert_eq!(row.requests, 4);
    let store = r.gov.core_store_handle().unwrap();
    let stored = crate::governance::cold_commit::stored(&store, &r.key.id, 0).await;
    let lane = stored.lanes.iter().find(|held| held.lane == "m").unwrap();
    assert_eq!(lane.scale, 6);
    assert_eq!(lane.usage_units["input"], 1_081_600_000);
    let metered = MeteredRow::exact("m", lane.counts().unwrap(), 0, BTreeMap::new());
    assert_eq!(
        metered
            .spend_micros_at_rate_card(r.cost.rate_card())
            .unwrap(),
        expected.micros_i64().unwrap()
    );
    let (cost, key_id) = (Arc::clone(&r.cost), r.key.id.clone());
    drop(tally);
    drop(r);
    let reopened = GovState::new_with_core(store, None, None).await.unwrap();
    let derived = reopened
        .derived_bucket_usage_async(&cost, &key_id, WINDOW_TOTAL, true, NOW)
        .await
        .unwrap();
    assert_eq!(derived.unit_count("tokens"), total);
    assert_eq!(derived.spend_cents, expected.minor_i64().unwrap());
    assert_eq!(
        reopened
            .metering_for_async(crate::governance::metering_bucket(NOW))
            .await
            .unwrap(),
        metering
    );
    assert_eq!(
        reopened
            .bucket_lane_tokens_async(&key_id, WINDOW_TOTAL, NOW)
            .await
            .unwrap(),
        vec![("m".into(), BTreeMap::from([("input".into(), total)]))]
    );
}

#[tokio::test]
async fn exact_store_range_checks_estimates_separately_from_reported_counts() {
    let r = rig(None, 0).await;
    let maximum = Count::from_micros(i128::from(i64::MAX));
    let units = [
        UnitCount::from_count(INPUT, UNITS_ESTIMATED, maximum).unwrap(),
        UnitCount::from_count(INPUT, UNITS_REPORTED, maximum).unwrap(),
    ];
    assert_eq!(r.money.checkpoint(&ctx(1), &units), Checkpoint::Continue);
    r.money.settle_end(UnitKey::new(1), 200);
    assert_eq!(
        usage(&r).await.0,
        maximum,
        "the estimate is not an additional bill"
    );
}

/// UPG-H2: a pool 503 ends the unit before any member binds its lane. Its terminal checkpoint
/// (lane `""`, plane fee units only) must leave the key and its group priced, not LaneUnpriced.
#[tokio::test]
async fn a_laneless_failed_unit_checkpoint_leaves_the_key_and_group_priced() {
    let r = rig_with(Some(1_000), 5, plane_fees()).await;
    let unit = UnitKey::new(2);
    let grant = Arc::new(r.gov.try_admit(&r.cost, &r.key, "", NOW).expect("admitted"));
    r.money.open_admitted(
        unit,
        UnitMoney {
            lane: Default::default(),
            ..r.unit.clone()
        },
        grant,
    );
    r.money.settle_end_as(unit, ended(503, false));
    let key = r
        .gov
        .derived_bucket_usage_async(&r.cost, &r.key.id, WINDOW_TOTAL, true, NOW)
        .await
        .expect("the key's usage read prices after a lane-less failed unit");
    assert_eq!(
        (key.requests, key.spend_cents),
        (1, 0),
        "the failure is counted and its fee refunded"
    );
    let (_, group_spend) = group_month(&r, NOW).await;
    assert_eq!(group_spend, 0, "the group's bucket prices too");
    r.gov
        .try_admit(&r.cost, &r.key, "", NOW)
        .expect("the group is not refused as exhausted");
}

/// The exit walk of SHUTDOWN-HANG F4 over this seam's open-unit table.
fn exit_evidence(r: &Rig) -> Vec<crate::plane_driver::OpenUnitEvidence> {
    let mut out = Vec::new();
    MoneySeam::open_units(&r.money, &mut out);
    out
}

/// SHUTDOWN-HANG 8.13 (r7): one admission backs a parent and its two children, so the exit
/// evidence reports live = 1, distinct_grants = 1 and admitted_not_open = 0; one more admission
/// between admit and open makes admitted_not_open = 1. Never a wrap, never a panic.
#[tokio::test]
async fn exit_evidence_counts_admissions_not_opens() {
    let r = rig_with(None, 5, plane_fees()).await;
    let parent = admit_parent(&r);
    child(&r, &parent, 2).expect("first child");
    child(&r, &parent, 3).expect("second child");
    drop(parent);
    let evidence = exit_evidence(&r);
    let mut units: Vec<u64> = evidence.iter().map(|unit| unit.unit.get()).collect();
    units.sort();
    assert_eq!(
        units,
        [1, 2, 3],
        "every open unit is listed, children included"
    );
    assert!(evidence.iter().all(|unit| unit.grant.is_some()
        && unit.money.key.id == "k"
        && unit.money.lane == "m"
        && unit.money.arrived == NOW
        && !unit.finished
        && !unit.ledgered));
    let exit = r.gov.open_at_exit(evidence);
    assert_eq!(
        (exit.live, exit.distinct_grants, exit.admitted_not_open()),
        (1, 1, Some(0)),
        "one admission, shared by the parent and both children"
    );
    assert!(
        exit.units
            .iter()
            .all(|unit| unit.persisted_revision.is_none() && unit.staged_revision.is_none()),
        "a unit with no checkpoint entry is listed with none"
    );

    let between = r
        .gov
        .try_admit(&r.cost, &r.key, "", NOW)
        .expect("an admission that has not opened its unit yet");
    let exit = r.gov.open_at_exit(exit_evidence(&r));
    assert_eq!(
        (exit.live, exit.distinct_grants, exit.admitted_not_open()),
        (2, 1, Some(1))
    );
    drop(between);

    let breach = crate::governance::drain::ExitAdmissions {
        live: 0,
        distinct_grants: 1,
        ..Default::default()
    };
    assert_eq!(
        breach.admitted_not_open(),
        None,
        "an invariant breach is reported as such, never wrapped"
    );
}

/// SHUTDOWN-HANG 8.13: a child unit holds a clone of its parent's grant, so the gate counts one
/// live admission until both have ended.
#[tokio::test]
async fn a_child_keeps_the_admission_live_until_both_have_ended() {
    let r = rig_with(None, 5, plane_fees()).await;
    let parent = admit_parent(&r);
    child(&r, &parent, 2).expect("child");
    drop(parent);
    assert_eq!(r.gov.admissions().live(), 1);
    r.money.settle_end(UnitKey::new(1), 200);
    assert_eq!(
        r.gov.admissions().live(),
        1,
        "the open child still holds the parent's admission"
    );
    r.money.settle_end(UnitKey::new(2), 200);
    assert_eq!(r.gov.admissions().live(), 0);
    assert!(exit_evidence(&r).is_empty());
}

/// R10-LEASE (designer 1A FLEET-FIRST-LEASE (iii), review c-d): the admission's governed place
/// (`admissions().live()`, the count the drain's Settle wait reads) is released by `settled()`
/// only AFTER the unit's tail is handed: when the unit end closes and its tail is finished, the
/// admission still holds its place; once the settlement returned, it holds none. RED before the
/// move: `settled()` ran inside the end's scope, so the place was gone before the tail was handed
/// and the drain's final pass could start ahead of the last tail.
#[tokio::test]
async fn the_admission_place_is_released_after_the_units_tail_is_handed() {
    use crate::governance::batch::seam::TailEvent;
    let r = rig(None, 0).await;
    let grant = Arc::new(r.gov.try_admit(&r.cost, &r.key, "", NOW).expect("admitted"));
    r.money
        .open_admitted(UnitKey::new(2), r.unit.clone(), grant);
    assert_eq!(r.gov.admissions().live(), 1);
    let gov = Arc::clone(&r.gov);
    let at_hand = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&at_hand);
    crate::governance::batch::seam::on_finish(move |built| {
        if built.event == (TailEvent::UnitEnd { unit: 2 }) {
            seen.lock()
                .expect("the hook's record")
                .push(gov.admissions().live());
        }
    });
    r.money.settle_end(UnitKey::new(2), 200);
    crate::governance::batch::seam::on_finish(|_| {});
    assert_eq!(
        *at_hand.lock().expect("the hook's record"),
        [1],
        "the unit's tail is handed while its admission still holds its place"
    );
    assert_eq!(
        r.gov.admissions().live(),
        0,
        "once settled, the admission holds no place"
    );
}

/// SHUTDOWN-HANG F4 (PROOF-007, PROOF-102): a unit still open at shutdown is reported by
/// `open_at_exit` exactly once, with its principal, lane, arrival and last reported counts and its
/// admission counted; reporting it ledgers nothing; once it has ended it is reported no more.
#[tokio::test]
async fn open_at_exit_reports_a_unit_open_at_shutdown_once_and_never_once_ended() {
    let r = rig(None, 0).await;
    // The rig opened unit 1 with no admission; unit 2 is a governed unit.
    let grant = Arc::new(r.gov.try_admit(&r.cost, &r.key, "", NOW).expect("admitted"));
    r.money
        .open_admitted(UnitKey::new(2), r.unit.clone(), grant);
    assert_eq!(
        r.money.checkpoint(&ctx(2), &reported(40)),
        Checkpoint::Continue
    );

    let exit = r.gov.open_at_exit(exit_evidence(&r));
    let mut units: Vec<u64> = exit
        .units
        .iter()
        .map(|open| open.evidence.unit.get())
        .collect();
    units.sort();
    assert_eq!(units, [1, 2], "each open unit is reported exactly once");
    let governed = &exit
        .units
        .iter()
        .find(|open| open.evidence.unit == UnitKey::new(2))
        .expect("the governed unit is reported")
        .evidence;
    assert_eq!(governed.money.key.id, "k");
    assert_eq!(governed.money.lane, "m");
    assert_eq!(governed.money.arrived, NOW);
    assert_eq!(
        governed
            .reported
            .iter()
            .map(|count| (count.class, count.source, count.amount))
            .collect::<Vec<_>>(),
        [(INPUT, UNITS_REPORTED, 40)],
        "the last reported counts, as the plane reported them"
    );
    assert!(governed.grant.is_some() && !governed.ledgered && !governed.finished);
    assert_eq!(
        (exit.live, exit.distinct_grants, exit.admitted_not_open()),
        (1, 1, Some(0)),
        "the open unit's admission is the one live admission"
    );
    drop(exit);
    assert_eq!(
        usage(&r).await.0,
        Count::from(0u64),
        "reporting a unit at exit ledgers nothing"
    );

    r.money.settle_end(UnitKey::new(2), 200);
    let exit = r.gov.open_at_exit(exit_evidence(&r));
    let units: Vec<u64> = exit
        .units
        .iter()
        .map(|open| open.evidence.unit.get())
        .collect();
    assert_eq!(units, [1], "an ended unit is not reported as open");
    assert_eq!(
        (exit.live, exit.distinct_grants, exit.admitted_not_open()),
        (0, 0, Some(0))
    );
    drop(exit);
    assert_eq!(
        usage(&r).await.0,
        Count::from(40u64),
        "the ended unit billed its last report, once"
    );

    r.money.settle_end(UnitKey::new(1), 200);
    assert!(exit_evidence(&r).is_empty());
}

// ---------------------------------------------------------------------------------------------
// OWED MONEY PROOFS (ci/owed/cut-root/MONEY-OWED.tsv). The old door fixture and the old plane
// driver that proved these are deleted; each is proven here on the native money seam
// (`PlaneMoney`, which `PortBilling` opens every native unit on). A test marked SUSPECT states the
// v1.5.5 rule the deleted test held; if it is red the native path changed the rule and the owner
// rules on it before any code changes.
// ---------------------------------------------------------------------------------------------

/// MONEY-OWED `an_estimated_local_unit_is_still_charged`. The two rules that looked opposed are
/// about different quantities: an estimate never bills USAGE (`an_estimate_never_bills`), and the
/// unit that reported only an estimate is still a delivered request, so its request count and
/// its flat fee stay charged.
#[tokio::test]
async fn an_estimate_only_native_unit_bills_no_usage_and_keeps_its_request_charge() {
    let r = rig(None, 5).await;
    admit(&r);
    let estimated = [UnitCount {
        class: INPUT,
        source: UNITS_ESTIMATED,
        amount: 500,
    }];
    let _ = r.money.checkpoint(&ctx(1), &estimated);
    r.money.settle_end(UnitKey::new(1), 200);
    let (tokens, spend) = usage(&r).await;
    assert_eq!(tokens, Count::from(0u64), "an estimate bills no usage");
    assert_eq!(requests(&r).await, 1, "its request stays counted");
    assert_eq!(spend, 5, "its flat fee stays charged");
    assert_eq!(r.money.open_units(), 0, "its money facts closed at its end");
}

/// MONEY-OWED `an_uncounted_local_unit_is_charged_nothing`. On the native path a unit's end says
/// whether anything ran under it (`port_billing::end_of(status, ran)`), and the money seam charges
/// an uncounted unit that nothing ran under NOTHING: no usage, its fee back, and its request
/// released from every cap, whatever its status. An uncounted unit that DID run keeps its request
/// (it is `an_estimate_only_native_unit_bills_no_usage_and_keeps_its_request_charge`'s case).
/// Which of the two a native plane's uncounted local answer is, is the listener's reading and is
/// proven end to end on the listener fixture (ledger row M-3).
#[tokio::test]
async fn an_uncounted_native_unit_nothing_ran_under_is_charged_nothing() {
    for status in [200u32, 204, 403] {
        let r = rig_with(None, 5, plane_fees()).await;
        admit(&r);
        assert_eq!(requests(&r).await, 1, "admission counted the request");
        r.money.settle_end_as(
            UnitKey::new(1),
            crate::plane_driver::port_billing::end_of(status, false),
        );
        let (tokens, spend) = usage(&r).await;
        assert_eq!(
            tokens,
            Count::from(0u64),
            "status {status}: nothing was reported"
        );
        assert_eq!(
            spend, 0,
            "status {status}: no fee unit was reported, so no fee is kept"
        );
        assert_eq!(
            requests(&r).await,
            0,
            "status {status}: a unit nothing ran under counts against no cap"
        );
        assert_eq!(r.money.open_units(), 0);
    }
    // The same unit, when something ran under it, keeps its request.
    let r = rig_with(None, 5, plane_fees()).await;
    admit(&r);
    r.money.settle_end_as(
        UnitKey::new(1),
        crate::plane_driver::port_billing::end_of(200, true),
    );
    assert_eq!(requests(&r).await, 1, "a unit that ran is counted");
    assert_eq!(
        usage(&r).await.0,
        Count::from(0u64),
        "and still bills no usage"
    );
}

/// PROOF-006 / PROOF-082 (LEDGER M-4), ON THE FEE RULE EVERY NATIVE SEAT BILLS UNDER
/// (`FeeRefund::PlaneFeeUnits`: root `listener_native_data.rs`, `port_mount.rs`). The rule
/// decided for PROOF-006 is v1.5.5's (`an_estimated_local_unit_is_still_charged`): a local answer
/// that reported only an estimate is a delivered request and is still charged it, so it counts
/// against every request limit. An estimate bills no usage and is no report of a fee unit, so
/// the plane's flat fee is not kept for it.
#[tokio::test]
async fn an_estimate_only_native_local_answer_keeps_its_request_under_the_plane_fee_rule() {
    let r = rig_with(None, 5, plane_fees()).await;
    admit(&r);
    let estimated = [UnitCount {
        class: INPUT,
        source: UNITS_ESTIMATED,
        amount: 500,
    }];
    let _ = r.money.checkpoint(&ctx(1), &estimated);
    r.money.settle_end_as(
        UnitKey::new(1),
        crate::plane_driver::port_billing::end_of(200, true),
    );
    let (tokens, spend) = usage(&r).await;
    assert_eq!(tokens, Count::from(0u64), "an estimate bills no usage");
    assert_eq!(requests(&r).await, 1, "its request stays charged");
    assert_eq!(
        spend, 0,
        "an estimate reports no fee unit, so no fee is kept"
    );
    assert_eq!(r.money.open_units(), 0, "its money facts closed at its end");
}

/// LEDGER M-3, the seam half of the case the listener settles as ran (a native session that
/// answered with no count), on the native fee rule: it is charged no money (no usage, its fee
/// back) and its request stays counted against the key's limits, as the owner ruled for a count
/// that bills nothing (count_tokens, 19 Nov 17:47: "counted as a request, no token billing").
#[tokio::test]
async fn an_uncounted_native_local_answer_that_ran_is_charged_no_money_and_keeps_its_request() {
    let r = rig_with(None, 5, plane_fees()).await;
    admit(&r);
    r.money.settle_end_as(
        UnitKey::new(1),
        crate::plane_driver::port_billing::end_of(200, true),
    );
    let (tokens, spend) = usage(&r).await;
    assert_eq!(tokens, Count::from(0u64), "nothing was reported");
    assert_eq!(spend, 0, "no fee unit was reported, so no fee is kept");
    assert_eq!(requests(&r).await, 1, "a unit that ran counts its request");
    assert_eq!(r.money.open_units(), 0, "its money facts closed at its end");
}

/// MONEY-OWED `an_ungrouped_key_is_authed_but_unlimited_and_admission_never_blocks`: a key with
/// no group passes admission however much it has spent, while the deployment holds a group whose
/// budget is one cent, and every admission still accrues its fee.
#[tokio::test]
async fn an_ungrouped_key_is_never_blocked_and_its_spend_accrues_uncapped() {
    const ADMITS: u64 = 500;
    const FEE_CENTS: i64 = 30;
    let r = rig(Some(1), FEE_CENTS).await;
    let ungrouped = Arc::new(VirtualKey {
        id: "ungrouped".into(),
        generation_hash: "h:ungrouped".into(),
        name: "ungrouped".into(),
        enabled: true,
        group: None,
        revision: 1,
        ..Default::default()
    });
    for admitted in 0..ADMITS {
        if let Err(blocked) = r.gov.try_admit(&r.cost, &ungrouped, "", NOW) {
            panic!("an ungrouped key is unlimited: admission #{admitted} blocked with {blocked:?}");
        }
    }
    let spend = r
        .gov
        .derived_bucket_usage_async(&r.cost, &ungrouped.id, WINDOW_TOTAL, true, NOW)
        .await
        .expect("usage")
        .spend_cents;
    assert_eq!(
        spend,
        i64::try_from(ADMITS).expect("fits") * FEE_CENTS,
        "every admission accrued its fee and no cap ever blocked the key"
    );
}

/// MONEY-OWED, the 12 old-driver cases of `plane_driver_unbilled_cases.rs` on the native seam:
/// whatever ends the unit after its plane reported (the caller write failed, the far end failed,
/// the deadline passed, a reload or the budget cut it), the last accepted report is billed, and
/// exactly once. The unpriced and the cancel-bill arms are proven by
/// `a_report_that_overflows_is_unpriced_and_never_kept`,
/// `every_path_ledgers_a_unit_exactly_once_and_closes_it` and
/// `a_cancelled_undelivered_unit_is_refunded_once_and_an_abandoned_one_never`.
#[tokio::test]
async fn a_unit_ended_by_any_failure_after_its_report_bills_the_last_accepted_report_once() {
    for status in [499u32, 500, 502, 503, 504] {
        let r = rig(None, 0).await;
        assert_eq!(
            r.money.checkpoint(&ctx(1), &reported(40)),
            Checkpoint::Continue
        );
        assert_eq!(
            r.money.checkpoint(&ctx(1), &reported(70)),
            Checkpoint::Continue
        );
        r.money.settle_end(UnitKey::new(1), status);
        assert_eq!(
            (usage(&r).await.0, r.money.open_units()),
            (Count::from(70u64), 0),
            "status {status}: the last accepted report is billed"
        );
        r.money.settle_end(UnitKey::new(1), status);
        assert_eq!(
            usage(&r).await.0,
            Count::from(70u64),
            "status {status}: and billed once"
        );
    }
}

/// MONEY-OWED, the buried-unit cases: a unit whose caller is gone while its plane has finished
/// (its done piece in flight) is billed by its end, once, and a later bill for the same unit adds
/// nothing.
#[tokio::test]
async fn a_unit_buried_after_its_plane_finished_bills_its_report_once() {
    let r = rig(None, 0).await;
    let _ = r.money.checkpoint(&ctx(1), &reported(55));
    r.money.finished(&ctx(1));
    r.money.abandoned(&ctx(1), Ended::AlreadySettled);
    r.money.settle_end(UnitKey::new(1), 499);
    assert_eq!(
        (usage(&r).await.0, r.money.open_units()),
        (Count::from(55u64), 0),
        "the buried unit bills what its plane stated"
    );
    r.money
        .cancelled(&ctx(1), &bill(ReasonCode::ClientGone, 55));
    r.money.settle_end(UnitKey::new(1), 499);
    assert_eq!(
        usage(&r).await.0,
        Count::from(55u64),
        "a bill after the unit closed adds nothing"
    );
}

/// MONEY-OWED, retirement: a dropped stream is billed once by its cancel bill without another
/// arrival (what the idle maintenance of the old driver did), and its request stays charged.
#[tokio::test]
async fn a_dropped_native_stream_is_billed_once_by_its_cancel_bill() {
    let r = rig(None, 5).await;
    admit(&r);
    let _ = r.money.checkpoint(&ctx(1), &reported(30));
    r.money.abandoned(&ctx(1), Ended::AlreadySettled);
    assert_eq!(r.money.open_units(), 1, "the unit waits for its bill");
    r.money
        .cancelled(&ctx(1), &bill(ReasonCode::ClientGone, 25));
    r.money
        .cancelled(&ctx(1), &bill(ReasonCode::ClientGone, 25));
    let (tokens, spend) = usage(&r).await;
    assert_eq!(tokens, Count::from(25u64), "what was streamed, once");
    assert!(spend >= 5, "a stream that delivered keeps its fee: {spend}");
    assert_eq!(requests(&r).await, 1, "and its request stays counted");
    assert_eq!(r.money.open_units(), 0);
}

/// `GovState::budget_spent`, the read a native child is judged by (ledger rows M-5, F-10): it
/// refuses only once the spend has reached the cap, by the rule admission uses with no fee added;
/// it counts no request and charges nothing; a new window's budget is whole; a key with no group
/// has no budget to spend.
#[tokio::test]
async fn the_child_budget_read_refuses_only_a_spent_budget_and_changes_nothing() {
    let r = rig(Some(10), 5).await;
    let spent = |at: u64| r.gov.budget_spent(&r.cost, &r.key, "", at);
    assert!(spent(NOW).is_none(), "nothing is spent yet");
    drop(
        r.gov
            .try_admit(&r.cost, &r.key, "", NOW)
            .expect("the first fee fits the budget"),
    );
    assert!(spent(NOW).is_none(), "half the budget is left");
    drop(
        r.gov
            .try_admit(&r.cost, &r.key, "", NOW)
            .expect("the second fee spends the budget exactly"),
    );

    let (requests_before, spend_before) = (requests(&r).await, usage(&r).await.1);
    assert_eq!(spend_before, 10, "two fees of five");
    let blocked = spent(NOW);
    assert!(
        matches!(
            blocked,
            Some(crate::governance::LimitBlocked::Limit {
                metric: "budget",
                ..
            })
        ),
        "a spent budget is named as the budget limit: {blocked:?}"
    );
    assert!(
        r.gov.try_admit(&r.cost, &r.key, "", NOW).is_err(),
        "the read agrees with admission"
    );
    assert_eq!(
        (requests(&r).await, usage(&r).await.1),
        (requests_before, spend_before),
        "the read counted no request and charged nothing"
    );

    assert!(
        spent(a_later_window()).is_none(),
        "the budget of a new window is whole"
    );
    let ungrouped = VirtualKey {
        id: "ungrouped".into(),
        generation_hash: "h:ungrouped".into(),
        name: "ungrouped".into(),
        enabled: true,
        group: None,
        revision: 1,
        ..Default::default()
    };
    assert!(
        r.gov.budget_spent(&r.cost, &ungrouped, "", NOW).is_none(),
        "a key with no group has no budget to spend"
    );
}

/// The rig's cost model with its one budget limit set to `on_exhaustion: finish`.
fn finish_cost(budget_cents: u64) -> Arc<CostBasis> {
    let groups = BTreeMap::from([(
        "g".to_string(),
        GroupCfg {
            enabled: true,
            limits: vec![LimitCfg {
                of: None,
                metric: LimitMetric::Budget,
                amount: budget_cents,
                per: Some(LimitWindow::Month),
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: Some(crate::config::groups::OnExhaustion::Finish),
            }],
            ..Default::default()
        },
    )]);
    let rate = || {
        crate::config::RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 1000),
            (busbar_contract::test_units::UNIT_OUTPUT, 1000),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 1000),
        ])
    };
    let card = BTreeMap::from([("m".to_string(), rate())]);
    Arc::new(CostBasis::resolve_parts(Some(&card), 0, &groups))
}

/// SESSION-BUDGET-CUT: a live session unit (the unit's session fact) on a dry budget is cut at the
/// checkpoint by default, with no exhaustion mode chosen for the unit.
#[tokio::test]
async fn a_session_on_a_dry_budget_is_cut_by_default() {
    let r = rig(Some(1), 0).await;
    assert_eq!(r.money.session_opened(&ctx(1)), Ok(()));
    assert_eq!(
        r.money.checkpoint(&ctx(1), &reported(9_999)),
        Checkpoint::Continue,
        "a session below its budget runs on"
    );
    assert_eq!(
        r.money.checkpoint(&ctx(1), &reported(10_000)),
        Checkpoint::Cut,
        "the checkpoint that dries the budget cuts the session"
    );
}

/// SESSION-BUDGET-CUT: a request unit (no session) keeps W2f: it finishes on a dry budget, whatever
/// the unit carries.
#[tokio::test]
async fn a_request_unit_finishes_on_a_dry_budget() {
    let r = rig(Some(1), 0).await;
    assert_eq!(
        r.money.checkpoint(&ctx(1), &reported(1_000_000)),
        Checkpoint::Continue,
        "a request unit in flight finishes"
    );
}

/// SESSION-BUDGET-CUT: `on_exhaustion: finish` on the limit lets a live session on it run on when
/// the limit runs dry.
#[tokio::test]
async fn a_session_on_a_dry_finish_limit_runs_on() {
    let r = rig(Some(1), 0).await;
    let money = PlaneMoney::new(r.gov.clone(), r.posted.clone());
    money.open(
        UnitKey::new(2),
        UnitMoney {
            cost: finish_cost(1),
            ..r.unit.clone()
        },
    );
    assert_eq!(money.session_opened(&ctx(2)), Ok(()));
    assert_eq!(
        money.checkpoint(&ctx(2), &reported(1_000_000)),
        Checkpoint::Continue,
        "a dry finish limit never cuts the session"
    );
}

/// SESSION-BUDGET-CUT: two live sessions on one key both stop once the key's budget is dry.
#[tokio::test]
async fn two_sessions_on_one_key_both_stop() {
    let r = rig(Some(1), 0).await;
    r.money.open(UnitKey::new(2), r.unit.clone());
    for unit in [1, 2] {
        assert_eq!(r.money.session_opened(&ctx(unit)), Ok(()));
    }
    for unit in [1, 2] {
        assert_eq!(
            r.money.checkpoint(&ctx(unit), &reported(10_000)),
            Checkpoint::Cut,
            "session {unit} stops on the dry budget"
        );
    }
}

/// The audit rows a unit's post was handed: (action, resource, outcome, principal).
#[derive(Default)]
struct AuditedPost(std::sync::Mutex<Vec<(String, String, &'static str, String)>>);
impl EndPost for AuditedPost {
    fn post(&self, _: &UnitCtx, _: Ended) {}
    fn audit(&self, action: &str, resource: &str, outcome: &'static str, principal: &str) {
        self.0.lock().unwrap().push((
            action.to_string(),
            resource.to_string(),
            outcome,
            principal.to_string(),
        ));
    }
}

/// The counters recorded, by `name{label=value,..}`.
#[derive(Default)]
struct Counters(std::sync::Mutex<BTreeMap<String, Arc<AtomicU64>>>);
impl Counters {
    fn get(&self, series: &str) -> u64 {
        self.0
            .lock()
            .unwrap()
            .get(series)
            .map_or(0, |n| n.load(Ordering::Relaxed))
    }
}
impl metrics::Recorder for Counters {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        let labels = key
            .labels()
            .map(|l| format!("{}={}", l.key(), l.value()))
            .collect::<Vec<_>>()
            .join(",");
        let cell = Arc::clone(
            self.0
                .lock()
                .unwrap()
                .entry(format!("{}{{{labels}}}", key.name()))
                .or_default(),
        );
        metrics::Counter::from_arc(cell)
    }
    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }
    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

const OVERSHOOT: &str = "busbar_budget_overshoot_micros_total{limit=group:g@month}";

/// SESSION-BUDGET-CUT (owner decision B+C guard rail 2): a live session running past a dry
/// `on_exhaustion: finish` limit writes ONE audit row for the crossing, and each checkpoint adds the
/// overshoot it makes beyond the last to `busbar_budget_overshoot_micros_total`, labelled by the
/// limit (its group bucket), never by the key.
#[tokio::test]
async fn a_session_past_a_finish_limit_audits_the_crossing_once_and_counts_its_overshoot() {
    let r = rig(Some(1), 0).await;
    let post = Arc::new(AuditedPost::default());
    let money = PlaneMoney::new(r.gov.clone(), post.clone());
    money.open(
        UnitKey::new(2),
        UnitMoney {
            cost: finish_cost(1),
            ..r.unit.clone()
        },
    );
    assert_eq!(money.session_opened(&ctx(2)), Ok(()));
    let counters = Counters::default();
    let verdicts = metrics::with_local_recorder(&counters, || {
        [9_999, 15_000, 18_000, 18_000].map(|n| money.checkpoint(&ctx(2), &reported(n)))
    });
    assert_eq!(
        verdicts,
        [Checkpoint::Continue; 4],
        "a dry finish limit never cuts the session"
    );
    assert_eq!(
        counters.get(OVERSHOOT),
        8_000,
        "5_000 past the 10_000 micros limit, then 3_000 more, then nothing new"
    );
    let rows = post.0.lock().unwrap().clone();
    assert_eq!(
        rows,
        vec![(
            "budget_overshoot".to_string(),
            "unit:2 limit:group:g@month overshoot_micros:5000".to_string(),
            busbar_contract::vocab::OUTCOME_DEGRADED,
            "k".to_string(),
        )],
        "one audit row for the unit's crossing of the limit, under the key"
    );
}

/// SESSION-BUDGET-CUT: a request unit on a dry finish limit finishes (W2f) and is no overshoot: no
/// audit row, nothing counted.
#[tokio::test]
async fn a_request_unit_on_a_finish_limit_records_no_overshoot() {
    let r = rig(Some(1), 0).await;
    let post = Arc::new(AuditedPost::default());
    let money = PlaneMoney::new(r.gov.clone(), post.clone());
    money.open(
        UnitKey::new(3),
        UnitMoney {
            cost: finish_cost(1),
            ..r.unit.clone()
        },
    );
    let counters = Counters::default();
    let verdict = metrics::with_local_recorder(&counters, || {
        money.checkpoint(&ctx(3), &reported(1_000_000))
    });
    assert_eq!(
        verdict,
        Checkpoint::Continue,
        "a request unit in flight finishes"
    );
    assert_eq!(counters.get(OVERSHOOT), 0);
    assert!(post.0.lock().unwrap().is_empty(), "no overshoot audit row");
}

/// One node of a fleet on `store` (fleet caps on, as the composition root sets them for a shared
/// store), with a live session unit admitted on `key` the way the data path admits it: the fleet
/// credit top-up, then the admission.
async fn fleet_session(
    store: &Arc<crate::persistence::facade::CoreStore>,
    cost: &Arc<CostBasis>,
    key: &Arc<VirtualKey>,
) -> PlaneMoney {
    let gov = Arc::new(
        GovState::new_with_core(store.clone(), None, None)
            .await
            .expect("gov"),
    );
    gov.enable_fleet_caps();
    gov.prepare_fleet_caps(cost, key, "", NOW).await;
    let grant = gov
        .try_admit(cost, key, "", NOW)
        .expect("the fleet grants this node credit for the session");
    let money = PlaneMoney::new(gov, Arc::new(Posted::default()));
    money.open(
        UnitKey::new(1),
        UnitMoney {
            key: key.clone(),
            cost: cost.clone(),
            member_set: Default::default(),
            lane: "m".into(),
            classes: Arc::from(vec![
                "input".to_string(),
                "output".to_string(),
                busbar_contract::plane::PER_REQUEST.to_string(),
            ]),
            arrived: NOW,
            fee: FeeRefund::CallerStatus,
            charge: grant.charge().clone(),
        },
    );
    assert_eq!(money.session_opened(&ctx(1)), Ok(()));
    money
}

/// SESSION-BUDGET-CUT on a fleet (BUDGET-FLEET-CAP): two nodes on one shared store, a live session
/// on each on one key. Once the fleet has granted its whole budget, node A's session dries it and
/// stops, and node B's session stops too at the checkpoint past what the fleet can still give node
/// B, though node B's own buckets alone (it charged nothing yet) would let it run on.
#[tokio::test]
async fn two_sessions_on_one_key_on_two_nodes_both_stop() {
    let store = crate::real_store::core().await;
    let (cost, key) = (cost(Some(2), 0), key());
    let a = fleet_session(&store, &cost, &key).await;
    let b = fleet_session(&store, &cost, &key).await;
    assert_eq!(
        a.checkpoint(&ctx(1), &reported(20_000)),
        Checkpoint::Cut,
        "node A's session stops on the budget it dries"
    );
    assert_eq!(
        b.checkpoint(&ctx(1), &reported(10_000)),
        Checkpoint::Cut,
        "node B's session stops: the fleet has nothing more to give node B"
    );
}

// ---------------------------------------------------------------------------------------------
// X4U-UNREAD point 1 (reviewer 1 RULING X4 Q-A, 25 Nov): unread is decided ONCE per unit. A unit
// the seam holds (open, or already ledgered) is told the first time only, from its own entry; a
// unit the seam no longer (or never) holds has nothing left to mark and writes no row, however
// often it is stated. No memory of absent units is kept.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_unread_statement_is_decided_once_per_unit_whatever_its_state() {
    // An ordinary open unit: the first statement marks the reason for its terminal record.
    let r = rig(None, 0).await;
    assert!(r.money.unread(&ctx(1), ReasonCode::Unpriced), "open: first");
    assert!(
        !r.money.unread(&ctx(1), ReasonCode::Unpriced),
        "open: again"
    );

    // Already ledgered (a cancel bill wrote its terminal record; the seam still holds the unit).
    let r = rig(None, 0).await;
    r.money.cancelled(&ctx(1), &bill(ReasonCode::ClientGone, 5));
    assert!(
        r.money.unread(&ctx(1), ReasonCode::Unpriced),
        "ledgered: first"
    );
    assert!(
        !r.money.unread(&ctx(1), ReasonCode::Unpriced),
        "ledgered: again"
    );

    // Marked while open, then ledgered: a later statement is still the second one.
    let r = rig(None, 0).await;
    assert!(r.money.unread(&ctx(1), ReasonCode::Unpriced));
    r.money.cancelled(&ctx(1), &bill(ReasonCode::ClientGone, 5));
    assert!(
        !r.money.unread(&ctx(1), ReasonCode::Unpriced),
        "marked, then ledgered"
    );

    // Absent: settled and removed, and a unit the seam never opened.
    let r = rig(None, 0).await;
    r.money.settle_end(UnitKey::new(1), 200);
    for key in [1, 77] {
        for at in 0..3 {
            assert!(
                !r.money.unread(&ctx(key), ReasonCode::Unpriced),
                "absent {key}, statement {at}: nothing to mark, no row"
            );
        }
    }
}

/// The `plane-usage-unread` rows a port's money wrote (their resources).
#[derive(Default)]
struct UnreadRows(std::sync::Mutex<Vec<String>>);
impl crate::plane_driver::AuditSink for UnreadRows {
    fn record(&self, action: &str, resource: &str, _: &'static str, _: &str) {
        if action == "plane-usage-unread" {
            self.0.lock().unwrap().push(resource.to_owned());
        }
    }
}

/// The same through the port's money over the real seam: one `plane-usage-unread` row per unit
/// the seam holds, however often the session states it; none for a unit it does not hold.
#[tokio::test]
async fn a_unit_stated_unread_three_times_through_the_port_writes_one_row() {
    use crate::plane_driver::port_money::PortMoney;
    use crate::plane_driver::usage::{SessionUsage, UsageInvalid};
    for (case, expect) in [
        ("open", &["unit:1 lane:m reason:unpriced refused:class"][..]),
        (
            "ledgered",
            &["unit:1 lane:m reason:unpriced refused:class"][..],
        ),
        ("absent", &[][..]),
    ] {
        let Rig { money, gov, .. } = rig(None, 0).await;
        match case {
            "ledgered" => money.cancelled(&ctx(1), &bill(ReasonCode::ClientGone, 5)),
            "absent" => money.settle_end(UnitKey::new(1), 200),
            _ => {}
        }
        let rows = Arc::new(UnreadRows::default());
        let port = PortMoney::new(
            Arc::new(money),
            Arc::from(vec!["input".to_string()]),
            Arc::clone(&rows) as _,
        );
        for _ in 0..3 {
            port.refused(
                &ctx(1),
                UsageInvalid::Class,
                &SessionUsage::default(),
                Some("k"),
            );
        }
        assert_eq!(*rows.0.lock().unwrap(), expect, "{case}");
        drop(gov);
    }
}

/// X4U-UNREAD point 3 (reviewer 1 RULING X4 Q-A): `busbar_billing_truncated_total` (the 1.5.5 name)
/// is fed where truncation is known: a unit whose plane stated LEDGER_UNREAD LU_TRUNCATED, counted
/// once with its one `plane-usage-unread` row, however often its end is told. An unreadable (not
/// truncated) statement, and a statement for a unit the seam no longer holds, move nothing.
#[tokio::test]
async fn a_plane_stated_truncation_is_counted_once_per_unit_in_the_1_5_5_family() {
    use crate::plane_driver::port_money::PortMoney;
    use crate::plane_driver::usage::{Ending, SessionUsage};
    use busbar_plugin_sdk::records::ledger::{LU_TRUNCATED, LU_UNREADABLE};
    const TRUNCATED: &str = "busbar_billing_truncated_total{}";
    for (case, reason, absent, expect) in [
        ("truncated", LU_TRUNCATED, false, 1),
        ("unreadable", LU_UNREADABLE, false, 0),
        ("absent", LU_TRUNCATED, true, 0),
    ] {
        let Rig { money, gov, .. } = rig(None, 0).await;
        if absent {
            money.settle_end(UnitKey::new(1), 200);
        }
        let rows = Arc::new(UnreadRows::default());
        let port = PortMoney::new(
            Arc::new(money),
            Arc::from(vec!["input".to_string()]),
            Arc::clone(&rows) as _,
        );
        let mut usage = SessionUsage::default();
        usage.state_unread(reason);
        let counters = Counters::default();
        metrics::with_local_recorder(&counters, || {
            for _ in 0..2 {
                port.ended(&ctx(1), Ending::End, &usage, Some("k"));
            }
        });
        assert_eq!(counters.get(TRUNCATED), expect, "{case}");
        assert_eq!(
            rows.0.lock().unwrap().len(),
            usize::from(!absent),
            "{case}: one row per held unit"
        );
        drop(gov);
    }
}

/// M10 B2b's live-cut tests, ported onto the switch's cold path (designer 1A-switch RULING 20:29;
/// was declared from `money.rs` under the dark seam).
#[path = "session_publish_cut_tests.rs"]
mod session_publish_cut_tests;

/// configuration.md `pricing`: a plugin's ledger thing no matching entry prices is recorded, never billed.
/// Counts posted on its measurement lane (`kind/instance`) with no price read at nothing: the key's usage
/// reads (no `unpriced_class` refusal), its spend is unchanged, the counts stay on the ledger, and a spend
/// budget still admits (the unpriced thing neither blocks nor bills).
#[tokio::test]
async fn unpriced_measurement_counts_read_at_nothing_and_never_refuse_a_read_or_an_admission() {
    let r = rig(Some(1_000), 0).await;
    let lane = busbar_kernel_ledger::cost::measurement_lane("auth", "unpriced-reader-probe");
    r.gov
        .record_counts_served_in_era(
            &r.cost,
            &r.key,
            "",
            &lane,
            None,
            &BTreeMap::from([("connections".to_string(), Count::from(3u64))]),
            NOW,
            busbar_kernel_ledger::cost::RawRateEra::legacy(0),
        )
        .expect("the counts are posted");
    let lanes = r
        .gov
        .bucket_lane_tokens_async(&r.key.id, WINDOW_TOTAL, NOW)
        .await
        .expect("lane read");
    assert!(
        lanes
            .iter()
            .any(|(l, units)| *l == lane
                && units.get("connections").copied() == Some(Count::from(3u64))),
        "the unpriced counts stay on the ledger: {lanes:?}"
    );
    let read = r
        .gov
        .derived_bucket_usage_async(&r.cost, &r.key.id, WINDOW_TOTAL, true, NOW)
        .await;
    assert!(
        read.is_ok(),
        "an unpriced measurement thing never refuses a usage read: {read:?}"
    );
    assert_eq!(read.unwrap().spend_cents, 0, "and it bills nothing");
    assert!(
        r.gov.try_admit(&r.cost, &r.key, "", NOW).is_ok(),
        "a spend budget still admits: the unpriced thing neither blocks nor bills"
    );
}

/// configuration.md `pricing`: every row a plugin states is posted to the principal of the request it was
/// stated for, and a thing no matching entry prices is recorded, never billed. A settling unit's request
/// ledger rows are posted onto the unit's account whether or not the thing is priced: the counts land on
/// the key's ledger under the stater's subject lane and on its metering row, the key's usage still reads,
/// and the unpriced thing bills nothing.
#[tokio::test]
async fn a_units_unpriced_ledger_rows_are_posted_onto_its_account_and_bill_nothing() {
    use busbar_plugin_sdk::types::KindCode;
    let r = rig(None, 0).await;
    let stater = busbar_ports::ledger::Stater {
        kind: KindCode::Auth,
        instance: "unpriced-post-probe".into(),
    };
    let lane = crate::plane_driver::ledger_post::lane_of(&stater);
    let rows = BTreeMap::from([(
        stater,
        BTreeMap::from([("connections".to_string(), 3_000_000u64)]),
    )]);
    crate::plane_driver::ledger_post::post_unit(&r.gov, &r.unit, rows);

    let lanes = r
        .gov
        .bucket_lane_tokens_async(&r.key.id, WINDOW_TOTAL, NOW)
        .await
        .expect("lane read");
    assert!(
        lanes
            .iter()
            .any(|(l, units)| *l == lane
                && units.get("connections").copied() == Some(Count::from(3u64))),
        "the unpriced thing's counts are posted onto the key's ledger: {lanes:?}"
    );
    let read = r
        .gov
        .derived_bucket_usage_async(&r.cost, &r.key.id, WINDOW_TOTAL, true, NOW)
        .await;
    assert!(read.is_ok(), "the key's usage still reads: {read:?}");
    assert_eq!(
        read.unwrap().spend_cents,
        0,
        "the unpriced thing bills nothing"
    );
    let rows = metering_rows(&r).await;
    assert!(
        rows.iter()
            .any(|row| metered(row, "connections") == 3_000_000),
        "and it is metered: {rows:?}"
    );
}
