// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 C1: a correction is one deduped candidate. The function is driven over the real Store
//! (`correction_cells::test_store`) seeded in two layouts (today's shared cell: the frozen shared
//! rows; the M10 per-node rows) and, for a table of cases, against each case's written-out answer:
//! the same rows read by a fresh reader. Faults and races are injected at the store port.

use super::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::state::ledger_adjust::{ADJUST_DOWN_BUCKET, ADJUST_UP_BUCKET};
use crate::governance::{metering_bucket, GovState};
use crate::off_path::governance::correction_cells::test_store::{unit_cell, Rows, Seed, A, B, C};
use busbar_contract::count::COUNT_SCALE;
use busbar_contract::records::correction::canonical_ledger;
use busbar_contract::records::{LaneTokens, MeteringDelta, ScopeRef, VirtualKey};
use busbar_kernel_ledger::cost::RawRateEra;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const LANE: &str = "m";
const WIDGETS: &str = "widgets";
const GADGETS: &str = "gadgets";
const KEY: &str = "vk_c1_widgets";

const fn units(n: i128) -> i128 {
    n * 1_000_000
}

fn at(bucket: &str, window: u64) -> UsageAddress {
    UsageAddress {
        bucket_id: bucket.into(),
        window_start: window,
    }
}

// ---- fixtures ----

struct Fixture {
    rows: Rows,
    /// Where the fixture's counts were seeded.
    seed: Seed,
    now: u64,
    day: u64,
}

fn metering_row(key_id: &str, micros: i128) -> MeteringRow {
    MeteringRow {
        pricing: None,
        scale: COUNT_SCALE,
        key_id: key_id.into(),
        lane: LANE.into(),
        provider: String::new(),
        requests: 1,
        billable_requests: 1,
        key_group_at_use: String::new(),
        pricing_version: String::new(),
        priced_from_ms: 0,
        usage_units: BTreeMap::from([(WIDGETS.to_owned(), micros)]),
    }
}

/// `plain` widgets seeded on `seed` in the key's own (total-window) bucket, `metered` widgets in
/// the day's metering, legacy era 0.
async fn fixture(seed: Seed, plain: i128, metered: i128) -> Fixture {
    let now = crate::store::now();
    let day = metering_bucket(now);
    let rows = Rows::new().await;
    rows.key(KEY).await;
    rows.put(seed, &at(KEY, 0), LANE, WIDGETS, None, plain)
        .await;
    rows.metering(day, &[metering_row(KEY, metered)]).await;
    Fixture {
        rows,
        seed,
        now,
        day,
    }
}

fn adj(delta: &BTreeMap<String, Count>, now: u64) -> Adjustment<'_, Count> {
    Adjustment {
        key_id: KEY,
        set: "",
        lane: LANE,
        entry_era: 0,
        entry_id: None,
        rate_card_epoch_ms: now * 1_000,
        delta,
        now,
    }
}

fn delta(changes: &[(&str, i128)]) -> BTreeMap<String, Count> {
    changes
        .iter()
        .map(|(unit, micros)| ((*unit).to_owned(), Count::from_micros(*micros)))
        .collect()
}

fn own_targets() -> Vec<(String, u64)> {
    vec![(KEY.to_owned(), 0)]
}

/// One correction of the key's own bucket from `node`, in the fixture's correcting process.
async fn correct(
    fx: &Fixture,
    node: u64,
    op: OpId,
    changes: &BTreeMap<String, Count>,
) -> RecordStoreResult<Result<CorrectionOutcome, AdjustRefused>> {
    fx.rows
        .apply(
            &fx.rows.cells(node),
            op,
            &adj(changes, fx.now),
            &own_targets(),
            None,
        )
        .await
}

fn applied(outcome: RecordStoreResult<Result<CorrectionOutcome, AdjustRefused>>) -> bool {
    matches!(outcome, Ok(Ok(CorrectionOutcome::Applied(_))))
}

/// Both layouts and the node correcting each: today's shared cell seeded on its frozen shared
/// rows and corrected from node `a`; per-node rows seeded on node `a` and corrected from node `b`.
async fn layouts(plain: i128, metered: i128) -> [(Fixture, u64); 2] {
    [
        (fixture(Seed::Shared, plain, metered).await, A),
        (fixture(Seed::Node(A), plain, metered).await, B),
    ]
}

// ---- red-first tests ----

#[tokio::test]
async fn a_correction_applies_once() {
    for (fx, node) in layouts(units(10), units(10)).await {
        let op = OpId::from_parts(7, 1);
        let changes = delta(&[(WIDGETS, units(-3))]);
        let deltas = match correct(&fx, node, op, &changes).await {
            Ok(Ok(CorrectionOutcome::Applied(deltas))) => deltas,
            other => panic!("layout {:?}: {other:?}", fx.seed),
        };
        assert!(
            deltas.iter().any(|d| d.address == at(KEY, 0)
                && d.lane == LANE
                && d.unit == WIDGETS
                && d.micros == units(-3)),
            "the plain row's signed delta: {deltas:?}"
        );
        assert_eq!(fx.rows.probe.applied(), 1, "one candidate");
        assert_eq!(fx.rows.count(&at(KEY, 0), LANE, WIDGETS).await, units(7));
        let slot =
            crate::off_path::governance::ledger::adjustment_slot(KEY, LANE, RawRateEra::legacy(0));
        assert_eq!(
            fx.rows
                .count(&at(ADJUST_DOWN_BUCKET, fx.day), &slot, WIDGETS)
                .await,
            units(3)
        );
        assert_eq!(
            fx.rows
                .count(&at(ADJUST_UP_BUCKET, fx.day), &slot, WIDGETS)
                .await,
            0
        );
        assert!(
            fx.rows.receipt(op).await,
            "the receipt rides the same candidate"
        );
    }
}

#[tokio::test]
async fn a_retry_with_the_same_op_id_after_a_lost_ack_applies_nothing_more() {
    for (fx, node) in layouts(units(10), units(10)).await {
        let op = OpId::from_parts(7, 2);
        let changes = delta(&[(WIDGETS, units(-4))]);
        // The store applies the first commit and its reply is lost.
        fx.rows.probe.lose_replies(1);
        let first = correct(&fx, node, op, &changes).await;
        assert!(
            applied(first),
            "the identical candidate is re-driven and the receipt proves it landed"
        );
        // The admin lost the HTTP answer too and sends the same action again.
        let again = correct(&fx, node, op, &changes).await;
        assert!(matches!(again, Ok(Ok(CorrectionOutcome::AlreadyApplied))));
        assert_eq!(fx.rows.probe.applied(), 1);
        assert_eq!(fx.rows.count(&at(KEY, 0), LANE, WIDGETS).await, units(6));
    }
}

#[tokio::test]
async fn a_crash_after_the_commit_before_the_ack_then_a_retry_applies_once() {
    for (mut fx, node) in layouts(units(10), units(10)).await {
        let op = OpId::from_parts(7, 3);
        let changes = delta(&[(WIDGETS, units(-5))]);
        // The process dies right after its commit lands, before the ack.
        fx.rows.probe.die_after_commit();
        let crashed = correct(&fx, node, op, &changes).await;
        assert!(
            crashed.is_err(),
            "no acknowledgement without a known commit"
        );
        assert_eq!(fx.rows.probe.applied(), 1, "it did land");
        // A new process takes the same action.
        fx.rows.restart().await;
        let retried = correct(&fx, node, op, &changes).await;
        assert!(matches!(retried, Ok(Ok(CorrectionOutcome::AlreadyApplied))));
        assert_eq!(fx.rows.probe.applied(), 1);
        assert_eq!(fx.rows.count(&at(KEY, 0), LANE, WIDGETS).await, units(5));
    }
}

#[tokio::test]
async fn a_store_that_never_answers_acknowledges_nothing_and_writes_nothing() {
    let fx = fixture(Seed::Shared, units(10), units(10)).await;
    fx.rows.probe.kill();
    let outcome = correct(
        &fx,
        A,
        OpId::from_parts(7, 4),
        &delta(&[(WIDGETS, units(-1))]),
    )
    .await;
    assert!(outcome.is_err());
    assert_eq!((fx.rows.probe.applied(), fx.rows.receipts().await), (0, 0));
}

#[tokio::test]
async fn an_over_large_correction_is_refused_whole_and_writes_nothing() {
    for (fx, node) in layouts(units(10), units(100)).await {
        let group = "group:c1@day";
        let window = crate::governance::budget_window("day", fx.now);
        fx.rows
            .put(fx.seed, &at(group, window), LANE, WIDGETS, None, units(5))
            .await;
        let targets = vec![(group.to_owned(), window), (KEY.to_owned(), 0)];
        let changes = delta(&[(WIDGETS, units(-7))]);
        let outcome = fx
            .rows
            .apply(
                &fx.rows.cells(node),
                OpId::from_parts(7, 5),
                &adj(&changes, fx.now),
                &targets,
                None,
            )
            .await;
        match outcome {
            Ok(Err(AdjustRefused::Exceeds {
                bucket,
                class,
                count,
                delta,
            })) => {
                assert_eq!(bucket, group);
                assert_eq!(class, WIDGETS);
                assert_eq!(count, Count::from_micros(units(5)));
                assert_eq!(delta, Count::from_micros(units(-7)));
            }
            other => panic!("expected Exceeds, got {other:?}"),
        }
        assert_eq!(
            (fx.rows.probe.applied(), fx.rows.receipts().await),
            (0, 0),
            "nothing written"
        );
        assert_eq!(
            fx.rows.count(&at(KEY, 0), LANE, WIDGETS).await,
            units(10),
            "the bucket that fit is untouched too"
        );
        assert_eq!(
            fx.rows.count(&at(group, window), LANE, WIDGETS).await,
            units(5)
        );
    }
}

#[tokio::test]
async fn a_correction_on_a_plane_qualified_set_reaches_the_scoped_bucket() {
    crate::test_hooks::member_sets::declare_grant("pools", &["pool"]);
    let limit = |pool: Option<&str>| LimitCfg {
        of: None,
        metric: LimitMetric::Requests,
        amount: 1_000,
        per: Some(LimitWindow::Day),
        scope: pool.map(|pool| ScopeRef::of("pool", pool)),
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    };
    let group = GroupCfg {
        parent: None,
        enabled: true,
        limits: vec![limit(None), limit(Some("pool-a")), limit(Some("pool-b"))],
        ..Default::default()
    };
    let cost = CostBasis::resolve_parts(None, 0, &BTreeMap::from([("c1".to_owned(), group)]));
    let key = VirtualKey {
        id: KEY.into(),
        generation_hash: format!("h:{KEY}"),
        name: KEY.into(),
        enabled: true,
        group: Some("c1".into()),
        revision: 1,
        ..Default::default()
    };
    let fx = fixture(Seed::Shared, units(10), units(10)).await;
    let window = crate::governance::budget_window("day", fx.now);
    let wide = crate::cost::group_bucket_id("c1", "day", None);
    let pool_a = crate::cost::group_bucket_id("c1", "day", Some(&ScopeRef::of("pool", "pool-a")));
    let pool_b = crate::cost::group_bucket_id("c1", "day", Some(&ScopeRef::of("pool", "pool-b")));
    // The set as the accrual judged it: plane-qualified (the fallback plane's empty instance).
    let set = format!("{}pool-a", busbar_kernel_ledger::cost::PLANE_LANE_SEP);
    let mut targets = correction_targets(&cost, &key, &set, fx.now);
    targets.sort();
    let mut expected = vec![
        (KEY.to_owned(), 0),
        (wide.clone(), window),
        (pool_a.clone(), window),
    ];
    expected.sort();
    assert_eq!(
        targets, expected,
        "the scoped bucket of pool-a, never pool-b's"
    );
    for bucket in [&wide, &pool_a, &pool_b] {
        fx.rows
            .put(
                Seed::Shared,
                &at(bucket, window),
                LANE,
                WIDGETS,
                None,
                units(10),
            )
            .await;
    }
    let changes = delta(&[(WIDGETS, units(-2))]);
    let adjustment = Adjustment {
        set: &set,
        ..adj(&changes, fx.now)
    };
    let outcome = fx
        .rows
        .apply(
            &fx.rows.cells(A),
            OpId::from_parts(7, 6),
            &adjustment,
            &targets,
            None,
        )
        .await;
    assert!(applied(outcome));
    assert_eq!(
        fx.rows.count(&at(&pool_a, window), LANE, WIDGETS).await,
        units(8)
    );
    assert_eq!(
        fx.rows.count(&at(&wide, window), LANE, WIDGETS).await,
        units(8)
    );
    assert_eq!(fx.rows.count(&at(KEY, 0), LANE, WIDGETS).await, units(8));
    assert_eq!(
        fx.rows.count(&at(&pool_b, window), LANE, WIDGETS).await,
        units(10),
        "pool-b untouched"
    );
}

#[tokio::test]
async fn fractional_counts_stay_exact() {
    for (fx, node) in layouts(1_500_000, 1_500_000).await {
        assert!(applied(
            correct(
                &fx,
                node,
                OpId::from_parts(8, 1),
                &delta(&[(WIDGETS, -250_000)])
            )
            .await
        ));
        assert!(applied(
            correct(
                &fx,
                node,
                OpId::from_parts(8, 2),
                &delta(&[(WIDGETS, 125_000)])
            )
            .await
        ));
        let slot =
            crate::off_path::governance::ledger::adjustment_slot(KEY, LANE, RawRateEra::legacy(0));
        assert_eq!(
            fx.rows.count(&at(KEY, 0), LANE, WIDGETS).await,
            1_375_000,
            "1.5 - 0.25 + 0.125"
        );
        assert_eq!(
            fx.rows
                .count(&at(ADJUST_DOWN_BUCKET, fx.day), &slot, WIDGETS)
                .await,
            250_000
        );
        assert_eq!(
            fx.rows
                .count(&at(ADJUST_UP_BUCKET, fx.day), &slot, WIDGETS)
                .await,
            125_000
        );
    }
}

#[tokio::test]
async fn a_correction_of_another_nodes_usage_is_a_negative_delta_in_the_correcting_nodes_row() {
    let fx = fixture(Seed::Node(A), units(10), units(100)).await;
    let outcome = correct(
        &fx,
        B,
        OpId::from_parts(9, 1),
        &delta(&[(WIDGETS, units(-4))]),
    )
    .await;
    assert!(applied(outcome));
    assert_eq!(
        fx.rows.node_count(A, &at(KEY, 0), LANE, WIDGETS).await,
        units(10),
        "node a's row is never written by b"
    );
    assert_eq!(
        fx.rows.node_count(B, &at(KEY, 0), LANE, WIDGETS).await,
        units(-4),
        "b's own row goes negative"
    );
    assert_eq!(
        fx.rows.count(&at(KEY, 0), LANE, WIDGETS).await,
        units(6),
        "the sum is exact"
    );
    let more = correct(
        &fx,
        B,
        OpId::from_parts(9, 2),
        &delta(&[(WIDGETS, units(-7))]),
    )
    .await;
    assert!(
        matches!(more, Ok(Err(AdjustRefused::Exceeds { ref bucket, count, .. })) if bucket == KEY && count == Count::from_micros(units(6))),
        "capacity is the sum across nodes: {more:?}"
    );
    assert_eq!(fx.rows.count(&at(KEY, 0), LANE, WIDGETS).await, units(6));
}

#[tokio::test]
async fn a_change_between_read_and_commit_rebuilds_from_a_fresh_read() {
    // Another node's debit lands first: the rebuilt candidate sees 4 left and refuses 6.
    let fx = fixture(Seed::Node(A), units(10), units(10)).await;
    let writer = fx.rows.writer();
    let now = fx.now;
    // Another operator debits 6 on node c between this read and its commit (once).
    fx.rows.probe.before_commits(1, move || {
        let writer = writer.clone();
        async move {
            let changes = delta(&[(WIDGETS, units(-6))]);
            let raced = writer
                .correct(
                    C,
                    OpId::from_parts(9, 30),
                    &adj(&changes, now),
                    &own_targets(),
                )
                .await;
            assert!(
                matches!(raced, Ok(Ok(CorrectionOutcome::Applied(_)))),
                "the other operator's debit lands: {raced:?}"
            );
        }
    });
    let outcome = correct(
        &fx,
        B,
        OpId::from_parts(9, 3),
        &delta(&[(WIDGETS, units(-6))]),
    )
    .await;
    assert!(
        matches!(outcome, Ok(Err(AdjustRefused::Exceeds { count, .. })) if count == Count::from_micros(units(4))),
        "{outcome:?}"
    );
    assert_eq!(
        fx.rows.count(&at(KEY, 0), LANE, WIDGETS).await,
        units(4),
        "never two debits past zero"
    );
    // Another node's accrual lands first: the rebuilt candidate applies against the larger sum.
    let fx = fixture(Seed::Node(A), units(10), units(10)).await;
    let writer = fx.rows.writer();
    // The accruing node a accrues 5 more between this read and its commit (once).
    fx.rows.probe.before_commits(1, move || {
        let writer = writer.clone();
        async move {
            writer
                .batch(A, &[(unit_cell(KEY, 0, LANE, WIDGETS, None), units(5))])
                .await;
        }
    });
    let outcome = correct(
        &fx,
        B,
        OpId::from_parts(9, 4),
        &delta(&[(WIDGETS, units(-6))]),
    )
    .await;
    assert!(applied(outcome));
    assert_eq!(
        (
            fx.rows.probe.applied(),
            fx.rows.count(&at(KEY, 0), LANE, WIDGETS).await
        ),
        (1, units(9))
    );
}

/// Rows that change under every read: before each of the first `churns` correction commits the
/// accruing node a accrues one more widget on the target row (a tick's blind Put of its row), so
/// that commit's guard on the row fails. The store port counts the plans (one key read each) and
/// the commits sent.
fn churn(fx: &Fixture, churns: usize) {
    let writer = fx.rows.writer();
    fx.rows.probe.before_commits(churns, move || {
        let writer = writer.clone();
        async move {
            writer
                .batch(A, &[(unit_cell(KEY, 0, LANE, WIDGETS, None), units(1))])
                .await;
        }
    });
    fx.rows.probe.watch_key(KEY);
}

#[tokio::test]
async fn rows_that_change_on_every_re_read_end_at_plan_attempts_with_the_retryable_conflict() {
    // Port of money/FL's ledger_correction_cases
    // a_capacity_refusal_on_rows_that_change_on_every_re_read_answers_the_retryable_conflict:
    // the cold correction's rebuild bound (correction_candidate.rs `conflicts >= PLAN_ATTEMPTS`).
    let changes = delta(&[(WIDGETS, units(-6))]);

    // Every commit conflicts: exactly PLAN_ATTEMPTS plans and commits, then EXHAUSTED.
    let fx = fixture(Seed::Node(A), units(10), units(10)).await;
    churn(&fx, usize::MAX);
    let outcome = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        correct(&fx, B, OpId::from_parts(9, 6), &changes),
    )
    .await
    .expect("a view that keeps changing must end at its bound, not loop");
    match outcome {
        Err(error) => {
            assert!(
                error.to_string().contains("usage correction unresolved"),
                "the retryable conflict, got {error}"
            );
            assert_eq!(
                error.0, EXHAUSTED,
                "the bound's answer: its rows kept changing"
            );
        }
        Ok(answer) => panic!(
            "a view nobody could confirm must not be answered with a final answer: {answer:?}"
        ),
    }
    assert_eq!(
        fx.rows.probe.commits(),
        PLAN_ATTEMPTS,
        "one commit per plan, no attempt past the bound"
    );
    assert_eq!(
        fx.rows.probe.plans(),
        PLAN_ATTEMPTS,
        "no plan past the bound"
    );
    assert_eq!(fx.rows.probe.applied(), 0, "nothing applied");
    assert_eq!(
        fx.rows.receipts().await,
        0,
        "no receipt: a retry with the same op is safe"
    );
    assert_eq!(fx.rows.node_count(B, &at(KEY, 0), LANE, WIDGETS).await, 0);
    assert_eq!(
        fx.rows.count(&at(KEY, 0), LANE, WIDGETS).await,
        units(10) + units(1) * i128::try_from(PLAN_ATTEMPTS).unwrap(),
        "only the churn landed"
    );

    // One conflict fewer than the bound: the last attempt allowed commits from a fresh read.
    let fx = fixture(Seed::Node(A), units(10), units(10)).await;
    churn(&fx, PLAN_ATTEMPTS - 1);
    let outcome = correct(&fx, B, OpId::from_parts(9, 7), &changes).await;
    assert!(
        matches!(&outcome, Ok(Ok(CorrectionOutcome::Applied(deltas))) if deltas.iter().any(|d| d.address == at(KEY, 0) && d.unit == WIDGETS && d.micros == units(-6))),
        "{outcome:?}"
    );
    assert_eq!(fx.rows.probe.commits(), PLAN_ATTEMPTS);
    assert_eq!(fx.rows.probe.plans(), PLAN_ATTEMPTS);
    assert_eq!(fx.rows.probe.applied(), 1, "applied once");
    assert_eq!(
        fx.rows.node_count(B, &at(KEY, 0), LANE, WIDGETS).await,
        units(-6)
    );
    assert_eq!(
        fx.rows.count(&at(KEY, 0), LANE, WIDGETS).await,
        units(10) + units(1) * i128::try_from(PLAN_ATTEMPTS - 1).unwrap() - units(6),
        "the debit against the last fresh read"
    );
}

#[tokio::test]
async fn the_same_op_id_with_another_intent_is_refused_and_writes_nothing() {
    let fx = fixture(Seed::Shared, units(10), units(10)).await;
    let op = OpId::from_parts(9, 5);
    assert!(applied(
        correct(&fx, A, op, &delta(&[(WIDGETS, units(-1))])).await
    ));
    assert!(correct(&fx, A, op, &delta(&[(WIDGETS, units(-2))]))
        .await
        .is_err());
    assert_eq!(
        (
            fx.rows.probe.applied(),
            fx.rows.count(&at(KEY, 0), LANE, WIDGETS).await
        ),
        (1, units(9))
    );
}

#[test]
fn an_admin_action_id_names_one_operation() {
    assert_eq!(
        correction_op_id(Some("act-1")),
        correction_op_id(Some("act-1"))
    );
    assert_ne!(
        correction_op_id(Some("act-1")),
        correction_op_id(Some("act-2"))
    );
    assert_ne!(correction_op_id(None), correction_op_id(None));
}

// ---- a table of cases, both layouts, each against its own written-out answer ----
//
// THE SWITCH (D4) retired today's shared-row path this table was compared against: every case now
// states what it must end in (CH4), so the table needs no second implementation.

/// One case: historical and dated widgets on the key's bucket, metered widgets on the day, the
/// delta, and what it must end in.
struct Case {
    historical: i128,
    dated: i128,
    metered: i128,
    changes: &'static [(&'static str, i128)],
    expected: Expected,
}

/// What one case must end in.
enum Expected {
    /// Applied: the historical and dated segments per unit afterwards; the audit rows hold the
    /// changes (a credit on `adjust:usage+`, a debit's magnitude on `adjust:usage-`).
    Applied {
        historical: &'static [(&'static str, i128)],
        dated: &'static [(&'static str, i128)],
    },
    /// Exceeds on the bucket, which held this many widgets.
    ExceedsBucket(i128),
    /// Exceeds on the day's metering, which held this many widgets.
    ExceedsMetering(i128),
    /// Unplaced: the window holds no segment of the lane.
    Unplaced,
    /// Empty: the delta moves nothing.
    Empty,
}

const CASES: &[Case] = &[
    // A debit drains the dated day first.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(10),
        changes: &[(WIDGETS, units(-2))],
        expected: Expected::Applied {
            historical: &[(WIDGETS, units(7))],
            dated: &[(WIDGETS, units(1))],
        },
    },
    // The dated day to zero, the remainder from the historical segment.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(10),
        changes: &[(WIDGETS, units(-5))],
        expected: Expected::Applied {
            historical: &[(WIDGETS, units(5))],
            dated: &[],
        },
    },
    // A credit lands on the dated day.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(10),
        changes: &[(WIDGETS, units(4))],
        expected: Expected::Applied {
            historical: &[(WIDGETS, units(7))],
            dated: &[(WIDGETS, units(7))],
        },
    },
    // Exceeds on the bucket.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(20),
        changes: &[(WIDGETS, units(-11))],
        expected: Expected::ExceedsBucket(units(10)),
    },
    // Exceeds on the day's metering.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(5),
        changes: &[(WIDGETS, units(-6))],
        expected: Expected::ExceedsMetering(units(5)),
    },
    // Fractional, two classes, one never seen before.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(10),
        changes: &[(WIDGETS, -2_500_000), (GADGETS, 1_500_000)],
        expected: Expected::Applied {
            historical: &[(WIDGETS, units(7))],
            dated: &[(WIDGETS, 500_000), (GADGETS, 1_500_000)],
        },
    },
    // Unplaced: the window holds no segment of the lane.
    Case {
        historical: 0,
        dated: 0,
        metered: units(5),
        changes: &[(WIDGETS, units(-1))],
        expected: Expected::Unplaced,
    },
    // Empty.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(10),
        changes: &[(WIDGETS, 0)],
        expected: Expected::Empty,
    },
];

fn canonical(mut row: UsageLedger) -> UsageLedger {
    canonical_ledger(&mut row).expect("a canonical row");
    row
}

/// A row entry: (row, lane, unit, signed micro-units).
type Entry = (UsageAddress, String, String, i128);

/// The usage rows of the key's bucket `id` (window 0) holding `historical` on the historical
/// segment of `raw` and `dated` on its segment dated `now`: the plain row and the dated row.
fn case_rows(
    id: &str,
    raw: RawRateEra,
    now: u64,
    historical: &[(&str, i128)],
    dated: &[(&str, i128)],
) -> Vec<Entry> {
    let mut rows = Vec::new();
    for (segment, counts) in [
        (BudgetEra::from(raw), historical),
        (BudgetEra::at(raw, now), dated),
    ] {
        for (unit, micros) in counts.iter().filter(|(_, micros)| *micros != 0) {
            rows.push((at(id, 0), LANE.to_owned(), (*unit).to_owned(), *micros));
            rows.push((
                at(&era_bucket(id), 0),
                cohort_lane(segment, LANE),
                (*unit).to_owned(),
                *micros,
            ));
        }
    }
    rows
}

impl Case {
    /// The rows seeded before the correction.
    fn seeded(&self, id: &str, raw: RawRateEra, now: u64) -> Vec<Entry> {
        case_rows(
            id,
            raw,
            now,
            &[(WIDGETS, self.historical)],
            &[(WIDGETS, self.dated)],
        )
    }

    /// Every row the correction reads, as it must read afterwards: refused, as seeded with no
    /// audit row; applied, the stated segments and the changes on the day's audit rows.
    fn after(&self, id: &str, raw: RawRateEra, now: u64) -> Vec<Entry> {
        let Expected::Applied { historical, dated } = &self.expected else {
            return self.seeded(id, raw, now);
        };
        let day = metering_bucket(now);
        let slot = adjustment_slot(id, LANE, raw);
        let mut rows = case_rows(id, raw, now, historical, dated);
        for (unit, micros) in self.changes {
            let bucket = if *micros > 0 {
                ADJUST_UP_BUCKET
            } else {
                ADJUST_DOWN_BUCKET
            };
            rows.push((
                at(bucket, day),
                slot.clone(),
                (*unit).to_owned(),
                micros.abs(),
            ));
        }
        rows
    }

    /// The refusal the case must answer (`None`: applied), on the key's bucket `bucket`.
    fn refusal(&self, bucket: &str, day: u64) -> Option<AdjustRefused> {
        let widgets = self
            .changes
            .iter()
            .find(|(unit, _)| *unit == WIDGETS)
            .map_or(0, |(_, micros)| *micros);
        let exceeds = |bucket: String, count: i128| AdjustRefused::Exceeds {
            bucket,
            class: WIDGETS.to_owned(),
            count: Count::from_micros(count),
            delta: Count::from_micros(widgets),
        };
        match self.expected {
            Expected::Applied { .. } => None,
            Expected::ExceedsBucket(count) => Some(exceeds(bucket.to_owned(), count)),
            Expected::ExceedsMetering(count) => Some(exceeds(format!("metering@{day}"), count)),
            Expected::Unplaced => Some(AdjustRefused::Unplaced {
                bucket: bucket.to_owned(),
                window: 0,
                class: WIDGETS.to_owned(),
            }),
            Expected::Empty => Some(AdjustRefused::Empty),
        }
    }
}

/// The row the `entries` hold at `address`, as a fresh reader sums it.
fn ledger_of(entries: &[Entry], address: &UsageAddress) -> UsageLedger {
    let mut lanes: BTreeMap<String, BTreeMap<String, i128>> = BTreeMap::new();
    for (row, lane, unit, micros) in entries {
        if row == address {
            *lanes
                .entry(lane.clone())
                .or_default()
                .entry(unit.clone())
                .or_default() += micros;
        }
    }
    UsageLedger {
        requests: 0,
        billable_requests: 0,
        lanes: lanes
            .into_iter()
            .map(|(lane, mut usage_units)| {
                usage_units.retain(|_, micros| *micros != 0);
                LaneTokens {
                    scale: COUNT_SCALE,
                    lane,
                    usage_units,
                }
            })
            .filter(|lane| !lane.usage_units.is_empty())
            .collect(),
    }
}

/// C1 over both layouts (today's shared cell: the frozen shared rows, corrected from node `a`;
/// per-node rows seeded on node `a`, corrected from node `b`) answers every case of the table as
/// written out: the same outcome, and every row it reads (plain, dated, both audit rows) summed as
/// a fresh reader sees it.
#[tokio::test]
async fn the_candidate_answers_a_table_of_cases_on_both_layouts() {
    let raw = RawRateEra::entry(0, EntryId([91; 12]));
    for (index, case) in CASES.iter().enumerate() {
        let id = format!("vk_c1_eq_{index}");
        let now = crate::store::now();
        let day = metering_bucket(now);
        let metering = MeteringRow {
            pricing_version: EntryId([91; 12]).metering_version(),
            ..metering_row(&id, case.metered)
        };
        let shared = Rows::new().await;
        let nodes = Rows::new().await;
        for (rows, seed) in [(&shared, Seed::Shared), (&nodes, Seed::Node(A))] {
            rows.key(&id).await;
            rows.metering(day, std::slice::from_ref(&metering)).await;
            // Each segment's count: on the shared rows the plain row and the dated row's cohort
            // lane; on node a its one usage cell of that era.
            for (segment, micros) in [
                (BudgetEra::from(raw), case.historical),
                (BudgetEra::at(raw, now), case.dated),
            ] {
                rows.put(seed, &at(&id, 0), LANE, WIDGETS, Some(segment), micros)
                    .await;
            }
        }
        let expected = case.after(&id, raw, now);
        let changes = delta(case.changes);
        let adjustment = Adjustment {
            key_id: &id,
            set: "",
            lane: LANE,
            entry_era: raw.effective_from,
            entry_id: raw.entry_id,
            rate_card_epoch_ms: now * 1_000,
            delta: &changes,
            now,
        };
        let targets = vec![(id.clone(), 0)];
        let op = OpId::from_parts(10, u64::try_from(index).expect("a small index"));
        let on_shared = shared
            .apply(&shared.cells(A), op, &adjustment, &targets, None)
            .await
            .expect("the shared layout reads");
        let on_nodes = nodes
            .apply(&nodes.cells(B), op, &adjustment, &targets, None)
            .await
            .expect("the per-node layout reads");
        for (name, outcome) in [("shared", &on_shared), ("per-node", &on_nodes)] {
            match (case.refusal(&id, day), outcome) {
                (None, Ok(CorrectionOutcome::Applied(_))) => {}
                (Some(want), Err(got)) => {
                    assert_eq!(&want, got, "case {index}, {name}: the refusal")
                }
                (want, got) => panic!("case {index}, {name}: want {want:?}, got {got:?}"),
            }
        }
        for address in [
            at(&id, 0),
            at(&era_bucket(&id), 0),
            at(ADJUST_UP_BUCKET, day),
            at(ADJUST_DOWN_BUCKET, day),
        ] {
            let want = canonical(ledger_of(&expected, &address));
            assert_eq!(
                canonical(shared.total(&address).await),
                want,
                "case {index}, shared, {address:?}"
            );
            assert_eq!(
                canonical(nodes.total(&address).await),
                want,
                "case {index}, per-node, {address:?}"
            );
        }
    }
}

/// THE SWITCH (SW-CORR) against the FL race (money/FL, ledger_correction.rs): the FL test
/// `minimum_signed_delta_and_full_unsigned_downward_net_keep_their_magnitudes` corrects counts
/// served a moment ago while the flusher runs. A correction of counts this node holds in memory
/// reads the committed rows, THEN the node's memory (`NodeCorrectionCells::usage`). The money
/// writer's commit and the acknowledgement of it landing between the two leaves neither the stale
/// rows nor the memory (its debt is acknowledged) holding the counts: a valid correction must not
/// be refused (Unplaced, Exceeds) on a view the store no longer holds.
mod flush_race {
    use super::*;
    use crate::governance::batch::final_flush::commit::{MoneyLatch, MoneyWriter, TailId};
    use crate::governance::batch::seam;
    use crate::governance::state::ledger_adjust::KERNEL_TEST_NODE;
    use crate::off_path::governance::correction_cells::{on_usage, NodeCorrectionCells};
    use busbar_contract::persistence::{
        BackendInfo, Call, ClockObservation, CommitKey, DatasetId, Decision, Page,
        PersistenceBackend, PreparedCandidate, Read, ReadResult, Scan,
    };
    use std::sync::atomic::AtomicI64;

    const FR_LANE: &str = "widget-lane";
    const FR_GROUP: &str = "widgets";
    const FR_POOL: &str = "widget-pool";
    const FR_KEY: &str = "vk_widgets_race";

    type Hook = Box<dyn FnOnce() -> futures::future::BoxFuture<'static, ()> + Send>;

    /// The actual store, counting the reads and scans that complete and running a one-shot hook
    /// right after the N-th of them counted from the moment it is armed.
    struct Raced {
        inner: Arc<dyn PersistenceBackend>,
        counted: AtomicUsize,
        remaining: AtomicI64,
        hook: Mutex<Option<Hook>>,
    }
    impl Raced {
        async fn after(&self) {
            self.counted.fetch_add(1, Ordering::SeqCst);
            if self.remaining.load(Ordering::SeqCst) > 0
                && self.remaining.fetch_sub(1, Ordering::SeqCst) == 1
            {
                let hook = self.hook.lock().unwrap().take();
                if let Some(hook) = hook {
                    hook().await;
                }
            }
        }
    }
    impl PersistenceBackend for Raced {
        fn info(&self) -> BackendInfo {
            self.inner.info()
        }
        fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
            Box::pin(async move {
                let result = self.inner.read(request).await;
                self.after().await;
                result
            })
        }
        fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
            Box::pin(async move {
                let result = self.inner.scan(request).await;
                self.after().await;
                result
            })
        }
        fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
            self.inner.clock(dataset)
        }
        fn commit(&self, prepared: PreparedCandidate, key: CommitKey) -> Call<'_, Decision> {
            self.inner.commit(prepared, key)
        }
    }

    /// Clears this thread's row-read hook when the test ends (even on a failed assertion).
    struct Unhook;
    impl Drop for Unhook {
        fn drop(&mut self) {
            on_usage(None);
        }
    }

    /// The node's cells' row-read seam (`correction_cells::on_usage`), arming the store hook at
    /// the first usage row the plan reads (and disarming it as each row read ends): it runs after
    /// the last committed-rows read of that row's cell, inside that one row read.
    fn arm_at_first_row_read(backend: &Arc<Raced>, reads_of_one_cell: i64) -> Unhook {
        let backend = Arc::clone(backend);
        let mut armed = true;
        on_usage(Some(Box::new(move |starts| {
            if !starts {
                backend.remaining.store(0, Ordering::SeqCst);
            } else if std::mem::take(&mut armed) {
                backend.remaining.store(reads_of_one_cell, Ordering::SeqCst);
            }
        })));
        Unhook
    }

    fn per_day(amount: u64) -> Vec<LimitCfg> {
        vec![LimitCfg {
            of: None,
            metric: LimitMetric::Requests,
            amount,
            per: Some(LimitWindow::Day),
            scope: None,
            on_exhaust: None,
            downgrade_to: None,
            on_exhaustion: None,
        }]
    }

    #[tokio::test]
    async fn a_flush_landing_between_the_read_and_the_memory_does_not_refuse_a_valid_correction() {
        let groups = BTreeMap::from([
            (
                FR_POOL.to_string(),
                GroupCfg {
                    parent: None,
                    enabled: true,
                    limits: per_day(1_000_000),
                    ..Default::default()
                },
            ),
            (
                FR_GROUP.to_string(),
                GroupCfg {
                    parent: Some(FR_POOL.into()),
                    enabled: true,
                    limits: per_day(1_000_000),
                    ..Default::default()
                },
            ),
        ]);
        let cost = Arc::new(CostBasis::resolve_parts(None, 0, &groups));
        let key = Arc::new(VirtualKey {
            id: FR_KEY.into(),
            generation_hash: format!("h:{FR_KEY}"),
            name: FR_KEY.into(),
            enabled: true,
            group: Some(FR_GROUP.into()),
            revision: 1,
            ..Default::default()
        });
        let backend = Arc::new(Raced {
            inner: crate::real_store::native_backend().await,
            counted: AtomicUsize::new(0),
            remaining: AtomicI64::new(0),
            hook: Mutex::new(None),
        });
        let store = crate::real_store::core_over(backend.clone()).await;
        let gov = Arc::new(
            GovState::new_with_core(Arc::clone(&store), None, None)
                .await
                .expect("native Store constructs"),
        );
        store.identity().put_key(&key).await.expect("the key");
        let capture = seam::capture();
        let now = crate::store::now();
        let era = crate::rate_apply::effective_from_at(crate::store::now_ms());
        gov.try_admit(&cost, &key, "", now).expect("admitted");
        gov.record_counts_served_in_era(
            &cost,
            &key,
            "",
            FR_LANE,
            None,
            &BTreeMap::from([("widgets".to_string(), Count::from(100u64))]),
            now,
            RawRateEra::legacy(era),
        )
        .expect("accrued, in memory only");
        store
            .ledger()
            .add_metering(&MeteringDelta {
                pricing: None,
                scale: 0,
                key_id: FR_KEY.into(),
                bucket: metering_bucket(now),
                lane: FR_LANE.into(),
                provider: String::new(),
                requests: 1,
                billable_requests: 1,
                key_group_at_use: String::new(),
                pricing_version: String::new(),
                priced_from_ms: era,
                usage_units: BTreeMap::from([("widgets".to_string(), 100)]),
            })
            .await
            .expect("the day's metering");
        let built: Vec<(TailId, crate::governance::batch::MoneyTail)> = capture
            .take()
            .into_iter()
            .enumerate()
            .map(|(at, built)| {
                (
                    TailId(u64::try_from(at).expect("a few tails")),
                    built.tail.expect("the tail was built"),
                )
            })
            .collect();
        assert!(!built.is_empty(), "the counts left in money tails");
        let writer = MoneyWriter::open(
            Arc::clone(&store),
            KERNEL_TEST_NODE,
            MoneyLatch::new(1_000_000, tokio::time::Instant::now()),
        )
        .await
        .expect("a fresh node opens");
        let targets = correction_targets(&cost, &key, "", now);
        assert!(!targets.is_empty(), "the key's chain");
        // How many reads and scans one cell's committed-rows read takes: the hook runs after the
        // last of them, so the rows are those of before the flush and the memory is read after.
        let first = at(&targets[0].0, targets[0].1);
        backend.counted.store(0, Ordering::SeqCst);
        NodeCorrectionCells::with_memory(Arc::clone(&store), KERNEL_TEST_NODE, &gov)
            .usage(&first)
            .await
            .expect("a probe read of the first target");
        let reads_of_one_cell = i64::try_from(backend.counted.load(Ordering::SeqCst)).unwrap();
        assert!(reads_of_one_cell > 0, "a row read reads the store");
        // The flush: the money writer commits the tails, and its commit is acknowledged to the
        // cells (the release pass), as the money flusher does on each tick.
        let flushing = Arc::clone(&gov);
        *backend.hook.lock().unwrap() = Some(Box::new(move || {
            Box::pin(async move {
                let mut writer = writer;
                writer.tick(built).await;
                seam::mark_committed(seam::generation().saturating_add(1));
                flushing.release_tailed_budgets();
            })
        }));
        let cells = NodeCorrectionCells::with_memory(Arc::clone(&store), KERNEL_TEST_NODE, &gov);
        let _unhook = arm_at_first_row_read(&backend, reads_of_one_cell);
        let delta = BTreeMap::from([("widgets".to_string(), Count::from_micros(-60_000_000))]);
        let adj = Adjustment {
            key_id: FR_KEY,
            set: "",
            lane: FR_LANE,
            entry_era: era,
            entry_id: None,
            rate_card_epoch_ms: now * 1_000,
            delta: &delta,
            now,
        };
        let history = crate::rate_apply::dated_history();
        let outcome = apply_correction_candidate(
            &cells,
            correction_op_id(None),
            &adj,
            &targets,
            history.as_deref(),
            crate::store::now_ms(),
        )
        .await
        .expect("the correction reads");
        assert!(
            backend.hook.lock().unwrap().is_none(),
            "the flush landed between the read and the judgement"
        );
        match outcome {
            Err(refused @ (AdjustRefused::Unplaced { .. } | AdjustRefused::Exceeds { .. })) => {
                panic!(
                    "a valid correction was refused for good on a view the store no longer \
                     holds: {refused:?}"
                )
            }
            other => assert!(
                matches!(other, Ok(CorrectionOutcome::Applied(_))),
                "the correction is applied on the rows the store holds: {other:?}"
            ),
        }
        drop(capture);
    }
}
