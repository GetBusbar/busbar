// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::native_ledger_fixture;
use super::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::batch::final_flush::commit::{MoneyLatch, MoneyWriter, TailId};
use crate::governance::batch::{seam, MoneyTail};
use crate::governance::state::ledger_adjust::KERNEL_TEST_NODE;
use crate::persistence::facade::CoreStore;
use native_ledger_fixture::*;
use std::collections::BTreeMap;

async fn gov() -> GovState {
    GovState::new_with_core(crate::real_store::core().await, None, None)
        .await
        .expect("native Store constructs")
}

fn limit(metric: LimitMetric, amount: u64, per: Option<LimitWindow>) -> LimitCfg {
    LimitCfg {
        of: None,
        metric,
        amount,
        per,
        scope: None,
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    }
}

fn group_cfg(parent: Option<&str>, enabled: bool, limits: Vec<LimitCfg>) -> GroupCfg {
    GroupCfg {
        parent: parent.map(str::to_string),
        enabled,
        limits,
        ..Default::default()
    }
}

fn model(groups: &[(&str, GroupCfg)]) -> CostBasis {
    let map: BTreeMap<String, GroupCfg> = groups
        .iter()
        .map(|(n, g)| (n.to_string(), g.clone()))
        .collect();
    CostBasis::resolve_parts(None, 0, &map)
}

/// `card` lanes price input and output at the given nano-units per unit, both cache classes at 0.
fn model_with_card(groups: &[(&str, GroupCfg)], fee: i64, card: &[(&str, u64, u64)]) -> CostBasis {
    let map: BTreeMap<String, GroupCfg> = groups
        .iter()
        .map(|(n, g)| (n.to_string(), g.clone()))
        .collect();
    let card: BTreeMap<String, crate::config::RateEntryCfg> = card
        .iter()
        .map(|(m, i, o)| {
            (
                m.to_string(),
                crate::config::RateEntryCfg::of([
                    (busbar_contract::test_units::UNIT_INPUT, *i),
                    (busbar_contract::test_units::UNIT_OUTPUT, *o),
                    (busbar_contract::test_units::UNIT_CACHE_READ, 0),
                    (busbar_contract::test_units::UNIT_CACHE_WRITE, 0),
                ]),
            )
        })
        .collect();
    CostBasis::resolve_parts((!card.is_empty()).then_some(&card), fee, &map)
}

fn key(id: &str, group: Option<&str>) -> VirtualKey {
    VirtualKey {
        id: id.to_string(),
        generation_hash: format!("h:{id}"),
        name: id.to_string(),
        allowed_scopes: None,
        enabled: true,
        created_at: 0,
        group: group.map(String::from),
        labels: BTreeMap::new(),
        expires_at: None,
        deleted_at: None,
        revision: 1,
        ..Default::default()
    }
}

fn toks(input: u64, output: u64) -> std::collections::BTreeMap<String, u64> {
    toks_tiers(input, output, 0, 0)
}

#[track_caller]
fn assert_blocked(
    err: LimitBlocked,
    group: &str,
    metric: &str,
    window: Option<&str>,
    has_retry: bool,
) {
    match err {
        LimitBlocked::Limit {
            group: g,
            metric: m,
            window: w,
            scope: _,
            downgrade_to: _,
            retry_after,
            of: _,
        } => {
            assert_eq!(g, group, "blocking group");
            assert_eq!(m, metric, "blocking metric");
            assert_eq!(w, window, "blocking window");
            assert_eq!(retry_after.is_some(), has_retry, "retry-after presence");
        }
        other => panic!("expected a Limit rejection, got {other:?}"),
    }
}

#[tokio::test]
async fn requests_per_minute_enforced_and_window_rolls() {
    let g = gov().await;
    let cm = model(&[(
        "bob",
        group_cfg(
            None,
            true,
            vec![limit(LimitMetric::Requests, 3, Some(LimitWindow::Minute))],
        ),
    )]);
    let k = key("vk_r", Some("bob"));
    let now = 1_700_000_000;
    for _ in 0..3 {
        g.try_admit(&cm, &k, "", now).expect("under the cap");
    }
    let err = g.try_admit(&cm, &k, "", now).unwrap_err();
    assert_blocked(err, "bob", "requests", Some("minute"), true);

    g.try_admit(&cm, &k, "", now + 60)
        .expect("new window admits");
}

#[tokio::test]
async fn hour_and_day_windows_enforce_independently() {
    let g = gov().await;
    let cm = model(&[(
        "g",
        group_cfg(
            None,
            true,
            vec![
                limit(LimitMetric::Requests, 2, Some(LimitWindow::Hour)),
                limit(LimitMetric::Requests, 3, Some(LimitWindow::Day)),
            ],
        ),
    )]);
    let k = key("vk_hd", Some("g"));
    let day0 = 1_700_006_400 / super::SECS_PER_DAY * super::SECS_PER_DAY;
    g.try_admit(&cm, &k, "", day0).expect("1st");
    g.try_admit(&cm, &k, "", day0).expect("2nd");

    assert_blocked(
        g.try_admit(&cm, &k, "", day0).unwrap_err(),
        "g",
        "requests",
        Some("hour"),
        true,
    );

    let next_hour = day0 + 3600;
    g.try_admit(&cm, &k, "", next_hour).expect("day's 3rd");
    assert_blocked(
        g.try_admit(&cm, &k, "", next_hour).unwrap_err(),
        "g",
        "requests",
        Some("day"),
        true,
    );
}

#[tokio::test]
async fn total_window_blocks_without_retry_after() {
    let g = gov().await;
    let cm = model(&[(
        "g",
        group_cfg(
            None,
            true,
            vec![limit(LimitMetric::Requests, 1, Some(LimitWindow::Total))],
        ),
    )]);
    let k = key("vk_t", Some("g"));
    g.try_admit(&cm, &k, "", 100).expect("first");
    assert_blocked(
        g.try_admit(&cm, &k, "", 100_000_000).unwrap_err(),
        "g",
        "requests",
        Some("total"),
        false,
    );
}

#[tokio::test]
async fn tokens_cap_blocks_after_ledger_crosses() {
    let g = gov().await;
    let cm = model(&[(
        "g",
        group_cfg(
            None,
            true,
            vec![limit(
                LimitMetric::Unit("tokens"),
                100,
                Some(LimitWindow::Minute),
            )],
        ),
    )]);
    let k = key("vk_tok", Some("g"));
    let now = 1_700_000_000;
    g.try_admit(&cm, &k, "", now)
        .expect("no tokens ledgered yet");
    g.record_usage(&cm, &k, "", "m", &toks(60, 39), now);
    g.try_admit(&cm, &k, "", now).expect("still under");
    g.record_usage(&cm, &k, "", "m", &toks(1, 0), now);
    assert_blocked(
        g.try_admit(&cm, &k, "", now).unwrap_err(),
        "g",
        "tokens",
        Some("minute"),
        true,
    );

    g.try_admit(&cm, &k, "", now + 60).expect("fresh window");
}

/// THREAT_MODEL T6: a `tokens` limit, like a limit on any other usage count, reserves nothing.
/// Admissions each estimating ten times the cap are admitted and hold nothing; the limit refuses
/// only once the recorded count reaches it.
#[tokio::test]
async fn a_tokens_limit_reserves_nothing_of_an_estimate() {
    let g = gov().await;
    let cm = model(&[(
        "g",
        group_cfg(
            None,
            true,
            vec![limit(
                LimitMetric::Unit("tokens"),
                100,
                Some(LimitWindow::Minute),
            )],
        ),
    )]);
    let k = key("vk_tok_estimate", Some("g"));
    let now = 1_700_000_000;
    let estimate = [(busbar_contract::test_units::UNIT_INPUT, whole_count(1_000))];
    let first = g
        .try_admit_estimated(&cm, &k, "", now, None, &estimate)
        .expect("a count limit judges no estimate");
    let second = g
        .try_admit_estimated(&cm, &k, "", now, None, &estimate)
        .expect("and holds none of the first's");
    assert!(
        !first.holds_units() && !second.holds_units(),
        "nothing is held"
    );
    assert_eq!(g.unit_windows.live_cells(), 0, "no reservation exists");
    g.record_usage(&cm, &k, "", "m", &toks(100, 0), now);
    assert_blocked(
        g.try_admit_estimated(&cm, &k, "", now, None, &estimate)
            .unwrap_err(),
        "g",
        "tokens",
        Some("minute"),
        true,
    );
    drop((first, second));
}

fn toks_tiers(
    input: u64,
    output: u64,
    cache_read: u64,
    cache_write: u64,
) -> std::collections::BTreeMap<String, u64> {
    let mut m = std::collections::BTreeMap::new();
    for (k, v) in [
        (busbar_contract::test_units::UNIT_INPUT, input),
        (busbar_contract::test_units::UNIT_OUTPUT, output),
        (busbar_contract::test_units::UNIT_CACHE_READ, cache_read),
        (busbar_contract::test_units::UNIT_CACHE_WRITE, cache_write),
    ] {
        if v != 0 {
            m.insert(k.to_string(), v);
        }
    }
    m
}

#[tokio::test]
async fn budget_cap_derives_from_ledger_and_rate_card() {
    let g = gov().await;

    let cm = model_with_card(
        &[(
            "g",
            group_cfg(
                None,
                true,
                vec![limit(LimitMetric::Budget, 100, Some(LimitWindow::Month))],
            ),
        )],
        0,
        &[("m", 10_000, 0)],
    );
    let k = key("vk_b", Some("g"));
    let now = 1_700_000_000;
    g.try_admit(&cm, &k, "", now).expect("nothing spent");
    g.record_usage(&cm, &k, "", "m", &toks(99_000, 0), now);
    g.try_admit(&cm, &k, "", now).expect("under the cap");
    g.record_usage(&cm, &k, "", "m", &toks(1_000, 0), now);
    assert_blocked(
        g.try_admit(&cm, &k, "", now).unwrap_err(),
        "g",
        "budget",
        Some("month"),
        true,
    );
}

#[tokio::test]
async fn per_request_fee_counts_into_group_budget() {
    let g = gov().await;
    let cm = model_with_card(
        &[(
            "g",
            group_cfg(
                None,
                true,
                vec![limit(LimitMetric::Budget, 25, Some(LimitWindow::Day))],
            ),
        )],
        10,
        &[],
    );
    let k = key("vk_fee", Some("g"));
    let now = 1_700_000_000;
    g.try_admit(&cm, &k, "", now).expect("fee 10 <= 25");
    let second = g.try_admit(&cm, &k, "", now).expect("fee 20 <= 25");
    assert_blocked(
        g.try_admit(&cm, &k, "", now).unwrap_err(),
        "g",
        "budget",
        Some("day"),
        true,
    );

    g.refund_charge(second.charge());
    g.try_admit(&cm, &k, "", now)
        .expect("refund re-opened the cap");
}

#[tokio::test]
async fn refund_returns_the_fee_but_never_the_requests_limit_slot() {
    let g = gov().await;

    let cm = model_with_card(
        &[(
            "g",
            group_cfg(
                None,
                true,
                vec![
                    limit(LimitMetric::Requests, 2, Some(LimitWindow::Day)),
                    limit(LimitMetric::Budget, 1_000, Some(LimitWindow::Day)),
                ],
            ),
        )],
        10,
        &[],
    );
    let k = key("vk_split", Some("g"));
    let now = 1_700_000_000;

    let first = g.try_admit(&cm, &k, "", now).expect("1st admits");
    g.refund_charge(first.charge());
    let second = g.try_admit(&cm, &k, "", now).expect("2nd admits");
    g.refund_charge(second.charge());

    assert_blocked(
        g.try_admit(&cm, &k, "", now).unwrap_err(),
        "g",
        "requests",
        Some("day"),
        true,
    );

    let u = g
        .derived_bucket_usage_async(&cm, "group:g@day", "day", true, now)
        .await
        .unwrap();
    assert_eq!(u.requests, 2, "admission count is never refunded");
    assert_eq!(
        u.spend_cents, 0,
        "both fees were refunded (2xx-only billing)"
    );
}

#[tokio::test]
async fn a_refund_after_a_window_roll_reaches_the_cell_the_charge_reached() {
    let g = gov().await;
    let cm = model_with_card(
        &[(
            "g",
            group_cfg(
                None,
                true,
                vec![limit(LimitMetric::Budget, 25, Some(LimitWindow::Minute))],
            ),
        )],
        10,
        &[],
    );
    let k = key("vk_straddle", Some("g"));

    let after = 1_700_000_100;
    let before = after - 1;
    assert_ne!(
        crate::governance::budget_window("minute", before),
        crate::governance::budget_window("minute", after),
        "the two epochs have to be in different minutes for this to be a straddle at all"
    );

    g.try_admit(&cm, &k, "", after).expect("the roller admits");
    let straddler = (g.try_admit(&cm, &k, "", before)).expect("the straddler admits");
    assert_blocked(
        g.try_admit(&cm, &k, "", after).unwrap_err(),
        "g",
        "budget",
        Some("minute"),
        true,
    );

    g.refund_charge(straddler.charge());
    let u = g
        .derived_bucket_usage_async(&cm, "group:g@minute", "minute", true, after)
        .await
        .expect("the rolled cell reads");
    assert_eq!(
        u.spend_cents, 10,
        "one fee remains: the failed straddler's came off the cell it was charged to"
    );
    g.try_admit(&cm, &k, "", after)
        .expect("the returned fee re-opened the budget the failed straddler was holding");
}

#[tokio::test]
async fn concurrent_gauge_holds_and_releases() {
    let g = gov().await;
    let cm = model(&[(
        "g",
        group_cfg(None, true, vec![limit(LimitMetric::Concurrent, 2, None)]),
    )]);
    let k = key("vk_c", Some("g"));
    let now = 1_700_000_000;
    let g1 = g.try_admit(&cm, &k, "", now).expect("1st in flight");
    let g2 = g.try_admit(&cm, &k, "", now).expect("2nd in flight");
    assert_eq!(g1.held(), 1);
    assert_eq!(g.concurrent_in_flight("g"), 2);
    assert_blocked(
        g.try_admit(&cm, &k, "", now).unwrap_err(),
        "g",
        "concurrent",
        None,
        false,
    );
    drop(g1);
    assert_eq!(g.concurrent_in_flight("g"), 1);
    let _g3 = g.try_admit(&cm, &k, "", now).expect("slot freed");
    drop(g2);
    drop(_g3);
    assert_eq!(g.concurrent_in_flight("g"), 0, "all holds released");
}

#[tokio::test]
async fn rejected_admission_releases_concurrent_holds() {
    let g = gov().await;
    let cm = model(&[
        (
            "parent",
            group_cfg(
                None,
                true,
                vec![limit(LimitMetric::Requests, 1, Some(LimitWindow::Minute))],
            ),
        ),
        (
            "child",
            group_cfg(
                Some("parent"),
                true,
                vec![limit(LimitMetric::Concurrent, 10, None)],
            ),
        ),
    ]);
    let k = key("vk_leak", Some("child"));
    let now = 1_700_000_000;
    let held = g.try_admit(&cm, &k, "", now).expect("first admits");

    assert_blocked(
        g.try_admit(&cm, &k, "", now).unwrap_err(),
        "parent",
        "requests",
        Some("minute"),
        true,
    );
    drop(held);
    assert_eq!(
        g.concurrent_in_flight("child"),
        0,
        "no hold leaked by the rejected admission"
    );
}

#[tokio::test]
async fn chain_and_parent_blocks_child_and_charges_nothing() {
    let g = gov().await;
    let cm = model(&[
        (
            "acme",
            group_cfg(
                None,
                true,
                vec![limit(LimitMetric::Requests, 2, Some(LimitWindow::Minute))],
            ),
        ),
        (
            "growth",
            group_cfg(
                Some("acme"),
                true,
                vec![limit(LimitMetric::Requests, 100, Some(LimitWindow::Minute))],
            ),
        ),
    ]);
    let k = key("vk_child", Some("growth"));
    let now = 1_700_000_000;
    g.try_admit(&cm, &k, "", now).expect("1st");
    g.try_admit(&cm, &k, "", now).expect("2nd");

    assert_blocked(
        g.try_admit(&cm, &k, "", now).unwrap_err(),
        "acme",
        "requests",
        Some("minute"),
        true,
    );

    let child = g
        .derived_bucket_usage_async(&cm, "group:growth@minute", "minute", true, now)
        .await
        .unwrap();
    assert_eq!(child.requests, 2);
}

#[tokio::test]
async fn runtime_added_user_leaf_is_capped_by_the_team_ceiling() {
    let g = gov().await;

    let base = model(&[(
        "team",
        group_cfg(
            None,
            true,
            vec![limit(LimitMetric::Requests, 2, Some(LimitWindow::Minute))],
        ),
    )]);

    let mut map: BTreeMap<String, GroupCfg> = BTreeMap::new();
    map.insert(
        "team".into(),
        group_cfg(
            None,
            true,
            vec![limit(LimitMetric::Requests, 2, Some(LimitWindow::Minute))],
        ),
    );
    map.insert(
        "user:bob".into(),
        group_cfg(
            Some("team"),
            true,
            vec![limit(LimitMetric::Requests, 5, Some(LimitWindow::Minute))],
        ),
    );
    let cm = base.with_groups(&map);
    let k = key("vk_bob", Some("user:bob"));
    let now = 1_700_000_000;

    g.try_admit(&cm, &k, "", now).expect("1st");
    g.try_admit(&cm, &k, "", now).expect("2nd");
    assert_blocked(
        g.try_admit(&cm, &k, "", now).unwrap_err(),
        "team",
        "requests",
        Some("minute"),
        true,
    );
}

#[tokio::test]
async fn disabled_group_freezes_the_chain() {
    let g = gov().await;
    let build = |parent_enabled: bool| {
        model(&[
            (
                "parent",
                group_cfg(
                    None,
                    parent_enabled,
                    vec![limit(LimitMetric::Requests, 100, Some(LimitWindow::Minute))],
                ),
            ),
            ("child", group_cfg(Some("parent"), true, vec![])),
        ])
    };
    let k = key("vk_frozen", Some("child"));
    let now = 1_700_000_000;

    let cm = build(true);
    g.try_admit(&cm, &k, "", now).expect("enabled admits");

    let frozen = build(false);
    match g.try_admit(&frozen, &k, "", now).unwrap_err() {
        LimitBlocked::Disabled(name) => assert_eq!(name, "parent"),
        other => panic!("expected Disabled, got {other:?}"),
    }

    let hist = g
        .derived_bucket_usage_async(&frozen, "group:parent@minute", "minute", true, now)
        .await
        .unwrap();
    assert_eq!(hist.requests, 1, "freezing keeps history");

    g.try_admit(&build(true), &k, "", now)
        .expect("unfrozen admits");
}

#[tokio::test]
async fn key_with_no_group_is_unlimited() {
    let g = gov().await;
    let cm = model(&[(
        "g",
        group_cfg(
            None,
            true,
            vec![limit(LimitMetric::Requests, 1, Some(LimitWindow::Minute))],
        ),
    )]);
    let k = key("vk_free", None);
    let now = 1_700_000_000;
    for _ in 0..100 {
        g.try_admit(&cm, &k, "", now).expect("no group = no caps");
    }
    let usage = g.usage_for_async(&cm, "vk_free", now).await.unwrap();

    assert!(usage.is_none());
    let bucket = g
        .derived_bucket_usage_async(&cm, "vk_free", super::WINDOW_TOTAL, true, now)
        .await
        .unwrap();
    assert_eq!(bucket.requests, 100);

    let other = g
        .derived_bucket_usage_async(&cm, "group:g@minute", "minute", true, now)
        .await
        .unwrap();
    assert_eq!(other.requests, 0);
}

#[tokio::test]
async fn missing_group_fails_closed() {
    let g = gov().await;
    let cm = model(&[]);
    let k = key("vk_ghost", Some("ghost"));
    match g.try_admit(&cm, &k, "", 1_700_000_000).unwrap_err() {
        LimitBlocked::MissingGroup(name) => assert_eq!(name, "ghost"),
        other => panic!("expected MissingGroup, got {other:?}"),
    }
}

#[tokio::test]
async fn accrual_and_hydrate_cover_every_chain_bucket() {
    let store = crate::real_store::core().await;
    let g = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    // THE COLD COMMIT (FX-B8, BLOCKER 8; was `assert!(flush_budgets() >= 1)` on a no-op that
    // answered 0): node 1 commits the chain's tails; the restart hydrates as fresh node 2 through
    // the production `hydrate_node_budgets`.
    let mut node = cold_commit::ColdNode::open(&store, 1).await;
    let cm = model_with_card(
        &[(
            "g",
            group_cfg(
                None,
                true,
                vec![
                    limit(LimitMetric::Budget, 1_000, Some(LimitWindow::Day)),
                    limit(LimitMetric::Budget, 10_000, Some(LimitWindow::Month)),
                ],
            ),
        )],
        0,
        &[("m", 10_000, 0)],
    );
    let k = key("vk_acc", Some("g"));
    let now = 1_700_000_000;
    g.try_admit(&cm, &k, "", now).expect("admits");
    g.record_usage(&cm, &k, "", "m", &toks(500, 0), now);
    for bucket in ["vk_acc", "group:g@day", "group:g@month"] {
        let window = if bucket == "vk_acc" {
            super::WINDOW_TOTAL
        } else if bucket.ends_with("@day") {
            super::WINDOW_DAY
        } else {
            super::WINDOW_MONTH
        };
        let u = g
            .derived_bucket_usage_async(&cm, bucket, window, true, now)
            .await
            .unwrap();
        assert_eq!(
            u.unit_count("tokens").whole_for_test(),
            500,
            "bucket {bucket} accrued the tokens"
        );
    }

    assert!(
        node.commit().await >= 2,
        "the admission's charge and the usage left in tails"
    );
    for (bucket, window) in [
        ("vk_acc", 0),
        ("group:g@day", budget_window(super::WINDOW_DAY, now)),
        ("group:g@month", budget_window(super::WINDOW_MONTH, now)),
    ] {
        let row = cold_commit::stored(&store, bucket, window).await;
        assert_eq!(row.requests, 1, "bucket {bucket} committed the admission");
    }
    let g2 = GovState::new_with_core(store.core(), None, None)
        .await
        .unwrap();
    g2.hydrate_node_budgets(&cm, 2, now).await.unwrap();
    let day = g2
        .derived_bucket_usage_async(&cm, "group:g@day", "day", true, now)
        .await
        .unwrap();
    assert_eq!(
        day.unit_count("tokens").whole_for_test(),
        500,
        "hydrate restored the day bucket"
    );
    let month = g2
        .derived_bucket_usage_async(&cm, "group:g@month", "month", true, now)
        .await
        .unwrap();
    assert_eq!(
        month.unit_count("tokens").whole_for_test(),
        500,
        "hydrate restored the month bucket"
    );
}

#[tokio::test]
async fn rate_headroom_reads_the_chain() {
    let g = gov().await;
    let cm = model(&[(
        "g",
        group_cfg(
            None,
            true,
            vec![limit(LimitMetric::Requests, 4, Some(LimitWindow::Minute))],
        ),
    )]);
    let k = key("vk_head", Some("g"));
    let now = 1_700_000_000;
    assert_eq!(
        g.rate_headroom(&cm, &k, None, now),
        Some(1.0),
        "untouched = full"
    );
    g.try_admit(&cm, &k, "", now).unwrap();
    g.try_admit(&cm, &k, "", now).unwrap();
    let h = g.rate_headroom(&cm, &k, None, now).unwrap();
    assert!((h - 0.5).abs() < 1e-9, "2 of 4 used = 0.5, got {h}");

    assert_eq!(g.rate_headroom(&cm, &key("vk_none", None), None, now), None);
}

fn pooled(metric: LimitMetric, amount: u64, per: LimitWindow, pool: &str) -> LimitCfg {
    // A limit scoped to a member set of core's table, the plane's whose root term is `pools`.
    crate::test_hooks::member_sets::declare_grant("pools", &["pool"]);
    LimitCfg {
        of: None,
        metric,
        amount,
        per: Some(per),
        scope: Some(ScopeRef::of("pool", pool)),
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    }
}

#[tokio::test]
async fn pool_scoped_budgets_account_independently() {
    let g = gov().await;
    let cm = model_with_card(
        &[(
            "team",
            group_cfg(
                None,
                true,
                vec![
                    pooled(LimitMetric::Budget, 25, LimitWindow::Day, "frontier"),
                    pooled(LimitMetric::Budget, 25, LimitWindow::Day, "value"),
                ],
            ),
        )],
        10,
        &[],
    );
    let k = key("vk_ps", Some("team"));
    let now = 1_700_000_000;

    g.try_admit(&cm, &k, "frontier", now).expect("frontier 1st");
    g.try_admit(&cm, &k, "frontier", now).expect("frontier 2nd");
    match g.try_admit(&cm, &k, "frontier", now).unwrap_err() {
        LimitBlocked::Limit {
            group,
            metric: "budget",
            window: Some("day"),
            scope: Some(pool),
            downgrade_to: None,
            retry_after: Some(_),
            of: None,
        } => {
            assert_eq!(group, "team");
            assert_eq!(pool, "frontier", "the rejection names the exhausted pool");
        }
        other => panic!("expected the frontier budget to block, got {other:?}"),
    }

    g.try_admit(&cm, &k, "value", now).expect("value 1st");
    g.try_admit(&cm, &k, "value", now).expect("value 2nd");
    assert_blocked(
        g.try_admit(&cm, &k, "value", now).unwrap_err(),
        "team",
        "budget",
        Some("day"),
        true,
    );

    g.try_admit(&cm, &k, "other", now)
        .expect("unqualified pool is not pool-capped");
}

#[tokio::test]
async fn group_wide_limit_ands_with_pool_scoped() {
    let g = gov().await;
    let cm = model_with_card(
        &[(
            "team",
            group_cfg(
                None,
                true,
                vec![
                    limit(LimitMetric::Requests, 3, Some(LimitWindow::Day)),
                    pooled(LimitMetric::Budget, 100, LimitWindow::Day, "frontier"),
                ],
            ),
        )],
        1,
        &[],
    );
    let k = key("vk_gw", Some("team"));
    let now = 1_700_000_000;
    g.try_admit(&cm, &k, "frontier", now).expect("1st");
    g.try_admit(&cm, &k, "value", now)
        .expect("2nd (different pool, same requests ceiling)");
    g.try_admit(&cm, &k, "frontier", now).expect("3rd");
    assert_blocked(
        g.try_admit(&cm, &k, "value", now).unwrap_err(),
        "team",
        "requests",
        Some("day"),
        true,
    );
}

#[tokio::test]
async fn pool_scoped_accrual_and_refund_mirror_the_charge() {
    let g = gov().await;

    let cm = model_with_card(
        &[(
            "team",
            group_cfg(
                None,
                true,
                vec![
                    pooled(LimitMetric::Budget, 100, LimitWindow::Month, "frontier"),
                    pooled(LimitMetric::Budget, 100, LimitWindow::Month, "value"),
                ],
            ),
        )],
        0,
        &[("m", 10_000, 0)],
    );
    let k = key("vk_pa", Some("team"));
    let now = 1_700_000_000;

    g.record_usage(&cm, &k, "value", "m", &toks(100_000, 0), now);
    g.try_admit(&cm, &k, "frontier", now)
        .expect("frontier bucket is untouched by value-pool tokens");
    match g.try_admit(&cm, &k, "value", now).unwrap_err() {
        LimitBlocked::Limit {
            scope: Some(pool), ..
        } => assert_eq!(pool, "value"),
        other => panic!("expected value's budget to block, got {other:?}"),
    }

    let g2 = gov().await;
    let cm2 = model_with_card(
        &[(
            "team",
            group_cfg(
                None,
                true,
                vec![pooled(
                    LimitMetric::Budget,
                    25,
                    LimitWindow::Day,
                    "frontier",
                )],
            ),
        )],
        10,
        &[],
    );
    g2.try_admit(&cm2, &k, "frontier", now).expect("1st");
    let second = g2.try_admit(&cm2, &k, "frontier", now).expect("2nd");
    assert!(g2.try_admit(&cm2, &k, "frontier", now).is_err(), "at cap");
    g2.refund_charge(second.charge());
    g2.try_admit(&cm2, &k, "frontier", now)
        .expect("the refunded fee re-opened frontier's bucket");
}

#[tokio::test]
async fn budget_block_carries_downgrade_target() {
    let g = gov().await;
    let mut teach = pooled(LimitMetric::Budget, 25, LimitWindow::Day, "frontier");
    teach.on_exhaust = Some(crate::config::groups::OnExhaust::Downgrade);
    teach.downgrade_to = Some(ScopeRef::of("pool", "value"));
    let cm = model_with_card(&[("team", group_cfg(None, true, vec![teach]))], 10, &[]);
    let k = key("vk_dg", Some("team"));
    let now = 1_700_000_000;
    g.try_admit(&cm, &k, "frontier", now).expect("1st");
    g.try_admit(&cm, &k, "frontier", now).expect("2nd");
    match g.try_admit(&cm, &k, "frontier", now).unwrap_err() {
        LimitBlocked::Limit {
            metric: "budget",
            downgrade_to: Some(to),
            ..
        } => assert_eq!(to, "value", "the block names where the traffic should go"),
        other => panic!("expected a downgrade-carrying budget block, got {other:?}"),
    }

    g.try_admit(&cm, &k, "value", now)
        .expect("the value pool is not capped here");

    let g2 = gov().await;
    let mut tight = pooled(LimitMetric::Budget, 25, LimitWindow::Day, "frontier");
    tight.on_exhaust = Some(crate::config::groups::OnExhaust::Downgrade);
    tight.downgrade_to = Some(ScopeRef::of("pool", "value"));
    let loose = pooled(LimitMetric::Budget, 100, LimitWindow::Day, "frontier");
    let cm2 = model_with_card(
        &[("team", group_cfg(None, true, vec![loose, tight]))],
        10,
        &[],
    );
    g2.try_admit(&cm2, &k, "frontier", now).expect("1st");
    g2.try_admit(&cm2, &k, "frontier", now).expect("2nd");
    match g2.try_admit(&cm2, &k, "frontier", now).unwrap_err() {
        LimitBlocked::Limit {
            downgrade_to: Some(to),
            ..
        } => assert_eq!(to, "value"),
        other => panic!("the tighter budget's downgrade governs, got {other:?}"),
    }
}

#[tokio::test]
async fn an_open_class_priced_in_config_is_charged_and_capped_end_to_end() {
    let card: BTreeMap<String, crate::config::RateEntryCfg> = busbar_contract::yaml::from_str(
        "rerank: { units: { input: 1, output: 0, cache_read: 0, cache_write: 1, search_units: 2000 } }\n",
    )
    .expect("an open class parses under units:");
    let groups: BTreeMap<String, GroupCfg> = [(
        "g".to_string(),
        group_cfg(
            None,
            true,
            vec![limit(LimitMetric::Budget, 100, Some(LimitWindow::Day))],
        ),
    )]
    .into();
    let cm = CostBasis::resolve_parts(Some(&card), 0, &groups);
    let g = gov().await;
    let k = key("vk_rerank", Some("g"));
    let now = 1_700_000_000;
    let search = |n: u64| BTreeMap::from([("search_units".to_string(), n)]);

    g.try_admit(&cm, &k, "", now).expect("nothing spent");
    g.record_usage(&cm, &k, "", "rerank", &search(499), now);
    let read = g
        .derived_bucket_usage_async(&cm, "group:g@day", "day", true, now)
        .await
        .expect("the read prices");
    assert_eq!(
        read.spend_cents, 99,
        "CHARGED: 499 × 0.2 cents, truncated once"
    );
    assert_eq!(
        read.unit_count("tokens").whole_for_test(),
        0,
        "a search unit is priced, never counted as a token"
    );
    g.try_admit(&cm, &k, "", now).expect("under the cap");

    g.record_usage(&cm, &k, "", "rerank", &search(1), now);
    let read = g
        .derived_bucket_usage_async(&cm, "group:g@day", "day", true, now)
        .await
        .expect("the read prices");
    assert_eq!(read.spend_cents, 100, "500 search units = the whole budget");
    assert_blocked(
        g.try_admit(&cm, &k, "", now).unwrap_err(),
        "g",
        "budget",
        Some("day"),
        true,
    );
}

#[tokio::test]
async fn an_open_class_the_present_card_does_not_price_refuses_and_absent_reads_zero() {
    let groups: BTreeMap<String, GroupCfg> = [(
        "g".to_string(),
        group_cfg(
            None,
            true,
            vec![limit(LimitMetric::Budget, 100, Some(LimitWindow::Day))],
        ),
    )]
    .into();
    let units = BTreeMap::from([("search_units".to_string(), 1u64)]);
    let now = 1_700_000_000;
    let k = key("vk_rerank", Some("g"));

    let silent: BTreeMap<String, crate::config::RateEntryCfg> = busbar_contract::yaml::from_str(
        "rerank: { units: { input: 1, output: 0, cache_read: 0, cache_write: 1 } }\n",
    )
    .expect("parses");
    let cm = CostBasis::resolve_parts(Some(&silent), 0, &groups);
    let usage = busbar_contract::billing::Usage {
        usage_units: units.clone(),
    };
    let entry =
        busbar_kernel_ledger::cost::LedgerEntry::new("rerank", 0).with_whole("search_units", 1);
    let priced = busbar_kernel_ledger::cost::price_ledger(
        &[entry],
        &busbar_kernel_ledger::cost::History::opening(cm.rate_card().clone(), 0),
    );
    assert!(
        matches!(
            priced,
            Err(busbar_kernel_ledger::cost::MoneyError::ClassUnpriced { ref class, .. })
                if class == "search_units"
        ),
        "a present card silent about a hit class refuses (#42)"
    );
    let g = gov().await;
    g.record_usage(&cm, &k, "", "rerank", &units, now);
    assert_blocked(
        g.try_admit(&cm, &k, "", now).unwrap_err(),
        "g",
        "budget",
        Some("day"),
        true,
    );

    let absent = CostBasis::resolve_parts(None, 0, &groups);
    assert_eq!(
        absent.price_usage_nanos("rerank", &usage),
        Some(0),
        "billing off reads 0"
    );
}

static TOKEN_FAMILY_PLANE: crate::plane_driver::registry::PlaneDecl =
    crate::plane_driver::registry::PlaneDecl {
        declaration: crate::plane_driver::registry::PlaneDeclaration {
            key: "token-family-plane",
            fallback: false,
            config_section: "streams",
            scope_kinds: &[],
            subject_noun: "stream",
            admin_noun: "stream",
            audit_kind: "stream",
            signing_domain: None,
            signing_kid_prefix: None,
            owned_config_sections: &[],
            price_optional: &[],
            billable_classes: &[
                crate::plane_driver::registry::BillableClass {
                    class: "audio_tokens_in",
                    family: "token",
                },
                crate::plane_driver::registry::BillableClass {
                    class: "audio_tokens_out",
                    family: "token",
                },
                crate::plane_driver::registry::BillableClass {
                    class: "audio_seconds_in",
                    family: "duration",
                },
            ],
            class_parents: &[],
            fee_units: &[],
            metric_families: &[],
            record_kinds: &[],
            required_config_sections: &[],
            trust_keys: &[],
            served_op_classes: &[],
            record_attributes: &[],
            caller_credential_refusal: None,
            metric_labels: &[],
            member_paths: &[],
            member_set_paths: &[],
            words: busbar_contract::member_set::MemberSetWords::CORE,
            want_keys: &[],
        },
        wire_format_names: |_| &[],
        provider_protocols: |_| &[],
        claims: |_| Vec::new(),
        admission: |_| None,
        build: |_, _| None,
        routes: None,
        openapi: None,
        hydrate: None,
        start: None,
        config_validate: None,
        named_def_list: None,
        named_def_get: None,
        registry_contains: None,
        openapi_schemas: None,
        on_swap: None,
        parse_section: None,
        parse_endpoint: None,
        lower_endpoint: None,
        build_runtime: None,
        viewer: None,
        retain_verify_gates: None,
        default_section: None,
        door: None,
    };

#[tokio::test]
async fn tokens_cap_counts_every_token_family_class_a_plane_declares() {
    const CHILD: &str =
        "BUSBAR_OWNER_REGISTRY_TOKENS_CAP_COUNTS_EVERY_TOKEN_FAMILY_CLASS_A_PLANE_DECLARES";
    if std::env::var_os(CHILD).is_none() {
        let full = concat!(
            module_path!(),
            "::tokens_cap_counts_every_token_family_class_a_plane_declares"
        );
        let (_, name) = full.split_once("::").expect("the crate prefix");
        let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .expect("run the owner registry case in a fresh process");
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    crate::plane_driver::registry::publish_planes(&[&TOKEN_FAMILY_PLANE]);
    // The plane declares its own sum over its token classes, as a plane image states it
    // (`D_LEDGER_SUM`); core no longer counts a class toward a sum by its unit family. The plane
    // owns the unqualified lane this case ledgers on.
    crate::governance::units::install_unit_sums(vec![crate::governance::units::UnitSum {
        name: "tokens".into(),
        plane: "token-family-plane".into(),
        fallback: true,
        classes: ["audio_tokens_in", "audio_tokens_out"]
            .map(Box::<str>::from)
            .into(),
    }])
    .expect("the plane's sum installs");
    let g = gov().await;
    let cm = model(&[(
        "g",
        group_cfg(
            None,
            true,
            vec![limit(
                LimitMetric::Unit("tokens"),
                100,
                Some(LimitWindow::Minute),
            )],
        ),
    )]);
    let k = key("vk_audio", Some("g"));
    let now = 1_700_000_000;
    let units = |pairs: &[(&str, u64)]| -> BTreeMap<String, u64> {
        pairs.iter().map(|(c, n)| (c.to_string(), *n)).collect()
    };
    g.try_admit(&cm, &k, "", now).expect("nothing ledgered");
    g.record_usage(
        &cm,
        &k,
        "",
        "realtime",
        &units(&[("audio_tokens_in", 60), ("audio_seconds_in", 1000)]),
        now,
    );
    g.try_admit(&cm, &k, "", now)
        .expect("60 audio tokens < 100; seconds are not tokens");
    g.record_usage(
        &cm,
        &k,
        "",
        "realtime",
        &units(&[("audio_tokens_out", 40)]),
        now,
    );
    let read = g
        .derived_bucket_usage_async(&cm, "group:g@minute", "minute", true, now)
        .await
        .expect("the read derives");
    assert_eq!(
        read.unit_count("tokens").whole_for_test(),
        100,
        "audio tokens in + out are tokens"
    );
    assert_blocked(
        g.try_admit(&cm, &k, "", now).unwrap_err(),
        "g",
        "tokens",
        Some("minute"),
        true,
    );
}

fn era_now() -> u64 {
    crate::rate_apply::effective_from_at(crate::store::now_ms())
}

async fn metered(g: &GovState, key_id: &str, model: &str, n: u64, now: u64) {
    g.core_store()
        .unwrap()
        .ledger()
        .add_metering(&busbar_contract::records::MeteringDelta {
            pricing: None,
            scale: 0,
            key_id: key_id.to_string(),
            bucket: crate::governance::metering_bucket(now),
            lane: model.to_string(),
            provider: String::new(),
            requests: 1,
            billable_requests: 1,
            key_group_at_use: String::new(),
            pricing_version: String::new(),
            priced_from_ms: era_now(),
            usage_units: BTreeMap::from([("input".to_string(), i128::from(n))]),
        })
        .await
        .expect("the memory store accepts a metering delta");
}

// ---- SW-ARMS CHANGE 1 (CORR3 deleted settle's test-only early return): a correction that leans
// on counts this node still holds in memory (or is refused on counts while memory holds some)
// waits for this node's money writer to commit them. A test that corrects in-memory counts
// captures the tails its accruals build (`seam::capture`, started before the accruals) and runs
// the correction while this node's money writer (the real MoneyWriter, node KERNEL_TEST_NODE)
// ticks them, exactly as correction_memory_tests does. ----

/// The money tails the seam built on this thread since the capture began, as the writer takes them.
fn tails(capture: &seam::Capture) -> Vec<(TailId, MoneyTail)> {
    capture
        .take()
        .into_iter()
        .enumerate()
        .map(|(at, built)| {
            (
                TailId(u64::try_from(at).expect("a few tails")),
                built.tail.expect("the tail was built"),
            )
        })
        .collect()
}

/// This node's money writer over `g`'s store (a fresh node).
async fn money_writer(g: &GovState) -> MoneyWriter {
    MoneyWriter::open(
        g.core_store_handle().expect("the store"),
        KERNEL_TEST_NODE,
        MoneyLatch::new(1_000_000, tokio::time::Instant::now()),
    )
    .await
    .expect("a fresh node opens")
}

/// ONE MONEY TICK as the node's money flusher runs it (root `money_tails`): a new generation
/// begins, the tails built so far are committed, and every change stamped before the tick began
/// is marked committed.
async fn money_tick(writer: &mut MoneyWriter, built: Vec<(TailId, MoneyTail)>) {
    let closed = seam::advance_generation();
    writer.tick(built).await;
    seam::mark_committed(closed.saturating_add(1));
}

/// `correct` while this node's money flusher ticks the tails captured so far 30 ms in.
async fn while_flushing<F: std::future::Future>(
    correct: F,
    writer: &mut MoneyWriter,
    capture: &seam::Capture,
) -> F::Output {
    let tick = async {
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        money_tick(writer, tails(capture)).await;
    };
    let (outcome, ()) = tokio::join!(correct, tick);
    outcome
}

#[tokio::test]
async fn an_adjust_moves_the_key_group_and_metrics_reads_of_the_budget_book() {
    use busbar_contract::test_units::UNIT_INPUT;
    let g = gov().await;
    let day = limit(LimitMetric::Budget, 100_000, Some(LimitWindow::Day));
    let cm = model_with_card(
        &[("g", group_cfg(None, true, vec![day]))],
        0,
        &[("m", 2_500, 0)],
    );
    let k = key("vk_q51_adjust_reads", Some("g"));
    g.core_store()
        .unwrap()
        .identity()
        .put_key(&k)
        .await
        .expect("key persists");
    let now = crate::store::now();
    let capture = seam::capture();
    g.record_usage(&cm, &k, "", "m", &toks(1_000_000, 0), now);
    metered(&g, &k.id, "m", 1_000_000, now).await;
    let read = async |g: &GovState| {
        let key = g.usage_for_async(&cm, &k.id, now).await.unwrap().unwrap();
        let group = (g
            .derived_bucket_usage_async(&cm, "group:g@day", "day", true, now)
            .await)
            .unwrap();
        let gauge = g
            .bucket_lane_tokens_async(&k.id, super::WINDOW_TOTAL, now)
            .await
            .unwrap();
        (
            key.spend_cents,
            key.unit_count("tokens").whole_for_test(),
            group.spend_cents,
            gauge[0].1[UNIT_INPUT].whole_for_test(),
        )
    };
    assert_eq!(
        read(&g).await,
        (250, 1_000_000, 250, 1_000_000),
        "as recorded"
    );
    let delta = BTreeMap::from([(UNIT_INPUT.to_string(), -200_000i64)]);
    let adjustment = super::Adjustment {
        key_id: &k.id,
        set: "",
        lane: "m",
        entry_era: era_now(),
        entry_id: None,
        rate_card_epoch_ms: now * 1_000,
        delta: &delta,
        now,
    };
    let mut writer = money_writer(&g).await;
    while_flushing(
        g.adjust_usage_async(&cm, &adjustment),
        &mut writer,
        &capture,
    )
    .await
    .expect("the store reads")
    .expect("the correction applies");
    assert_eq!(read(&g).await, (200, 800_000, 200, 800_000), "as corrected");
    drop(capture);
}

#[tokio::test]
async fn an_adjust_larger_than_its_segment_is_refused_and_moves_nothing() {
    use busbar_contract::test_units::UNIT_INPUT;
    let g = gov().await;
    let day = limit(LimitMetric::Budget, 100_000, Some(LimitWindow::Day));
    let cm = model_with_card(
        &[("g", group_cfg(None, true, vec![day]))],
        0,
        &[("m", 2_500, 0)],
    );
    let k = key("vk_adjust_exceeds", Some("g"));
    g.core_store()
        .unwrap()
        .identity()
        .put_key(&k)
        .await
        .expect("key persists");
    let now = crate::store::now();
    let capture = seam::capture();
    g.record_usage(&cm, &k, "", "m", &toks(1_000, 0), now);
    metered(&g, &k.id, "m", 1_000, now).await;
    let read = async |g: &GovState| {
        let key = g.usage_for_async(&cm, &k.id, now).await.unwrap().unwrap();
        let group = (g
            .derived_bucket_usage_async(&cm, "group:g@day", "day", true, now)
            .await)
            .unwrap();
        (
            key.unit_count("tokens").whole_for_test(),
            group.unit_count("tokens").whole_for_test(),
        )
    };
    assert_eq!(read(&g).await, (1_000, 1_000));
    let delta = BTreeMap::from([(UNIT_INPUT.to_string(), -1_001i64)]);
    let adjustment = super::Adjustment {
        key_id: &k.id,
        set: "",
        lane: "m",
        entry_era: era_now(),
        entry_id: None,
        rate_card_epoch_ms: now * 1_000,
        delta: &delta,
        now,
    };
    let mut writer = money_writer(&g).await;
    match while_flushing(
        g.adjust_usage_async(&cm, &adjustment),
        &mut writer,
        &capture,
    )
    .await
    .expect("the store reads")
    {
        Err(super::AdjustRefused::Exceeds { count, delta, .. }) => {
            assert_eq!(
                (count, delta),
                (
                    busbar_contract::Count::from(1_000u64),
                    busbar_contract::Count::from_integer(-1_001).unwrap()
                )
            );
        }
        other => panic!("a correction past the count is refused, got {other:?}"),
    }
    assert_eq!(
        read(&g).await,
        (1_000, 1_000),
        "nothing was applied anywhere"
    );

    let other_lane = super::Adjustment {
        lane: "never-served",
        delta: &BTreeMap::from([(UNIT_INPUT.to_string(), -1i64)]),
        ..adjustment
    };
    assert!(matches!(
        g.adjust_usage_async(&cm, &other_lane)
            .await
            .expect("the store reads"),
        Err(super::AdjustRefused::NotMetered { .. })
    ));

    let unknown = super::Adjustment {
        key_id: "vk_nobody",
        ..adjustment.clone()
    };
    assert_eq!(
        g.adjust_usage_async(&cm, &unknown)
            .await
            .expect("the store reads"),
        Err(super::AdjustRefused::UnknownKey)
    );
    let empty = BTreeMap::from([(UNIT_INPUT.to_string(), 0i64)]);
    let nothing = super::Adjustment {
        delta: &empty,
        ..adjustment
    };
    assert_eq!(
        g.adjust_usage_async(&cm, &nothing)
            .await
            .expect("the store reads"),
        Err(super::AdjustRefused::Empty)
    );
    drop(capture);
}

async fn admit_after_adjust(id: &'static str, recorded: u64, corrected: u64) -> (bool, i64) {
    use busbar_contract::test_units::UNIT_INPUT;
    let g = gov().await;
    let day = limit(LimitMetric::Budget, 300, Some(LimitWindow::Day));
    let group = id.trim_start_matches("vk_");
    let cm = model_with_card(
        &[(group, group_cfg(None, true, vec![day]))],
        0,
        &[("m", 2_500, 0)],
    );
    let k = key(id, Some(group));
    g.core_store()
        .unwrap()
        .identity()
        .put_key(&k)
        .await
        .expect("key persists");
    let now = crate::store::now();
    let capture = seam::capture();
    g.record_usage(&cm, &k, "", "m", &toks(recorded, 0), now);
    metered(&g, &k.id, "m", recorded, now).await;
    let signed = |n: u64| i64::try_from(n).expect("the fixture's counts fit i64");
    let delta = BTreeMap::from([(UNIT_INPUT.to_string(), signed(corrected) - signed(recorded))]);
    let adjustment = super::Adjustment {
        key_id: &k.id,
        set: "",
        lane: "m",
        entry_era: era_now(),
        entry_id: None,
        rate_card_epoch_ms: now * 1_000,
        delta: &delta,
        now,
    };
    let mut writer = money_writer(&g).await;
    while_flushing(
        g.adjust_usage_async(&cm, &adjustment),
        &mut writer,
        &capture,
    )
    .await
    .expect("the store reads")
    .expect("the correction applies");
    let bucket = format!("group:{group}@day");
    let read = (g
        .derived_bucket_usage_async(&cm, &bucket, "day", true, now)
        .await)
        .expect("the read derives")
        .spend_cents;
    (g.try_admit(&cm, &k, "", now).is_ok(), read)
}

#[tokio::test]
async fn an_upward_adjust_past_the_cap_is_enforced_at_admission() {
    assert_eq!(
        admit_after_adjust("vk_q51_door_up", 1_000_000, 1_400_000).await,
        (false, 350),
        "the book reads 350 of 300 cents, so admission refuses"
    );
}

#[tokio::test]
async fn a_downward_adjust_under_the_cap_admits_at_admission() {
    assert_eq!(
        admit_after_adjust("vk_q51_door_down", 1_300_000, 800_000).await,
        (true, 200),
        "the book reads 200 of 300 cents, so admission admits"
    );
}

/// The two-pool rig, with the capture of the tails its accruals built (started before them).
async fn q64_two_pools(
    id: &'static str,
    group: &'static str,
) -> (GovState, CostBasis, VirtualKey, u64, seam::Capture) {
    let g = gov().await;
    let limits = vec![
        limit(LimitMetric::Budget, 100_000, Some(LimitWindow::Day)),
        pooled(LimitMetric::Budget, 100_000, LimitWindow::Day, "pool-a"),
        pooled(LimitMetric::Budget, 100_000, LimitWindow::Day, "pool-b"),
    ];
    let cm = model_with_card(
        &[(group, group_cfg(None, true, limits))],
        0,
        &[("m", 2_500, 0)],
    );
    let k = key(id, Some(group));
    g.core_store()
        .unwrap()
        .identity()
        .put_key(&k)
        .await
        .expect("key persists");
    let now = crate::store::now();
    let capture = seam::capture();
    g.record_usage(&cm, &k, "pool-a", "m", &toks(1_000_000, 0), now);
    g.record_usage(&cm, &k, "pool-b", "m", &toks(1_000_000, 0), now);
    metered(&g, &k.id, "m", 2_000_000, now).await;
    (g, cm, k, now, capture)
}

/// The -200_000 correction, while this node's money writer ticks the tails `capture` holds.
async fn q64_adjust(
    g: &GovState,
    cm: &CostBasis,
    id: &str,
    now: u64,
    pool: Option<&str>,
    capture: &seam::Capture,
) {
    use busbar_contract::test_units::UNIT_INPUT;
    let delta = BTreeMap::from([(UNIT_INPUT.to_string(), -200_000i64)]);
    let adjustment = super::Adjustment {
        key_id: id,
        set: pool.unwrap_or(""),
        lane: "m",
        entry_era: era_now(),
        entry_id: None,
        rate_card_epoch_ms: now * 1_000,
        delta: &delta,
        now,
    };
    let mut writer = money_writer(g).await;
    while_flushing(g.adjust_usage_async(cm, &adjustment), &mut writer, capture)
        .await
        .expect("the store reads")
        .expect("the correction applies");
}

async fn q64_read(
    g: &GovState,
    cm: &CostBasis,
    k: &VirtualKey,
    group: &str,
    now: u64,
) -> [(i64, u64); 4] {
    let key = g.usage_for_async(cm, &k.id, now).await.unwrap().unwrap();
    let bucket = async |suffix: &str| {
        let id = format!("group:{group}@day{suffix}");
        let spend = (g
            .derived_bucket_usage_async(cm, &id, "day", true, now)
            .await)
            .unwrap()
            .spend_cents;
        let gauge = g.bucket_lane_tokens_async(&id, "day", now).await.unwrap();
        // A bucket with no lane row (never charged, or corrected to nothing) reads zero tokens:
        // every assertion on a read stays exact, and an empty gauge no longer panics here.
        let tokens = gauge.first().map_or(0, |(_, units)| {
            units[busbar_contract::test_units::UNIT_INPUT].whole_for_test()
        });
        (spend, tokens)
    };
    [
        (key.spend_cents, key.unit_count("tokens").whole_for_test()),
        bucket("").await,
        bucket("#pool:pool-a").await,
        bucket("#pool:pool-b").await,
    ]
}

#[tokio::test]
async fn a_pooled_adjust_moves_its_own_pool_bucket_and_no_other() {
    let (g, cm, k, now, capture) = q64_two_pools("vk_q64_pooled", "q64p").await;
    let read = || q64_read(&g, &cm, &k, "q64p", now);
    let recorded = [
        (500, 2_000_000),
        (500, 2_000_000),
        (250, 1_000_000),
        (250, 1_000_000),
    ];
    assert_eq!(read().await, recorded, "as recorded");
    q64_adjust(&g, &cm, "vk_q64_pooled", now, Some("pool-a"), &capture).await;
    assert_eq!(
        read().await,
        [
            (450, 1_800_000),
            (450, 1_800_000),
            (200, 800_000),
            (250, 1_000_000),
        ],
        "as corrected: pool-a follows the key, pool-b is untouched"
    );
}

#[tokio::test]
async fn an_adjust_naming_no_pool_moves_no_pool_bucket() {
    let (g, cm, k, now, capture) = q64_two_pools("vk_q64_unscoped", "q64u").await;
    q64_adjust(&g, &cm, "vk_q64_unscoped", now, None, &capture).await;
    assert_eq!(
        q64_read(&g, &cm, &k, "q64u", now).await,
        [
            (450, 1_800_000),
            (450, 1_800_000),
            (250, 1_000_000),
            (250, 1_000_000),
        ],
    );
}

#[path = "ledger_ownership_cases.rs"]
mod ledger_ownership_cases;

#[path = "fleet_cap_cases.rs"]
mod fleet_cap_cases;

fn minute_fee_model() -> CostBasis {
    model_with_card(
        &[(
            "g",
            group_cfg(
                None,
                true,
                vec![limit(
                    LimitMetric::Budget,
                    1_000_000,
                    Some(LimitWindow::Minute),
                )],
            ),
        )],
        10,
        &[("m", 1_000, 1_000)],
    )
}

/// A minute bucket-window's (requests, billable, input, output), read through the one reader (FX-B8:
/// the shared row has no writer since the switch; a test's spend is in its cold node's rows).
async fn minute_row(store: &Arc<CoreStore>, bucket: &str, at: u64) -> (u64, u64, u64, u64) {
    let row = cold_commit::stored(
        store,
        bucket,
        crate::governance::budget_window("minute", at),
    )
    .await;
    let m = row.lanes.iter().find(|m| m.lane == "m");
    let unit = |u: &str| {
        m.map(|m| {
            Count::from_stored(m.usage_units.get(u).copied().unwrap_or(0), m.scale)
                .unwrap()
                .whole_for_test()
        })
        .unwrap_or(0)
    };
    (
        row.requests,
        row.billable_requests,
        unit(busbar_contract::test_units::UNIT_INPUT),
        unit(busbar_contract::test_units::UNIT_OUTPUT),
    )
}

#[tokio::test]
async fn a_window_roll_before_the_flush_keeps_the_old_windows_counts() {
    let store = crate::real_store::core().await;
    let g = GovState::new_with_core(store.core(), None, None)
        .await
        .expect("memory store constructs");
    let cm = minute_fee_model();
    let k = key("vk_roll_delta", Some("g"));
    let w = 1_700_000_040;
    let w1 = w + 60;
    let bucket = "group:g@minute";
    // THE COLD COMMIT (FX-B8; was `flush_budgets`, a no-op since the switch): every tail carries
    // its own window by value; node 1 commits them and the one reader answers each window.
    let mut node = cold_commit::ColdNode::open(&store.core(), 1).await;

    g.try_admit(&cm, &k, "", w).expect("W admits");
    g.record_usage(&cm, &k, "", "m", &toks(1_000, 200), w);
    g.try_admit(&cm, &k, "", w1)
        .expect("W+1 admits and rolls the cell");
    node.commit().await;

    assert_eq!(
        minute_row(&store.core(), bucket, w).await,
        (1, 1, 1_000, 200),
        "W's request, fee and tokens reach W's durable row"
    );
    assert_eq!(
        minute_row(&store.core(), bucket, w1).await,
        (1, 1, 0, 0),
        "W+1 holds only its own request"
    );
    assert_eq!(node.commit().await, 0, "an idle tick commits no tail");
    assert_eq!(
        minute_row(&store.core(), bucket, w).await,
        (1, 1, 1_000, 200),
        "a second flush writes nothing twice"
    );
}

#[tokio::test]
async fn a_refund_after_a_roll_returns_the_fee_from_the_window_it_was_charged_in() {
    let store = crate::real_store::core().await;
    let g = GovState::new_with_core(store.core(), None, None)
        .await
        .expect("memory store constructs");
    let cm = minute_fee_model();
    let k = key("vk_refund_charged", Some("g"));
    let w = 1_700_000_040;
    let w1 = w + 60;
    let bucket = "group:g@minute";
    // THE COLD COMMIT (FX-B8; was `flush_budgets`, a no-op since the switch): every tail carries
    // its own window by value; node 1 commits them and the one reader answers each window.
    let mut node = cold_commit::ColdNode::open(&store.core(), 1).await;

    let a = (g.try_admit(&cm, &k, "", w)).expect("A admits in W, on W's cell");
    g.try_admit(&cm, &k, "", w1)
        .expect("B admits in W+1 and rolls the cell");
    g.refund_charge(a.charge());

    let live = (g
        .derived_bucket_usage_async(&cm, bucket, "minute", true, w1)
        .await)
        .expect("W+1 reads");
    assert_eq!(live.spend_cents, 10, "B's fee stays on W+1");
    // A's admission ends: its charge's one tail, on W (carried by value).
    drop(a);
    node.commit().await;
    assert_eq!(
        minute_row(&store.core(), bucket, w).await,
        (1, 0, 0, 0),
        "W keeps A's request slot; A's fee came back from W"
    );
    assert_eq!(minute_row(&store.core(), bucket, w1).await, (1, 1, 0, 0));
}

async fn captured<R>(f: impl std::future::Future<Output = R>) -> (R, Vec<String>) {
    use std::io::Write;
    #[derive(Clone, Default)]
    struct MeteringLog(Arc<std::sync::Mutex<Vec<u8>>>);
    impl Write for MeteringLog {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let log = MeteringLog::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .without_time()
        .finish();
    let result = tracing::instrument::WithSubscriber::with_subscriber(f, subscriber).await;
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    (result, text.lines().map(str::to_string).collect())
}

/// Accrue `n` new cells for `vk_over` in metering bucket `bucket`, named from `from` on.
fn accrue_cells(pending: &PendingMetering, bucket: u64, from: usize, n: usize) {
    for i in from..from + n {
        let key: MeterKey = (
            "vk_over".into(),
            bucket,
            format!("m{i}"),
            "p".into(),
            0,
            String::new(),
            String::new(),
        );
        pending.accrue(key, MeterCounts::default());
    }
}

fn cap_warnings(lines: &[String]) -> Vec<&String> {
    lines
        .iter()
        .filter(|l| l.contains("metering accumulator at cap"))
        .collect()
}

/// The accrual at cap only counts: it logs nothing and takes no reading (its report is the
/// flusher's, at a reading the test steps). N coalesces in one tick are one line carrying N on the
/// next pass; the pass after within the window says nothing, and the count waits for the window.
#[tokio::test]
async fn metering_overflow_coalescing_is_counted_and_reported_once_per_window_by_the_flusher() {
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let pending = PendingMetering::new();
    let minute = u64::try_from(COALESCE_WARN_WINDOW.as_nanos()).unwrap();
    let ((), accrual) = captured(async {
        accrue_cells(&pending, 1, 0, MAX_PENDING_METERING_PER_SHARD + 3);
    })
    .await;
    assert!(
        cap_warnings(&accrual).is_empty(),
        "the accrual path logs nothing at cap: {accrual:?}"
    );

    let t0 = 5 * minute;
    let (first, lines) = captured(async { pending.report_coalesced(t0, false) }).await;
    assert_eq!(first, Some(3), "one report carries all three coalesces");
    let warns = cap_warnings(&lines);
    assert_eq!(
        warns.len(),
        1,
        "exactly one line for three coalesces: {lines:?}"
    );
    assert!(
        warns[0].contains("coalesced=3") && warns[0].contains("overflow_bucket=1"),
        "the line names the count and the bucket: {}",
        warns[0]
    );

    let (quiet, lines) = captured(async { pending.report_coalesced(t0 + 1, false) }).await;
    assert_eq!(quiet, None, "nothing new, nothing reported");
    assert!(cap_warnings(&lines).is_empty(), "{lines:?}");

    accrue_cells(&pending, 2, MAX_PENDING_METERING_PER_SHARD + 3, 2);
    assert_eq!(
        pending.report_coalesced(t0 + minute - 1, false),
        None,
        "within the window the count waits"
    );
    let (later, lines) = captured(async { pending.report_coalesced(t0 + minute, false) }).await;
    assert_eq!(
        later,
        Some(2),
        "the window over, the waiting count is reported once"
    );
    assert!(
        cap_warnings(&lines)[0].contains("overflow_bucket=2"),
        "the latest coalesce's bucket: {lines:?}"
    );

    accrue_cells(&pending, 2, MAX_PENDING_METERING_PER_SHARD + 5, 1);
    assert_eq!(
        pending.report_coalesced(t0 + minute + 1, true),
        Some(1),
        "the last pass reports what is left, window or not"
    );
    assert!(
        crate::diagnostics::METERING_PENDING_OVERFLOW_COALESCED.severity
            == crate::diagnostics::Severity::Actionable
    );
}

#[tokio::test]
async fn deleting_a_group_keeps_its_unflushed_spend_until_the_flush() {
    let store = crate::real_store::core().await;
    let g = GovState::new_with_core(store.core(), None, None)
        .await
        .expect("memory store constructs");
    let cm = minute_fee_model();
    let k = key("vk_reclaim", Some("g"));
    let w = 1_700_000_040;
    // THE COLD COMMIT (FX-B8; was `flush_budgets`, a no-op since the switch): every tail carries
    // its own window by value; node 1 commits them and the one reader answers each window.
    let mut node = cold_commit::ColdNode::open(&store.core(), 1).await;
    g.try_admit(&cm, &k, "", w).expect("admits");
    g.record_usage(&cm, &k, "", "m", &toks(1_000, 200), w);

    g.reclaim_group_cells("g");
    node.commit().await;

    assert_eq!(
        minute_row(&store.core(), "group:g@minute", w).await,
        (1, 1, 1_000, 200),
        "the deleted group's usage row is complete"
    );
}

#[tokio::test]
async fn fractional_token_cap_uses_real_quantity_and_checked_accumulation() {
    let g = gov().await;
    let cm = model(&[(
        "fractions",
        group_cfg(
            None,
            true,
            vec![limit(
                LimitMetric::Unit("tokens"),
                1,
                Some(LimitWindow::Day),
            )],
        ),
    )]);
    let k = key("vk_fractional", Some("fractions"));
    let now = 1_700_000_000;
    let era = RawRateEra::legacy(0);
    g.record_counts_served_in_era(
        &cm,
        &k,
        "",
        "m",
        None,
        &BTreeMap::from([("input".into(), Count::parse("0.999999").unwrap())]),
        now,
        era,
    )
    .unwrap();
    assert!(g.try_admit(&cm, &k, "", now).is_ok());
    g.record_counts_served_in_era(
        &cm,
        &k,
        "",
        "m",
        None,
        &BTreeMap::from([("input".into(), Count::EPSILON)]),
        now,
        era,
    )
    .unwrap();
    assert!(g.try_admit(&cm, &k, "", now).is_err());
}

#[tokio::test]
async fn plane_fee_overflow_refuses_before_charging_any_bucket() {
    let g = gov().await;
    let cm = model(&[(
        "full",
        group_cfg(
            None,
            true,
            vec![limit(LimitMetric::Requests, 100, Some(LimitWindow::Total))],
        ),
    )]);
    let k = key("vk_full_fee", Some("full"));
    let now = 1_700_000_000;
    let bucket = cm.groups()[0].buckets[0].bucket_id.as_str();
    let mut full = BudgetCell::fresh(0);
    let lane = crate::cost::plane_fee_lane("example");
    full.accrue_cohort(
        &lane,
        BudgetEra::at(RawRateEra::legacy(0), now - SECS_PER_DAY),
        &BTreeMap::from([("per_request".into(), busbar_contract::count::MAX)]),
    )
    .unwrap();
    g.budget.write(bucket).insert(bucket.into(), full);
    let refusal = g.try_admit(&cm, &k, "example\u{1f}pool", now).unwrap_err();
    assert_blocked(refusal, "full", "budget", Some("total"), false);
    assert!(!g.budget.read(&k.id).contains_key(k.id.as_str()));
    let map = g.budget.read(bucket);
    assert_eq!(map[bucket].requests, 0);
    assert_eq!(
        map[bucket].lanes[0].cur["per_request"],
        busbar_contract::count::MAX
    );
}

#[tokio::test]
async fn exact_accrual_overflow_leaves_every_chain_bucket_and_meter_unchanged() {
    let g = gov().await;
    let cm = model(&[(
        "full",
        group_cfg(
            None,
            true,
            vec![limit(
                LimitMetric::Unit("tokens"),
                u64::MAX,
                Some(LimitWindow::Day),
            )],
        ),
    )]);
    let k = key("vk_atomic_fraction", Some("full"));
    let now = 1_700_000_000;
    let era = RawRateEra::legacy(0);
    let bucket = "group:full@day";
    let mut full = BudgetCell::fresh(budget_window("day", now));
    full.accrue_raw(
        "m",
        era,
        &BTreeMap::from([("input".into(), busbar_contract::count::MAX)]),
    )
    .unwrap();
    g.budget.write(bucket).insert(bucket.into(), full);
    let result = g.record_counts_served_in_era(
        &cm,
        &k,
        "",
        "m",
        Some("p"),
        &BTreeMap::from([
            ("input".into(), Count::EPSILON),
            ("search_units".into(), Count::ONE),
        ]),
        now,
        era,
    );
    assert_eq!(result, Err(CountError::Overflow));
    assert!(!g.budget.read(&k.id).contains_key(k.id.as_str()));
    assert_eq!(
        g.budget.read(bucket)[bucket].unit_total("tokens"),
        busbar_contract::count::MAX
    );
    assert!(g.pending_metering_totals().1.is_zero());
}

/// BLOCKER 9 (FX-B8): THE REAL PORT of BASE (bd57ed6fee) unit_checkpoint_book_tests.rs::
/// recovered_index_matches_book_after_every_mutation's race (:309-339): admissions on four
/// threads run while a unit's end fails to apply on the same bucket. What BASE asserted of money
/// there carries over: every concurrent answer is an admission or the bucket's own limit refusal,
/// and the failed apply changes no count (its cell's lane counts are exactly what they were).
/// The cold path adds what the race must keep exact: every admission's request is counted once
/// on the cell (no lost update), the cap holds, and the refused end leaves no pending metering.
/// BASE's custody half (the failed end blocked D's later admissions as recovered custody, and
/// its recovered index) is mechanism the unit checkpoint book deleted (DEL6 D2): on the cold path
/// a refused end applies nothing and blocks nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_end_racing_four_admitting_threads_changes_no_count() {
    const CAP: u64 = 40;
    let g = gov().await;
    let cm = model(&[(
        "race",
        group_cfg(
            None,
            true,
            vec![limit(LimitMetric::Requests, CAP, Some(LimitWindow::Day))],
        ),
    )]);
    let k = key("vk_race_failed_end", Some("race"));
    let now = 1_700_000_000;
    let era = RawRateEra::legacy(0);
    let bucket = "group:race@day";
    // The bucket's cell already holds the most input a count can: the end's input overflows it.
    let mut full = BudgetCell::fresh(budget_window("day", now));
    full.accrue_raw(
        "m",
        era,
        &BTreeMap::from([("input".into(), busbar_contract::count::MAX)]),
    )
    .unwrap();
    g.budget.write(bucket).insert(bucket.into(), full);
    let finished = std::sync::atomic::AtomicBool::new(false);
    let admitted = std::sync::atomic::AtomicU64::new(0);
    let failed = std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| loop {
                let done = finished.load(std::sync::atomic::Ordering::SeqCst);
                match g.try_admit(&cm, &k, "", now) {
                    Ok(grant) => {
                        drop(grant);
                        admitted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    Err(refusal) => assert_blocked(refusal, "race", "requests", Some("day"), true),
                }
                if done {
                    break;
                }
            });
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
        let failed = g.record_counts_served_in_era(
            &cm,
            &k,
            "",
            "m",
            Some("p"),
            &BTreeMap::from([("input".into(), Count::EPSILON)]),
            now,
            era,
        );
        finished.store(true, std::sync::atomic::Ordering::SeqCst);
        failed
    });
    assert_eq!(failed, Err(CountError::Overflow), "the end's apply fails");
    let admitted = admitted.load(std::sync::atomic::Ordering::SeqCst);
    let map = g.budget.read(bucket);
    let cell = &map[bucket];
    assert_eq!(
        cell.unit_total("tokens"),
        busbar_contract::count::MAX,
        "a failed apply changes no count, whatever admissions race it"
    );
    assert_eq!(
        cell.requests, admitted,
        "every concurrent admission is counted once on the cell"
    );
    assert!(
        (1..=CAP).contains(&admitted),
        "the race admits, and never past the cap: {admitted}"
    );
    drop(map);
    assert!(
        g.pending_metering_totals().1.is_zero(),
        "the refused end leaves no pending metering"
    );
}

/// The pre-publish check is name-free: a report whose own class fits, but whose bucket's total
/// over ALL classes would no longer fit a Count, is refused before any bucket or meter changes,
/// whatever the classes are called.
#[tokio::test]
async fn all_class_total_overflow_leaves_every_chain_bucket_and_meter_unchanged() {
    let g = gov().await;
    let cm = model(&[(
        "full",
        group_cfg(
            None,
            true,
            vec![limit(
                LimitMetric::Requests,
                u64::MAX,
                Some(LimitWindow::Day),
            )],
        ),
    )]);
    let k = key("vk_all_class_total", Some("full"));
    let now = 1_700_000_000;
    let era = RawRateEra::legacy(0);
    let bucket = "group:full@day";
    let mut full = BudgetCell::fresh(budget_window("day", now));
    full.accrue_raw(
        "m",
        era,
        &BTreeMap::from([("widgets".into(), busbar_contract::count::MAX)]),
    )
    .unwrap();
    let before = full.lanes[0].cur.clone();
    g.budget.write(bucket).insert(bucket.into(), full);
    let result = g.record_counts_served_in_era(
        &cm,
        &k,
        "",
        "m",
        Some("p"),
        &BTreeMap::from([("gadgets".into(), Count::ONE)]),
        now,
        era,
    );
    assert_eq!(result, Err(CountError::Overflow));
    assert!(!g.budget.read(&k.id).contains_key(k.id.as_str()));
    let cells = g.budget.read(bucket);
    assert_eq!(cells[bucket].lanes.len(), 1);
    assert_eq!(
        cells[bucket].lanes[0].cur, before,
        "a refused report changes no count"
    );
    drop(cells);
    assert!(g.pending_metering_totals().1.is_zero());
}

static CLASS_PARENT_PLANE: crate::plane_driver::registry::PlaneDecl =
    crate::plane_driver::registry::PlaneDecl {
        declaration: crate::plane_driver::registry::PlaneDeclaration {
            key: "class-parent-plane",
            fallback: true,
            config_section: "streams",
            scope_kinds: &[],
            subject_noun: "stream",
            admin_noun: "stream",
            audit_kind: "stream",
            signing_domain: None,
            signing_kid_prefix: None,
            owned_config_sections: &[],
            price_optional: &[],
            billable_classes: &[
                crate::plane_driver::registry::BillableClass {
                    class: "input",
                    family: "token",
                },
                crate::plane_driver::registry::BillableClass {
                    class: "part_a",
                    family: "token",
                },
                crate::plane_driver::registry::BillableClass {
                    class: "part_b",
                    family: "token",
                },
                crate::plane_driver::registry::BillableClass {
                    class: "batch",
                    family: "token",
                },
            ],
            class_parents: &[
                busbar_contract::plane::ClassParent {
                    child: "part_a",
                    parent: "batch",
                },
                busbar_contract::plane::ClassParent {
                    child: "part_b",
                    parent: "batch",
                },
                busbar_contract::plane::ClassParent {
                    child: "batch",
                    parent: "input",
                },
            ],
            fee_units: &[],
            metric_families: &[],
            record_kinds: &[],
            required_config_sections: &[],
            trust_keys: &[],
            served_op_classes: &[],
            record_attributes: &[],
            caller_credential_refusal: None,
            metric_labels: crate::test_hooks::metric_words::FALLBACK,
            member_paths: &[],
            member_set_paths: &[],
            words: busbar_contract::member_set::MemberSetWords::CORE,
            want_keys: &[],
        },
        wire_format_names: |_| &[],
        provider_protocols: |_| &[],
        claims: |_| Vec::new(),
        admission: |_| None,
        build: |_, _| None,
        routes: None,
        openapi: None,
        hydrate: None,
        start: None,
        config_validate: None,
        named_def_list: None,
        named_def_get: None,
        registry_contains: None,
        openapi_schemas: None,
        on_swap: None,
        parse_section: None,
        parse_endpoint: None,
        lower_endpoint: None,
        build_runtime: None,
        viewer: None,
        retain_verify_gates: None,
        default_section: None,
        door: None,
    };

#[test]
fn class_parent_totals_keep_raw_ledger_and_pricing_disjoint() {
    const CHILD: &str = "BUSBAR_CLASS_PARENT_TOTALS";
    if std::env::var_os(CHILD).is_none() {
        let full = concat!(
            module_path!(),
            "::class_parent_totals_keep_raw_ledger_and_pricing_disjoint"
        );
        let (_, name) = full.split_once("::").unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    crate::plane_driver::registry::publish_planes(&[&CLASS_PARENT_PLANE]);
    // The plane declares the sum its caps count, over its own classes (`D_LEDGER_SUM`).
    crate::governance::units::install_unit_sums(vec![crate::governance::units::UnitSum {
        name: "tokens".into(),
        plane: "class-parent-plane".into(),
        fallback: true,
        classes: ["input", "part_a", "part_b", "batch"]
            .map(Box::<str>::from)
            .into(),
    }])
    .expect("the plane's sum installs");
    let counts = whole_counts(&BTreeMap::from([
        ("part_a".into(), 3),
        ("part_b".into(), 4),
    ]));
    let mut cell = BudgetCell::default();
    cell.accrue_raw("subject", RawRateEra::legacy(100), &counts)
        .unwrap();
    assert_eq!(cell.total_tier("input"), whole_count(7));
    assert_eq!(cell.total_tier("batch"), whole_count(7));
    assert_eq!(cell.unit_total("tokens"), whole_count(7));
    assert_eq!(cell.lanes[0].cur, counts);
    let mut meter = MeterCounts::request();
    meter
        .try_merge_units(counts.iter().map(|(class, n)| (class, *n)))
        .unwrap();
    assert_eq!(meter.usage_units, counts, "stored classes stay raw");
    assert!(
        !meter.usage_units.contains_key("input"),
        "the projected parent is never stored"
    );
    let series: BTreeMap<_, _> = unit_series("tokens", "subject", &counts)
        .into_iter()
        .collect();
    assert_eq!(series["input"], whole_count(7));
    assert_eq!(series["part_a"], whole_count(3));
    let foreign = format!("other{PLANE_LANE_SEP}subject");
    assert_eq!(class_total(&foreign, &counts, "input"), Ok(Count::ZERO));
    // A new era and legacy unsplit raw usage each add once to caps and the raw total.
    cell.accrue_raw(
        "subject",
        RawRateEra::legacy(200),
        &whole_counts(&BTreeMap::from([("input".into(), 2)])),
    )
    .unwrap();
    assert_eq!(cell.total_tier("input"), whole_count(9));
    assert_eq!(cell.unit_total("tokens"), whole_count(9));
    assert_eq!(cell.lanes.len(), 2);
    let overflow = BTreeMap::from([
        ("part_a".into(), Count::from_micros(i128::MAX)),
        ("part_b".into(), Count::ONE),
    ]);
    assert!(class_total("subject", &overflow, "input").is_err());
}

/// A metering entry has no fixed count member: `request` is one request and no count, and every
/// class it is given lands in `usage_units` under its own name. The destructure lists every member
/// with no rest pattern, so a count member added back fails to compile here.
#[test]
fn meter_counts_carry_every_class_by_name() {
    let MeterCounts {
        pricing,
        requests,
        usage_units,
    } = MeterCounts::request();
    assert!(pricing.is_none());
    assert_eq!(requests, 1);
    assert!(usage_units.is_empty(), "a request alone carries no count");
    let units: BTreeMap<String, Count> = [("widgets", 1), ("gadgets", 2), ("widget_points", 3)]
        .into_iter()
        .map(|(class, n)| (class.into(), whole_count(n)))
        .collect();
    let mut counts = MeterCounts::request();
    counts
        .try_merge_units(units.iter().map(|(class, n)| (class, *n)))
        .unwrap();
    assert_eq!(counts.usage_units, units, "each class under its own name");
    assert_eq!(counts.requests, 1);
}

/// A made-up class no plane declared lands in `usage_units` like any other: nothing is filed apart,
/// and a second accrual adds to it exactly.
#[test]
fn meter_made_up_class_lands_in_usage_units() {
    let units = whole_counts(&BTreeMap::from([("widgets".into(), 7)]));
    let mut counts = MeterCounts::request();
    assert!(counts.usage_units.is_empty());
    counts
        .try_merge_units(units.iter().map(|(class, n)| (class, *n)))
        .unwrap();
    assert_eq!(counts.usage_units, units);
    counts
        .try_merge_units(units.iter().map(|(class, n)| (class, *n)))
        .unwrap();
    assert_eq!(counts.usage_units["widgets"], whole_count(14));
    assert_eq!(counts.requests, 1);
}

/// MONEY (PM ruling, red first): a ledger CORRECTION reaches exactly the scoped limits its accrual
/// charged. A unit accrued on a plane-qualified set (`<instance>\x1f<set>`) charged `pool: pool-a`
/// because the serving plane declares `pool`; correcting that unit by exactly what it accrued returns
/// the scoped counter to its pre-accrual value, the other scoped counter is untouched, and a further
/// correction never takes the scoped counter below zero.
#[tokio::test]
async fn a_correction_on_a_plane_qualified_set_reaches_the_scoped_limit_its_accrual_charged() {
    use busbar_contract::member_set::MemberSetWords;
    use busbar_contract::test_units::UNIT_INPUT;
    crate::test_hooks::member_sets::bind(&[crate::test_hooks::member_sets::Described {
        key: "qp",
        fallback: false,
        root_term: "pools",
        words: MemberSetWords {
            set: "pool",
            sets: "pools",
            member: "model",
            members: "models",
        },
        scope_kinds: &["pool"],
        member_paths: &["/models/*"],
        member_set_paths: &["/*"],
    }]);
    let qualified = format!("qp{}pool-a", busbar_kernel_ledger::cost::PLANE_LANE_SEP);
    let g = gov().await;
    let limits = vec![
        limit(LimitMetric::Budget, 100_000, Some(LimitWindow::Day)),
        pooled(LimitMetric::Budget, 100_000, LimitWindow::Day, "pool-a"),
        pooled(LimitMetric::Budget, 100_000, LimitWindow::Day, "pool-b"),
    ];
    let cm = model_with_card(
        &[("q64c", group_cfg(None, true, limits))],
        0,
        &[("m", 2_500, 0)],
    );
    let k = key("vk_q64_qualified", Some("q64c"));
    g.core_store()
        .unwrap()
        .identity()
        .put_key(&k)
        .await
        .expect("key persists");
    let now = crate::store::now();
    let read = || q64_read(&g, &cm, &k, "q64c", now);
    // What pool-b and pool-a hold before the unit: one earlier accrual each.
    let capture = seam::capture();
    g.record_usage(&cm, &k, &qualified, "m", &toks(1_000_000, 0), now);
    g.record_usage(&cm, &k, "pool-b", "m", &toks(1_000_000, 0), now);
    metered(&g, &k.id, "m", 2_000_000, now).await;
    // Each read is [key, group-wide, pool-a, pool-b] as (spend cents, input tokens). An empty lane
    // gauge reads 0 tokens, and every message prints all four reads, so a red shows which is empty.
    let before = read().await;
    assert_eq!(
        before[2],
        (250, 1_000_000),
        "before: the earlier accrual on the qualified set charged pool-a; reads {before:?}"
    );
    assert_eq!(
        before[3],
        (250, 1_000_000),
        "before: the unqualified accrual charged pool-b; reads {before:?}"
    );

    // The unit: accrued on the qualified set, then corrected by exactly what it accrued.
    g.record_usage(&cm, &k, &qualified, "m", &toks(200_000, 0), now);
    metered(&g, &k.id, "m", 200_000, now).await;
    let accrued = read().await;
    assert_eq!(
        accrued[2],
        (300, 1_200_000),
        "accrued: the unit on the qualified set charged pool-a; reads {accrued:?}"
    );
    assert_eq!(
        accrued[3], before[3],
        "accrued: and not pool-b; reads {accrued:?}"
    );

    let correct = async |input: i64| {
        let delta = BTreeMap::from([(UNIT_INPUT.to_string(), input)]);
        let adjustment = super::Adjustment {
            key_id: &k.id,
            set: &qualified,
            lane: "m",
            entry_era: era_now(),
            entry_id: None,
            rate_card_epoch_ms: now * 1_000,
            delta: &delta,
            now,
        };
        g.adjust_usage_async(&cm, &adjustment)
            .await
            .expect("the store reads")
            .expect("the correction applies");
    };
    let mut writer = money_writer(&g).await;
    while_flushing(correct(-200_000), &mut writer, &capture).await;
    let corrected = read().await;
    assert_eq!(
        corrected[2], before[2],
        "corrected: the correction returned pool-a to its pre-accrual value; reads {corrected:?}"
    );
    assert_eq!(
        corrected[3], before[3],
        "corrected: pool-b is untouched; reads {corrected:?}"
    );
    assert_eq!(
        corrected[1], before[1],
        "corrected: the group-wide bucket returned to its pre-accrual value; reads {corrected:?}"
    );

    // Corrections down to nothing: pool-a reaches zero and never goes below it.
    correct(-1_000_000).await;
    let spent = g
        .derived_bucket_usage_async(&cm, "group:q64c@day#pool:pool-a", "day", true, now)
        .await
        .unwrap()
        .spend_cents;
    assert_eq!(spent, 0, "pool-a corrected to nothing reads zero");
    let zeroed = read().await;
    assert_eq!(
        zeroed[2],
        (0, 0),
        "zeroed: pool-a corrected to nothing reads zero spend and tokens; reads {zeroed:?}"
    );
    assert_eq!(
        zeroed[3], before[3],
        "zeroed: pool-b is untouched; reads {zeroed:?}"
    );
    // A correction past what pool-a holds never takes it below zero, and the clamped remainder is
    // reported, never silently dropped: the engine refuses it whole (`Exceeds`, or `Unplaced` when
    // the corrected-to-nothing row is gone) and moves nothing.
    let delta = BTreeMap::from([(UNIT_INPUT.to_string(), -200_000i64)]);
    let past = super::Adjustment {
        key_id: &k.id,
        set: &qualified,
        lane: "m",
        entry_era: era_now(),
        entry_id: None,
        rate_card_epoch_ms: now * 1_000,
        delta: &delta,
        now,
    };
    match g
        .adjust_usage_async(&cm, &past)
        .await
        .expect("the store reads")
    {
        Err(super::AdjustRefused::Exceeds { .. } | super::AdjustRefused::Unplaced { .. }) => {}
        other => panic!(
            "clamped: a correction past what pool-a holds is refused (Exceeds or Unplaced), got \
             {other:?}"
        ),
    }
    let spent = g
        .derived_bucket_usage_async(&cm, "group:q64c@day#pool:pool-a", "day", true, now)
        .await
        .unwrap()
        .spend_cents;
    assert!(spent >= 0, "pool-a never goes below zero: {spent}");
    let clamped = read().await;
    assert_eq!(
        clamped, zeroed,
        "clamped: the refused correction moved nothing; reads {clamped:?}"
    );
    assert_eq!(
        clamped[3], before[3],
        "clamped: pool-b is still untouched; reads {clamped:?}"
    );
    // Not covered here: a correction made before an upgrade is not replayed. No cheap fixture in
    // this file drives one store across an upgrade.
    drop(capture);
}

/// A nested child shares its parent's admission: it took no request count of its own, so a child
/// that ends refused before it ran has no request to give back. Today its end releases the
/// PARENT's request count (`PlaneMoney::settle_removed` calls `release_request` with the child's
/// copy of the parent's charge), so one admitted request that ran is released by each child that
/// never ran, and the window's requests limit admits a request it must refuse.
#[tokio::test]
async fn a_refused_nested_child_does_not_release_its_running_parents_request_count() {
    use crate::plane_driver::port::PortSeat;
    use crate::plane_driver::port_billing::{end_of, Admit, PortBilling};
    use crate::plane_driver::{EndPost, PlaneMoney};
    use crate::teller::{Ended, UnitCtx};
    use std::sync::Arc;

    struct Posted;
    impl EndPost for Posted {
        fn post(&self, _: &UnitCtx, _: Ended) {}
    }

    let gov = Arc::new(gov().await);
    let cost = Arc::new(model_with_card(
        &[(
            "g",
            group_cfg(
                None,
                true,
                vec![limit(LimitMetric::Requests, 1, Some(LimitWindow::Day))],
            ),
        )],
        0,
        &[],
    ));
    let money = Arc::new(PlaneMoney::new(Arc::clone(&gov), Arc::new(Posted)));
    let billing = PortBilling::new(
        Arc::clone(&money),
        Arc::clone(&gov),
        Arc::new(crate::door::UnitKeyMint::default()),
        Arc::new(crate::plane_driver::CoreAudit),
    );
    let k = Arc::new(key("vk_widgets", Some("g")));
    let now = 1_700_000_000;
    let admit = || Admit {
        lane: PortSeat::instance_lane("widgets"),
        fee_units: busbar_kernel_ledger::cost::FeeUnits::NONE,
        classes: Arc::from(vec!["widgets".to_string()]),
        key: Arc::clone(&k),
        cost: Arc::clone(&cost),
        arrived: now,
    };

    let parent = billing
        .open(admit())
        .expect("the first request is within the limit");
    let child = billing
        .child(
            parent.ctx.key,
            &k,
            &PortSeat::instance_lane("gadgets"),
            Arc::from(vec!["gadgets".to_string()]),
        )
        .expect("a child nests under the live parent");
    // The child is refused before it runs, as a nest whose spend cap cannot be set settles.
    billing.settle(child.ctx.key, end_of(503, false));
    // The parent ran: its request stays counted.
    billing.settle(parent.ctx.key, end_of(200, true));
    assert_eq!(money.open_units(), 0);

    assert_blocked(
        billing
            .open(admit())
            .err()
            .expect("the parent's request still holds the window's only request slot"),
        "g",
        "requests",
        Some("day"),
        true,
    );
}

/// The billing rig the nested-child request-count tests below share: one group `g` with one
/// requests limit, a plane money and its port billing on one governor.
struct NestRig {
    gov: std::sync::Arc<GovState>,
    cost: std::sync::Arc<CostBasis>,
    money: std::sync::Arc<crate::plane_driver::PlaneMoney>,
    billing: crate::plane_driver::port_billing::PortBilling,
    key: std::sync::Arc<VirtualKey>,
}

struct NestPosted;
impl crate::plane_driver::EndPost for NestPosted {
    fn post(&self, _: &crate::teller::UnitCtx, _: crate::teller::Ended) {}
}

impl NestRig {
    async fn new(amount: u64, per: LimitWindow) -> Self {
        use std::sync::Arc;
        let gov = Arc::new(gov().await);
        let cost = Arc::new(model_with_card(
            &[(
                "g",
                group_cfg(
                    None,
                    true,
                    vec![limit(LimitMetric::Requests, amount, Some(per))],
                ),
            )],
            0,
            &[],
        ));
        let money = Arc::new(crate::plane_driver::PlaneMoney::new(
            Arc::clone(&gov),
            Arc::new(NestPosted),
        ));
        let billing = crate::plane_driver::port_billing::PortBilling::new(
            Arc::clone(&money),
            Arc::clone(&gov),
            Arc::new(crate::door::UnitKeyMint::default()),
            Arc::new(crate::plane_driver::CoreAudit),
        );
        let key = Arc::new(key("vk_widgets", Some("g")));
        Self {
            gov,
            cost,
            money,
            billing,
            key,
        }
    }

    fn open(&self, now: u64) -> crate::plane_driver::port::Unit {
        self.billing
            .open(crate::plane_driver::port_billing::Admit {
                lane: crate::plane_driver::port::PortSeat::instance_lane("widgets"),
                fee_units: busbar_kernel_ledger::cost::FeeUnits::NONE,
                classes: std::sync::Arc::from(vec!["widgets".to_string()]),
                key: std::sync::Arc::clone(&self.key),
                cost: std::sync::Arc::clone(&self.cost),
                arrived: now,
            })
            .expect("the request is within the limit")
    }

    fn child(&self, parent: &crate::plane_driver::port::Unit) -> crate::plane_driver::port::Unit {
        self.billing
            .child(
                parent.ctx.key,
                &self.key,
                &crate::plane_driver::port::PortSeat::instance_lane("gadgets"),
                std::sync::Arc::from(vec!["gadgets".to_string()]),
            )
            .expect("a child nests under the live parent")
    }

    /// The group bucket's live request count.
    fn requests(&self) -> u64 {
        let bucket = self.cost.groups()[0].buckets[0].bucket_id.as_str();
        self.gov.budget.read(bucket)[bucket].requests
    }

    /// What the group bucket's parked debt for `window` holds in requests (`None`: nothing parked).
    fn parked_requests(&self, window: u64) -> Option<i128> {
        let bucket = self.cost.groups()[0].buckets[0].bucket_id.as_str();
        self.gov.budget.read(bucket)[bucket]
            .rolled
            .iter()
            .find(|(at, _)| *at == window)
            .map(|(_, debt)| debt.requests)
    }
}

/// A parent refused before it ran gives its own request back; a refused child of it gives
/// nothing back. Two admitted requests (the refused parent and another that ran) end at one.
#[tokio::test]
async fn a_refused_parent_with_a_refused_child_releases_its_request_exactly_once() {
    use crate::plane_driver::port_billing::end_of;
    let r = NestRig::new(10, LimitWindow::Day).await;
    let now = 1_700_000_000;
    let parent = r.open(now);
    let other = r.open(now);
    let child = r.child(&parent);
    assert_eq!(r.requests(), 2, "precondition: two admitted requests");
    r.billing.settle(child.ctx.key, end_of(503, false));
    r.billing.settle(parent.ctx.key, end_of(503, false));
    r.billing.settle(other.ctx.key, end_of(200, true));
    assert_eq!(r.money.open_units(), 0);
    assert_eq!(
        r.requests(),
        1,
        "the refused parent released its one request once; the request that ran stays counted"
    );
}

/// Any number of refused children of one running parent leave its one request counted.
#[tokio::test]
async fn n_refused_children_of_a_running_parent_leave_its_request_counted() {
    use crate::plane_driver::port_billing::end_of;
    let r = NestRig::new(10, LimitWindow::Day).await;
    let now = 1_700_000_000;
    let parent = r.open(now);
    let children: Vec<_> = (0..5).map(|_| r.child(&parent)).collect();
    for child in &children {
        r.billing.settle(child.ctx.key, end_of(503, false));
    }
    r.billing.settle(parent.ctx.key, end_of(200, true));
    assert_eq!(r.money.open_units(), 0);
    assert_eq!(
        r.requests(),
        1,
        "the parent ran: its one request stays counted"
    );
}

/// A child refused after its parent's window rolled parks no request debt into the rolled window:
/// the rolled window's parked requests are what they were before the child ended.
#[tokio::test]
async fn a_refused_child_after_the_window_rolled_parks_no_request_debt() {
    use crate::plane_driver::port_billing::end_of;
    let r = NestRig::new(10, LimitWindow::Minute).await;
    let now = 1_700_000_000;
    let old = budget_window("minute", now);
    let parent = r.open(now);
    let child = r.child(&parent);
    // A request in the next minute rolls the group's cell past the parent's window.
    let later = r.open(old + 60);
    let parked = r.parked_requests(old);
    r.billing.settle(child.ctx.key, end_of(503, false));
    assert_eq!(
        r.parked_requests(old),
        parked,
        "the refused child parked nothing into the parent's rolled window"
    );
    r.billing.settle(parent.ctx.key, end_of(200, true));
    r.billing.settle(later.ctx.key, end_of(200, true));
    assert_eq!(r.parked_requests(old), parked);
    assert_eq!(
        r.requests(),
        1,
        "the later minute holds only its own request"
    );
}

/// Many refused children of one parent end on their own threads while the parent ends on
/// another: whatever the interleaving, the parent's request count is released by nobody but its
/// owner, so after every round the window holds exactly one request per running parent.
#[tokio::test]
async fn refused_children_racing_their_parents_end_leave_the_request_count_exact() {
    use crate::plane_driver::port_billing::end_of;
    const ROUNDS: u64 = 16;
    const CHILDREN: usize = 8;
    let r = NestRig::new(10_000, LimitWindow::Day).await;
    let now = 1_700_000_000;
    for round in 1..=ROUNDS {
        let parent = r.open(now);
        let children: Vec<_> = (0..CHILDREN).map(|_| r.child(&parent).ctx.key).collect();
        let parent = parent.ctx.key;
        let start = std::sync::Barrier::new(CHILDREN + 1);
        std::thread::scope(|scope| {
            for &child in &children {
                let (billing, start) = (&r.billing, &start);
                scope.spawn(move || {
                    start.wait();
                    billing.settle(child, end_of(503, false));
                });
            }
            let (billing, start) = (&r.billing, &start);
            scope.spawn(move || {
                start.wait();
                billing.settle(parent, end_of(200, true));
            });
        });
        assert_eq!(r.money.open_units(), 0);
        assert_eq!(
            r.requests(),
            round,
            "round {round}: each running parent's request stays counted exactly once"
        );
    }
}

/// An accounting store that cannot be read is an outage, never a quota fact: whatever the key's
/// chain holds (here a group with a spend budget), every store read error refuses the admission
/// as `AccountingUnavailable`, fail closed, naming no group, no budget and no wait. Never the
/// chain's budget refusal, never a missing group.
#[tokio::test]
async fn an_unreadable_accounting_store_refuses_unavailable_never_a_budget() {
    use busbar_contract::persistence::{
        BackendInfo, Call, ClockObservation, CommitKey, DatasetId, Decision, Failure, Page,
        PersistenceBackend, PreparedCandidate, Read, ReadResult, Scan,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    /// The in-tree store, whose every read fails once `down` is set.
    struct Unreadable {
        inner: Arc<dyn PersistenceBackend>,
        down: AtomicBool,
    }
    impl PersistenceBackend for Unreadable {
        fn info(&self) -> BackendInfo {
            self.inner.info()
        }
        fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
            if self.down.load(Ordering::SeqCst) {
                return Box::pin(async { Err(Failure::Unavailable) });
            }
            self.inner.read(request)
        }
        fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
            self.inner.scan(request)
        }
        fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
            self.inner.clock(dataset)
        }
        fn commit(&self, prepared: PreparedCandidate, key: CommitKey) -> Call<'_, Decision> {
            self.inner.commit(prepared, key)
        }
    }

    let backend = Arc::new(Unreadable {
        inner: crate::real_store::native_backend().await,
        down: AtomicBool::new(false),
    });
    let shared: Arc<dyn PersistenceBackend> = backend.clone();
    let g = GovState::new_with_core(crate::real_store::core_over(shared).await, None, None)
        .await
        .expect("native Store constructs");
    let cm = model(&[(
        "g",
        group_cfg(
            None,
            true,
            vec![limit(LimitMetric::Budget, 1_000, Some(LimitWindow::Day))],
        ),
    )]);
    let k = key("vk_store_down", Some("g"));

    backend.down.store(true, Ordering::SeqCst);
    let refused = g
        .check_observation_admission(
            &cm,
            &k,
            "",
            busbar_kernel_ledger::cost::FeeUnits::EVERY,
            1_700_000_000,
        )
        .await;
    // Read by its name, so this test builds before the variant exists (red-proof).
    assert_eq!(
        format!("{refused:?}"),
        "Err(AccountingUnavailable)",
        "a store read error is AccountingUnavailable, never the budget's refusal"
    );
}
/// The coalesce warning is reported at most once per 60 s: 59.999999999 s after the last report it waits, at
/// exactly 60 s it is due.
#[tokio::test]
async fn coalesce_warn_window_fires_at_its_published_value() {
    assert_eq!(COALESCE_WARN_WINDOW, std::time::Duration::from_secs(60));
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let pending = PendingMetering::new();
    accrue_cells(&pending, 1, 0, MAX_PENDING_METERING_PER_SHARD + 1);
    let t0 = 1_000_000_000_000u64;
    assert_eq!(pending.report_coalesced(t0, false), Some(1));
    accrue_cells(&pending, 2, MAX_PENDING_METERING_PER_SHARD + 1, 1);
    assert_eq!(
        pending.report_coalesced(t0 + 60_000_000_000 - 1, false),
        None,
        "one tick short of 60 s: not reported"
    );
    assert_eq!(
        pending.report_coalesced(t0 + 60_000_000_000, false),
        Some(1),
        "at exactly 60 s: reported"
    );
}

/// A metering row is bucketed by UTC day: the last second of a day is still that day, the next second is due
/// for the next bucket.
#[test]
fn metering_bucket_secs_holds_at_its_boundary() {
    assert_eq!(METERING_BUCKET_SECS, 86_400);
    assert_eq!(metering_bucket(86_400 - 1), 0);
    assert_eq!(metering_bucket(86_400), 86_400);
    assert_eq!(metering_bucket(2 * 86_400 - 1), 86_400);
    assert_eq!(metering_bucket(2 * 86_400), 2 * 86_400);
}

/// A day window is 86_400 s: the window of second 86_399 is still the first, 86_400 starts the next.
#[test]
fn secs_per_day_admits_n_and_refuses_n_plus_one() {
    assert_eq!(
        SECS_PER_DAY,
        busbar_plugin_sdk::date::SECS_PER_DAY.unsigned_abs()
    );
    assert_eq!(SECS_PER_DAY, 86_400);
    assert_eq!(budget_window(WINDOW_DAY, 86_400 - 1), 0);
    assert_eq!(budget_window(WINDOW_DAY, 86_400), 86_400);
    assert_eq!(window_end(WINDOW_DAY, 86_400 - 1), Some(86_400));
    assert_eq!(window_end(WINDOW_DAY, 86_400), Some(2 * 86_400));
}

fn dated_usage() -> UsageDelta {
    UsageDelta {
        requests: 1,
        billable_requests: 1,
        lanes: vec![busbar_contract::records::LaneTokensDelta {
            scale: 6,
            lane: "model".into(),
            usage_units: BTreeMap::from([("input".into(), 1)]),
        }],
    }
}

/// The retention sweep keeps dated usage windows for 31 days: a window 10 minutes inside the horizon survives
/// the purge, one 10 minutes past it is deleted (the purge reads the wall clock, so the check is bracketed).
#[tokio::test]
async fn usage_window_horizon_secs_holds_at_its_boundary() {
    assert_eq!(USAGE_WINDOW_HORIZON_SECS, 31 * SECS_PER_DAY);
    assert_eq!(USAGE_WINDOW_HORIZON_SECS, 2_678_400);
    let store = crate::real_store::core().await;
    let gov = GovState::new_with_core(store.clone(), None, None)
        .await
        .expect("native Store constructs");
    let edge = crate::store::now() - USAGE_WINDOW_HORIZON_SECS;
    let (past, inside) = (edge - 600, edge + 600);
    store
        .ledger()
        .add_usage_batch_deduped(
            busbar_contract::records::OpId::from_parts(9, 1),
            &[("b", past, dated_usage()), ("b", inside, dated_usage())],
        )
        .await
        .expect("seed two windows");
    purge_usage_windows(&gov).await;
    assert_eq!(
        store.ledger().get_usage("b", past).await.unwrap().requests,
        0
    );
    assert_eq!(
        store
            .ledger()
            .get_usage("b", inside)
            .await
            .unwrap()
            .requests,
        1
    );
}

/// The retention purge runs once an hour: with the clock paused, a window seeded past the horizon after the
/// boot purge survives until the tick that lands exactly 3600 s after the loop started, and not a tick before.
#[tokio::test(start_paused = true)]
async fn usage_purge_every_is_exactly_its_published_value() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;
    assert_eq!(USAGE_PURGE_EVERY, Duration::from_secs(60 * 60));
    let store = crate::real_store::core().await;
    let gov = Arc::new(
        GovState::new_with_core(store.clone(), None, None)
            .await
            .expect("native Store constructs"),
    );
    let entered = Arc::new(AtomicU64::new(0));
    let hook: crate::core_watch::Tick = {
        let entered = Arc::clone(&entered);
        Box::new(move || {
            entered.fetch_add(1, Ordering::SeqCst);
        })
    };
    let (stop, stopped) = tokio::sync::broadcast::channel::<()>(1);
    let flusher = tokio::spawn(run_budget_flusher(
        Arc::clone(&gov),
        stopped,
        None,
        None,
        Some(hook),
    ));
    // Let the loop start (its boot purge and the interval's creation) before any time moves.
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
    let passes = |want: u64| {
        let entered = Arc::clone(&entered);
        async move {
            for _ in 0..200_000 {
                if entered.load(Ordering::SeqCst) >= want {
                    return;
                }
                tokio::task::yield_now().await;
            }
            panic!("the flusher did not reach pass {want}");
        }
    };
    let flush = Duration::from_millis(crate::limits::usage_flush_interval_ms());
    tokio::time::advance(flush).await;
    passes(1).await;
    // A window long past the horizon, seeded after the boot purge.
    store
        .ledger()
        .add_usage_batch_deduped(
            busbar_contract::records::OpId::from_parts(9, 2),
            &[("b", 1, dated_usage())],
        )
        .await
        .expect("seed an old window");
    let old = || async { store.ledger().get_usage("b", 1).await.unwrap().requests };
    assert_eq!(old().await, 1);
    // One flush interval short of 3600 s since the loop started: the purge has not run.
    tokio::time::advance(Duration::from_secs(3600) - flush - flush).await;
    passes(2).await;
    for _ in 0..500 {
        tokio::task::yield_now().await;
    }
    assert_eq!(old().await, 1, "one interval short of an hour: not purged");
    // Exactly 3600 s after the loop started: the next pass purges.
    tokio::time::advance(flush).await;
    let mut purged = false;
    for _ in 0..200_000 {
        if old().await == 0 {
            purged = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(purged, "at exactly an hour the purge ran");
    stop.send(()).expect("the flusher listens for its stop");
    let _ = flusher.await;
}

#[tokio::test]
async fn an_accrual_for_a_deleted_group_credits_the_key_bucket_only_and_logs_busbar_8007() {
    #[derive(Clone, Default)]
    struct Said(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Said {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let g = gov().await;
    let cm = model(&[]);
    let k = key("vk_orphan", Some("deleted-group"));
    let now = 1_700_000_000;
    let said = Said::default();
    let writer = said.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        g.record_usage(&cm, &k, "", "m", &toks(500, 0), now);
    });
    let text = String::from_utf8(said.0.lock().unwrap().clone()).unwrap();
    assert_eq!(text.matches("diag=BUSBAR-8007").count(), 1, "{text:?}");
    assert!(text.contains("deleted-group"), "{text:?}");
    let own = g
        .derived_bucket_usage_async(&cm, "vk_orphan", super::WINDOW_TOTAL, true, now)
        .await
        .unwrap();
    assert_eq!(
        own.unit_count("tokens").whole_for_test(),
        500,
        "the key's own bucket is credited"
    );
}
