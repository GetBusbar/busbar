// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Admission against a BUDGET OF A UNIT (`{ budget: N, of: <unit>, per: <window> }`, design c3):
//! the hard mode of a count cap, built through the limit grammar. SETTLE-ONLY until the estimate
//! is reserved (row S7): the unit of work whose settled count crosses the cap completes and the
//! next admission is refused, as a budget (metric word `budget`, the unit named in `of`), with the
//! money budget's status, reason and wait.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use busbar_kernel_ledger::cost::PLANE_LANE_SEP;

use crate::config::groups::{GroupCfg, LimitCfg};
use crate::cost::CostBasis;
use crate::governance::units::{install_unit_sums, UnitSum};
use crate::governance::{GovState, LimitBlocked, VirtualKey};

/// The plane that declares the sum, and one that ledgers classes of the same names but declares
/// no sum.
const OWN_PLANE: &str = "b2-unit-budget-own";
const OTHER_PLANE: &str = "b2-unit-budget-other";
const SUM: &str = "widget_points";
/// 2023-11-14 22:13:20 UTC: mid-month.
const NOW: u64 = 1_700_000_000;

fn install_fixture() {
    install_unit_sums(vec![UnitSum {
        name: SUM.into(),
        plane: OWN_PLANE.into(),
        fallback: false,
        classes: vec!["widgets".into(), "gadgets".into()].into_boxed_slice(),
    }])
    .expect("the fixture sum installs");
}

fn lane(plane: &str) -> String {
    format!("{plane}{PLANE_LANE_SEP}line-1")
}

async fn gov() -> GovState {
    GovState::new_with_core(crate::real_store::core().await, None, None)
        .await
        .expect("native Store constructs")
}

fn limit(yaml: &str) -> LimitCfg {
    busbar_contract::yaml::from_str(yaml).expect("the limit parses")
}

/// Group `g` with `limits` (one limit map each), resolved as the rates are.
fn rates(limits: &[String]) -> CostBasis {
    let mut groups = BTreeMap::new();
    groups.insert(
        "g".to_string(),
        GroupCfg {
            parent: None,
            enabled: true,
            limits: limits.iter().map(|yaml| limit(yaml)).collect(),
            ..Default::default()
        },
    );
    CostBasis::resolve_parts(None, 0, &groups)
}

fn monthly_budget(cap: u64) -> CostBasis {
    rates(&[format!("{{ budget: {cap}, of: {SUM}, per: month }}")])
}

fn key(id: &str) -> VirtualKey {
    VirtualKey {
        id: id.to_string(),
        generation_hash: format!("h:{id}"),
        name: id.to_string(),
        allowed_scopes: None,
        enabled: true,
        created_at: 0,
        group: Some("g".to_string()),
        labels: BTreeMap::new(),
        expires_at: None,
        deleted_at: None,
        revision: 1,
        ..Default::default()
    }
}

fn counts(pairs: &[(&str, u64)]) -> BTreeMap<String, u64> {
    pairs.iter().map(|(c, n)| (c.to_string(), *n)).collect()
}

fn month_wait(now: u64) -> Option<u64> {
    crate::governance::window_end("month", now).map(|end| end.saturating_sub(now).max(1))
}

/// The refusal of the monthly budget of the fixture sum on group `g`, at `now`.
fn dry_monthly(now: u64) -> LimitBlocked {
    LimitBlocked::Limit {
        group: busbar_contract::kept::Text::fixed("g"),
        metric: "budget",
        window: Some("month"),
        scope: None,
        downgrade_to: None,
        retry_after: month_wait(now),
        of: Some(SUM),
    }
}

#[test]
fn a_bucket_with_only_a_unit_budget_is_capped_and_holds_no_money_budget() {
    install_fixture();
    let cm = rates(&[
        format!("{{ budget: 500, of: {SUM}, per: month }}"),
        format!("{{ budget: 100, of: {SUM}, per: month, on_exhaustion: finish }}"),
    ]);
    let bucket = &cm.groups()[0].buckets[0];
    assert_eq!(bucket.budget_cap, None, "a budget of a unit is never money");
    assert!(bucket.unit_caps.is_empty(), "nor a soft count cap");
    assert_eq!(bucket.unit_budgets.len(), 1, "one budget per unit name");
    let budget = &bucket.unit_budgets[0];
    assert_eq!(budget.unit, SUM);
    assert_eq!(budget.cap, 100, "the minimum cap governs");
    assert!(budget.finish, "with the governing limit's finish fact");
    assert!(
        !bucket.budget_finish,
        "the money budget's finish fact is untouched"
    );
    assert!(cm.bucket_enforces_a_cap(&crate::cost::group_bucket_id("g", "month", None)));
}

#[tokio::test]
async fn a_monthly_unit_budget_refuses_the_next_admission_once_the_settled_count_reaches_it() {
    install_fixture();
    let g = gov().await;
    let cm = monthly_budget(100);
    let k = key("vk_unit_budget");
    let own = lane(OWN_PLANE);

    g.try_admit(&cm, &k, "", NOW).expect("nothing ledgered yet");
    g.record_usage(
        &cm,
        &k,
        "",
        &own,
        &counts(&[("widgets", 60), ("gadgets", 39)]),
        NOW,
    );
    g.try_admit(&cm, &k, "", NOW)
        .expect("99 of 100: both member classes count, still under");
    // The unit of work admitted at 99 settles past the cap: it completed (settle-only).
    g.record_usage(&cm, &k, "", &own, &counts(&[("gadgets", 5)]), NOW);
    let refused = g.try_admit(&cm, &k, "", NOW).unwrap_err();
    assert_eq!(refused, dry_monthly(NOW));
    // A counted unit (its route charges no money) is refused too: the budget counts the unit.
    assert_eq!(
        g.try_admit_route(
            &cm,
            &k,
            "",
            NOW,
            None,
            busbar_kernel_ledger::cost::FeeUnits::NONE,
            false,
            &[]
        )
        .unwrap_err(),
        dry_monthly(NOW)
    );
    // A native child of the key is refused by the same rule.
    assert_eq!(g.budget_spent(&cm, &k, "", NOW), Some(dry_monthly(NOW)));
}

/// The refusal of a budget of a unit is the money budget's refusal: the same status, reason and
/// wait; the text names the unit, and the money text is unchanged.
#[test]
fn a_dry_unit_budget_is_answered_exactly_as_a_dry_money_budget_but_names_its_unit() {
    let unit = dry_monthly(NOW);
    let LimitBlocked::Limit {
        group,
        metric,
        window,
        scope,
        downgrade_to,
        retry_after,
        ..
    } = unit.clone()
    else {
        unreachable!("built as a limit refusal")
    };
    let money = LimitBlocked::Limit {
        group,
        metric,
        window,
        scope,
        downgrade_to,
        retry_after,
        of: None,
    };
    let (unit_status, unit_kind, unit_text, unit_wait) = crate::ingress::limit_refusal("", &unit);
    let (money_status, money_kind, money_text, money_wait) =
        crate::ingress::limit_refusal("", &money);
    assert_eq!(unit_status, money_status);
    assert_eq!(unit_kind, money_kind);
    assert_eq!(
        unit_kind,
        busbar_contract::protocol::KIND_INSUFFICIENT_QUOTA
    );
    assert_eq!(unit_wait, money_wait);
    assert!(
        money_text.contains("(group 'g' budget per month exhausted)"),
        "{money_text}"
    );
    assert!(
        unit_text.contains("(group 'g' budget of widget_points per month exhausted)"),
        "{unit_text}"
    );
    assert_eq!(unit_text.replace(" of widget_points", ""), money_text);
}

#[tokio::test]
async fn a_unit_budget_counts_nothing_of_another_planes_lane() {
    install_fixture();
    let g = gov().await;
    let cm = monthly_budget(100);
    let k = key("vk_unit_budget_other_plane");

    g.record_usage(
        &cm,
        &k,
        "",
        &lane(OTHER_PLANE),
        &counts(&[("widgets", 1_000), ("gadgets", 1_000)]),
        NOW,
    );
    g.try_admit(&cm, &k, "", NOW)
        .expect("another plane's widgets and gadgets do not count toward the sum");
    g.record_usage(
        &cm,
        &k,
        "",
        &lane(OWN_PLANE),
        &counts(&[("sprockets", 1_000)]),
        NOW,
    );
    g.try_admit(&cm, &k, "", NOW)
        .expect("a class outside the sum does not count toward it");
    g.record_usage(
        &cm,
        &k,
        "",
        &lane(OWN_PLANE),
        &counts(&[("widgets", 100)]),
        NOW,
    );
    assert_eq!(g.try_admit(&cm, &k, "", NOW).unwrap_err(), dry_monthly(NOW));
}

#[tokio::test]
async fn a_unit_budget_is_dry_until_its_calendar_month_rolls() {
    install_fixture();
    let g = gov().await;
    let cm = monthly_budget(10);
    let k = key("vk_unit_budget_month");
    let next_month = crate::governance::window_end("month", NOW).expect("a month ends");
    assert_eq!(
        crate::governance::budget_window("month", next_month),
        next_month,
        "the month's end is the next month's first second"
    );

    g.record_usage(
        &cm,
        &k,
        "",
        &lane(OWN_PLANE),
        &counts(&[("widgets", 10)]),
        NOW,
    );
    assert_eq!(g.try_admit(&cm, &k, "", NOW).unwrap_err(), dry_monthly(NOW));
    let last_second = next_month - 1;
    assert_eq!(
        g.try_admit(&cm, &k, "", last_second).unwrap_err(),
        dry_monthly(last_second),
        "still dry in the month's last second, waiting one second"
    );
    g.try_admit(&cm, &k, "", next_month)
        .expect("the next calendar month counts nothing");
}

#[tokio::test]
async fn a_dry_unit_budget_downgrades_as_a_dry_money_budget_does() {
    crate::tests::bind_llm_plane();
    install_fixture();
    let g = gov().await;
    let cm = rates(&[format!(
        "{{ budget: 10, of: {SUM}, per: day, pool: a, on_exhaust: downgrade, downgrade_to: b }}"
    )]);
    let k = key("vk_unit_budget_downgrade");

    assert_eq!(
        g.budget_downgrade(
            &cm,
            &k,
            "",
            "a",
            busbar_kernel_ledger::cost::FeeUnits::EVERY,
            NOW
        ),
        None,
        "not dry"
    );
    g.record_usage(
        &cm,
        &k,
        "a",
        &lane(OWN_PLANE),
        &counts(&[("widgets", 10)]),
        NOW,
    );
    let downgrade = g.budget_downgrade(
        &cm,
        &k,
        "",
        "a",
        busbar_kernel_ledger::cost::FeeUnits::EVERY,
        NOW,
    );
    assert_eq!(downgrade.as_deref(), Some("b"), "dry: re-admit through `b`");
    match g.try_admit(&cm, &k, "a", NOW).unwrap_err() {
        LimitBlocked::Limit {
            metric,
            of,
            scope,
            downgrade_to,
            ..
        } => {
            assert_eq!(metric, "budget");
            assert_eq!(of, Some(SUM));
            assert_eq!(scope.as_deref(), Some("a"));
            assert_eq!(downgrade_to.as_deref(), Some("b"));
        }
        other => panic!("expected the budget of the unit to block, got {other:?}"),
    }
    g.try_admit(&cm, &k, "b", NOW)
        .expect("the scope downgraded to is outside the scoped budget");
}

/// A budget of a unit and a money budget on one bucket: each is judged; the unit's is judged
/// first and the money budget is untouched by it.
#[tokio::test]
async fn a_unit_budget_beside_a_money_budget_leaves_the_money_budget_its_own() {
    install_fixture();
    let g = gov().await;
    let cm = rates(&[
        "{ budget: 1000000, per: month }".to_string(),
        format!("{{ budget: 10, of: {SUM}, per: month }}"),
    ]);
    let bucket = &cm.groups()[0].buckets[0];
    assert_eq!(bucket.budget_cap, Some(1_000_000));
    assert_eq!(bucket.unit_budgets.len(), 1);
    let k = key("vk_unit_budget_beside_money");
    g.try_admit(&cm, &k, "", NOW).expect("neither is dry");
    g.record_usage(
        &cm,
        &k,
        "",
        &lane(OWN_PLANE),
        &counts(&[("widgets", 10)]),
        NOW,
    );
    assert_eq!(g.try_admit(&cm, &k, "", NOW).unwrap_err(), dry_monthly(NOW));
}

/// The settle-only bound of a budget of a unit under concurrency: counts land after the call, so
/// the budget refuses the NEXT admission once the ledger reaches it. Sixteen threads admit while
/// one posts usage. An admission that began after the post reaching the cap had returned (the
/// writer's flag was already set when the admission started) must be refused: the post publishes
/// the cell under the shard guard before it returns, and admission reads it under the same guard.
#[tokio::test]
async fn a_unit_budget_admits_nothing_after_the_ledger_reaches_it_under_concurrency() {
    install_fixture();
    let g = gov().await;
    let cm = monthly_budget(100);
    let k = key("vk_unit_budget_race");
    let own = lane(OWN_PLANE);
    let other = lane(OTHER_PLANE);

    const ADMITTERS: usize = 16;
    let crossed = AtomicBool::new(false);
    let admitted = AtomicU64::new(0);
    let admitted_after_crossing = AtomicU64::new(0);
    let start = std::sync::Barrier::new(ADMITTERS + 1);

    std::thread::scope(|s| {
        for _ in 0..ADMITTERS {
            s.spawn(|| {
                start.wait();
                // Keep admitting until the budget is reached, then a tail of attempts past it.
                let mut tail = 0;
                while tail < 64 {
                    let after = crossed.load(Ordering::SeqCst);
                    if g.try_admit(&cm, &k, "", NOW).is_ok() {
                        admitted.fetch_add(1, Ordering::SeqCst);
                        if after {
                            admitted_after_crossing.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                    if after {
                        tail += 1;
                    }
                    std::thread::yield_now();
                }
            });
        }
        s.spawn(|| {
            start.wait();
            // Twenty posts of 5 reach exactly the budget of 100 (refused at >= cap); each step
            // also posts the same classes on another plane's lane, which never count.
            for step in 0..20u64 {
                let class = if step.is_multiple_of(2) {
                    "widgets"
                } else {
                    "gadgets"
                };
                g.record_usage(&cm, &k, "", &own, &counts(&[(class, 5)]), NOW);
                g.record_usage(&cm, &k, "", &other, &counts(&[(class, 50)]), NOW);
                std::thread::yield_now();
            }
            crossed.store(true, Ordering::SeqCst);
        });
    });

    assert_eq!(
        admitted_after_crossing.load(Ordering::SeqCst),
        0,
        "no admission that began after the ledger reached the budget was granted ({} granted in \
         all)",
        admitted.load(Ordering::SeqCst)
    );
    assert_eq!(g.try_admit(&cm, &k, "", NOW).unwrap_err(), dry_monthly(NOW));
}
