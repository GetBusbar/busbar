// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! RESERVE / SETTLE on a BUDGET OF A UNIT (design d, row S7): a unit of work that states its
//! estimate before the call holds it in every capped window its budgets of a unit reach, inside
//! admission's all-or-nothing critical section; its settle posts the actual counts and gives the
//! hold back under the same shard guards; a refund gives it back by the grant's drop; a retry
//! resizes its one hold. The budget is written through the limit grammar, on a made-up sum.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use busbar_contract::count::Count;
use busbar_kernel_ledger::cost::PLANE_LANE_SEP;

use crate::config::groups::{GroupCfg, LimitCfg};
use crate::cost::CostBasis;
use crate::governance::unit_window::CellKey;
use crate::governance::units::{install_unit_sums, UnitSum};
use crate::governance::{budget_window, whole_count, GovState, LimitBlocked, VirtualKey};

/// The plane that declares the sum; unique to these tests.
const PLANE: &str = "s7-unit-reserve";
const SUM: &str = "widget_points";
/// 2023-11-14 22:13:20 UTC: mid-month.
const NOW: u64 = 1_700_000_000;

fn install_fixture() {
    install_unit_sums(vec![UnitSum {
        name: SUM.into(),
        plane: PLANE.into(),
        fallback: false,
        classes: vec!["widgets".into(), "gadgets".into()].into_boxed_slice(),
    }])
    .expect("the fixture sum installs");
}

/// The plane's qualified pool: the estimates are judged on its plane.
fn pool() -> String {
    format!("{PLANE}{PLANE_LANE_SEP}")
}

/// The lane the unit's counts are posted on.
fn lane() -> String {
    format!("{PLANE}{PLANE_LANE_SEP}line-1")
}

async fn gov() -> GovState {
    GovState::new_with_core(crate::real_store::core().await, None, None)
        .await
        .expect("native Store constructs")
}

fn limit(yaml: &str) -> LimitCfg {
    busbar_contract::yaml::from_str(yaml).expect("the limit parses")
}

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

fn est(pairs: &[(&'static str, u64)]) -> Vec<(&'static str, Count)> {
    pairs.iter().map(|(c, n)| (*c, whole_count(*n))).collect()
}

fn counts(pairs: &[(&str, u64)]) -> BTreeMap<String, Count> {
    pairs
        .iter()
        .map(|(c, n)| (c.to_string(), whole_count(*n)))
        .collect()
}

fn dry_monthly(now: u64) -> LimitBlocked {
    LimitBlocked::Limit {
        group: busbar_contract::kept::Text::fixed("g"),
        metric: "budget",
        window: Some("month"),
        scope: None,
        downgrade_to: None,
        retry_after: crate::governance::window_end("month", now)
            .map(|end| end.saturating_sub(now).max(1)),
        of: Some(SUM),
    }
}

fn bucket() -> String {
    crate::cost::group_bucket_id("g", "month", None)
}

fn cell(at: u64) -> CellKey {
    CellKey {
        bucket: Arc::from(bucket().as_str()),
        window: budget_window("month", at),
        unit: Arc::from(SUM),
    }
}

/// The window of `at`'s settled count of the sum and its live holds, both read under the
/// bucket's shard guard (the lock that guards the settled count).
fn used(g: &GovState, at: u64) -> (Count, Count) {
    let bucket = bucket();
    let key = cell(at);
    let map = g.budget.read(&bucket);
    let settled = map
        .get(bucket.as_str())
        .filter(|cell| cell.window_start == key.window)
        .map_or(Count::ZERO, |cell| cell.unit_total(SUM));
    let reserved = g.unit_windows.reserved(&key);
    drop(map);
    (settled, reserved)
}

fn requests(g: &GovState) -> u64 {
    let bucket = bucket();
    let map = g.budget.read(&bucket);
    map.get(bucket.as_str()).map_or(0, |cell| cell.requests)
}

fn admit(
    g: &GovState,
    cm: &CostBasis,
    k: &VirtualKey,
    estimates: &[(&'static str, u64)],
    now: u64,
) -> Result<crate::governance::AdmitGrant, Box<LimitBlocked>> {
    g.try_admit_estimated(cm, k, &pool(), now, None, &est(estimates))
        .map_err(Box::new)
}

fn settle(
    g: &GovState,
    cm: &CostBasis,
    k: &VirtualKey,
    grant: &crate::governance::AdmitGrant,
    actual: &[(&str, u64)],
    now: u64,
) {
    g.record_counts_settled(cm, k, grant, &pool(), &lane(), None, &counts(actual), now)
        .expect("the actual counts post");
}

fn n(count: u64) -> Count {
    whole_count(count)
}

#[tokio::test]
async fn an_estimate_that_does_not_fit_is_refused_before_the_call_and_charges_nothing() {
    install_fixture();
    let g = gov().await;
    let cm = rates(&[
        format!("{{ budget: 100, of: {SUM}, per: month }}"),
        "{ concurrent: 8 }".to_string(),
    ]);
    let k = key("vk_s7_refused");

    let a = admit(&g, &cm, &k, &[("widgets", 40), ("gadgets", 20)], NOW).expect("60 of 100");
    assert!(a.holds_units());
    assert_eq!(used(&g, NOW), (n(0), n(60)));

    let charged = requests(&g);
    let in_flight = g.concurrent_in_flight("g");
    let refused = *admit(&g, &cm, &k, &[("widgets", 41)], NOW).unwrap_err();
    assert_eq!(refused, dry_monthly(NOW), "the dry budget's own refusal");
    assert_eq!(
        requests(&g),
        charged,
        "a refused reservation charges nothing"
    );
    assert_eq!(
        g.concurrent_in_flight("g"),
        in_flight,
        "and gives its concurrency hold back"
    );
    assert_eq!(used(&g, NOW), (n(0), n(60)), "nor holds anything");

    let outside = admit(&g, &cm, &k, &[("sprockets", 1_000)], NOW)
        .expect("a class outside the sum estimates nothing of it");
    assert!(!outside.holds_units());
    let b = admit(&g, &cm, &k, &[("gadgets", 40)], NOW).expect("exactly the cap fits");
    assert_eq!(used(&g, NOW), (n(0), n(100)));
    assert_eq!(
        *admit(&g, &cm, &k, &[("widgets", 1)], NOW).unwrap_err(),
        dry_monthly(NOW)
    );
    // A unit of work with no estimate is settle-only: nothing is settled, so it is admitted.
    g.try_admit(&cm, &k, &pool(), NOW)
        .expect("no estimate: judged on the settled count alone");
    drop((a, b, outside));
    assert_eq!(used(&g, NOW), (n(0), n(0)));
    assert_eq!(g.unit_windows.live_cells(), 0);
}

#[tokio::test]
async fn settling_below_the_estimate_frees_the_difference() {
    install_fixture();
    let g = gov().await;
    let cm = monthly_budget(100);
    let k = key("vk_s7_below");

    let a = admit(&g, &cm, &k, &[("widgets", 80)], NOW).expect("80 of 100");
    settle(&g, &cm, &k, &a, &[("widgets", 20), ("gadgets", 10)], NOW);
    assert!(!a.holds_units(), "the settle gave the hold back");
    assert_eq!(
        used(&g, NOW),
        (n(30), n(0)),
        "30 settled, the other 50 free"
    );
    let b = admit(&g, &cm, &k, &[("gadgets", 70)], NOW).expect("30 + 70 fits");
    assert_eq!(used(&g, NOW), (n(30), n(70)));
    assert_eq!(
        *admit(&g, &cm, &k, &[("widgets", 1)], NOW).unwrap_err(),
        dry_monthly(NOW)
    );
    drop((a, b));
}

#[tokio::test]
async fn settling_above_the_estimate_ledgers_it_in_full_and_overshoots_by_at_most_the_difference() {
    install_fixture();
    let g = gov().await;
    let cm = monthly_budget(100);
    let k = key("vk_s7_above");

    let a = admit(&g, &cm, &k, &[("widgets", 90)], NOW).expect("90 of 100");
    let b = admit(&g, &cm, &k, &[("gadgets", 10)], NOW).expect("100 of 100");
    settle(&g, &cm, &k, &a, &[("widgets", 95)], NOW);
    let (settled, reserved) = used(&g, NOW);
    assert_eq!(settled, n(95), "the actual is ledgered in full");
    assert_eq!(reserved, n(10), "b still holds its estimate");
    let over = settled
        .checked_add(reserved)
        .and_then(|used| used.checked_sub(n(100)))
        .expect("in range");
    assert!(
        over <= n(95 - 90),
        "the overshoot ({over:?}) is bounded by actual - estimate"
    );
    assert_eq!(
        *admit(&g, &cm, &k, &[("widgets", 1)], NOW).unwrap_err(),
        dry_monthly(NOW)
    );
    settle(&g, &cm, &k, &b, &[("gadgets", 10)], NOW);
    assert_eq!(used(&g, NOW), (n(105), n(0)));
    assert_eq!(
        g.try_admit(&cm, &k, &pool(), NOW).unwrap_err(),
        dry_monthly(NOW),
        "a settled count past the cap refuses even a unit with no estimate"
    );
}

#[tokio::test]
async fn a_failed_unit_gives_back_its_whole_hold() {
    install_fixture();
    let g = gov().await;
    let cm = monthly_budget(100);
    let k = key("vk_s7_failed");

    let a = admit(&g, &cm, &k, &[("widgets", 70)], NOW).expect("70 of 100");
    assert_eq!(used(&g, NOW), (n(0), n(70)));
    // The upstream failed: the fee is refunded and the grant dropped, with nothing posted.
    g.refund_charge(a.charge());
    drop(a);
    assert_eq!(used(&g, NOW), (n(0), n(0)), "the whole hold is given back");
    assert_eq!(g.unit_windows.live_cells(), 0);

    // A unit that reports nothing used gives its hold back at its settle.
    let b = admit(&g, &cm, &k, &[("widgets", 100)], NOW).expect("the whole cap is free");
    settle(&g, &cm, &k, &b, &[("widgets", 0)], NOW);
    assert!(!b.holds_units());
    assert_eq!(used(&g, NOW), (n(0), n(0)));
    admit(&g, &cm, &k, &[("widgets", 100)], NOW).expect("and the cap is whole again");
}

#[tokio::test]
async fn a_retry_resizes_its_one_hold() {
    install_fixture();
    let g = gov().await;
    let cm = monthly_budget(100);
    let k = key("vk_s7_retry");
    let resize = |grant: &crate::governance::AdmitGrant, estimates: &[(&'static str, u64)]| {
        g.resize_unit_hold(&cm, &k, grant, &pool(), NOW, &est(estimates))
            .map_err(Box::new)
    };

    let a = admit(&g, &cm, &k, &[("widgets", 50)], NOW).expect("50 of 100");
    for _ in 0..3 {
        resize(&a, &[("widgets", 50)]).expect("the same estimate again");
    }
    assert_eq!(
        used(&g, NOW),
        (n(0), n(50)),
        "held once, however often retried"
    );
    resize(&a, &[("widgets", 50), ("gadgets", 30)]).expect("grown to 80");
    assert_eq!(used(&g, NOW), (n(0), n(80)));
    assert_eq!(
        *admit(&g, &cm, &k, &[("gadgets", 30)], NOW).unwrap_err(),
        dry_monthly(NOW)
    );
    resize(&a, &[("gadgets", 20)]).expect("shrunk to 20");
    let b = admit(&g, &cm, &k, &[("widgets", 80)], NOW).expect("20 + 80 fits");
    assert_eq!(used(&g, NOW), (n(0), n(100)));
    assert_eq!(
        *resize(&a, &[("gadgets", 21)]).unwrap_err(),
        dry_monthly(NOW),
        "a retry that does not fit is refused"
    );
    assert_eq!(
        used(&g, NOW),
        (n(0), n(100)),
        "and the earlier hold stands unchanged"
    );
    settle(&g, &cm, &k, &a, &[("gadgets", 20)], NOW);
    assert_eq!(used(&g, NOW), (n(20), n(80)));
    drop((a, b));
    assert_eq!(used(&g, NOW), (n(20), n(0)));
}

#[tokio::test]
async fn a_hold_is_given_back_to_its_own_window_after_the_window_rolls() {
    install_fixture();
    let g = gov().await;
    let cm = monthly_budget(100);
    let k = key("vk_s7_roll");
    let next = crate::governance::window_end("month", NOW).expect("a month ends");

    let a = admit(&g, &cm, &k, &[("widgets", 80)], NOW).expect("80 of this month's 100");
    let b = admit(&g, &cm, &k, &[("widgets", 100)], next)
        .expect("next month holds nothing of this month's hold");
    assert_eq!(g.unit_windows.reserved(&cell(NOW)), n(80));
    assert_eq!(g.unit_windows.reserved(&cell(next)), n(100));
    assert_eq!(g.unit_windows.live_cells(), 2);
    settle(&g, &cm, &k, &a, &[("widgets", 30)], NOW);
    assert_eq!(
        g.unit_windows.reserved(&cell(NOW)),
        n(0),
        "released against the window it was held in"
    );
    assert_eq!(g.unit_windows.reserved(&cell(next)), n(100));
    assert_eq!(g.unit_windows.live_cells(), 1);
    drop(b);
    assert_eq!(g.unit_windows.live_cells(), 0);
}

/// The race: 32 threads, every path that ends a unit at once. Reservers settle at most their
/// estimate, refunders drop their grant with nothing posted, retriers resize and then settle at
/// most their current estimate, and checkers read the window under the shard guard all the
/// while: settled + reserved never passes the cap (each actual is at most its estimate), and at
/// the end the ledger holds exactly the sum of the actuals posted (nothing charged twice) and no
/// hold is left.
#[tokio::test]
async fn reserve_settle_refund_and_retry_racing_never_pass_the_cap_nor_charge_twice() {
    install_fixture();
    let g = gov().await;
    const CAP: u64 = 2_000;
    let cm = monthly_budget(CAP);
    let k = key("vk_s7_race");
    const THREADS: usize = 32;
    const CHECKERS: usize = 8;
    const ROUNDS: u64 = 200;

    let posted = AtomicU64::new(0);
    let over = AtomicU64::new(0);
    let workers_left = AtomicUsize::new(THREADS - CHECKERS);
    let start = std::sync::Barrier::new(THREADS);

    std::thread::scope(|s| {
        for t in 0..THREADS {
            let (g, cm, k) = (&g, &cm, &k);
            let (posted, over, workers_left, start) = (&posted, &over, &workers_left, &start);
            s.spawn(move || {
                start.wait();
                if t < CHECKERS {
                    while workers_left.load(Ordering::SeqCst) > 0 {
                        let (settled, reserved) = used(g, NOW);
                        let total = settled.checked_add(reserved).expect("in range");
                        if total > n(CAP) {
                            over.fetch_add(1, Ordering::SeqCst);
                        }
                        std::thread::yield_now();
                    }
                    return;
                }
                // A worker that ends on any path, a panic included, stops the checkers.
                struct Done<'a>(&'a AtomicUsize);
                impl Drop for Done<'_> {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::SeqCst);
                    }
                }
                let _done = Done(workers_left);
                let role = t % 3;
                for round in 0..ROUNDS {
                    let seed = (t as u64) * 31 + round * 7;
                    let estimate = 1 + seed % 20;
                    let class = if seed.is_multiple_of(2) {
                        "widgets"
                    } else {
                        "gadgets"
                    };
                    let Ok(grant) = admit(g, cm, k, &[(class, estimate)], NOW) else {
                        std::thread::yield_now();
                        continue;
                    };
                    match role {
                        0 => {
                            let actual = (seed * 13) % (estimate + 1);
                            settle(g, cm, k, &grant, &[(class, actual)], NOW);
                            posted.fetch_add(actual, Ordering::SeqCst);
                        }
                        1 => {
                            g.refund_charge(grant.charge());
                            drop(grant);
                        }
                        _ => {
                            let retried = 1 + (seed * 5) % 20;
                            let held = match g.resize_unit_hold(
                                cm,
                                k,
                                &grant,
                                &pool(),
                                NOW,
                                &est(&[(class, retried)]),
                            ) {
                                Ok(()) => retried,
                                Err(_) => estimate,
                            };
                            let actual = (seed * 11) % (held + 1);
                            settle(g, cm, k, &grant, &[(class, actual)], NOW);
                            posted.fetch_add(actual, Ordering::SeqCst);
                        }
                    }
                    std::thread::yield_now();
                }
            });
        }
    });

    assert_eq!(
        over.load(Ordering::SeqCst),
        0,
        "settled + reserved passed the cap while every actual was within its estimate"
    );
    assert_eq!(
        used(&g, NOW),
        (n(posted.load(Ordering::SeqCst)), n(0)),
        "the ledger holds exactly the actuals posted, and no hold is left"
    );
    assert_eq!(g.unit_windows.live_cells(), 0);
}
