// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 COLD PATH, THE COLD READ AND THE LEASE: NOTHING THAT LOWERS A FIGURE IS EVER DROPPED
//! (designer 1A-SWITCH, SW-FLEET BLOCKER 1). A lease measures this node's consumption as the
//! cell's figures less its `base`; each cold-read merge of OTHER nodes' spend is recorded on the
//! lease and moved into `base` before `base` is next read. A merge that LOWERED the others (another
//! node's refund or correction) left unmoved leaves `base` too high: this node's consumption reads
//! low and it admits past its grant. So (a) the governance tick settles every lease of the current
//! window, exhausted and refused ones too; (b) at the bound a merge is dropped only when it lowers
//! no figure; (c) a merge whose figures cannot be derived makes the lease refuse for the rest of
//! its window.
//!
//! The merges here are driven through [`GovState::merge_others_for_test`] (the SAME fleet hook the
//! cold read calls, under the cell's shard lock); `fleet_cap_cold_read_cases` drives the real
//! `cold_read_tick`.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::{BudgetEra, LaneCell, VirtualKey};
use crate::persistence::facade::CoreStore;
use busbar_contract::count::Count;

/// A cap far above anything a test spends: only the lease's grant limits admission.
const CAP: u64 = 100;
const NOW: u64 = 1_700_000_000;
const GROUP: &str = "fleet2";
/// A lane the rate card names no price for: a cell holding it has no derivable spend.
const UNPRICED: &str = "fleet2-unpriced-lane";

fn limit(metric: LimitMetric, amount: u64) -> LimitCfg {
    LimitCfg {
        of: None,
        metric,
        amount,
        per: Some(LimitWindow::Day),
        scope: None,
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    }
}

fn group(limits: Vec<LimitCfg>) -> BTreeMap<String, GroupCfg> {
    BTreeMap::from([(
        String::from(GROUP),
        GroupCfg {
            parent: None,
            enabled: true,
            limits,
            ..Default::default()
        },
    )])
}

/// Group `fleet2` capping `CAP` requests a day.
fn requests_rates() -> CostBasis {
    CostBasis::resolve_parts(None, 0, &group(vec![limit(LimitMetric::Requests, CAP)]))
}

/// Group `fleet2` capping a budget of `CAP` cents a day, at a 1-cent flat fee per request, over
/// a rate card that prices one lane (so a lane it does not name is unpriced, never free).
fn budget_rates() -> CostBasis {
    let card: BTreeMap<String, crate::config::RateEntryCfg> = BTreeMap::from([(
        String::from("fleet2-priced-lane"),
        crate::config::RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 1),
            (busbar_contract::test_units::UNIT_OUTPUT, 1),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 0),
        ]),
    )]);
    CostBasis::resolve_parts(
        Some(&card),
        1,
        &group(vec![limit(LimitMetric::Budget, CAP)]),
    )
}

fn key(id: &str) -> VirtualKey {
    VirtualKey {
        id: String::from(id),
        generation_hash: String::from("h:") + id,
        name: String::from(id),
        allowed_scopes: None,
        enabled: true,
        created_at: 0,
        group: Some(String::from(GROUP)),
        labels: BTreeMap::new(),
        expires_at: None,
        deleted_at: None,
        revision: 1,
        ..Default::default()
    }
}

async fn node(store: &Arc<CoreStore>) -> GovState {
    let node = GovState::new_with_core(store.clone(), None, None)
        .await
        .expect("native Store constructs");
    node.enable_fleet_caps();
    node
}

fn bucket() -> String {
    crate::cost::group_bucket_id(GROUP, "day", None)
}

/// One admission on the cold path: the lease opened in memory (no store call), admission spending
/// only credit the node holds.
fn admit_held(node: &GovState, cm: &CostBasis, key: &VirtualKey) -> bool {
    node.open_fleet_leases(cm, key, NOW);
    node.try_admit(cm, key, "", NOW).is_ok()
}

/// Admissions until the first refusal, bounded by `most`.
fn admit_until_refused(node: &GovState, cm: &CostBasis, key: &VirtualKey, most: u64) -> u64 {
    let mut admitted = 0;
    while admitted < most && admit_held(node, cm, key) {
        admitted += 1;
    }
    admitted
}

/// The tick's grant renewal on `node`.
async fn tick(node: &GovState, cm: &CostBasis) {
    let _ = node.renew_fleet_grants(cm, NOW).await;
}

/// Run `f` on this node's lease on the bucket.
fn on_lease<T>(node: &GovState, f: impl FnOnce(&mut Lease) -> T) -> T {
    let mut leases = node.fleet.leases();
    f(leases.get_mut(&bucket()).expect("the node holds a lease"))
}

/// Open the lease, renew, admit once, renew: the node holds credit beyond the one request it
/// spent. Answers (granted, unspent) in the lease's first capped figure.
async fn holding_credit(
    node: &GovState,
    cm: &CostBasis,
    key: &VirtualKey,
    figure: fn(&Figures) -> u128,
) -> (u128, u128) {
    node.open_fleet_leases(cm, key, NOW);
    tick(node, cm).await;
    assert!(
        admit_held(node, cm, key),
        "the node spends its first credit"
    );
    tick(node, cm).await;
    let granted = on_lease(node, |lease| figure(&lease.granted));
    assert!(
        granted >= 2,
        "the node holds credit it has not spent (held {granted})"
    );
    (granted, granted - 1)
}

/// Other nodes' committed requests (count and flushed watermark together, as the cold read
/// shifts them), signed.
fn others_requests(cell: &mut BudgetCell, by: i64) {
    let shift = |n: &mut u64| {
        *n = n
            .checked_add_signed(by)
            .expect("the fixture stays in range")
    };
    shift(&mut cell.requests);
    shift(&mut cell.flushed_requests);
    shift(&mut cell.billable_requests);
    shift(&mut cell.flushed_billable_requests);
}

/// BLOCKER 1 (b): an exhausted lease idle (no admission and no tick: FLEET-FIRST-LEASE asks an
/// exhausted lease again on every tick, so none runs here) through 17 merges, the FIRST a
/// refund of other nodes' spend. Past the bound of merges held, the refund must not be the one
/// dropped: dropped, `base` stays above the cell by the refund and the node admits past its grant.
/// RED at money/SWITCH-3 75664e9379: the oldest merge (the refund) is dropped and the node admits
/// its whole grant again.
#[tokio::test]
async fn a_dropped_merge_never_lowers_this_nodes_consumption() {
    let store = crate::real_store::core().await;
    let a = node(&store).await;
    let cm = requests_rates();
    let k = key("vk_fleet2_dropped_merge");
    let window = budget_window("day", NOW);
    let (granted, unspent) = holding_credit(&a, &cm, &k, |f| u128::from(f.requests)).await;

    // Other nodes' 5 requests merged and moved into base.
    a.merge_others_for_test(&bucket(), window, NOW, |cell| others_requests(cell, 5));
    on_lease(&a, |lease| lease.settle(&cm));
    // The fleet answered "no more room". FLEET-FIRST-LEASE: a tick would ask it again; none runs
    // before the merges below, so the lease stays idle through them.
    on_lease(&a, |lease| lease.exhausted = true);

    // 17 merges with no admission in between: first another node's refund of 3, then 16 raises.
    a.merge_others_for_test(&bucket(), window, NOW, |cell| others_requests(cell, -3));
    for _ in 0..16 {
        a.merge_others_for_test(&bucket(), window, NOW, |cell| others_requests(cell, 1));
    }

    let most = u64::try_from(granted).unwrap_or(u64::MAX) + 1;
    let admitted = u128::from(admit_until_refused(&a, &cm, &k, most));
    assert!(
        admitted <= unspent,
        "the node admitted {admitted} on {unspent} unspent: a dropped refund read its own \
         consumption low"
    );
}

/// BLOCKER 1 (a): the governance tick's renewal settles EVERY lease of the current window, an
/// exhausted one too (FLEET-FIRST-LEASE: it is asked again on every tick, and its merges must be
/// settled whatever that ask answers, so none stays held while it is idle). RED at
/// money/SWITCH-3 75664e9379: the renewal skips an exhausted lease, its merges stay held.
#[tokio::test]
async fn the_governance_tick_settles_an_exhausted_lease() {
    let store = crate::real_store::core().await;
    let a = node(&store).await;
    let cm = requests_rates();
    let k = key("vk_fleet2_tick_settles");
    let window = budget_window("day", NOW);
    let _ = holding_credit(&a, &cm, &k, |f| u128::from(f.requests)).await;
    on_lease(&a, |lease| lease.exhausted = true);
    a.merge_others_for_test(&bucket(), window, NOW, |cell| others_requests(cell, 2));
    assert_eq!(on_lease(&a, |lease| lease.merged.pending.len()), 1);
    tick(&a, &cm).await;
    assert_eq!(
        on_lease(&a, |lease| lease.merged.pending.len()),
        0,
        "the tick settles an exhausted lease's merges"
    );
}

/// BLOCKER 1 (c): a merge whose figures cannot be derived (the cell then holds a lane the rate
/// card does not price) is never skipped: the lease refuses for the rest of its window, even once
/// the cell's spend can be derived again. Skipped, the next merge (that lane gone, and another
/// node's refund of 1 cent) is skipped with it, `base` keeps the refunded cent and the node admits
/// past its grant. RED at money/SWITCH-3 75664e9379: both merges are skipped and the node admits
/// its whole grant.
#[tokio::test]
async fn an_underivable_merge_refuses_the_lease() {
    let store = crate::real_store::core().await;
    let a = node(&store).await;
    let cm = budget_rates();
    let k = key("vk_fleet2_underivable_merge");
    let window = budget_window("day", NOW);
    let (granted, _) = holding_credit(&a, &cm, &k, |f| f.spend).await;

    // Other nodes' 2 one-cent requests merged and moved into base.
    a.merge_others_for_test(&bucket(), window, NOW, |cell| others_requests(cell, 2));
    on_lease(&a, |lease| lease.settle(&cm));
    // A merge that leaves the cell's spend underivable, then one that makes it derivable again
    // while another node refunds a cent.
    a.merge_others_for_test(&bucket(), window, NOW, |cell| {
        let widgets = BTreeMap::from([(
            String::from(busbar_contract::test_units::UNIT_INPUT),
            Count::from_micros(1_000_000),
        )]);
        cell.lanes.extend(LaneCell::in_cohort(
            Arc::from(UNPRICED),
            BudgetEra::from(0),
            widgets.clone(),
            widgets.clone(),
            widgets,
        ));
    });
    a.merge_others_for_test(&bucket(), window, NOW, |cell| {
        cell.lanes.retain(|row| &*row.lane != UNPRICED);
        others_requests(cell, -1);
    });

    let most = u64::try_from(granted).unwrap_or(u64::MAX) + 1;
    assert_eq!(
        admit_until_refused(&a, &cm, &k, most),
        0,
        "a lease that could not settle a merge refuses for the rest of its window"
    );
}
