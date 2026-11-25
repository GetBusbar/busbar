// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 COLD PATH, THE COLD READ AND THE LEASE. A lease measures this node's consumption as the
//! cell's figures less its `base`; the per-tick cold read (`GovState::cold_read_tick`, hydrate's
//! `merge_others`) shifts OTHER nodes' committed spend into the same cell counts. Those counts are
//! never this node's spend of its own grant: after a merge the node can still spend exactly the
//! credit it holds, and no more.
//!
//! The merge is driven through [`GovState::merge_others_for_test`], which applies the others'
//! counts to the cell the way `merge_others` does (count and flushed watermark together, so the
//! cell's own debt is unchanged) and calls the SAME fleet hook `merge_others` calls
//! ([`FleetCaps::others_merged`]) under the cell's shard lock.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::VirtualKey;
use crate::persistence::facade::CoreStore;

const CAP: u64 = 10;
const NOW: u64 = 1_700_000_000;

/// Group `fleet` capping `CAP` requests a day.
fn rates() -> CostBasis {
    let mut groups = BTreeMap::new();
    groups.insert(
        String::from("fleet"),
        GroupCfg {
            parent: None,
            enabled: true,
            limits: vec![LimitCfg {
                of: None,
                metric: LimitMetric::Requests,
                amount: CAP,
                per: Some(LimitWindow::Day),
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: None,
            }],
            ..Default::default()
        },
    );
    CostBasis::resolve_parts(None, 0, &groups)
}

fn key(id: &str) -> VirtualKey {
    VirtualKey {
        id: String::from(id),
        generation_hash: String::from("h:") + id,
        name: String::from(id),
        allowed_scopes: None,
        enabled: true,
        created_at: 0,
        group: Some(String::from("fleet")),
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
    crate::cost::group_bucket_id("fleet", "day", None)
}

/// One admission on the cold path: the lease opened in memory (no store call), admission spending
/// only credit the node holds.
fn admit_held(node: &GovState, cm: &CostBasis, key: &VirtualKey) -> bool {
    node.open_fleet_leases(cm, key, NOW);
    node.try_admit(cm, key, "", NOW).is_ok()
}

/// The tick's grant renewal on `node`.
async fn tick(node: &GovState, cm: &CostBasis) {
    let _ = node.renew_fleet_grants(cm, NOW).await;
}

/// The requests credit this node's lease holds.
fn held(node: &GovState) -> u64 {
    node.fleet
        .leases()
        .get(&bucket())
        .map_or(0, |lease| lease.granted.requests)
}

/// Node A holds a grant; node B spends; A's cold read merges B's spend into A's cell. A can still
/// spend every request of its grant, then refuses (it holds no more). RED at money/SWITCH
/// 74023d067f: the merged requests count as A consuming its own grant, so A refuses with credit
/// unspent and the fleet under-uses its hard cap by B's spend.
#[tokio::test]
async fn a_cold_read_of_other_nodes_spend_does_not_count_against_this_nodes_grant() {
    let store = crate::real_store::core().await;
    let (a, b) = (node(&store).await, node(&store).await);
    // FLEET-FIRST-LEASE: a fleet of two live nodes, so each first ask takes its share of the room.
    a.fleet.roster_for_test(2);
    b.fleet.roster_for_test(2);
    let cm = rates();
    let k = key("vk_sw_fleet_cold_merge");
    let window = budget_window("day", NOW);

    // A: one renewal, one admission, one more renewal: A holds credit beyond what it spent.
    a.open_fleet_leases(&cm, &k, NOW);
    tick(&a, &cm).await;
    assert!(admit_held(&a, &cm, &k), "A spends its first credit");
    tick(&a, &cm).await;
    let granted = held(&a);
    assert!(
        granted >= 2,
        "A holds credit it has not spent (held {granted})"
    );
    let unspent = granted - 1;

    // B spends on its own grant.
    const B_SPENT: u64 = 3;
    b.open_fleet_leases(&cm, &k, NOW);
    for n in 1..=B_SPENT {
        tick(&b, &cm).await;
        assert!(admit_held(&b, &cm, &k), "B admits its request {n}");
    }
    assert!(granted + B_SPENT <= CAP, "the fixture stays inside the cap");

    // A's cold read: B's committed requests merged into A's cell (count and watermark together).
    let by = B_SPENT;
    a.merge_others_for_test(&bucket(), window, NOW, |cell| {
        cell.requests += by;
        cell.flushed_requests += by;
        cell.billable_requests += by;
        cell.flushed_billable_requests += by;
    });

    // A spends exactly what it still holds, with no renewal in between.
    for n in 1..=unspent {
        assert!(
            admit_held(&a, &cm, &k),
            "A admits request {n} of its {unspent} unspent: the others' merged spend is not A's"
        );
    }
    assert!(
        !admit_held(&a, &cm, &k),
        "A's grant is spent: it refuses until a renewal grants more"
    );
}
