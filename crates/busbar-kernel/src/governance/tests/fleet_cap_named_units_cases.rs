// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BUDGET-FLEET-CAP for every named unit: a bucket's SECOND named count cap and a BUDGET OF A
//! UNIT hold across the fleet, not per node. Two nodes (two governance books) on one shared store
//! split a key's traffic; each admitted unit of work settles one unit of a made-up sum. Per node
//! alone the two nodes would admit up to twice the cap; across the fleet they admit the cap, plus
//! at most the one unit of work per node whose settled count crosses it (settle-only, as on one
//! node), and the fleet ledger never grants past the cap.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostModel;
use crate::governance::units::{install_unit_sums, UnitSum};
use crate::governance::{LimitBlocked, VirtualKey, PLANE_LANE_SEP};
use crate::persistence::facade::CoreStore;

/// The plane that declares the fixture sums: unique to these cases.
const PLANE: &str = "bfleet-named-units";
/// Widgets and gadgets.
const POINTS: &str = "bfleet_widget_points";
/// Gadgets only.
const GADGET_POINTS: &str = "bfleet_gadget_points";
const CAP: u64 = 5;
const NOW: u64 = 1_700_000_000;

fn install_fixture() {
    install_unit_sums(vec![
        UnitSum {
            name: POINTS.into(),
            plane: PLANE.into(),
            fallback: false,
            classes: vec![Box::<str>::from("widgets"), Box::<str>::from("gadgets")].into(),
        },
        UnitSum {
            name: GADGET_POINTS.into(),
            plane: PLANE.into(),
            fallback: false,
            classes: vec![Box::<str>::from("gadgets")].into(),
        },
    ])
    .expect("the fixture sums install");
}

fn lane() -> String {
    let mut lane = String::from(PLANE);
    lane.push(PLANE_LANE_SEP);
    lane.push_str("line-1");
    lane
}

fn limit(metric: LimitMetric, amount: u64, of: Option<&'static str>) -> LimitCfg {
    LimitCfg {
        selected: None,
        of,
        metric,
        amount,
        per: Some(LimitWindow::Day),
        scope: None,
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    }
}

/// Group `fleet` with `limits`, resolved as the rates are.
fn rates(limits: Vec<LimitCfg>) -> CostModel {
    let mut groups = BTreeMap::new();
    groups.insert(
        String::from("fleet"),
        GroupCfg {
            parent: None,
            enabled: true,
            limits,
            ..Default::default()
        },
    );
    CostModel::resolve_parts(None, 0, &groups)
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

/// One unit of work on `node`, as a node's data path makes it: the fleet credit top-up, the
/// synchronous admission, then its settled count (one gadget) once it completes.
async fn work_on(node: &GovState, cm: &CostModel, key: &VirtualKey) -> bool {
    node.prepare_fleet_caps(cm, key, "", NOW).await;
    if node.try_admit(cm, key, "", NOW).is_err() {
        return false;
    }
    let mut one = BTreeMap::new();
    one.insert(String::from("gadgets"), 1_u64);
    node.record_usage(cm, key, "", &lane(), &one, NOW);
    true
}

/// Alternate `attempts` units of work over the two nodes; the number the fleet admitted.
async fn split_traffic(
    nodes: [&GovState; 2],
    cm: &CostModel,
    key: &VirtualKey,
    attempts: usize,
) -> u64 {
    let mut admitted = 0;
    for i in 0..attempts {
        if work_on(nodes[i % 2], cm, key).await {
            admitted += 1;
        }
    }
    admitted
}

/// The fleet ledger's granted count of `unit` on the group's day bucket, in micro-units.
async fn fleet_granted_micros(store: &Arc<CoreStore>, unit: &str) -> u128 {
    let bucket = crate::cost::group_bucket_id("fleet", "day", None);
    crate::persistence::fleet_caps::FleetCapStore::new(store.clone())
        .granted_unit(&bucket, budget_window("day", NOW), unit)
        .await
        .expect("the fleet record reads")
        .expect("the unit has an entry")
}

/// The refusal's metric word.
fn metric_of(refused: &LimitBlocked) -> &'static str {
    match refused {
        LimitBlocked::Limit { metric, .. } => *metric,
        other => panic!("a limit refusal, not {other:?}"),
    }
}

#[tokio::test]
async fn two_nodes_on_one_store_never_admit_past_a_second_named_cap() {
    install_fixture();
    let store = crate::real_store::core().await;
    let (a, b) = (node(&store).await, node(&store).await);
    // The first named cap is far away; the second is the one that binds.
    let cm = rates(vec![
        limit(LimitMetric::Unit(POINTS), 1_000_000, None),
        limit(LimitMetric::Unit(GADGET_POINTS), CAP, None),
    ]);
    let bucket = &cm.groups()[0].buckets[0];
    assert_eq!(
        bucket
            .unit_caps
            .iter()
            .map(|&(name, _)| name)
            .collect::<Vec<_>>(),
        [POINTS, GADGET_POINTS],
        "the binding cap is the bucket's second named cap"
    );
    let k = key("vk_bfleet_second_cap");
    let admitted = split_traffic([&a, &b], &cm, &k, 4 * CAP as usize).await;
    assert!(
        admitted <= CAP + 1,
        "the fleet admitted {admitted} units of work past a second named cap of {CAP}"
    );
    assert!(admitted >= CAP, "the fleet admits up to its cap");
    assert!(
        fleet_granted_micros(&store, GADGET_POINTS).await
            <= u128::from(CAP) * u128::try_from(whole_count(1).micros()).unwrap(),
        "the fleet ledger never grants past the cap"
    );
    a.prepare_fleet_caps(&cm, &k, "", NOW).await;
    assert_eq!(
        metric_of(&a.try_admit(&cm, &k, "", NOW).unwrap_err()),
        GADGET_POINTS,
        "the refusal names the unit"
    );
}

#[tokio::test]
async fn two_nodes_on_one_store_never_admit_past_a_unit_budget() {
    install_fixture();
    let store = crate::real_store::core().await;
    let (a, b) = (node(&store).await, node(&store).await);
    // A budget of a unit, and nothing else: no named cap, no money budget.
    let cm = rates(vec![limit(LimitMetric::Budget, CAP, Some(POINTS))]);
    let bucket = &cm.groups()[0].buckets[0];
    assert!(bucket.unit_caps.is_empty() && bucket.budget_cap.is_none());
    assert_eq!(bucket.unit_budgets.len(), 1);
    let k = key("vk_bfleet_unit_budget");
    let admitted = split_traffic([&a, &b], &cm, &k, 4 * CAP as usize).await;
    assert!(
        admitted <= CAP + 1,
        "the fleet admitted {admitted} units of work past a budget of {CAP} {POINTS}"
    );
    assert!(admitted >= CAP, "the fleet admits up to its budget");
    assert!(
        fleet_granted_micros(&store, POINTS).await
            <= u128::from(CAP) * u128::try_from(whole_count(1).micros()).unwrap(),
        "the fleet ledger never grants past the budget"
    );
}

#[tokio::test]
async fn a_node_shutting_down_returns_its_unspent_named_unit_credit() {
    install_fixture();
    let store = crate::real_store::core().await;
    let (a, b) = (node(&store).await, node(&store).await);
    let cm = rates(vec![limit(LimitMetric::Budget, CAP, Some(POINTS))]);
    let k = key("vk_bfleet_release");
    for n in 1..=2 {
        assert!(work_on(&a, &cm, &k).await, "unit of work {n} is admitted");
    }
    let unit = u128::try_from(whole_count(1).micros()).unwrap();
    let held = fleet_granted_micros(&store, POINTS).await;
    assert!(
        held > 2 * unit,
        "A's second top-up claimed more than it has spent"
    );
    a.release_fleet_caps(&cm).await;
    assert_eq!(
        fleet_granted_micros(&store, POINTS).await,
        2 * unit,
        "the stopped node's unspent credit went back: only what it spent stays granted"
    );
    let mut admitted = 2;
    for _ in 0..2 * CAP {
        if work_on(&b, &cm, &k).await {
            admitted += 1;
        }
    }
    assert!(
        (CAP..=CAP + 1).contains(&admitted),
        "the other node spends what the stopped one left unspent, and no more: {admitted}"
    );
}

/// A count cap that appears in the middle of a window counts what the window already holds. Node
/// A works the window while the bucket caps only requests (the fleet record opens with no count
/// figure), its counts reach the store, then the bucket gains a named count cap. Node B, which
/// holds none of A's counts itself, may then admit only what is left under the cap: the fleet
/// ledger raises the record's count figure to the window's ledgered count of the newly capped
/// unit at the first claim under the cap. Without that, the record's figure stays at zero and B
/// is granted the whole cap again.
#[tokio::test]
async fn a_count_cap_added_mid_window_counts_what_the_window_already_holds() {
    install_fixture();
    let store = crate::real_store::core().await;
    let (a, b) = (node(&store).await, node(&store).await);
    let k = key("vk_bfleet_cap_appears");
    const BEFORE: u64 = 5;
    const LATER_CAP: u64 = BEFORE + 2;
    let uncapped = rates(vec![limit(LimitMetric::Requests, 1_000_000, None)]);
    assert!(uncapped.groups()[0].buckets[0].unit_caps.is_empty());
    for n in 1..=BEFORE {
        assert!(
            work_on(&a, &uncapped, &k).await,
            "unit of work {n} is admitted with no count cap"
        );
    }
    a.flush_budgets().await;

    let capped = rates(vec![
        limit(LimitMetric::Requests, 1_000_000, None),
        limit(LimitMetric::Unit(POINTS), LATER_CAP, None),
    ]);
    let mut admitted = 0;
    for _ in 0..3 * LATER_CAP {
        if work_on(&b, &capped, &k).await {
            admitted += 1;
        }
    }
    assert!(
        admitted <= LATER_CAP - BEFORE + 1,
        "the window held {BEFORE} {POINTS} before the cap of {LATER_CAP} appeared, yet the \
         fleet admitted {admitted} more units of work"
    );
    assert!(
        admitted >= 1,
        "what is left under the cap is still admitted"
    );
}
