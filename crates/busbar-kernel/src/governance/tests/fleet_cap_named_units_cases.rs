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
use crate::cost::CostBasis;
use crate::governance::units::{install_unit_sums, UnitSum};
use crate::governance::{LimitBlocked, VirtualKey, PLANE_LANE_SEP};
use crate::persistence::facade::CoreStore;

/// The plane that declares the fixture sums: unique to these cases.
const PLANE: &str = "bfleet-named-units";
/// Widgets and gadgets.
const POINTS: &str = "bfleet_widget_points";
/// Gadgets only.
const GADGET_POINTS: &str = "bfleet_gadget_points";
/// Widgets only.
const WIDGET_POINTS: &str = "bfleet_widget_only_points";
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
        UnitSum {
            name: WIDGET_POINTS.into(),
            plane: PLANE.into(),
            fallback: false,
            classes: vec![Box::<str>::from("widgets")].into(),
        },
    ])
    .expect("the fixture sums install");
}

/// Register a stand-in fallback plane declaring the scope kind `pool`: a limit names its member
/// set under a kind an admitted plane declares, and a scoped bucket charges an unqualified walk
/// only when the fallback plane's grant grants that kind. Replaces the process's plane list (one
/// process per test).
fn bind_pool_plane() {
    use crate::test_hooks::member_sets::{bind, Described};
    bind(&[Described {
        key: "bfleet-pool-plane",
        fallback: true,
        root_term: "bfleet-pool-plane",
        words: busbar_contract::member_set::MemberSetWords::CORE,
        scope_kinds: &["pool"],
        member_paths: &[],
        member_set_paths: &[],
    }]);
}

fn lane() -> String {
    let mut lane = String::from(PLANE);
    lane.push(PLANE_LANE_SEP);
    lane.push_str("line-1");
    lane
}

fn limit(metric: LimitMetric, amount: u64, of: Option<&'static str>) -> LimitCfg {
    LimitCfg {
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
fn rates(limits: Vec<LimitCfg>) -> CostBasis {
    rates_with_fee(limits, 0)
}

/// [`rates`] charging `fee` cents a request.
fn rates_with_fee(limits: Vec<LimitCfg>, fee: i64) -> CostBasis {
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
    CostBasis::resolve_parts(None, fee, &groups)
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
async fn work_on(node: &GovState, cm: &CostBasis, key: &VirtualKey) -> bool {
    work_in(node, cm, key, "").await
}

/// [`work_on`] dispatched through `scope`.
async fn work_in(node: &GovState, cm: &CostBasis, key: &VirtualKey, scope: &str) -> bool {
    node.prepare_fleet_caps(cm, key, "", NOW).await;
    if node.try_admit(cm, key, scope, NOW).is_err() {
        return false;
    }
    let mut one = BTreeMap::new();
    one.insert(String::from("gadgets"), 1_u64);
    node.record_usage(cm, key, scope, &lane(), &one, NOW);
    true
}

/// Alternate `attempts` units of work over the two nodes; the number the fleet admitted.
async fn split_traffic(
    nodes: [&GovState; 2],
    cm: &CostBasis,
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
    match *refused {
        LimitBlocked::Limit { metric, .. } => metric,
        ref other => panic!("a limit refusal, not {other:?}"),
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

/// Alternate `attempts` units of work through `scope` over the two nodes; the number each node
/// admitted, in node order.
async fn split_traffic_in(
    nodes: [&GovState; 2],
    cm: &CostBasis,
    key: &VirtualKey,
    scope: &str,
    attempts: usize,
) -> [u64; 2] {
    let mut admitted = [0; 2];
    for i in 0..attempts {
        if work_in(nodes[i % 2], cm, key, scope).await {
            admitted[i % 2] += 1;
        }
    }
    admitted
}

/// The wait to the end of the day `NOW` falls in: the Retry-After of a dry daily budget.
fn day_wait() -> Option<u64> {
    crate::governance::window_end("day", NOW).map(|end| end.saturating_sub(NOW).max(1))
}

/// A budget of a unit spent across the fleet is refused as that BUDGET, exactly as one node
/// refuses its dry budget of a unit: metric `budget`, the unit named in `of`, the wait to the
/// window's end. Each node settled fewer units than the budget, so its own cell is not dry: the
/// refusal is the fleet's.
#[tokio::test]
async fn a_unit_budget_spent_across_the_fleet_is_refused_as_that_budget() {
    install_fixture();
    let store = crate::real_store::core().await;
    let (a, b) = (node(&store).await, node(&store).await);
    let cm = rates(vec![limit(LimitMetric::Budget, CAP, Some(POINTS))]);
    let k = key("vk_bfleet_budget_word");
    let admitted = split_traffic_in([&a, &b], &cm, &k, "", 4 * CAP as usize).await;
    assert!(
        admitted[0] < CAP,
        "node A alone settled {} of a budget of {CAP}: its own cell would refuse",
        admitted[0]
    );
    a.prepare_fleet_caps(&cm, &k, "", NOW).await;
    assert_eq!(
        a.try_admit(&cm, &k, "", NOW).unwrap_err(),
        LimitBlocked::Limit {
            group: busbar_contract::kept::Text::fixed("fleet"),
            metric: "budget",
            window: Some("day"),
            scope: None,
            downgrade_to: None,
            retry_after: day_wait(),
            of: Some(POINTS),
        },
        "the fleet refuses a spent budget of a unit as that budget, not as a count cap"
    );
}

/// The budget's own `on_exhaust: downgrade` is honoured when the fleet spends it: the refusal
/// names the scope to re-admit through, and that scope is outside the scoped budget.
#[tokio::test]
async fn a_unit_budget_spent_across_the_fleet_downgrades_when_configured() {
    crate::tests::bind_llm_plane();
    install_fixture();
    bind_pool_plane();
    let store = crate::real_store::core().await;
    let (a, b) = (node(&store).await, node(&store).await);
    let mut yaml = String::from("{ budget: ");
    yaml.push_str(&CAP.to_string());
    yaml.push_str(", of: ");
    yaml.push_str(POINTS);
    yaml.push_str(", per: day, pool: a, on_exhaust: downgrade, downgrade_to: b }");
    let downgrading: LimitCfg = busbar_contract::yaml::from_str(&yaml).expect("the limit parses");
    let cm = rates(vec![downgrading]);
    let k = key("vk_bfleet_budget_downgrade");
    let admitted = split_traffic_in([&a, &b], &cm, &k, "a", 4 * CAP as usize).await;
    assert!(
        admitted[0] < CAP,
        "node A alone settled {} of a budget of {CAP}: its own cell would refuse",
        admitted[0]
    );
    a.prepare_fleet_caps(&cm, &k, "", NOW).await;
    match a.try_admit(&cm, &k, "a", NOW).unwrap_err() {
        LimitBlocked::Limit {
            metric,
            of,
            scope,
            downgrade_to,
            retry_after,
            ..
        } => {
            assert_eq!(metric, "budget");
            assert_eq!(of, Some(POINTS));
            assert_eq!(scope.as_deref(), Some("a"));
            assert_eq!(
                downgrade_to.as_deref(),
                Some("b"),
                "the budget's own downgrade"
            );
            assert_eq!(retry_after, day_wait());
        }
        other => panic!("expected the fleet's budget of the unit to block, got {other:?}"),
    }
    a.prepare_fleet_caps(&cm, &k, "", NOW).await;
    a.try_admit(&cm, &k, "b", NOW)
        .expect("the scope downgraded to is outside the scoped budget");
}

/// THE CHILD'S READ ([`GovState::budget_spent`]): a child shares its parent's admission, so only
/// the budget refuses it. Once a budget of a unit is spent across the fleet, a child dispatched
/// on a node whose own settled count is under the budget is refused as that budget, exactly as
/// one node refuses a child once its own count reaches the budget; otherwise its settled units
/// run past the fleet's budget.
#[tokio::test]
async fn a_child_is_refused_once_a_unit_budget_is_spent_across_the_fleet() {
    install_fixture();
    let store = crate::real_store::core().await;
    let (a, b) = (node(&store).await, node(&store).await);
    let cm = rates(vec![limit(LimitMetric::Budget, CAP, Some(POINTS))]);
    let k = key("vk_bfleet_child_budget");
    let admitted = split_traffic_in([&a, &b], &cm, &k, "", 4 * CAP as usize).await;
    assert!(
        admitted[0] < CAP,
        "node A alone settled {} of a budget of {CAP}: its own cell would refuse",
        admitted[0]
    );
    a.prepare_fleet_caps(&cm, &k, "", NOW).await;
    assert!(
        a.try_admit(&cm, &k, "", NOW).is_err(),
        "the fleet's budget is spent: a parent is refused"
    );
    assert_eq!(
        a.budget_spent(&cm, &k, "", NOW),
        Some(LimitBlocked::Limit {
            group: busbar_contract::kept::Text::fixed("fleet"),
            metric: "budget",
            window: Some("day"),
            scope: None,
            downgrade_to: None,
            retry_after: day_wait(),
            of: Some(POINTS),
        }),
        "a child is refused on the budget of the unit the fleet spent"
    );
}

/// A scoped `{ budget, ... on_exhaust: downgrade, downgrade_to: b }` limit, in YAML.
fn downgrading(budget: u64, of: Option<&str>) -> LimitCfg {
    crate::tests::bind_llm_plane();
    let mut yaml = String::from("{ budget: ");
    yaml.push_str(&budget.to_string());
    if let Some(of) = of {
        yaml.push_str(", of: ");
        yaml.push_str(of);
    }
    yaml.push_str(", per: day, pool: a, on_exhaust: downgrade, downgrade_to: b }");
    busbar_contract::yaml::from_str(&yaml).expect("the limit parses")
}

/// THE UP-FRONT DOWNGRADE READ ([`GovState::budget_downgrade`]) answers as admission does: a
/// budget of a unit spent across the fleet re-routes the walk to its `downgrade_to` before
/// admission, as one node re-routes it once its own count reaches the budget. Nothing re-admits
/// a refusal through the `downgrade_to` it names, so a read that saw only this node's cells
/// would leave the unit refused where one node downgrades it.
#[tokio::test]
async fn a_unit_budget_spent_across_the_fleet_downgrades_before_admission() {
    install_fixture();
    bind_pool_plane();
    let store = crate::real_store::core().await;
    let (a, b) = (node(&store).await, node(&store).await);
    let cm = rates(vec![downgrading(CAP, Some(POINTS))]);
    let k = key("vk_bfleet_budget_downgrade_read");
    let admitted = split_traffic_in([&a, &b], &cm, &k, "a", 4 * CAP as usize).await;
    assert!(
        admitted[0] < CAP,
        "node A alone settled {} of a budget of {CAP}: its own cell would not downgrade",
        admitted[0]
    );
    a.prepare_fleet_caps(&cm, &k, "", NOW).await;
    match a.try_admit(&cm, &k, "a", NOW).unwrap_err() {
        LimitBlocked::Limit { downgrade_to, .. } => assert_eq!(
            downgrade_to.as_deref(),
            Some("b"),
            "admission refuses naming the downgrade"
        ),
        other => panic!("expected the fleet's budget of the unit to block, got {other:?}"),
    }
    assert_eq!(
        a.budget_downgrade(
            &cm,
            &k,
            "",
            "a",
            busbar_kernel_ledger::cost::FeeUnits::EVERY,
            NOW
        )
        .as_deref(),
        Some("b"),
        "the up-front read downgrades the walk admission would refuse"
    );
    assert_eq!(
        a.budget_downgrade(
            &cm,
            &k,
            "",
            "b",
            busbar_kernel_ledger::cost::FeeUnits::EVERY,
            NOW
        ),
        None,
        "the scope downgraded to is outside the scoped budget"
    );
}

/// [`a_unit_budget_spent_across_the_fleet_downgrades_before_admission`] for the money budget:
/// a one-cent fee per unit of work against a scoped four-cent budget that downgrades.
#[tokio::test]
async fn a_money_budget_spent_across_the_fleet_downgrades_before_admission() {
    const CAP_CENTS: u64 = 4;
    install_fixture();
    bind_pool_plane();
    let store = crate::real_store::core().await;
    let (a, b) = (node(&store).await, node(&store).await);
    let mut groups = BTreeMap::new();
    groups.insert(
        String::from("fleet"),
        GroupCfg {
            parent: None,
            enabled: true,
            limits: vec![downgrading(CAP_CENTS, None)],
            ..Default::default()
        },
    );
    let cm = CostBasis::resolve_parts(None, 1, &groups);
    let k = key("vk_bfleet_money_downgrade_read");
    let admitted = split_traffic_in([&a, &b], &cm, &k, "a", 4 * CAP_CENTS as usize).await;
    assert!(
        admitted[0] < CAP_CENTS,
        "node A alone charged {} cents of a {CAP_CENTS}-cent budget: its own cell would not \
         downgrade",
        admitted[0]
    );
    assert!(
        admitted[0] + admitted[1] <= CAP_CENTS,
        "the fleet charged no more than its budget"
    );
    a.prepare_fleet_caps(&cm, &k, "", NOW).await;
    match a.try_admit(&cm, &k, "a", NOW).unwrap_err() {
        LimitBlocked::Limit {
            metric,
            of,
            downgrade_to,
            ..
        } => {
            assert_eq!((metric, of), ("budget", None));
            assert_eq!(
                downgrade_to.as_deref(),
                Some("b"),
                "admission refuses naming the downgrade"
            );
        }
        other => panic!("expected the fleet's money budget to block, got {other:?}"),
    }
    assert_eq!(
        a.budget_downgrade(
            &cm,
            &k,
            "",
            "a",
            busbar_kernel_ledger::cost::FeeUnits::EVERY,
            NOW
        )
        .as_deref(),
        Some("b"),
        "the up-front read downgrades the walk admission would refuse"
    );
}

/// A unit both capped and budgeted is one fleet entry at the smaller cap. When the named cap is
/// the smaller one, the fleet spending that entry reaches the CAP, not the budget: a child is
/// not refused, as one node never refuses a child on a named cap.
#[tokio::test]
async fn a_child_is_not_refused_when_the_fleet_reaches_a_smaller_named_cap_of_the_unit() {
    install_fixture();
    let store = crate::real_store::core().await;
    let (a, b) = (node(&store).await, node(&store).await);
    let cm = rates(vec![
        limit(LimitMetric::Unit(POINTS), CAP, None),
        limit(LimitMetric::Budget, 1_000_000, Some(POINTS)),
    ]);
    let k = key("vk_bfleet_child_named_cap");
    let admitted = split_traffic_in([&a, &b], &cm, &k, "", 4 * CAP as usize).await;
    assert!(
        admitted[0] + admitted[1] <= CAP + 1,
        "the fleet holds the named cap"
    );
    a.prepare_fleet_caps(&cm, &k, "", NOW).await;
    assert_eq!(
        metric_of(&a.try_admit(&cm, &k, "", NOW).unwrap_err()),
        POINTS,
        "a parent is refused on the named cap"
    );
    assert_eq!(
        a.budget_spent(&cm, &k, "", NOW),
        None,
        "the budget is far from spent: a child is not refused"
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
    // THE COLD COMMIT (FX-B8; was each node's `flush_budgets`, a no-op since the switch): the
    // nodes' tails commit as journal node 1's rows; the fleet reads the window's store total.
    let mut cold = crate::governance::cold_commit::ColdNode::open(&store, 1).await;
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
    cold.commit().await;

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

/// FC-r1: [`a_count_cap_added_mid_window_counts_what_the_window_already_holds`] on a node that
/// ALREADY HOLDS a grant when the count cap appears. Node A works five units under a requests cap
/// alone, node B one (B now holds requests credit); both flush, so the store holds the window's six
/// points. Then the bucket gains a points cap of seven. B's lease restarts keeping its requests
/// grant, so it does not hold nothing: a top-up that read the fleet's floor only for a lease
/// holding nothing would open the points entry at B's OWN count (one), and B would be granted six
/// more points under a cap the window has all but spent.
#[tokio::test]
async fn a_count_cap_added_mid_window_on_a_node_holding_a_grant_counts_the_fleets_window() {
    install_fixture();
    let store = crate::real_store::core().await;
    // THE COLD COMMIT (FX-B8; was each node's `flush_budgets`, a no-op since the switch): the
    // nodes' tails commit as journal node 1's rows; the fleet reads the window's store total.
    let mut cold = crate::governance::cold_commit::ColdNode::open(&store, 1).await;
    let (a, b) = (node(&store).await, node(&store).await);
    let k = key("vk_bfleet_cap_appears_held");
    const ON_A: u64 = 5;
    const BEFORE: u64 = ON_A + 1;
    const LATER_CAP: u64 = BEFORE + 1;
    let uncapped = rates(vec![limit(LimitMetric::Requests, 1_000_000, None)]);
    for n in 1..=ON_A {
        assert!(
            work_on(&a, &uncapped, &k).await,
            "unit of work {n} on node A is admitted with no count cap"
        );
    }
    assert!(
        work_on(&b, &uncapped, &k).await,
        "node B's unit of work is admitted with no count cap: B now holds requests credit"
    );
    cold.commit().await;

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
        "the window held {BEFORE} {POINTS} before the cap of {LATER_CAP} appeared, yet node B, \
         already holding requests credit, admitted {admitted} more units of work"
    );
    assert!(
        admitted >= 1,
        "what is left under the cap is still admitted"
    );
}

/// FC-r2: a money BUDGET capped for the first time mid-window counts the spend the window already
/// holds, as a count cap added mid-window counts its unit. One cent a unit of work: node A spends
/// three cents under a requests cap alone (the fleet record is written then, its spend at zero, as
/// spend was not capped), and flushes. Then the bucket gains a five-cent budget, and node B, which
/// holds nothing, works. The fleet has two cents left; a ledger that raised only the count figure
/// to the floor would read the record's zero spend and grant B the whole five.
#[tokio::test]
async fn a_budget_added_mid_window_counts_the_spend_the_window_already_holds() {
    install_fixture();
    let store = crate::real_store::core().await;
    // THE COLD COMMIT (FX-B8; was each node's `flush_budgets`, a no-op since the switch): the
    // nodes' tails commit as journal node 1's rows; the fleet reads the window's store total.
    let mut cold = crate::governance::cold_commit::ColdNode::open(&store, 1).await;
    let (a, b) = (node(&store).await, node(&store).await);
    let k = key("vk_bfleet_budget_appears");
    const BEFORE_CENTS: u64 = 3;
    const BUDGET_CENTS: u64 = BEFORE_CENTS + 2;
    let unbudgeted = rates_with_fee(vec![limit(LimitMetric::Requests, 1_000_000, None)], 1);
    for n in 1..=BEFORE_CENTS {
        assert!(
            work_on(&a, &unbudgeted, &k).await,
            "unit of work {n} on node A is admitted with no budget"
        );
    }
    cold.commit().await;

    let budgeted = rates_with_fee(
        vec![
            limit(LimitMetric::Requests, 1_000_000, None),
            limit(LimitMetric::Budget, BUDGET_CENTS, None),
        ],
        1,
    );
    let mut admitted = 0;
    for _ in 0..3 * BUDGET_CENTS {
        if work_on(&b, &budgeted, &k).await {
            admitted += 1;
        }
    }
    assert!(
        admitted <= BUDGET_CENTS - BEFORE_CENTS,
        "the window spent {BEFORE_CENTS} cents before the budget of {BUDGET_CENTS} appeared, yet \
         node B admitted {admitted} more one-cent units of work"
    );
    assert!(
        admitted >= 1,
        "what is left under the budget is still admitted"
    );
}

/// One unit of work on `node` settling one `class` (a made-up unit), as [`work_on`] makes it.
async fn work_of(node: &GovState, cm: &CostBasis, key: &VirtualKey, class: &str) -> bool {
    node.prepare_fleet_caps(cm, key, "", NOW).await;
    if node.try_admit(cm, key, "", NOW).is_err() {
        return false;
    }
    let mut one = BTreeMap::new();
    one.insert(String::from(class), 1_u64);
    node.record_usage(cm, key, "", &lane(), &one, NOW);
    true
}

/// Alternate `attempts` units of work settling `class` over the two nodes; the number admitted.
async fn split_work_of(
    nodes: [&GovState; 2],
    cm: &CostBasis,
    key: &VirtualKey,
    class: &str,
    attempts: u64,
) -> u64 {
    let mut admitted = 0;
    for i in 0..attempts {
        if work_of(nodes[usize::from(i % 2 == 1)], cm, key, class).await {
            admitted += 1;
        }
    }
    admitted
}

/// The names of the bucket's named caps, in the bucket's order.
fn cap_order(cm: &CostBasis) -> Vec<&'static str> {
    cm.groups()[0].buckets[0]
        .unit_caps
        .iter()
        .map(|&(name, _)| name)
        .collect()
}

/// 2B-UNITS U2: the fleet record keeps each unit's granted count under the unit's NAME, never in
/// a slot that belongs to whichever cap the bucket lists first. Two nodes spend widgets to their
/// cap under the order (widgets, gadgets); the operator then lists gadgets first mid-window. The
/// widgets cap stays exhausted fleet-wide: neither node is granted widgets again (with a
/// positional slot the old widgets figure is read as gadgets, widgets reads only this node's own
/// count, and the fleet grants widgets past the cap).
#[tokio::test]
async fn a_reordered_unit_cap_list_never_grants_past_either_cap() {
    install_fixture();
    let store = crate::real_store::core().await;
    let (a, b) = (node(&store).await, node(&store).await);
    let k = key("vk_bfleet_reordered");
    let widgets_first = rates(vec![
        limit(LimitMetric::Unit(WIDGET_POINTS), CAP, None),
        limit(LimitMetric::Unit(GADGET_POINTS), 1_000_000, None),
    ]);
    assert_eq!(cap_order(&widgets_first), [WIDGET_POINTS, GADGET_POINTS]);
    let mut widgets = split_work_of([&a, &b], &widgets_first, &k, "widgets", 4 * CAP).await;
    assert!(
        (CAP..=CAP + 1).contains(&widgets),
        "the fleet spends widgets to its cap of {CAP}: {widgets}"
    );

    // Mid-window the operator lists gadgets first.
    let gadgets_first = rates(vec![
        limit(LimitMetric::Unit(GADGET_POINTS), 1_000_000, None),
        limit(LimitMetric::Unit(WIDGET_POINTS), CAP, None),
    ]);
    assert_eq!(cap_order(&gadgets_first), [GADGET_POINTS, WIDGET_POINTS]);
    widgets += split_work_of([&a, &b], &gadgets_first, &k, "widgets", 4 * CAP).await;
    assert!(
        widgets <= CAP + 1,
        "the widgets cap of {CAP} was spent before the reorder, yet the fleet admitted {widgets} \
         units of widgets work in the window"
    );
    let unit = u128::try_from(whole_count(1).micros()).unwrap();
    assert!(
        fleet_granted_micros(&store, WIDGET_POINTS).await <= u128::from(CAP) * unit,
        "the fleet ledger never grants widgets past their cap"
    );
    for n in [&a, &b] {
        n.prepare_fleet_caps(&gadgets_first, &k, "", NOW).await;
        assert_eq!(
            metric_of(&n.try_admit(&gadgets_first, &k, "", NOW).unwrap_err()),
            WIDGET_POINTS,
            "the refusal names widgets, the unit the fleet spent, not the cap listed first"
        );
    }
}

/// 2B-UNITS U2, the other half: a cap that takes the first place in the list starts from its OWN
/// count, never from the count of the cap that held that place. Widgets are spent to their cap
/// under (widgets, gadgets); the operator then replaces the list with a gadgets cap alone. No
/// gadget was ever counted, so the fleet still admits gadgets work up to the gadgets cap (with a
/// positional slot gadgets inherit the spent widgets figure and are refused at once).
#[tokio::test]
async fn a_replaced_first_unit_cap_starts_from_its_own_count() {
    install_fixture();
    let store = crate::real_store::core().await;
    let (a, b) = (node(&store).await, node(&store).await);
    let k = key("vk_bfleet_replaced_first");
    let widgets_first = rates(vec![
        limit(LimitMetric::Unit(WIDGET_POINTS), CAP, None),
        limit(LimitMetric::Unit(GADGET_POINTS), CAP, None),
    ]);
    let widgets = split_work_of([&a, &b], &widgets_first, &k, "widgets", 4 * CAP).await;
    assert!((CAP..=CAP + 1).contains(&widgets));

    // Mid-window the first cap is replaced: the bucket now caps gadgets alone.
    let gadgets_only = rates(vec![limit(LimitMetric::Unit(GADGET_POINTS), CAP, None)]);
    assert_eq!(cap_order(&gadgets_only), [GADGET_POINTS]);
    let gadgets = split_work_of([&a, &b], &gadgets_only, &k, "gadgets", 4 * CAP).await;
    assert!(
        gadgets >= 1,
        "no gadget was counted in the window: gadgets work is admitted under its own cap, not \
         refused on the widgets figure its place in the list once held"
    );
    assert!(
        gadgets <= CAP + 1,
        "the fleet admitted {gadgets} units of gadgets work past a cap of {CAP}"
    );
    let unit = u128::try_from(whole_count(1).micros()).unwrap();
    assert!(
        fleet_granted_micros(&store, GADGET_POINTS).await <= u128::from(CAP) * unit,
        "the fleet ledger never grants gadgets past their cap"
    );
}

/// FC (designer 1A, change 1): a lease restarted by a LOWERED cap keeps what its node consumed,
/// never the unspent credit granted under the higher cap. Under a widgets cap of 100 node A works
/// four units (its lease renews ahead and holds credit it has not spent) and node B three: the
/// fleet has spent seven. The operator lowers the cap to six inside the window. The fleet is past
/// the new cap already, so it admits no more widgets work; with the old grant kept whole, A spends
/// its leftover credit (its own count is still under six) and the fleet goes further past the cap.
#[tokio::test]
async fn a_cap_lowered_in_the_window_never_admits_past_the_new_cap() {
    install_fixture();
    let store = crate::real_store::core().await;
    let (a, b) = (node(&store).await, node(&store).await);
    let k = key("vk_bfleet_cap_lowered");
    const LOWERED: u64 = 6;
    let high = rates(vec![limit(LimitMetric::Unit(WIDGET_POINTS), 100, None)]);
    for n in 1..=4 {
        assert!(
            work_of(&a, &high, &k, "widgets").await,
            "unit of work {n} on node A is admitted under the cap of 100"
        );
    }
    for n in 1..=3 {
        assert!(
            work_of(&b, &high, &k, "widgets").await,
            "unit of work {n} on node B is admitted under the cap of 100"
        );
    }

    // Mid-window the operator lowers the cap below what the fleet has spent.
    let lowered = rates(vec![limit(LimitMetric::Unit(WIDGET_POINTS), LOWERED, None)]);
    let after = split_work_of([&a, &b], &lowered, &k, "widgets", 4 * LOWERED).await;
    assert_eq!(
        after, 0,
        "the fleet spent 7 widgets before the cap was lowered to {LOWERED}, yet admitted {after} \
         more units of widgets work in the window"
    );
    for n in [&a, &b] {
        n.prepare_fleet_caps(&lowered, &k, "", NOW).await;
        assert_eq!(
            metric_of(&n.try_admit(&lowered, &k, "", NOW).unwrap_err()),
            WIDGET_POINTS,
            "the refusal names widgets, the unit whose lowered cap the fleet is past"
        );
    }
}

/// FC (designer 1A, answer): a cap REMOVED and RESTORED inside one window keeps the carry. Two
/// nodes spend widgets to their cap of five under (widgets, gadgets); the operator lists gadgets
/// alone (widgets uncapped, the nodes keep working gadgets), then restores the widgets cap. The
/// widgets cap stays spent: with the carry dropped at the uncapped step, each node restarts its
/// widgets figure at its count now and crosses the spent cap once more.
#[tokio::test]
async fn a_cap_removed_and_restored_in_one_window_keeps_its_carry() {
    install_fixture();
    let store = crate::real_store::core().await;
    let (a, b) = (node(&store).await, node(&store).await);
    let k = key("vk_bfleet_removed_restored");
    let widgets_first = rates(vec![
        limit(LimitMetric::Unit(WIDGET_POINTS), CAP, None),
        limit(LimitMetric::Unit(GADGET_POINTS), 1_000_000, None),
    ]);
    let mut widgets = split_work_of([&a, &b], &widgets_first, &k, "widgets", 4 * CAP).await;
    assert!(
        (CAP..=CAP + 1).contains(&widgets),
        "the fleet spends widgets to its cap of {CAP}: {widgets}"
    );

    // Mid-window the widgets cap is removed: both nodes work gadgets under gadgets alone.
    let gadgets_only = rates(vec![limit(
        LimitMetric::Unit(GADGET_POINTS),
        1_000_000,
        None,
    )]);
    assert_eq!(cap_order(&gadgets_only), [GADGET_POINTS]);
    let gadgets = split_work_of([&a, &b], &gadgets_only, &k, "gadgets", 4).await;
    assert_eq!(
        gadgets, 4,
        "gadgets work is admitted while widgets are uncapped"
    );

    // Then the widgets cap is restored, as it was.
    widgets += split_work_of([&a, &b], &widgets_first, &k, "widgets", 4 * CAP).await;
    assert_eq!(
        widgets,
        CAP + 1,
        "the fleet admitted {} units of widgets work under the cap of {CAP} before it was \
         removed; once restored it admits no more widgets work in the window",
        CAP + 1
    );
    for n in [&a, &b] {
        n.prepare_fleet_caps(&widgets_first, &k, "", NOW).await;
        assert_eq!(
            metric_of(&n.try_admit(&widgets_first, &k, "", NOW).unwrap_err()),
            WIDGET_POINTS,
            "the refusal names widgets, the unit the fleet spent"
        );
    }
}

/// FC-r3: while a cap is REMOVED, another node's work of the unit reaches no ledger entry; once
/// the cap is restored, the window's whole count of the unit is charged to it, as to a cap added
/// mid-window. Under a widgets cap of ten node A works four units (its lease renews ahead: it holds
/// credit it has not spent). The operator lists gadgets alone: A works one gadget (its lease drops
/// widgets into its carry), and node B, which never judged widgets, works four widgets uncapped.
/// Both flush: the window holds eight widgets. The cap is restored as it was, so two units of
/// widgets work are left. A node keeping its whole pre-removal grant spends credit B's uncapped
/// work has already used, and a claim that reads the record without the store's count grants B's
/// work over again: the fleet goes past the restored cap.
#[tokio::test]
async fn a_cap_removed_and_restored_charges_the_work_done_while_it_was_removed() {
    install_fixture();
    let store = crate::real_store::core().await;
    // THE COLD COMMIT (FX-B8; was each node's `flush_budgets`, a no-op since the switch): the
    // nodes' tails commit as journal node 1's rows; the fleet reads the window's store total.
    let mut cold = crate::governance::cold_commit::ColdNode::open(&store, 1).await;
    let (a, b) = (node(&store).await, node(&store).await);
    let k = key("vk_bfleet_removed_charged");
    const RESTORED: u64 = 10;
    const ON_A: u64 = 4;
    const UNCAPPED_ON_B: u64 = 4;
    let widgets_capped = rates(vec![
        limit(LimitMetric::Unit(WIDGET_POINTS), RESTORED, None),
        limit(LimitMetric::Unit(GADGET_POINTS), 1_000_000, None),
    ]);
    for n in 1..=ON_A {
        assert!(
            work_of(&a, &widgets_capped, &k, "widgets").await,
            "unit of widgets work {n} on node A is admitted under the cap of {RESTORED}"
        );
    }

    // Mid-window the widgets cap is removed.
    let gadgets_only = rates(vec![limit(
        LimitMetric::Unit(GADGET_POINTS),
        1_000_000,
        None,
    )]);
    assert!(
        work_of(&a, &gadgets_only, &k, "gadgets").await,
        "node A's gadgets work is admitted while widgets are uncapped"
    );
    for n in 1..=UNCAPPED_ON_B {
        assert!(
            work_of(&b, &gadgets_only, &k, "widgets").await,
            "unit of widgets work {n} on node B is admitted while widgets are uncapped"
        );
    }
    cold.commit().await;

    // Then the widgets cap is restored, as it was.
    let after = split_work_of([&a, &b], &widgets_capped, &k, "widgets", 4 * RESTORED).await;
    let window = ON_A + UNCAPPED_ON_B + after;
    assert!(
        window <= RESTORED + 1,
        "the window held {} widgets when their cap of {RESTORED} was restored, yet the fleet \
         admitted {after} more units of widgets work: {window} in the window",
        ON_A + UNCAPPED_ON_B
    );
    assert!(
        after >= 1,
        "what is left under the restored cap is still admitted"
    );
}

/// The log lines emitted on this thread while `future` runs, as the fmt layer prints them.
async fn captured_log<T>(future: impl std::future::Future<Output = T>) -> (T, String) {
    #[derive(Clone, Default)]
    struct Buf(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buf = Buf::default();
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    tracing::callsite::rebuild_interest_cache();
    let out = future.await;
    drop(guard);
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    (out, text)
}

/// B5 part A, binding: a bucket the ledger refuses for its window (here a pre-release record) is
/// reported as BUSBAR-8032 ONCE per bucket and window, from the single refusal site, naming the
/// bucket, the window and the cause; a second refusal in the same window logs nothing new, and
/// admission on the bucket stays refused (the lease holds no credit the ledger did not grant).
#[tokio::test]
async fn a_refused_fleet_bucket_is_reported_once_per_window_with_its_code() {
    install_fixture();
    let store = crate::real_store::core().await;
    let a = node(&store).await;
    let k = key("vk_bfleet_refused_once");
    let cm = rates(vec![limit(LimitMetric::Unit(WIDGET_POINTS), CAP, None)]);
    let bucket = crate::cost::group_bucket_id("fleet", "day", None);
    let window = budget_window("day", NOW);
    assert!(
        crate::persistence::fleet_caps::FleetCapStore::new(store.clone())
            .seed_raw(
                &bucket,
                window,
                br#"{"version":2,"requests":0,"count":3,"spend":0,"units":[]}"#,
            )
            .await
            .expect("the pre-release record is written")
    );
    let banner = format!(
        "diag={}",
        crate::diagnostics::FLEET_CAP_BUCKET_REFUSED.banner()
    );

    let (refused, first) = captured_log(async {
        a.prepare_fleet_caps(&cm, &k, "", NOW).await;
        a.try_admit(&cm, &k, "", NOW).is_err()
    })
    .await;
    assert!(refused, "nothing is admitted on a refused bucket");
    assert_eq!(
        first.matches(&banner).count(),
        1,
        "the first refusal is reported once, coded: {first}"
    );
    let line = first
        .lines()
        .find(|line| line.contains(&banner))
        .expect("the coded line");
    for part in [
        format!("bucket={bucket}"),
        format!("window={window}"),
        String::from("cause=pre-release"),
    ] {
        assert!(line.contains(&part), "{part:?} missing from {line}");
    }

    let (refused, second) = captured_log(async {
        a.prepare_fleet_caps(&cm, &k, "", NOW).await;
        a.try_admit(&cm, &k, "", NOW).is_err()
    })
    .await;
    assert!(
        refused,
        "the bucket stays refused for the rest of the window"
    );
    assert!(
        !second.contains(&banner) && !second.contains("fleet cap"),
        "a second refusal in the same window logs nothing new: {second}"
    );
}

// M10 COLD PATH (dark until the switch): fleet grants renew on the TICK, in their own candidate,
// and admission makes no store call: it spends only a grant the node already holds.

/// One unit of work on `node` at `now` settling one gadget, as the cold path makes it: the lease
/// is opened in memory (no store call) and admission spends only credit the node holds.
fn work_held(node: &GovState, cm: &CostBasis, key: &VirtualKey, now: u64) -> bool {
    node.open_fleet_leases(cm, key, now);
    if node.try_admit(cm, key, "", now).is_err() {
        return false;
    }
    let mut one = BTreeMap::new();
    one.insert(String::from("gadgets"), 1_u64);
    node.record_usage(cm, key, "", &lane(), &one, now);
    true
}

/// The tick's grant renewal on `node` at `now`.
async fn tick(node: &GovState, cm: &CostBasis, now: u64) {
    node.renew_fleet_grants(cm, now)
        .await
        .expect("the tick's renewal settles");
}

/// Every node renews and spends what it holds until neither can do more; the number admitted.
async fn drain(nodes: [&GovState; 2], cm: &CostBasis, key: &VirtualKey, now: u64) -> u64 {
    let mut admitted = 0;
    for _ in 0..4 * CAP {
        for node in nodes {
            tick(node, cm, now).await;
            if work_held(node, cm, key, now) {
                admitted += 1;
            }
        }
    }
    admitted
}

fn unit_micros() -> u128 {
    u128::try_from(whole_count(1).micros()).unwrap()
}

#[tokio::test]
async fn two_nodes_renewing_on_the_tick_never_admit_past_the_cap() {
    install_fixture();
    let cm = rates(vec![limit(LimitMetric::Unit(GADGET_POINTS), CAP, None)]);
    for seed in 0..24_u64 {
        let store = crate::real_store::core().await;
        let (a, b) = (node(&store).await, node(&store).await);
        let mut id = String::from("vk_bfleet_tick_");
        id.push_str(&seed.to_string());
        let k = key(&id);
        // One interleaving per seed: each step is a unit of work or a tick, on either node.
        let mut lcg = seed;
        let mut admitted = 0;
        for _ in 0..120 {
            lcg = lcg
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let n = if (lcg >> 33) & 1 == 0 { &a } else { &b };
            if (lcg >> 40).is_multiple_of(3) {
                tick(n, &cm, NOW).await;
            } else if work_held(n, &cm, &k, NOW) {
                admitted += 1;
            }
            assert!(
                admitted <= CAP + 1,
                "interleaving {seed}: the fleet admitted {admitted} units of work past a cap of \
                 {CAP}"
            );
        }
        admitted += drain([&a, &b], &cm, &k, NOW).await;
        assert!(
            admitted <= CAP + 1,
            "interleaving {seed}: the fleet admitted {admitted} units of work past a cap of {CAP}"
        );
        assert!(
            admitted >= CAP,
            "interleaving {seed}: the fleet admits up to its cap: {admitted}"
        );
        assert!(
            fleet_granted_micros(&store, GADGET_POINTS).await <= u128::from(CAP) * unit_micros(),
            "interleaving {seed}: the fleet ledger never grants past the cap"
        );
    }
}

#[tokio::test]
async fn a_node_holding_no_grant_refuses_rather_than_overshoots() {
    install_fixture();
    let store = crate::real_store::core().await;
    let (a, b) = (node(&store).await, node(&store).await);
    let cm = rates(vec![limit(LimitMetric::Unit(GADGET_POINTS), CAP, None)]);
    let k = key("vk_bfleet_no_grant");
    a.open_fleet_leases(&cm, &k, NOW);
    assert_eq!(
        metric_of(&a.try_admit(&cm, &k, "", NOW).unwrap_err()),
        GADGET_POINTS,
        "a node that holds no grant refuses: admission makes no store call to get one"
    );
    // B renews on its ticks and spends the whole cap.
    let mut admitted = 0;
    for _ in 0..4 * CAP {
        tick(&b, &cm, NOW).await;
        if work_held(&b, &cm, &k, NOW) {
            admitted += 1;
        }
    }
    assert!(
        (CAP..=CAP + 1).contains(&admitted),
        "the renewing node spends the cap: {admitted}"
    );
    // A renews too late: the fleet has nothing left, and A refuses rather than overshoots.
    tick(&a, &cm, NOW).await;
    for _ in 0..CAP {
        assert!(
            !work_held(&a, &cm, &k, NOW),
            "a node holding no grant never admits past the fleet's cap"
        );
    }
    assert!(
        fleet_granted_micros(&store, GADGET_POINTS).await <= u128::from(CAP) * unit_micros(),
        "the fleet ledger never grants past the cap"
    );
}

#[tokio::test]
async fn a_dead_nodes_unused_grant_is_stranded_until_its_window_ends() {
    install_fixture();
    let store = crate::real_store::core().await;
    let (a, b) = (node(&store).await, node(&store).await);
    let cm = rates(vec![limit(LimitMetric::Unit(GADGET_POINTS), CAP, None)]);
    let k = key("vk_bfleet_stranded");
    // A works twice, then renews ahead of its traffic: it holds credit it has not spent.
    a.open_fleet_leases(&cm, &k, NOW);
    let mut spent_by_a = 0;
    for _ in 0..2 {
        tick(&a, &cm, NOW).await;
        if work_held(&a, &cm, &k, NOW) {
            spent_by_a += 1;
        }
    }
    tick(&a, &cm, NOW).await;
    assert_eq!(spent_by_a, 2);
    let held = fleet_granted_micros(&store, GADGET_POINTS).await;
    assert!(
        held > 2 * unit_micros(),
        "A renewed ahead: it holds more than it has spent ({held} micros granted)"
    );
    // A dies: its unspent grant is never returned.
    drop(a);
    let mut admitted = spent_by_a;
    for _ in 0..4 * CAP {
        tick(&b, &cm, NOW).await;
        if work_held(&b, &cm, &k, NOW) {
            admitted += 1;
        }
    }
    assert!(
        admitted < CAP,
        "the dead node's unspent grant is stranded until its window ends: the fleet admits less \
         than its cap ({admitted} of {CAP}), never more"
    );
    assert!(fleet_granted_micros(&store, GADGET_POINTS).await <= u128::from(CAP) * unit_micros());

    // The window ends: the next window is a new record, and the stranded credit is reclaimed.
    let later = NOW + 86_400;
    assert_ne!(budget_window("day", later), budget_window("day", NOW));
    let mut next = 0;
    for _ in 0..4 * CAP {
        tick(&b, &cm, later).await;
        if work_held(&b, &cm, &k, later) {
            next += 1;
        }
    }
    assert!(
        (CAP..=CAP + 1).contains(&next),
        "the next window grants the whole cap again: {next}"
    );
}

/// The next generation of `handle`'s App, with `cost` as its cost scheme: what an operator's
/// config apply publishes when it changes a group's limits.
fn with_cost(handle: &crate::state::AppHandle, cost: &Arc<CostBasis>) -> Arc<crate::state::App> {
    let mut next = (*handle.load()).clone();
    next.cost = Arc::clone(cost);
    Arc::new(next)
}

/// FC-r5 (a): a node IDLE on a bucket through a whole cap removal restarts its lease when the cap
/// list changes, at config apply, not at its next request. Under a widgets cap of ten node B works
/// four units (its lease renews ahead: it holds credit it has not spent). The operator lists
/// gadgets alone and B serves nothing meanwhile; node A works four widgets uncapped. Both flush:
/// the window holds eight widgets. The cap is restored as it was, so two units of widgets work are
/// left (plus the one unit per window the settle-only count may cross). B never saw the uncapped
/// list on a request, so a lease restarted only on the request path still serves the restored list
/// with its whole pre-removal grant, and B spends that unspent credit with no claim: the fleet goes
/// past the restored cap by up to what B held unspent.
#[tokio::test]
async fn a_node_idle_through_a_cap_removal_spends_no_pre_removal_credit_once_restored() {
    install_fixture();
    let store = crate::real_store::core().await;
    // THE COLD COMMIT (FX-B8; was each node's `flush_budgets`, a no-op since the switch): the
    // nodes' tails commit as journal node 1's rows; the fleet reads the window's store total.
    let mut cold = crate::governance::cold_commit::ColdNode::open(&store, 1).await;
    let a = node(&store).await;
    let b = Arc::new(node(&store).await);
    let k = key("vk_bfleet_idle_restored");
    const RESTORED: u64 = 10;
    const ON_B: u64 = 4;
    const UNCAPPED_ON_A: u64 = 4;
    let widgets_capped = Arc::new(rates(vec![
        limit(LimitMetric::Unit(WIDGET_POINTS), RESTORED, None),
        limit(LimitMetric::Unit(GADGET_POINTS), 1_000_000, None),
    ]));
    let gadgets_only = Arc::new(rates(vec![limit(
        LimitMetric::Unit(GADGET_POINTS),
        1_000_000,
        None,
    )]));
    // B serves the generations an App handle publishes: every cap list reaches it at config apply.
    let mut app = crate::inbound::native::tests::app();
    let owned = Arc::get_mut(&mut app).expect("the fixture App is not shared yet");
    owned.cost = Arc::clone(&widgets_capped);
    owned.governance = Some(Arc::clone(&b));
    let handle = crate::state::AppHandle::new(app);
    for n in 1..=ON_B {
        assert!(
            work_of(&b, &widgets_capped, &k, "widgets").await,
            "unit of widgets work {n} on node B is admitted under the cap of {RESTORED}"
        );
    }

    // Mid-window the widgets cap is removed: B is idle, A works widgets uncapped.
    handle.swap(with_cost(&handle, &gadgets_only)).await;
    for n in 1..=UNCAPPED_ON_A {
        assert!(
            work_of(&a, &gadgets_only, &k, "widgets").await,
            "unit of widgets work {n} on node A is admitted while widgets are uncapped"
        );
    }
    cold.commit().await;

    // Then the widgets cap is restored, as it was.
    handle.swap(with_cost(&handle, &widgets_capped)).await;
    let idle: &GovState = &b;
    let after = split_work_of([&a, idle], &widgets_capped, &k, "widgets", 4 * RESTORED).await;
    let window = ON_B + UNCAPPED_ON_A + after;
    assert!(
        window <= RESTORED + 1,
        "the window held {} widgets when their cap of {RESTORED} was restored, yet the fleet \
         admitted {after} more units of widgets work: {window} in the window",
        ON_B + UNCAPPED_ON_A
    );
    assert!(
        after >= 1,
        "what is left under the restored cap is still admitted"
    );
}

/// A group day bucket of these rates capping `unit_caps`, as the resolved rates lend it to a chain.
fn capped_bucket<'a>(unit_caps: &'a [(&'static str, u64)]) -> crate::cost::ChainBucket<'a> {
    crate::cost::ChainBucket {
        bucket_id: "group:fleet@day",
        group_name: Some("fleet"),
        window: "day",
        unit_caps,
        ..crate::cost::ChainBucket::default()
    }
}

/// FC-r5 (b): a renewal's answer still in flight when the lease's cap list goes A -> B -> A is
/// NOT adopted by the lease restarted under A again. The lease asked under (widgets, gadgets) as
/// already floored; while the answer was in flight the widgets cap was removed and restored, so
/// the lease restarted twice: widgets came back from its carry trimmed to what the node consumed,
/// and its next claim must read the fleet's floor (FC-r3). The restarted lease serves the same
/// window, caps and units as the one that asked, so an answer matched on those alone is adopted:
/// it marks the lease floored (its next claim skips the floor read) and hands it credit judged
/// against a record that never saw the work done while widgets were uncapped.
#[test]
fn a_renewal_answer_in_flight_across_a_cap_list_gone_and_back_is_not_adopted() {
    let unit = unit_micros();
    let window = budget_window("day", NOW);
    let both = [(WIDGET_POINTS, CAP), (GADGET_POINTS, 1_000_000)];
    let gadgets_alone = [(GADGET_POINTS, 1_000_000)];
    let (a, b) = (capped_bucket(&both), capped_bucket(&gadgets_alone));
    let caps_a = caps_of(&a).expect("list A caps the bucket");
    let caps_b = caps_of(&b).expect("list B caps the bucket");
    let one = |figure: u128| UnitFigures::from_elem(figure, extras_of(&a).len());
    let mut lease = Lease::open_with(
        window,
        "day",
        caps_a,
        unit_of(&a),
        extras_of(&a),
        Figures {
            units: one(0),
            ..Figures::default()
        },
    );
    lease.granted = Figures {
        tokens_micros: 4 * unit,
        units: one(unit),
        ..Figures::default()
    };
    lease.floored = true;
    // The tick asks on the lease as it is now; the answer is in flight.
    let held = lease.clone();
    let ask = Ask {
        need: Figures {
            tokens_micros: 1,
            units: one(0),
            ..Figures::default()
        },
        want: Figures {
            tokens_micros: 2 * unit,
            units: one(0),
            ..Figures::default()
        },
    };

    // Meanwhile the cap list goes A -> B -> A; the node has consumed two widgets.
    let lease = lease.reopened(
        window,
        "day",
        caps_b,
        unit_of(&b),
        extras_of(&b),
        Figures::default(),
    );
    let lease = lease.reopened(
        window,
        "day",
        caps_a,
        unit_of(&a),
        extras_of(&a),
        Figures {
            tokens_micros: 2 * unit,
            units: one(0),
            ..Figures::default()
        },
    );
    assert!(
        !lease.floored,
        "the restarted lease has yet to read the floor"
    );
    assert_eq!(
        lease.granted.tokens_micros,
        2 * unit,
        "widgets restored from the carry keep no more grant than the node consumed"
    );
    let mut leases = HashMap::default();
    leases.insert(String::from(a.bucket_id), lease);

    // The answer lands.
    let adopted = adopt(
        &mut leases,
        a.bucket_id,
        &held,
        &ask,
        Ok((
            Claimed::Granted(Figures {
                tokens_micros: 2 * unit,
                units: one(0),
                ..Figures::default()
            }),
            Figures::default(),
        )),
    );
    let lease = &leases[a.bucket_id];
    assert_eq!(
        adopted, 0,
        "an answer asked for a lease restarted since is not adopted"
    );
    assert!(
        !lease.floored,
        "the restarted lease's next claim still reads the fleet's floor"
    );
    assert_eq!(
        lease.granted.tokens_micros,
        2 * unit,
        "the in-flight grant stays counted, unspent; the restarted lease holds none of it"
    );
}

/// FC-r5 B1, proof that it is not an over-admit: a bucket that loses EVERY cap is gone from the
/// scheme (every windowed limit makes its bucket capped, `cost.rs` `project_groups`), so no key's
/// chain charges it and no node's work reaches its cell while it is gone. An idle node keeps its
/// lease and its unspent credit across the gap; once the cap returns, that credit and every other
/// node's claim are still bounded by the one ledger record, so the window's count of the restored
/// bucket stays within the cap. Under a widgets cap of ten node B works four units (it holds credit
/// it has not spent); the group then has no limits and node A works four widgets; the cap returns
/// as it was.
#[tokio::test]
async fn an_idle_node_s_credit_across_a_bucket_losing_every_cap_and_regaining_it_stays_within_the_cap(
) {
    install_fixture();
    let store = crate::real_store::core().await;
    // THE COLD COMMIT (FX-B8; was each node's `flush_budgets`, a no-op since the switch): the
    // nodes' tails commit as journal node 1's rows; the fleet reads the window's store total.
    let mut cold = crate::governance::cold_commit::ColdNode::open(&store, 1).await;
    let a = node(&store).await;
    let b = Arc::new(node(&store).await);
    let k = key("vk_bfleet_idle_every_cap");
    const RESTORED: u64 = 10;
    const ON_B: u64 = 4;
    let widgets_capped = Arc::new(rates(vec![limit(
        LimitMetric::Unit(WIDGET_POINTS),
        RESTORED,
        None,
    )]));
    let no_limits = Arc::new(rates(Vec::new()));
    assert!(
        no_limits.groups()[0].buckets.is_empty(),
        "a group with no limit has no bucket"
    );
    let mut app = crate::inbound::native::tests::app();
    let owned = Arc::get_mut(&mut app).expect("the fixture App is not shared yet");
    owned.cost = Arc::clone(&widgets_capped);
    owned.governance = Some(Arc::clone(&b));
    let handle = crate::state::AppHandle::new(app);
    for n in 1..=ON_B {
        assert!(
            work_of(&b, &widgets_capped, &k, "widgets").await,
            "unit of widgets work {n} on node B is admitted under the cap of {RESTORED}"
        );
    }

    // Mid-window the group loses every limit: B is idle, A works widgets with no bucket to charge.
    handle.swap(with_cost(&handle, &no_limits)).await;
    for n in 1..=4 {
        assert!(
            work_of(&a, &no_limits, &k, "widgets").await,
            "unit of widgets work {n} on node A is admitted with no limit"
        );
    }
    cold.commit().await;

    // Then the widgets cap returns, as it was.
    handle.swap(with_cost(&handle, &widgets_capped)).await;
    let idle: &GovState = &b;
    let after = split_work_of([&a, idle], &widgets_capped, &k, "widgets", 4 * RESTORED).await;
    let window = ON_B + after;
    assert!(
        window <= RESTORED + 1,
        "the restored bucket counted {ON_B} widgets when its cap of {RESTORED} returned, yet the \
         fleet admitted {after} more units of widgets work: {window} in the window"
    );
    assert!(
        after >= RESTORED - ON_B,
        "B's credit was granted under the same cap: the fleet still admits to the cap ({after} \
         more)"
    );
}

/// FC-r5 c1: the lease restart is part of the publication itself, not a step after it that a
/// caller can drop. A publication whose future is dropped once the new App is stored (here: held
/// up behind a top-up's claim in flight, then abandoned) leaves the new cap list live; the idle
/// node's lease must already serve it.
#[tokio::test]
async fn a_publication_dropped_after_its_store_still_restarts_the_leases() {
    install_fixture();
    let store = crate::real_store::core().await;
    let b = Arc::new(node(&store).await);
    let k = key("vk_bfleet_publication_dropped");
    let widgets_capped = Arc::new(rates(vec![
        limit(LimitMetric::Unit(WIDGET_POINTS), CAP, None),
        limit(LimitMetric::Unit(GADGET_POINTS), 1_000_000, None),
    ]));
    let gadgets_only = Arc::new(rates(vec![limit(
        LimitMetric::Unit(GADGET_POINTS),
        1_000_000,
        None,
    )]));
    let mut app = crate::inbound::native::tests::app();
    let owned = Arc::get_mut(&mut app).expect("the fixture App is not shared yet");
    owned.cost = Arc::clone(&widgets_capped);
    owned.governance = Some(Arc::clone(&b));
    let handle = crate::state::AppHandle::new(app);
    assert!(work_of(&b, &widgets_capped, &k, "widgets").await);

    // A top-up's claim is in flight while the operator publishes gadgets alone; the publishing
    // future is dropped before it finishes.
    let in_flight = Arc::clone(&b.fleet.claiming).lock_owned().await;
    let publish = handle.swap(with_cost(&handle, &gadgets_only));
    let _ = tokio::time::timeout(std::time::Duration::from_millis(200), publish).await;
    assert!(
        Arc::ptr_eq(&handle.load().cost, &gadgets_only),
        "the new cap list is published"
    );
    drop(in_flight);

    let bucket = crate::cost::group_bucket_id("fleet", "day", None);
    let leases = b.fleet.leases();
    let lease = leases.get(bucket.as_str()).expect("B holds a lease");
    assert_eq!(
        lease.unit, GADGET_POINTS,
        "the published cap list restarted the idle node's lease"
    );
}

// FC-r6: credit a lease gives up in its window (a restart that keeps less than it was granted, a
// cap list that drops a metric, an answer that reaches a lease restarted since) goes back to the
// fleet ledger on the tick's next store trip, and at shutdown, by the one floored return: each
// entry becomes max(entry - owed, floor), so the fleet admits to its cap again and no return ever
// lowers what the ledger holds below what the window has counted.

/// The fleet ledger's granted requests on the group's day bucket.
async fn requests_held(store: &Arc<CoreStore>) -> u64 {
    let bucket = crate::cost::group_bucket_id("fleet", "day", None);
    crate::persistence::fleet_caps::FleetCapStore::new(store.clone())
        .granted(&bucket, budget_window("day", NOW))
        .await
        .expect("the fleet record reads")
        .expect("the fleet record exists")
        .requests
}

/// What `node`'s lease on the group's day bucket holds in requests and has not spent, the node
/// having admitted `consumed` requests in the window.
fn unspent_requests(node: &GovState, consumed: u64) -> u64 {
    let bucket = crate::cost::group_bucket_id("fleet", "day", None);
    let leases = node.fleet.leases();
    let lease = leases.get(bucket.as_str()).expect("the node holds a lease");
    lease
        .granted
        .requests
        .saturating_sub(consumed.saturating_sub(lease.base.requests))
}

/// FC-r6: a lease RESTARTED by a cap change keeps no more than its node consumed (FC designer 1A
/// change 1), and the credit it drops was counted against the fleet when it was granted. Unless
/// it is given back, the fleet refuses under its cap for the rest of the window. Under a requests
/// cap of ten node A admits four requests (its top-ups claim ahead: it holds credit it has not
/// spent). The operator raises the cap to twelve. Both nodes work and the tick runs on each: the
/// fleet admits twelve requests in the window, not twelve less what A's restart dropped.
#[tokio::test]
async fn after_a_cap_change_the_fleet_still_admits_to_its_cap() {
    install_fixture();
    let store = crate::real_store::core().await;
    let (a, b) = (node(&store).await, node(&store).await);
    let k = key("vk_bfleet_cap_change_returns");
    const BEFORE: u64 = 10;
    const RAISED: u64 = 12;
    const ON_A: u64 = 4;
    let before = rates(vec![limit(LimitMetric::Requests, BEFORE, None)]);
    let raised = rates(vec![limit(LimitMetric::Requests, RAISED, None)]);
    for n in 1..=ON_A {
        assert!(
            work_of(&a, &before, &k, "widgets").await,
            "request {n} on node A is admitted under the cap of {BEFORE}"
        );
    }
    let held = requests_held(&store).await;
    assert!(
        held > ON_A,
        "A's top-ups claimed ahead: it holds credit it has not spent ({held} granted)"
    );

    // Mid-window the operator raises the cap; both nodes work and the tick runs on each.
    let mut admitted = ON_A;
    for _ in 0..4 * RAISED {
        for n in [&a, &b] {
            tick(n, &raised, NOW).await;
            if work_of(n, &raised, &k, "widgets").await {
                admitted += 1;
            }
        }
    }
    assert_eq!(
        admitted, RAISED,
        "the fleet admits to its raised cap of {RAISED} in the window: what A's restart dropped \
         went back to the fleet"
    );
}

/// The requests cap of [`owed_across_a_floor_raise`].
const FLOOR_RAISE_CAP: u64 = 20;
/// The requests node A admits in [`owed_across_a_floor_raise`].
const FLOOR_RAISE_ON_A: u64 = 10;

/// FC-r6, a return after a FLOOR RAISE. Under (requests 20, gadgets) node A admits four requests:
/// the ledger holds seven, A has spent four. The requests cap is removed (gadgets alone): A's lease
/// drops requests into its carry, A admits one more request and B one, uncapped; both flush, the
/// window has counted six. The requests cap is restored: A's lease takes requests back from its
/// carry trimmed to what A consumed (five; the two it held unspent are owed back), and its first
/// claim reads the fleet's floor and is granted six more (the ledger holds thirteen). A spends
/// five of them; both flush. The window has counted eleven requests and A holds one unspent, so
/// the ledger must hold at least twelve: one of the two A owes is already absorbed by B's request
/// made while requests were uncapped. Answers the cap list and the requests admitted.
async fn owed_across_a_floor_raise(
    a: &GovState,
    b: &GovState,
    k: &VirtualKey,
    cold: &mut crate::governance::cold_commit::ColdNode,
) -> (CostBasis, u64) {
    let capped = rates(vec![
        limit(LimitMetric::Requests, FLOOR_RAISE_CAP, None),
        limit(LimitMetric::Unit(GADGET_POINTS), 1_000_000, None),
    ]);
    let gadgets_only = rates(vec![limit(
        LimitMetric::Unit(GADGET_POINTS),
        1_000_000,
        None,
    )]);
    let mut admitted = 0;
    for n in 1..=4 {
        assert!(
            work_of(a, &capped, k, "widgets").await,
            "request {n} on node A is admitted under the cap of {FLOOR_RAISE_CAP}"
        );
        admitted += 1;
    }
    // Mid-window the requests cap is removed: one request on each node, uncapped.
    for n in [a, b] {
        assert!(
            work_of(n, &gadgets_only, k, "widgets").await,
            "a request is admitted while requests are uncapped"
        );
        admitted += 1;
    }
    cold.commit().await;
    // Then the requests cap is restored, as it was.
    for n in 1..=FLOOR_RAISE_ON_A - 5 {
        assert!(
            work_of(a, &capped, k, "widgets").await,
            "request {n} on node A is admitted under the restored cap"
        );
        admitted += 1;
    }
    cold.commit().await;
    (capped, admitted)
}

/// FC-r6: the TICK's return of what A owes after a floor raise never lowers the ledger below what
/// the window has counted plus what A still holds unspent, and the fleet then admits to its cap
/// exactly: neither past it (a plain return takes off credit the floor already absorbed) nor short
/// of it (credit A owes left counted).
#[tokio::test]
async fn a_return_after_a_floor_raise_never_lowers_held_below_the_window_s_count() {
    install_fixture();
    let store = crate::real_store::core().await;
    // THE COLD COMMIT (FX-B8; was each node's `flush_budgets`, a no-op since the switch): the
    // nodes' tails commit as journal node 1's rows; the fleet reads the window's store total.
    let mut cold = crate::governance::cold_commit::ColdNode::open(&store, 1).await;
    let (a, b) = (node(&store).await, node(&store).await);
    let k = key("vk_bfleet_floored_return_tick");
    let (capped, admitted) = owed_across_a_floor_raise(&a, &b, &k, &mut cold).await;

    tick(&a, &capped, NOW).await;
    let held = requests_held(&store).await;
    let unspent = unspent_requests(&a, FLOOR_RAISE_ON_A);
    assert!(
        held >= admitted + unspent,
        "the window counted {admitted} requests and A holds {unspent} unspent, yet the ledger \
         holds {held} after the tick's return"
    );

    let mut total = admitted;
    for _ in 0..4 * FLOOR_RAISE_CAP {
        for n in [&a, &b] {
            tick(n, &capped, NOW).await;
            if work_of(n, &capped, &k, "widgets").await {
                total += 1;
            }
        }
    }
    assert_eq!(
        total, FLOOR_RAISE_CAP,
        "the fleet admits to its cap of {FLOOR_RAISE_CAP} in the window, and no more"
    );
}

/// FC-r6, the shutdown twin: A shuts down after the floor raise. Its release gives back what it
/// owes and what its lease holds unspent by the same floored return, so the ledger never holds
/// less than the window has counted, and node B then admits exactly up to the cap.
#[tokio::test]
async fn a_shutdown_return_after_a_floor_raise_never_lowers_held_below_the_window_s_count() {
    install_fixture();
    let store = crate::real_store::core().await;
    // THE COLD COMMIT (FX-B8; was each node's `flush_budgets`, a no-op since the switch): the
    // nodes' tails commit as journal node 1's rows; the fleet reads the window's store total.
    let mut cold = crate::governance::cold_commit::ColdNode::open(&store, 1).await;
    let (a, b) = (node(&store).await, node(&store).await);
    let k = key("vk_bfleet_floored_return_shutdown");
    let (capped, admitted) = owed_across_a_floor_raise(&a, &b, &k, &mut cold).await;

    a.release_fleet_caps(&capped).await;
    let held = requests_held(&store).await;
    assert!(
        held >= admitted,
        "the window counted {admitted} requests, yet the ledger holds {held} after A's shutdown \
         return"
    );

    let mut total = admitted;
    for _ in 0..4 * FLOOR_RAISE_CAP {
        if work_of(&b, &capped, &k, "widgets").await {
            total += 1;
        }
    }
    assert_eq!(
        total, FLOOR_RAISE_CAP,
        "node B spends what the stopped node gave back up to the cap of {FLOOR_RAISE_CAP}, and no \
         more"
    );
}

/// FC-r6: a renewal answer that reaches a lease restarted since (the generation it was asked for
/// is gone) is not adopted, and what it granted is owed back in the window, for the tick to return:
/// the ledger counted it for this node, and no lease of the node will spend it.
#[test]
fn a_grant_answered_for_a_restarted_lease_is_owed_back() {
    let unit = unit_micros();
    let window = budget_window("day", NOW);
    let both = [(WIDGET_POINTS, CAP), (GADGET_POINTS, 1_000_000)];
    let bucket = capped_bucket(&both);
    let caps = caps_of(&bucket).expect("the list caps the bucket");
    let one = |figure: u128| UnitFigures::from_elem(figure, extras_of(&bucket).len());
    let lease = Lease::open_with(
        window,
        "day",
        caps,
        unit_of(&bucket),
        extras_of(&bucket),
        Figures {
            units: one(0),
            ..Figures::default()
        },
    );
    let held = lease.clone();
    // A publication restarts the lease while the answer is in flight.
    let restarted = lease.reopened(
        window,
        "day",
        caps,
        unit_of(&bucket),
        extras_of(&bucket),
        held.base.clone(),
    );
    assert!(
        restarted.owed.is_empty(),
        "a lease holding nothing owes nothing"
    );
    let mut leases = HashMap::default();
    leases.insert(String::from(bucket.bucket_id), restarted);
    let adopted = adopt(
        &mut leases,
        bucket.bucket_id,
        &held,
        &Ask {
            need: Figures::default(),
            want: Figures::default(),
        },
        Ok((
            Claimed::Granted(Figures {
                tokens_micros: 2 * unit,
                units: one(0),
                ..Figures::default()
            }),
            Figures::default(),
        )),
    );
    let lease = &leases[bucket.bucket_id];
    assert_eq!(adopted, 0, "the answer is not adopted");
    assert_eq!(
        lease.granted.tokens_micros, 0,
        "the restarted lease holds none of it"
    );
    assert_eq!(
        lease.owed.as_slice(),
        &[(WIDGET_POINTS, 2 * unit)],
        "what it granted is owed back under its unit's name"
    );
}
