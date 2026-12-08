// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BUDGET-FLEET-CAP: a hard cap holds across the FLEET, not per node. Two nodes (two
//! governance books) on one shared store split a key's traffic; however the admissions
//! interleave, the fleet admits no more than the configured cap.

use super::*;

/// One node of the fleet: its own governance book over the shared store, enforcing its caps
/// across the fleet as the composition root switches on for a shared store.
async fn node(store: &Arc<CoreStore>) -> GovState {
    let node = GovState::new_with_core(store.clone(), None, None)
        .await
        .expect("native Store constructs");
    node.enable_fleet_caps();
    node
}

/// One admission on `node`, as a node's data path makes it: the fleet credit top-up
/// (`RequestAllocation::prepare_fleet_caps`), then the synchronous admission.
async fn admit_on(node: &GovState, cm: &CostBasis, key: &VirtualKey, now: u64) -> bool {
    node.prepare_fleet_caps(cm, key, "", now).await;
    node.try_admit(cm, key, "", now).is_ok()
}

/// Alternate `attempts` admissions over the two nodes; the number the fleet admitted.
async fn split_traffic(
    nodes: [&GovState; 2],
    cm: &CostBasis,
    key: &VirtualKey,
    now: u64,
    attempts: usize,
) -> usize {
    let mut admitted = 0;
    for i in 0..attempts {
        if admit_on(nodes[i % 2], cm, key, now).await {
            admitted += 1;
        }
    }
    admitted
}

#[tokio::test]
async fn two_nodes_on_one_store_never_admit_past_a_requests_cap() {
    const CAP: u64 = 5;
    let store = crate::real_store::core().await;
    let (a, b) = (node(&store).await, node(&store).await);
    let cm = model(&[(
        "fleet",
        group_cfg(
            None,
            true,
            vec![limit(LimitMetric::Requests, CAP, Some(LimitWindow::Day))],
        ),
    )]);
    let k = key("vk_fleet_requests", Some("fleet"));
    let now = 1_700_000_000;
    let admitted = split_traffic([&a, &b], &cm, &k, now, 4 * CAP as usize).await;
    assert!(
        admitted <= CAP as usize,
        "the fleet admitted {admitted} requests past a cap of {CAP}"
    );
    assert_eq!(admitted, CAP as usize, "the fleet admits up to its cap");
}

#[tokio::test]
async fn two_nodes_on_one_store_never_admit_past_a_budget_cap() {
    // A 1-cent flat fee per request against a 4-cent budget: four requests, fleet-wide.
    const CAP_CENTS: u64 = 4;
    let store = crate::real_store::core().await;
    let (a, b) = (node(&store).await, node(&store).await);
    let cm = model_with_card(
        &[(
            "fleet",
            group_cfg(
                None,
                true,
                vec![limit(
                    LimitMetric::Budget,
                    CAP_CENTS,
                    Some(LimitWindow::Day),
                )],
            ),
        )],
        1,
        &[],
    );
    let k = key("vk_fleet_budget", Some("fleet"));
    let now = 1_700_000_000;
    let admitted = split_traffic([&a, &b], &cm, &k, now, 4 * CAP_CENTS as usize).await;
    assert!(
        admitted <= CAP_CENTS as usize,
        "the fleet admitted {admitted} one-cent requests past a {CAP_CENTS}-cent budget"
    );
    assert_eq!(
        admitted, CAP_CENTS as usize,
        "the fleet admits up to its cap"
    );
}

#[tokio::test]
async fn a_node_shutting_down_returns_its_unspent_credit_to_the_fleet() {
    const CAP: u64 = 5;
    let store = crate::real_store::core().await;
    let (a, b) = (node(&store).await, node(&store).await);
    let cm = model(&[(
        "fleet",
        group_cfg(
            None,
            true,
            vec![limit(LimitMetric::Requests, CAP, Some(LimitWindow::Day))],
        ),
    )]);
    let k = key("vk_fleet_release", Some("fleet"));
    let now = 1_700_000_000;
    for n in 1..=2 {
        assert!(admit_on(&a, &cm, &k, now).await, "request {n} is admitted");
    }
    // A's second top-up claimed its need plus as much again as it had used: one credit of the
    // three it holds is unspent, and its shutdown hands that credit back.
    a.release_fleet_caps(&cm).await;
    let mut admitted = 2;
    for _ in 0..2 * CAP {
        if admit_on(&b, &cm, &k, now).await {
            admitted += 1;
        }
    }
    assert_eq!(
        admitted, CAP,
        "the other node spends what the stopped one left unspent, and no more"
    );
}

/// THREAT_MODEL T6: the spend credit granted to the nodes is a money figure the store holds: one
/// fleet record per budget and window, its `spend` in the budget's minor units (here exactly the
/// four one-cent fees admitted against a four-cent budget; the next day's window has no record
/// yet). A node with fleet caps off, as the composition root leaves one process's own memory
/// store, writes no record.
#[tokio::test]
async fn a_budgets_fleet_credit_is_stored_per_budget_and_window_in_minor_units() {
    const CAP_CENTS: u64 = 4;
    let cm = model_with_card(
        &[(
            "fleet",
            group_cfg(
                None,
                true,
                vec![limit(
                    LimitMetric::Budget,
                    CAP_CENTS,
                    Some(LimitWindow::Day),
                )],
            ),
        )],
        1,
        &[],
    );
    let k = key("vk_fleet_credit_stored", Some("fleet"));
    let now = 1_700_000_000;
    let bucket = crate::cost::group_bucket_id("fleet", "day", None);
    let window = budget_window("day", now);

    let store = crate::real_store::core().await;
    let a = node(&store).await;
    let mut admitted = 0;
    for _ in 0..2 * CAP_CENTS {
        if admit_on(&a, &cm, &k, now).await {
            admitted += 1;
        }
    }
    assert_eq!(admitted, CAP_CENTS, "the node admits up to the budget");
    let ledger = crate::persistence::fleet_caps::FleetCapStore::new(store.clone());
    let granted = ledger
        .granted(&bucket, window)
        .await
        .expect("the fleet ledger reads")
        .expect("one record for the budget's window");
    assert_eq!(
        granted.spend,
        u128::from(CAP_CENTS),
        "the credit granted, in the budget's minor units"
    );
    assert_eq!(
        ledger
            .granted(&bucket, budget_window("day", now + 86_400))
            .await
            .expect("the fleet ledger reads"),
        None,
        "each window keeps its own record"
    );

    let own_memory = crate::real_store::core().await;
    let solo = GovState::new_with_core(own_memory.clone(), None, None)
        .await
        .expect("native Store constructs");
    for _ in 0..CAP_CENTS {
        drop(
            solo.try_admit(&cm, &k, "", now)
                .expect("the budget is judged on the node alone"),
        );
    }
    assert_eq!(
        crate::persistence::fleet_caps::FleetCapStore::new(own_memory)
            .granted(&bucket, window)
            .await
            .expect("the fleet ledger reads"),
        None,
        "fleet caps off: no credit is stored"
    );
}
