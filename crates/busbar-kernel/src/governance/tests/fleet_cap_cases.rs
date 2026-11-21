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
async fn admit_on(node: &GovState, cm: &CostModel, key: &VirtualKey, now: u64) -> bool {
    node.prepare_fleet_caps(cm, key, "", now).await;
    node.try_admit(cm, key, "", now).is_ok()
}

/// Alternate `attempts` admissions over the two nodes; the number the fleet admitted.
async fn split_traffic(
    nodes: [&GovState; 2],
    cm: &CostModel,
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
