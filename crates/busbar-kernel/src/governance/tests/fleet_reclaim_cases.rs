// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! FX-SWEEP (FX-FLEET2's residual, closed at the cause): an operator's group delete
//! ([`GovState::reclaim_group_cells`]) must not drop a cell while this node holds a fleet lease
//! of that cell's window. The lease measures its consumption on the cell (`figures(cell) - base`):
//! a cell dropped and made again reads zero, and the node would spend its whole grant a second
//! time on the window it already spent it in.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::persistence::facade::CoreStore;

/// A cap far above anything the test spends: only the lease's grant limits admission.
const CAP: u64 = 100;
const NOW: u64 = 1_700_000_000;
const GROUP: &str = "fleet-reclaim";
/// The node's journal node.
const NODE: u64 = 1;

/// Group `fleet-reclaim` capping `CAP` requests a day.
fn rates() -> CostBasis {
    let groups = BTreeMap::from([(
        String::from(GROUP),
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
    )]);
    CostBasis::resolve_parts(None, 0, &groups)
}

fn key(id: &str) -> VirtualKey {
    VirtualKey {
        id: String::from(id),
        generation_hash: String::from("h:") + id,
        name: String::from(id),
        enabled: true,
        group: Some(String::from(GROUP)),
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

/// One admission on the cold path: the lease opened in memory, admission spending only credit
/// the node holds. The grant ends at once (its charge leaves in its tail).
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

/// The requests the node's cell holds.
fn cell_requests(node: &GovState) -> Option<u64> {
    node.budget
        .read(&bucket())
        .get(bucket().as_str())
        .map(|cell| cell.requests)
}

#[tokio::test]
async fn a_group_delete_keeps_a_cell_its_live_fleet_lease_measures() {
    let store = crate::real_store::core().await;
    let cm = rates();
    let a = node(&store).await;
    let _reads = a
        .hydrate_node_budgets(&cm, NODE, NOW)
        .await
        .expect("the node boots");
    let k = key("vk_fleet_reclaim");

    // The lease opens with no cell, the tick grants credit, and the node spends all of it: the
    // cell its first admission made holds every admission.
    a.open_fleet_leases(&cm, &k, NOW);
    let _ = a.renew_fleet_grants(&cm, 0, NOW).await;
    let spent = admit_until_refused(&a, &cm, &k, CAP);
    assert!(spent >= 1, "the node holds credit and spends it ({spent})");
    assert_eq!(cell_requests(&a), Some(spent));

    // A money tick commits the window's spend and the release pass finds the cell clean; every
    // grant has ended, so the cell is idle: a group delete may now reclaim it.
    let closed = crate::governance::batch::seam::advance_generation();
    crate::governance::batch::seam::mark_committed(closed.saturating_add(1));
    assert!(
        a.release_tailed_budgets() >= 1,
        "the cell is released clean"
    );

    // The operator deletes the group (and it is made again by the next admission): the lease
    // of this window still measures the cell, so the cell stays.
    assert_eq!(
        a.reclaim_group_cells(GROUP),
        0,
        "a cell a live fleet lease of its window measures is not reclaimed"
    );
    assert_eq!(
        cell_requests(&a),
        Some(spent),
        "the cell keeps the window's spend"
    );
    assert_eq!(
        admit_until_refused(&a, &cm, &k, CAP),
        0,
        "the node spent its whole grant in this window: nothing more is admitted"
    );
}
