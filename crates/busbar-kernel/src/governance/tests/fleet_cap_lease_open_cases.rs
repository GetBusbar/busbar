// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE LEASE OPENS AT THE CELL IT MEASURES (FX-FLEET, designer 1A-switch full read 23:15).
//!
//! BLOCKER 3: a lease opens (or restarts) with `base` = the bucket cell's figures as read. A cold
//! read's merge that lowers the others (another node's refund) and lands between that read and the
//! lease's opening finds no lease to record it on, so `base` keeps the refunded figures: this
//! node's consumption saturates at zero and it admits past its grant by the refund. The cell is
//! read and the lease opened in ONE section (the shard lock, then the leases, the merge's own
//! order), so a merge lands either before the read or after the lease records it. The merge is
//! landed in that gap from another thread through the test hook [`FleetCaps::on_lease_gap`].
//!
//! BLOCKER 4: a blind lease (it cannot tell this node's consumption from the others') refuses for
//! the rest of its window ([`Lease::blind`]); a restart in the same window (a cap change at config
//! apply, or at admission) must not revive it on the base the blind event proved wrong.

use std::collections::BTreeMap;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::VirtualKey;
use crate::persistence::facade::CoreStore;

/// A cap far above anything a test spends: only the lease's grant limits admission.
const CAP: u64 = 100;
const NOW: u64 = 1_700_000_000;
const GROUP: &str = "fleet-lease-open";

/// Group `fleet-lease-open` capping `cap` requests a day.
fn rates(cap: u64) -> CostBasis {
    let groups = BTreeMap::from([(
        String::from(GROUP),
        GroupCfg {
            parent: None,
            enabled: true,
            limits: vec![LimitCfg {
                of: None,
                metric: LimitMetric::Requests,
                amount: cap,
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

fn window() -> u64 {
    budget_window("day", NOW)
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
    let _ = node.renew_fleet_grants(cm, 0, NOW).await;
}

/// Run `f` on this node's lease on the bucket.
fn on_lease<T>(node: &GovState, f: impl FnOnce(&mut Lease) -> T) -> T {
    let mut leases = node.fleet.leases();
    f(leases.get_mut(&bucket()).expect("the node holds a lease"))
}

/// The requests credit this node's lease holds.
fn held(node: &GovState) -> u64 {
    node.fleet
        .leases()
        .get(&bucket())
        .map_or(0, |lease| lease.granted.requests)
}

/// The requests the node's cell holds (its own and the others' it merged).
fn cell_requests(node: &GovState) -> u64 {
    node.budget
        .read(&bucket())
        .get(bucket().as_str())
        .map_or(0, |cell| cell.requests)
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

/// A cold read's merge lowering the others by `by`, landed from another thread at the next lease
/// open or restart on `node`, between its read of the cell and its lock of the leases. The hook
/// waits for the merge to land, or for long enough that it plainly waits on the section's shard
/// lock; [`Refund::landed`] waits for it to land either way.
struct Refund(mpsc::Receiver<std::thread::JoinHandle<()>>);

impl Refund {
    fn in_the_gap(node: &Arc<GovState>, by: i64) -> Self {
        let (handed, handle) = mpsc::channel();
        let merging = Arc::clone(node);
        node.fleet.on_lease_gap(move || {
            let (done, landed) = mpsc::channel();
            let merge = std::thread::spawn(move || {
                merging.merge_others_for_test(&bucket(), window(), NOW, |cell| {
                    others_requests(cell, -by)
                });
                let _ = done.send(());
            });
            let _ = landed.recv_timeout(Duration::from_millis(500));
            let _ = handed.send(merge);
        });
        Self(handle)
    }

    fn landed(self) {
        self.0
            .recv()
            .expect("the lease opened through the gap")
            .join()
            .expect("the refund merged");
    }
}

/// BLOCKER 3 on the cold path's admission (`open_fleet_leases`, the production top-up): other
/// nodes' 3 requests are in A's cell when A's lease opens, and another node's refund of all 3 is
/// merged while it opens. A then spends exactly the credit it holds. RED at bf4ed858a4: the refund
/// lands after the read and before the lease exists, `base` keeps the 3, A's consumption reads zero
/// for its first 3 requests and A admits its grant plus 3.
#[tokio::test]
async fn a_refund_merged_while_a_lease_opens_still_moves_its_base() {
    let store = crate::real_store::core().await;
    let a = Arc::new(node(&store).await);
    let cm = rates(CAP);
    let k = key("vk_fleet_gap_open");

    a.merge_others_for_test(&bucket(), window(), NOW, |cell| others_requests(cell, 3));
    let refund = Refund::in_the_gap(&a, 3);
    a.open_fleet_leases(&cm, &k, NOW);
    refund.landed();
    assert_eq!(cell_requests(&a), 0, "the others' refund merged");

    tick(&a, &cm).await;
    let granted = held(&a);
    assert!(granted >= 1, "A holds credit (held {granted})");
    assert_eq!(
        admit_until_refused(&a, &cm, &k, granted + 4),
        granted,
        "A spends exactly its grant: the refund merged as its lease opened is not A's credit"
    );
}

/// BLOCKER 3 on the claiming top-up (`prepare_fleet_admission`, the stdio line admission's): the
/// same refund merged while the lease opens, then the claim. RED at bf4ed858a4: as above, A admits
/// its grant plus the refund.
#[tokio::test]
async fn a_refund_merged_while_a_claiming_top_up_opens_its_lease_still_moves_its_base() {
    let store = crate::real_store::core().await;
    let a = Arc::new(node(&store).await);
    let cm = rates(CAP);
    let k = key("vk_fleet_gap_prepare");

    a.merge_others_for_test(&bucket(), window(), NOW, |cell| others_requests(cell, 3));
    let refund = Refund::in_the_gap(&a, 3);
    a.prepare_fleet_caps(&cm, &k, "", NOW).await;
    refund.landed();
    assert_eq!(cell_requests(&a), 0, "the others' refund merged");

    let granted = held(&a);
    assert!(granted >= 1, "A's top-up claimed credit (held {granted})");
    let mut admitted = 0;
    while admitted < granted + 4 && a.try_admit(&cm, &k, "", NOW).is_ok() {
        admitted += 1;
    }
    assert_eq!(
        admitted, granted,
        "A spends exactly its grant: the refund merged as its lease opened is not A's credit"
    );
}

/// A's lease holding credit, then blind: other nodes' 20 requests merged and settled, then more
/// merges held than the bound, each lowering a figure (no admission or tick settles them between).
async fn blind_lease(a: &GovState, cm: &CostBasis, k: &VirtualKey) {
    a.open_fleet_leases(cm, k, NOW);
    tick(a, cm).await;
    assert!(admit_held(a, cm, k), "A spends its first credit");
    tick(a, cm).await;
    assert!(held(a) >= 2, "A holds unspent credit");
    a.merge_others_for_test(&bucket(), window(), NOW, |cell| others_requests(cell, 20));
    on_lease(a, |lease| lease.settle(cm));
    for _ in 0..=MERGES_HELD {
        a.merge_others_for_test(&bucket(), window(), NOW, |cell| others_requests(cell, -1));
    }
    assert!(on_lease(a, |lease| lease.blind), "the lease went blind");
    assert!(!admit_held(a, cm, k), "a blind lease refuses");
}

/// BLOCKER 4 at config apply: a blind lease, then a cap change in its window
/// (`apply_fleet_cap_lists`), then the tick. A still refuses. RED at bf4ed858a4: the restart opens
/// a lease that is not blind, the tick renews it and A admits on a base the blind event proved
/// wrong.
#[tokio::test]
async fn a_blind_lease_stays_blind_across_a_cap_change_at_config_apply() {
    let store = crate::real_store::core().await;
    let a = node(&store).await;
    let cm = rates(CAP);
    let k = key("vk_fleet_blind_apply");
    blind_lease(&a, &cm, &k).await;

    let lowered = rates(CAP - 10);
    a.apply_fleet_cap_lists(&lowered);
    assert!(
        on_lease(&a, |lease| lease.caps.requests == Some(CAP - 10)),
        "the lease restarted under the new cap"
    );
    tick(&a, &lowered).await;
    assert!(
        !admit_held(&a, &lowered, &k),
        "a lease blind in this window stays blind across a restart in it"
    );
}

/// BLOCKER 4 at admission: the cap change is first seen by the next admission's lease restart.
/// RED at bf4ed858a4: as above, the restarted lease is renewed and admits.
#[tokio::test]
async fn a_blind_lease_stays_blind_across_a_cap_change_at_admission() {
    let store = crate::real_store::core().await;
    let a = node(&store).await;
    let cm = rates(CAP);
    let k = key("vk_fleet_blind_admit");
    blind_lease(&a, &cm, &k).await;

    let lowered = rates(CAP - 10);
    a.open_fleet_leases(&lowered, &k, NOW);
    tick(&a, &lowered).await;
    assert!(
        !admit_held(&a, &lowered, &k),
        "a lease blind in this window stays blind across a restart in it"
    );
}
