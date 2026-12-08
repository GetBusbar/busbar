// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A BLIND LEASE CLEARS (money shift 9, row c2). A blind lease ([`Lease::blind`]) cannot tell this
//! node's consumption from the others' and refuses. A rolling window clears it at the roll (the
//! next window's lease starts from nothing). A `total` window never rolls (`budget_window` is 0
//! for ever), so before c2 such a lease refused until the process restarted. Now the tick re-bases
//! it ([`Lease::rebased`]): `base` is the cell as read, its grant is forfeited (of it only what
//! the cell does not count goes back to the fleet ledger, c12; the rest stays counted: the fleet
//! admits less, never more), and its first claim reads the fleet's floor; once that floored claim
//! lands the node spends exactly what it was granted again.
//!
//! The blind event is driven as `fleet_cap_lease_open_cases` drives it: more lowering merges held
//! than the bound, through [`GovState::merge_others_for_test`] (the cold read's own fleet hook).

use std::collections::BTreeMap;
use std::sync::Arc;

use super::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::VirtualKey;
use crate::persistence::facade::CoreStore;

/// A cap far above anything a test spends: only the lease's grant limits admission.
const CAP: u64 = 100;
/// The roster's live nodes (FLEET-FIRST-LEASE (ii)): a first ask is `ceil(room / NODES)`, so the
/// blind lease's first grant leaves room for the re-based lease's floored claim (a fleet of one
/// would be granted, and forfeit, the whole room).
const NODES: usize = 4;
const NOW: u64 = 1_700_000_000;
const GROUP: &str = "fleet-blind-rebase";

/// Group `fleet-blind-rebase` capping `CAP` requests per `per`.
fn rates(per: LimitWindow) -> CostBasis {
    let groups = BTreeMap::from([(
        String::from(GROUP),
        GroupCfg {
            parent: None,
            enabled: true,
            limits: vec![LimitCfg {
                of: None,
                metric: LimitMetric::Requests,
                amount: CAP,
                per: Some(per),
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
    node_of(store, NODES).await
}

/// A node whose roster reads `nodes` live nodes.
async fn node_of(store: &Arc<CoreStore>, nodes: usize) -> GovState {
    let node = GovState::new_with_core(store.clone(), None, None)
        .await
        .expect("native Store constructs");
    node.enable_fleet_caps();
    node.fleet.roster_for_test(nodes);
    node
}

fn bucket(word: &str) -> String {
    crate::cost::group_bucket_id(GROUP, word, None)
}

/// One admission on the cold path at `now`: the lease opened in memory (no store call),
/// admission spending only credit the node holds.
fn admit_held(node: &GovState, cm: &CostBasis, key: &VirtualKey, now: u64) -> bool {
    node.open_fleet_leases(cm, key, now);
    node.try_admit(cm, key, "", now).is_ok()
}

/// Admissions until the first refusal, bounded by `most`.
fn admit_until_refused(
    node: &GovState,
    cm: &CostBasis,
    key: &VirtualKey,
    now: u64,
    most: u64,
) -> u64 {
    let mut admitted = 0;
    while admitted < most && admit_held(node, cm, key, now) {
        admitted += 1;
    }
    admitted
}

/// The tick's grant renewal on `node` at `now`.
async fn tick(node: &GovState, cm: &CostBasis, now: u64) {
    let _ = node.renew_fleet_grants(cm, now).await;
}

/// Run `f` on this node's lease on `bucket`.
fn on_lease<T>(node: &GovState, bucket: &str, f: impl FnOnce(&mut Lease) -> T) -> T {
    let mut leases = node.fleet.leases();
    f(leases.get_mut(bucket).expect("the node holds a lease"))
}

/// The requests credit this node's lease on `bucket` holds.
fn held(node: &GovState, bucket: &str) -> u64 {
    node.fleet
        .leases()
        .get(bucket)
        .map_or(0, |lease| lease.granted.requests)
}

/// The requests the node's cell on `bucket` holds (its own and the others' it merged).
fn cell_requests(node: &GovState, bucket: &str) -> u64 {
    node.budget
        .read(bucket)
        .get(bucket)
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

/// A's lease on `word`'s bucket holding credit, then blind: other nodes' 20 requests merged and
/// settled, then more merges held than the bound, each lowering a figure (no admission or tick
/// settles them between). Answers the requests credit the blind lease holds.
async fn blind_lease(a: &GovState, cm: &CostBasis, k: &VirtualKey, word: &str) -> u64 {
    let bucket = bucket(word);
    let window = budget_window(word, NOW);
    a.open_fleet_leases(cm, k, NOW);
    tick(a, cm, NOW).await;
    assert!(admit_held(a, cm, k, NOW), "A spends its first credit");
    tick(a, cm, NOW).await;
    assert!(held(a, &bucket) >= 2, "A holds unspent credit");
    a.merge_others_for_test(&bucket, window, NOW, |cell| others_requests(cell, 20));
    on_lease(a, &bucket, |lease| lease.settle(cm));
    for _ in 0..=MERGES_HELD {
        a.merge_others_for_test(&bucket, window, NOW, |cell| others_requests(cell, -1));
    }
    assert!(
        on_lease(a, &bucket, |lease| lease.blind),
        "the lease went blind"
    );
    assert!(!admit_held(a, cm, k, NOW), "a blind lease refuses");
    held(a, &bucket)
}

/// c2 on a `total` window (it never rolls). The tick re-bases the blind lease: it holds nothing
/// and still refuses. The next tick's claim reads the fleet's floor (the store's figures for the
/// window, never below the re-based `base`) and lands: A then spends exactly that new grant, and
/// the fleet ledger still counts everything the window counted at the re-base beside it (never
/// more than the cap): of the forfeited grant only what the cell did not count went back (c12;
/// reviewer 1 RULING A, 25 Nov: the whole forfeited grant staying counted was the old mechanism,
/// not a safety bound). RED at 3c3715583f: `budget_window("total", _)` is 0 for ever, nothing
/// restarts the lease, and it stays blind (refusing every admission) until the process restarts.
#[tokio::test]
async fn a_blind_lease_on_a_total_window_clears_once_the_floored_re_read_lands() {
    let store = crate::real_store::core().await;
    let a = node(&store).await;
    let cm = rates(LimitWindow::Total);
    let k = key("vk_fleet_blind_total");
    let word = crate::governance::WINDOW_TOTAL;
    let bucket = bucket(word);
    let window = budget_window(word, NOW);
    assert_eq!(window, 0, "a total window never rolls");
    blind_lease(&a, &cm, &k, word).await;

    // The re-base: no longer blind, measured from the cell as read, holding nothing.
    tick(&a, &cm, NOW).await;
    assert!(
        on_lease(&a, &bucket, |lease| !lease.blind),
        "the tick re-bases a blind lease on a window that never rolls"
    );
    let counted = on_lease(&a, &bucket, |lease| lease.base.requests);
    assert_eq!(
        counted,
        cell_requests(&a, &bucket),
        "the re-based lease measures from the cell as read"
    );
    assert_eq!(held(&a, &bucket), 0, "the blind lease's grant is forfeited");
    assert!(
        on_lease(&a, &bucket, |lease| !lease.floored),
        "the re-based lease's first claim reads the fleet's floor"
    );
    assert!(
        !admit_held(&a, &cm, &k, NOW),
        "until the floored claim lands A holds nothing and refuses"
    );

    // The floored re-read lands.
    tick(&a, &cm, NOW).await;
    assert!(
        on_lease(&a, &bucket, |lease| lease.floored),
        "the floored claim was answered"
    );
    let granted = held(&a, &bucket);
    assert!(granted >= 1, "the floored claim grants (held {granted})");
    let record = crate::persistence::fleet_caps::FleetCapStore::new(store.clone())
        .granted(&bucket, window)
        .await
        .expect("the ledger reads")
        .expect("the window has a record")
        .requests;
    assert!(
        record >= counted + granted,
        "the ledger counts what the window counted at the re-base and the new grant ({record} < {counted} + {granted})"
    );
    assert!(
        record <= CAP,
        "the fleet never grants past its cap ({record})"
    );
    assert_eq!(
        admit_until_refused(&a, &cm, &k, NOW, granted + 4),
        granted,
        "A spends exactly the credit the floored claim granted"
    );
}

/// c12, A BLIND FORFEIT ON A FLEET OF ONE IS BOUNDED. On a fleet of one the first ask is the whole
/// room (FLEET-FIRST-LEASE (ii)), so a blind lease holds the whole room, and forfeiting it left the
/// ledger counting the cap for good: on a `total` window the bucket refused every admission for
/// ever (a process restart does not help: the record persists and the blind lease returns
/// nothing), though the cell counts only a few requests. No other node holds credit, so the
/// re-base gives the forfeited grant back to the ledger FLOORED at what the window counts (the
/// cell as read at the re-base, or the store's figures if higher): the record keeps everything
/// counted, and the floored claim is granted the room the cap has left, as 1.5.5's single node
/// admitted up to its cap off its own cell. It proves the record no longer counts the whole
/// forfeited room: the floored claim is granted what the cap has left, and A admits up to the cap.
#[tokio::test]
async fn a_blind_lease_on_a_fleet_of_one_forfeits_no_room_the_window_has_not_counted() {
    let store = crate::real_store::core().await;
    let a = node_of(&store, 1).await;
    let cm = rates(LimitWindow::Total);
    let k = key("vk_fleet_blind_one");
    let word = crate::governance::WINDOW_TOTAL;
    let bucket = bucket(word);
    let window = budget_window(word, NOW);
    let forfeited = blind_lease(&a, &cm, &k, word).await;
    assert_eq!(
        forfeited, CAP,
        "on a fleet of one the blind lease held the whole room"
    );

    // The re-base, then the floored claim.
    tick(&a, &cm, NOW).await;
    assert!(
        on_lease(&a, &bucket, |lease| !lease.blind),
        "the tick re-bases the blind lease"
    );
    let counted = cell_requests(&a, &bucket);
    assert!(counted < CAP, "the window counts {counted}, under the cap");
    tick(&a, &cm, NOW).await;
    let record = crate::persistence::fleet_caps::FleetCapStore::new(store.clone())
        .granted(&bucket, window)
        .await
        .expect("the ledger reads")
        .expect("the window has a record")
        .requests;
    assert!(
        record <= CAP,
        "the fleet never grants past its cap ({record})"
    );
    let granted = held(&a, &bucket);
    assert_eq!(
        granted,
        CAP - counted,
        "the floored claim is granted the room the cap has left over what the window counts (record {record})"
    );
    assert_eq!(
        admit_until_refused(&a, &cm, &k, NOW, CAP),
        CAP - counted,
        "A admits up to the cap and no further"
    );
}

/// c2 on a rolling window: a blind lease clears at the roll. The next window's lease starts from
/// nothing, is renewed and admits; the blind window's record is retired with it.
#[tokio::test]
async fn a_blind_lease_on_a_rolling_window_clears_at_the_roll() {
    let store = crate::real_store::core().await;
    let a = node(&store).await;
    let cm = rates(LimitWindow::Day);
    let k = key("vk_fleet_blind_roll");
    let word = crate::governance::WINDOW_DAY;
    let bucket = bucket(word);
    blind_lease(&a, &cm, &k, word).await;

    let next = NOW + crate::governance::SECS_PER_DAY;
    assert_ne!(budget_window(word, next), budget_window(word, NOW));
    a.open_fleet_leases(&cm, &k, next);
    assert!(
        on_lease(&a, &bucket, |lease| !lease.blind
            && lease.window == budget_window(word, next)),
        "the roll restarts the lease in the next window, not blind"
    );
    tick(&a, &cm, next).await;
    let granted = held(&a, &bucket);
    assert!(
        granted >= 1,
        "the next window's lease is renewed (held {granted})"
    );
    assert_eq!(
        admit_until_refused(&a, &cm, &k, next, granted + 4),
        granted,
        "A spends exactly the next window's grant"
    );
}

/// A's lease on `word`'s bucket holding credit, then `lowering` merges each lowering a figure and nothing
/// settling them between. Answers whether the lease is blind.
async fn blind_after(lowering: usize) -> bool {
    let store = crate::real_store::core().await;
    let a = node(&store).await;
    let cm = rates(LimitWindow::Total);
    let k = key("vk_fleet_merges_held");
    let word = crate::governance::WINDOW_TOTAL;
    let bucket = bucket(word);
    let window = budget_window(word, NOW);
    a.open_fleet_leases(&cm, &k, NOW);
    tick(&a, &cm, NOW).await;
    assert!(admit_held(&a, &cm, &k, NOW), "A spends its first credit");
    tick(&a, &cm, NOW).await;
    assert!(held(&a, &bucket) >= 2, "A holds unspent credit");
    a.merge_others_for_test(&bucket, window, NOW, |cell| others_requests(cell, 20));
    on_lease(&a, &bucket, |lease| lease.settle(&cm));
    for _ in 0..lowering {
        a.merge_others_for_test(&bucket, window, NOW, |cell| others_requests(cell, -1));
    }
    on_lease(&a, &bucket, |lease| lease.blind)
}

/// A lease holds 16 lowering cold-read merges and stays sighted; the 17th makes it blind.
#[tokio::test]
async fn merges_held_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MERGES_HELD, 16);
    assert!(!blind_after(15).await, "15 held merges: sighted");
    assert!(!blind_after(16).await, "16 held merges: sighted");
    assert!(blind_after(17).await, "the 17th lowering merge: blind");
}
