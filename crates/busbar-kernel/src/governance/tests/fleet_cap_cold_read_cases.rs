// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 COLD PATH, THE COLD READ AND THE LEASE, END TO END: two nodes on one real store, fleet
//! caps on, the merge driven by the REAL per-tick cold read (`GovState::cold_read_tick`: the
//! facade read, the roll, the difference, the shift and the fleet hook in `merge_others`). Node A
//! is a booted node (hydrated as journal node 1); node B spends on its own fleet grant and its
//! batch's committed own rows (journal node 2) are what A's cold read reads.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::batch::{ColdReadPolicy, ColdReads};
use crate::governance::VirtualKey;
use crate::off_path::governance::persistence::node_cells::{node_cell_puts, Counter, UsageCell};
use crate::persistence::commit::SubmitResult;
use crate::persistence::facade::CoreStore;
use busbar_contract::persistence::{
    Candidate, Decision, Mutation, PreparedCandidate, CANDIDATE_VERSION,
};
use busbar_contract::Secret;

/// A cap far above anything a test spends: only the lease's grant limits admission.
const CAP: u64 = 100;
const NOW: u64 = 1_700_000_000;
const GROUP: &str = "fleet2-cold";
/// Node A's journal node (its own rows are never "others" to it), and node B's.
const A_NODE: u64 = 1;
const B_NODE: u64 = 2;

/// Group `fleet2-cold` capping `CAP` requests a day.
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
    let _ = node.renew_fleet_grants(cm, NOW).await;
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

/// One cold-read tick on A that reads the bucket whatever it last read (near its cap).
async fn cold_read(a: &GovState, reads: &mut ColdReads) {
    let tick = a
        .cold_read_tick(reads, ColdReadPolicy::default(), |_, _| true, NOW)
        .await;
    assert!(tick.failed.is_empty(), "the cold read merged: {tick:?}");
}

/// Submit one candidate of blind puts; it must apply.
async fn submit(store: &CoreStore, mutations: Vec<Mutation>) {
    let id = store.next_id().expect("an attempt id");
    let candidate = PreparedCandidate::new(Candidate {
        id,
        codec: CANDIDATE_VERSION,
        predicates: Vec::new(),
        mutations,
        time: None,
        result: Secret::new(vec![0]),
    })
    .expect("a valid candidate");
    let submission = store.submit(candidate).await.expect("submitted");
    match submission.result {
        SubmitResult::Decided(decision) => {
            assert!(matches!(decision.as_ref(), Decision::Applied(_)), "applied");
        }
        _ => panic!("the candidate was not decided"),
    }
}

/// A node's committed own rows, as its money batch adopts them after Applied.
struct Rows {
    node: u64,
    own: BTreeMap<UsageCell, i128>,
}

impl Rows {
    fn of(node: u64) -> Self {
        Self {
            node,
            own: BTreeMap::new(),
        }
    }

    /// Commit `requests` more admitted requests (the request count and the fee base).
    async fn commit(&mut self, store: &CoreStore, requests: i128) {
        self.commit_counts(store, requests, requests).await;
    }

    /// Commit `requests` more to the request count and `billable` more to the fee base (signed:
    /// a refund or correction row lowers them).
    async fn commit_counts(&mut self, store: &CoreStore, requests: i128, billable: i128) {
        let row = |counter| UsageCell {
            bucket: bucket(),
            window: window(),
            lane: String::new(),
            counter,
            era: String::new(),
        };
        let deltas = [
            (row(Counter::Requests), requests),
            (row(Counter::BillableRequests), billable),
        ];
        let write = node_cell_puts(
            self.node,
            deltas.iter().map(|(cell, delta)| (cell, *delta)),
            &self.own,
        )
        .expect("own-row puts");
        submit(store, write.mutations).await;
        self.own.extend(write.totals);
    }
}

/// B spends `n` requests on its own fleet grant (a renewal before each), and its batch commits
/// them as B's own rows.
async fn b_spends(b: &GovState, rows: &mut Rows, store: &CoreStore, cm: &CostBasis, n: u64) {
    let k = key("vk_fleet2_cold_b");
    b.open_fleet_leases(cm, &k, NOW);
    for at in 1..=n {
        tick(b, cm).await;
        assert!(admit_held(b, cm, &k), "B admits its request {at}");
    }
    rows.commit(store, i128::from(n)).await;
}

/// CHANGE 3 (the hook proven through the real cold read, not a copy of it): A holds a grant; B
/// spends and commits; A's REAL cold-read tick merges B's committed requests into A's cell. A can
/// still spend exactly the credit it holds, then refuses.
#[tokio::test]
async fn a_cold_read_tick_with_fleet_caps_on_moves_only_the_others_out_of_this_nodes_grant() {
    let store = crate::real_store::core().await;
    let cm = rates();
    let (a, b) = (node(&store).await, node(&store).await);
    // FLEET-FIRST-LEASE: a fleet of two live nodes, so each first ask takes its share of the room.
    a.fleet.roster_for_test(2);
    b.fleet.roster_for_test(2);
    let mut reads = a
        .hydrate_node_budgets(&cm, A_NODE, NOW)
        .await
        .expect("A boots");
    let k = key("vk_fleet2_cold_a");

    a.open_fleet_leases(&cm, &k, NOW);
    tick(&a, &cm).await;
    assert!(admit_held(&a, &cm, &k), "A spends its first credit");
    tick(&a, &cm).await;
    let granted = held(&a);
    assert!(granted >= 2, "A holds unspent credit (held {granted})");
    let unspent = granted - 1;

    const B_SPENT: u64 = 3;
    let mut b_rows = Rows::of(B_NODE);
    b_spends(&b, &mut b_rows, &store, &cm, B_SPENT).await;

    cold_read(&a, &mut reads).await;
    assert_eq!(
        cell_requests(&a),
        1 + B_SPENT,
        "the cold read merged B's committed requests into A's cell"
    );
    assert_eq!(
        admit_until_refused(&a, &cm, &k, granted + 1),
        unspent,
        "A spends exactly its unspent credit: B's merged spend is not A's"
    );
}

/// BLOCKER 2: A's cell is removed under A's live lease (a group reclaim with the same caps
/// restored in the window) after a cold read already moved B's spend into the lease's base. The
/// next cold read finds no cell and installs the bucket-window's whole committed total, A's own
/// committed rows included. Only the OTHERS' change may move the lease's base: A's own spend stays
/// its consumption. RED at money/SWITCH-3 75664e9379: the hook is called with no cell before it,
/// the whole total (A's own spend too) moves into base, A's consumption reads zero and A admits its
/// whole grant again.
#[tokio::test]
async fn a_cell_reinstalled_under_a_live_lease_keeps_this_nodes_own_consumption() {
    let store = crate::real_store::core().await;
    let cm = rates();
    let (a, b) = (node(&store).await, node(&store).await);
    // FLEET-FIRST-LEASE: a fleet of two live nodes, so each first ask takes its share of the room.
    a.fleet.roster_for_test(2);
    b.fleet.roster_for_test(2);
    let mut reads = a
        .hydrate_node_budgets(&cm, A_NODE, NOW)
        .await
        .expect("A boots");
    let k = key("vk_fleet2_reinstalled_a");

    // A: renewals around two admissions; its batch commits both as A's own rows.
    a.open_fleet_leases(&cm, &k, NOW);
    tick(&a, &cm).await;
    for at in 1..=2 {
        assert!(admit_held(&a, &cm, &k), "A admits its request {at}");
        tick(&a, &cm).await;
    }
    const A_SPENT: u64 = 2;
    let mut a_rows = Rows::of(A_NODE);
    a_rows.commit(&store, i128::from(A_SPENT)).await;
    let granted = held(&a);
    assert!(granted > A_SPENT, "A holds unspent credit (held {granted})");
    let unspent = granted - A_SPENT;

    // B spends 3; A's cold read merges them (base moves by B's 3).
    let mut b_rows = Rows::of(B_NODE);
    b_spends(&b, &mut b_rows, &store, &cm, 3).await;
    cold_read(&a, &mut reads).await;
    assert_eq!(cell_requests(&a), A_SPENT + 3);

    // The cell goes; B spends 1 more; A's next cold read installs the whole total afresh.
    a.budget.write(&bucket()).remove(bucket().as_str());
    b_spends(&b, &mut b_rows, &store, &cm, 1).await;
    cold_read(&a, &mut reads).await;
    assert_eq!(
        cell_requests(&a),
        A_SPENT + 4,
        "the reinstalled cell holds A's own committed rows and B's"
    );

    assert_eq!(
        admit_until_refused(&a, &cm, &k, granted + 1),
        unspent,
        "A's own committed spend is still its consumption: it spends only its unspent credit"
    );
}

/// CHANGE (area 3, FX-FLEET): A's cell is removed under A's live lease after a cold read already
/// moved B's spend into the lease's base, and the cell is MADE AGAIN (a group deleted and
/// re-created inside one refresh) before the next cold read. That read finds a cell that is not the
/// instance it merged into: the remade cell takes the whole of the others' spend, but the lease
/// already counts the others it held as last merged, so only the others' change since may move its
/// base. RED at bf4ed858a4: the lease is shown the remade cell without those others, its base moves
/// by the others' whole spend a second time, A's consumption reads zero and A admits past its grant.
/// FX-FLEET2: until that read, A refuses on the remade cell (it lacks the others the lease's base
/// counts, and A's own committed spend): at ca3f908c57 A admitted on it, which this case asserted
/// and which lets A admit past its grant by the others' spend the base holds.
#[tokio::test]
async fn a_cell_made_again_under_a_live_lease_moves_its_base_by_the_others_change_only() {
    let store = crate::real_store::core().await;
    let cm = rates();
    let (a, b) = (node(&store).await, node(&store).await);
    // FLEET-FIRST-LEASE: a fleet of two live nodes, so each first ask takes its share of the room.
    a.fleet.roster_for_test(2);
    b.fleet.roster_for_test(2);
    let mut reads = a
        .hydrate_node_budgets(&cm, A_NODE, NOW)
        .await
        .expect("A boots");
    let k = key("vk_fleet2_remade_a");

    a.open_fleet_leases(&cm, &k, NOW);
    tick(&a, &cm).await;
    let granted = held(&a);
    assert!(granted >= 1, "A holds credit (held {granted})");

    // B spends 3; A's cold read installs them (base moves by B's 3).
    let mut b_rows = Rows::of(B_NODE);
    b_spends(&b, &mut b_rows, &store, &cm, 3).await;
    cold_read(&a, &mut reads).await;
    assert_eq!(cell_requests(&a), 3);

    // The cell goes and is made again holding nothing; A refuses on it; B spends 1 more; A's next
    // cold read merges into the remade cell.
    a.budget.write(&bucket()).remove(bucket().as_str());
    crate::governance::sharded::put(
        &mut a.budget.write(&bucket()),
        &bucket(),
        BudgetCell::fresh(window()),
    );
    assert!(
        !admit_held(&a, &cm, &k),
        "A refuses on the remade cell until the cold read re-seeds it"
    );
    assert_eq!(cell_requests(&a), 0, "the remade cell holds nothing");
    b_spends(&b, &mut b_rows, &store, &cm, 1).await;
    cold_read(&a, &mut reads).await;
    assert_eq!(
        cell_requests(&a),
        4,
        "the remade cell took the whole of B's committed spend"
    );

    let cell = cell_requests(&a);
    let consumption = {
        let mut leases = a.fleet.leases();
        let lease = leases.get_mut(&bucket()).expect("A holds a lease");
        lease.settle(&cm);
        cell.saturating_sub(lease.base.requests)
    };
    assert_eq!(
        consumption, 0,
        "A consumed nothing: B's spend moved its base once"
    );
    assert_eq!(
        admit_until_refused(&a, &cm, &k, granted + 5),
        granted,
        "A spends exactly its credit, not B's spend moved twice"
    );
}

/// A's committed spend in the window, then A's cell removed under A's live lease and the
/// bucket's cell made again in the same window: what A admits from then on, before and after
/// its next cold read.
async fn admitted_after_a_remake(make_again: bool) -> (u64, u64) {
    let store = crate::real_store::core().await;
    let cm = rates();
    let a = node(&store).await;
    let mut reads = a
        .hydrate_node_budgets(&cm, A_NODE, NOW)
        .await
        .expect("A boots");
    let k = key("vk_fleet2_remade_spent_a");

    // A: renewals around two admissions; its batch commits both as A's own rows.
    a.open_fleet_leases(&cm, &k, NOW);
    tick(&a, &cm).await;
    for at in 1..=2 {
        assert!(admit_held(&a, &cm, &k), "A admits its request {at}");
        tick(&a, &cm).await;
    }
    const A_SPENT: u64 = 2;
    let mut a_rows = Rows::of(A_NODE);
    a_rows.commit(&store, i128::from(A_SPENT)).await;
    let granted = held(&a);
    assert!(granted > A_SPENT, "A holds unspent credit (held {granted})");

    // The group is deleted (its clean cell reclaimed) and re-created inside the window. The cell
    // is made again by admission (`make_again` false), or by anything else before admission
    // (`make_again` true: a fresh instance holding nothing).
    a.budget.write(&bucket()).remove(bucket().as_str());
    if make_again {
        crate::governance::sharded::put(
            &mut a.budget.write(&bucket()),
            &bucket(),
            BudgetCell::fresh(window()),
        );
    }
    let before_read = admit_until_refused(&a, &cm, &k, granted + 1);
    cold_read(&a, &mut reads).await;
    let after_read = admit_until_refused(&a, &cm, &k, granted + 1);
    (before_read + after_read, granted - A_SPENT)
}

/// FX-FLEET2: a group deleted and re-created inside one window under A's live lease; admission
/// makes A's cell again. That cell lacks A's own committed spend of the window, so A's lease must
/// not judge on it until the cold read has put that spend back. RED at ca3f908c57: the lease reads
/// A's consumption from the remade cell (A's committed 2 forgotten) and A admits its whole grant
/// again, past the fleet cap by its committed spend.
#[tokio::test]
async fn a_cell_made_again_by_admission_under_a_live_lease_keeps_this_nodes_committed_spend() {
    let (admitted, unspent) = admitted_after_a_remake(false).await;
    assert_eq!(
        admitted, unspent,
        "after the remake A spends only the credit its committed spend left unspent"
    );
}

/// FX-FLEET2: as above, but the remade cell already exists when A's cold read merges (another
/// instance than the one the read last merged into): the read must put A's own committed rows of
/// the window into it, as boot hydrate seeds a cell. RED at ca3f908c57: the merge adds the others
/// only, and A admits its whole grant again.
#[tokio::test]
async fn a_cell_made_again_before_admission_under_a_live_lease_takes_this_nodes_committed_rows() {
    let (admitted, unspent) = admitted_after_a_remake(true).await;
    assert_eq!(
        admitted, unspent,
        "after the remake A spends only the credit its committed spend left unspent"
    );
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

/// The fleet ledger's granted requests on the bucket's window.
async fn record(store: &Arc<CoreStore>) -> u64 {
    crate::persistence::fleet_caps::FleetCapStore::new(store.clone())
        .granted(&bucket(), window())
        .await
        .expect("the ledger reads")
        .expect("the window has a record")
        .requests
}

/// c12, reviewer 1 CHANGE c2 (25 Nov): A BLIND RE-BASE NEVER COUNTS THE OTHERS BELOW ZERO. Two
/// nodes on one real store, each holding its own fleet grant. A spends `A_SPENT` and commits them
/// as its own rows; B spends `B_SPENT` and then books refund rows past them, so B's net rows in the
/// window are negative and A's REAL cold read merges others below zero into A's cell (the cell
/// counts `A_SPENT - (B_REFUNDED - B_SPENT)`, under A's own spend). A's lease had gone blind just
/// before (more lowering merges held than the bound, through the cold read's own fleet hook,
/// netting zero), and the tick re-bases it. The refund also frees credit inside B's grant (B's
/// grant stays B's to spend), so the record must still count A's own spend and B's whole grant,
/// and the fleet must never admit past its cap. Executor: tokio (`#[tokio::test]`, real store).
/// RED at 3c0cd99409: the re-base reads `counted` as the cell (own plus the negative others), so it
/// gives back `B_REFUNDED - B_SPENT` of A's spent grant, the record reads below `A_SPENT` plus B's
/// grant, and A's drain admits that much past the cap.
#[tokio::test]
async fn a_blind_re_base_never_returns_spend_the_others_below_zero_hide() {
    let store = crate::real_store::core().await;
    let cm = rates();
    let (a, b) = (node(&store).await, node(&store).await);
    // FLEET-FIRST-LEASE: a fleet of two live nodes, so each first ask takes its share of the room.
    a.fleet.roster_for_test(2);
    b.fleet.roster_for_test(2);
    let mut reads = a
        .hydrate_node_budgets(&cm, A_NODE, NOW)
        .await
        .expect("A boots");
    let id = bucket();
    let k = key("vk_fleet2_below_zero_a");

    // A: one claim, `A_SPENT` admissions on it; its batch commits them as A's own rows and the
    // cell's flushed watermarks move to them, as the batch adopts an Applied commit.
    const A_SPENT: u64 = 10;
    a.open_fleet_leases(&cm, &k, NOW);
    tick(&a, &cm).await;
    for at in 1..=A_SPENT {
        assert!(admit_held(&a, &cm, &k), "A admits its request {at}");
    }
    assert!(
        held(&a) > A_SPENT,
        "A holds unspent credit (held {})",
        held(&a)
    );
    let a_billable = {
        let mut cells = a.budget.write(&id);
        let cell = cells.get_mut(id.as_str()).expect("A's cell");
        cell.flushed_requests = cell.requests;
        cell.flushed_billable_requests = cell.billable_requests;
        cell.flushed_fee_eras = cell.fee_eras.clone();
        cell.billable_requests
    };
    let mut a_rows = Rows::of(A_NODE);
    a_rows
        .commit_counts(&store, i128::from(A_SPENT), i128::from(a_billable))
        .await;

    // B: spends on its own grant, then books refund rows past its spend (net negative requests).
    const B_SPENT: u64 = 3;
    const B_REFUNDED: u64 = 8;
    let mut b_rows = Rows::of(B_NODE);
    b_spends(&b, &mut b_rows, &store, &cm, B_SPENT).await;
    b_rows
        .commit_counts(&store, -i128::from(B_REFUNDED), 0)
        .await;
    let b_granted = held(&b);
    assert!(b_granted >= B_SPENT, "B holds its grant (held {b_granted})");

    // A's lease goes blind: lowering merges past the bound, netting zero.
    let lowering = i64::try_from(MERGES_HELD + 1).expect("the bound fits");
    a.merge_others_for_test(&id, window(), NOW, |cell| others_requests(cell, lowering));
    a.fleet
        .leases()
        .get_mut(id.as_str())
        .expect("A holds a lease")
        .settle(&cm);
    for _ in 0..=MERGES_HELD {
        a.merge_others_for_test(&id, window(), NOW, |cell| others_requests(cell, -1));
    }
    assert!(
        a.fleet
            .leases()
            .get(id.as_str())
            .is_some_and(|lease| lease.blind),
        "the lease went blind"
    );

    // A's real cold read merges B's net-negative rows: the others read below zero.
    cold_read(&a, &mut reads).await;
    let below = B_REFUNDED - B_SPENT;
    assert_eq!(
        cell_requests(&a),
        A_SPENT - below,
        "A's cell counts its own spend less the others below zero"
    );

    // The re-base.
    tick(&a, &cm).await;
    assert!(
        a.fleet
            .leases()
            .get(id.as_str())
            .is_some_and(|lease| !lease.blind),
        "the tick re-bases the blind lease"
    );
    let after = record(&store).await;
    assert!(
        after >= A_SPENT + b_granted,
        "the record counts A's own spend and B's grant ({after} < {A_SPENT} + {b_granted})"
    );

    // Both nodes drain whatever the fleet grants them.
    let kb = key("vk_fleet2_cold_b");
    let mut admitted = A_SPENT + B_SPENT;
    for (n, vk) in [(&a, &k), (&b, &kb)] {
        for _ in 0..CAP {
            tick(n, &cm).await;
            let more = admit_until_refused(n, &cm, vk, CAP);
            if more == 0 {
                break;
            }
            admitted += more;
        }
    }
    assert!(
        admitted <= CAP,
        "the fleet never admits past its cap ({admitted} of {CAP})"
    );
    assert!(
        record(&store).await <= CAP,
        "the fleet never grants past its cap"
    );
}
