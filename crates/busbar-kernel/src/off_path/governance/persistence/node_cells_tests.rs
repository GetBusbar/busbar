// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Per-node ledger cells (M10, dark): key grammar, blind own-row writes, summing readers, prune.
//! Fixtures count made-up units (widgets, gadgets).

use super::*;
use crate::persistence::test_backend::{attach, Backend};
use std::sync::Arc;

const WINDOW: u64 = 1_764_000_000;
const ERA: &str = "era-widgets-2026-11-01";
const HEAD: [u8; 16] = *b"busbar.testhead\0";

fn widgets(bucket: &str, window: u64, unit: &str, era: &str) -> UsageCell {
    UsageCell {
        bucket: bucket.into(),
        window,
        lane: "widget-lane".into(),
        counter: Counter::Unit(unit.into()),
        era: era.into(),
    }
}
fn requests(bucket: &str, window: u64, billable: bool) -> UsageCell {
    UsageCell {
        bucket: bucket.into(),
        window,
        lane: String::new(),
        counter: if billable {
            Counter::BillableRequests
        } else {
            Counter::Requests
        },
        era: String::new(),
    }
}
fn meter(day: u64, unit: &str) -> MeterCell {
    MeterCell {
        day,
        key_id: "key-widgets".into(),
        lane: "widget-lane".into(),
        provider: "widget-works".into(),
        priced_from_ms: 7,
        key_group_at_use: "group-a".into(),
        pricing_version: "v1".into(),
        counter: Counter::Unit(unit.into()),
    }
}

async fn fixture() -> (Arc<Backend>, CoreStore) {
    let backend = Arc::new(Backend::default());
    let store = attach(backend.clone()).await;
    (backend, store)
}

/// The exposed bytes of a write's puts, to compare two writes.
fn put_bytes(mutations: &[Mutation]) -> Vec<(Address, Vec<u8>)> {
    let seal = crate::seal::lend();
    mutations
        .iter()
        .map(|mutation| match mutation {
            Mutation::Put { address, value } => (address.clone(), value.expose(&seal).clone()),
            other => panic!("a node only puts its own rows: {other:?}"),
        })
        .collect()
}

/// One node's rows as they sit in the store.
fn rows_of(backend: &Backend, node: u64) -> BTreeMap<Address, Vec<u8>> {
    let seal = crate::seal::lend();
    backend
        .state
        .lock()
        .unwrap()
        .rows
        .iter()
        .filter(|(at, _)| parse_key::<UsageCell>(&at.key).is_some_and(|(_, n)| n == node))
        .map(|(at, value)| (at.clone(), value.expose(&seal).clone()))
        .collect()
}

/// One tick's candidate parts and the node's totals and head once it is Applied.
type Tick = (
    Vec<Predicate>,
    Vec<Mutation>,
    BTreeMap<UsageCell, i128>,
    Vec<u8>,
);

/// A simulated node: its own committed totals and its own journal-head row (the only predicate
/// in its candidate, which no other node writes).
struct Node {
    id: u64,
    totals: BTreeMap<UsageCell, i128>,
    head: Option<Vec<u8>>,
    ticks: u64,
}
impl Node {
    fn new(id: u64) -> Self {
        Self {
            id,
            totals: BTreeMap::new(),
            head: None,
            ticks: 0,
        }
    }
    fn head_address(&self) -> Address {
        Address {
            namespace: HEAD,
            key: self.id.to_be_bytes().to_vec(),
        }
    }
    /// The tick's candidate parts: own-head predicate, own-row puts, own-head put.
    fn candidate(&self, deltas: &[(UsageCell, i128)]) -> Tick {
        let write = node_cell_puts(
            self.id,
            deltas.iter().map(|(cell, delta)| (cell, *delta)),
            &self.totals,
        )
        .expect("own-row puts");
        let next = (self.ticks + 1).to_be_bytes().to_vec();
        let predicates = vec![Predicate {
            address: self.head_address(),
            expected: self.head.clone().map_or(ExpectedValue::Absent, |bytes| {
                ExpectedValue::Exact(Secret::new(bytes))
            }),
        }];
        let mut mutations = write.mutations;
        mutations.push(Mutation::Put {
            address: self.head_address(),
            value: Secret::new(next.clone()),
        });
        (predicates, mutations, write.totals, next)
    }
    fn applied(&mut self, totals: BTreeMap<UsageCell, i128>, head: Vec<u8>) {
        self.totals.extend(totals);
        self.head = Some(head);
        self.ticks += 1;
    }
}

fn tick_deltas(node: u64, tick: u64) -> Vec<(UsageCell, i128)> {
    let mut deltas = vec![
        (requests("acme", WINDOW, false), 1),
        (
            requests("acme", WINDOW, true),
            i128::from(!tick.is_multiple_of(3)),
        ),
        // 1.5 widgets on node 1, 0.000001 + node widgets on node 2: exact micro-units.
        (
            widgets("acme", WINDOW, "widgets", ""),
            if node == 1 {
                1_500_000
            } else {
                1 + i128::from(node)
            },
        ),
    ];
    if tick.is_multiple_of(7) {
        deltas.push((widgets("acme", WINDOW, "gadgets", ""), 250_000));
    }
    if tick.is_multiple_of(10) {
        deltas.push((widgets("acme", WINDOW, "widgets", ERA), 3));
    }
    deltas
}

#[test]
fn a_node_row_key_round_trips_and_orders_by_cell_then_node() {
    let cells = [
        widgets("acme", WINDOW, "widgets", ""),
        widgets("acme", WINDOW, "widgets", ERA),
        requests("acme", WINDOW, false),
        requests("acme", WINDOW, true),
    ];
    for cell in &cells {
        for node in [1u64, 2, 256, u64::MAX] {
            let key = cell_key(cell, node).unwrap();
            assert_eq!(parse_key::<UsageCell>(&key), Some((cell.clone(), node)));
            let address = cell_address(cell, node).unwrap();
            assert_eq!(address.namespace, time_namespace(NODE_USAGE, WINDOW).0);
        }
    }
    let metered = meter(86_400, "widgets");
    let key = cell_key(&metered, 9).unwrap();
    assert_eq!(parse_key::<MeterCell>(&key), Some((metered.clone(), 9)));
    assert_eq!(parse_key::<UsageCell>(&key), None, "families never alias");

    // One cell's rows from every node are adjacent, ascending by node.
    let a = widgets("acme", WINDOW, "gadgets", "");
    let b = widgets("acme", WINDOW, "widgets", "");
    let mut sorted: Vec<(Vec<u8>, &UsageCell, u64)> = Vec::new();
    for node in [3u64, 1, 300, 2] {
        sorted.push((cell_key(&a, node).unwrap(), &a, node));
        sorted.push((cell_key(&b, node).unwrap(), &b, node));
    }
    sorted.sort();
    let order: Vec<(&UsageCell, u64)> = sorted
        .iter()
        .map(|(_, cell, node)| (*cell, *node))
        .collect();
    assert_eq!(
        order,
        [
            (&a, 1),
            (&a, 2),
            (&a, 3),
            (&a, 300),
            (&b, 1),
            (&b, 2),
            (&b, 3),
            (&b, 300)
        ]
    );

    // The bucket-window prefix covers exactly that bucket-window.
    let prefix = keys::framed(ROW, &[&NODE_USAGE.0, b"acme", &WINDOW.to_be_bytes()]).unwrap();
    assert!(cell_key(&a, 1).unwrap().starts_with(&prefix));
    assert!(!cell_key(&widgets("acme2", WINDOW, "widgets", ""), 1)
        .unwrap()
        .starts_with(&prefix));
    assert!(!cell_key(&widgets("acm", WINDOW, "widgets", ""), 1)
        .unwrap()
        .starts_with(&prefix));
    assert!(!cell_key(&widgets("acme", WINDOW + 1, "widgets", ""), 1)
        .unwrap()
        .starts_with(&prefix));

    // Node zero, a foreign family and a non-canonical key are refused.
    assert_eq!(parse_key::<UsageCell>(&cell_key(&a, 0).unwrap()), None);
    let mut longer = cell_key(&a, 1).unwrap();
    longer.extend_from_slice(&[0, 0, 0, 0]);
    assert_eq!(parse_key::<UsageCell>(&longer), None);
}

#[test]
fn node_cell_puts_are_pure_absolute_and_carry_no_predicate() {
    let cell = widgets("acme", WINDOW, "widgets", "");
    let previous = BTreeMap::from([(cell.clone(), 2_000_000i128)]);
    let deltas = [(cell.clone(), 500_000i128), (cell.clone(), 1)];
    let first = node_cell_puts(7, deltas.iter().map(|(c, d)| (c, *d)), &previous).unwrap();
    let again = node_cell_puts(7, deltas.iter().map(|(c, d)| (c, *d)), &previous).unwrap();
    assert!(put_bytes(&first.mutations) == put_bytes(&again.mutations));
    assert_eq!(first.totals, BTreeMap::from([(cell.clone(), 2_500_001)]));
    // The window is already known from `previous`: only the one own row, no index.
    let puts = put_bytes(&first.mutations);
    assert_eq!(puts.len(), 1);
    assert_eq!(puts[0].0, cell_address(&cell, 7).unwrap());
    assert_eq!(decode_total(&cell.counter, &puts[0].1).unwrap(), 2_500_001);

    // A first write of a window adds its partition index; a zero net change writes nothing.
    let fresh = node_cell_puts(7, [(&cell, 4i128), (&cell, -4)], &BTreeMap::new()).unwrap();
    assert!(fresh.mutations.is_empty());
    let fresh = node_cell_puts(7, [(&cell, 4i128)], &BTreeMap::new()).unwrap();
    assert_eq!(
        put_bytes(&fresh.mutations)[1],
        (
            index_address(NODE_USAGE, WINDOW).unwrap(),
            index_bytes(WINDOW)
        )
    );

    // Refusals: node zero, overflow (either way), a dated request counter, a reserved bucket.
    assert!(node_cell_puts(0, [(&cell, 1i128)], &BTreeMap::new()).is_err());
    let full = BTreeMap::from([(cell.clone(), i128::MAX)]);
    assert!(node_cell_puts(7, [(&cell, 1i128)], &full).is_err());
    let empty = BTreeMap::from([(cell.clone(), i128::MIN)]);
    assert!(node_cell_puts(7, [(&cell, -1i128)], &empty).is_err());
    // SIGNED rows (money doctor decision 1, step B3): one node's own total may go below zero (a
    // refund of usage another node accrued; a correction is never a usage row, it has its own
    // rows); only the fleet sum may not (`NodeRows::sum`).
    let below = node_cell_puts(7, [(&cell, -1i128)], &BTreeMap::new()).unwrap();
    assert_eq!(below.totals, BTreeMap::from([(cell.clone(), -1)]));
    assert_eq!(
        decode_total(&cell.counter, &put_bytes(&below.mutations)[0].1).unwrap(),
        -1
    );
    let mut dated = requests("acme", WINDOW, false);
    dated.era = ERA.into();
    assert!(node_cell_puts(7, [(&dated, 1i128)], &BTreeMap::new()).is_err());
    let mut dated_fee = requests("acme", WINDOW, true);
    dated_fee.era = ERA.into();
    assert!(node_cell_puts(7, [(&dated_fee, 1i128)], &BTreeMap::new()).is_ok());
    let mut laned_fee = requests("acme", WINDOW, true);
    laned_fee.lane = "widget-lane".into();
    assert!(node_cell_puts(7, [(&laned_fee, 1i128)], &BTreeMap::new()).is_err());
    let reserved = widgets(
        busbar_contract::records::correction::ADJUST_UP_BUCKET,
        WINDOW,
        "widgets",
        "",
    );
    assert!(node_cell_puts(7, [(&reserved, 1i128)], &BTreeMap::new()).is_err());
}

#[tokio::test]
async fn two_nodes_on_one_bucket_for_1000_ticks_never_conflict_and_sum_exactly() {
    let (_backend, store) = fixture().await;
    let mut one = Node::new(1);
    let mut two = Node::new(2);
    let mut expected: BTreeMap<UsageCell, i128> = BTreeMap::new();
    let mut conflicts = 0u32;
    for tick in 0..1000u64 {
        let (d1, d2) = (tick_deltas(1, tick), tick_deltas(2, tick));
        let (p1, m1, t1, h1) = one.candidate(&d1);
        let (p2, m2, t2, h2) = two.candidate(&d2);
        let (a1, a2) = match tick % 4 {
            // Concurrent: both candidates in flight together.
            0 => tokio::join!(commit(&store, p1, m1), commit(&store, p2, m2)),
            1 | 3 => {
                let a1 = commit(&store, p1, m1).await;
                (a1, commit(&store, p2, m2).await)
            }
            _ => {
                let a2 = commit(&store, p2, m2).await;
                (commit(&store, p1, m1).await, a2)
            }
        };
        for applied in [a1.unwrap(), a2.unwrap()] {
            if !applied {
                conflicts += 1;
            }
        }
        one.applied(t1, h1);
        two.applied(t2, h2);
        for (cell, delta) in d1.into_iter().chain(d2) {
            *expected.entry(cell).or_default() += delta;
        }
    }
    assert_eq!(conflicts, 0, "own-row candidates never conflict");
    let read = read_bucket(&store, "acme", WINDOW).await.unwrap();
    expected.retain(|_, total| *total != 0);
    assert_eq!(read.sum().unwrap(), expected);
    assert_eq!(read.own(1), one.totals);
    assert_eq!(read.own(2), two.totals);
    assert_eq!(read.others(1).unwrap(), two.totals);
    assert_eq!(read.nodes(), BTreeSet::from([1, 2]));
    // 1000 x 1.5 widgets + 1000 x 0.000003 widgets, exactly.
    assert_eq!(
        read.sum().unwrap()[&widgets("acme", WINDOW, "widgets", "")],
        1_500_003_000
    );
}

#[tokio::test]
async fn a_redriven_identical_tick_is_idempotent() {
    let (backend, store) = fixture().await;
    let mut node = Node::new(5);
    let deltas = tick_deltas(5, 0);
    let (_, mutations, totals, head) = node.candidate(&deltas);
    assert!(commit(&store, Vec::new(), mutations).await.unwrap());
    let before = backend.state.lock().unwrap().rows.clone();
    // The identical candidate rebuilt from the same inputs and driven again (new attempt).
    let (_, again, _, _) = node.candidate(&deltas);
    assert!(commit(&store, Vec::new(), again).await.unwrap());
    assert!(backend.state.lock().unwrap().rows == before);
    node.applied(totals, head);
    let read = read_bucket(&store, "acme", WINDOW).await.unwrap();
    assert_eq!(read.sum().unwrap(), node.totals);
}

#[tokio::test]
async fn a_reader_sums_both_nodes_with_fractions_and_dated_eras() {
    let (_backend, store) = fixture().await;
    let plain = widgets("acme", WINDOW, "widgets", "");
    let dated = widgets("acme", WINDOW, "widgets", ERA);
    let gadgets = widgets("acme", WINDOW, "gadgets", ERA);
    let writes = [
        (1u64, vec![(&plain, 250_000i128), (&dated, 500_000)]),
        (2, vec![(&plain, 1), (&dated, 1_750_000), (&gadgets, 3)]),
    ];
    for (node, deltas) in writes {
        let write = node_cell_puts(node, deltas, &BTreeMap::new()).unwrap();
        assert!(commit(&store, Vec::new(), write.mutations).await.unwrap());
    }
    let requests_cell = requests("acme", WINDOW, false);
    let billable = requests("acme", WINDOW, true);
    let write = node_cell_puts(
        1,
        [(&requests_cell, 4i128), (&billable, 3)],
        &BTreeMap::from([(plain.clone(), 250_000)]),
    )
    .unwrap();
    assert!(commit(&store, Vec::new(), write.mutations).await.unwrap());
    let mut dated_fee = requests("acme", WINDOW, true);
    dated_fee.era = ERA.into();
    let write = node_cell_puts(
        2,
        [(&dated_fee, 2i128)],
        &BTreeMap::from([(plain.clone(), 1)]),
    )
    .unwrap();
    assert!(commit(&store, Vec::new(), write.mutations).await.unwrap());

    let sum = read_bucket(&store, "acme", WINDOW)
        .await
        .unwrap()
        .sum()
        .unwrap();
    assert_eq!(sum[&plain], 250_001, "0.25 + 0.000001 widgets");
    assert_eq!(sum[&dated], 2_250_000, "dated era kept apart: 0.5 + 1.75");
    assert_eq!(sum[&gadgets], 3);

    assert_eq!(sum[&dated_fee], 2, "the fee base keeps its admission era");

    // The plain row is every era summed; a dated view is its era alone.
    let plain_row = usage_ledger(&sum, None).unwrap();
    assert_eq!((plain_row.requests, plain_row.billable_requests), (4, 5));
    assert_eq!(plain_row.lanes.len(), 1);
    assert_eq!(plain_row.lanes[0].scale, COUNT_SCALE);
    assert_eq!(plain_row.lanes[0].usage_units["widgets"], 2_500_001);
    assert_eq!(plain_row.lanes[0].usage_units["gadgets"], 3);
    let undated = usage_ledger(&sum, Some("")).unwrap();
    assert_eq!((undated.requests, undated.billable_requests), (4, 3));
    assert_eq!(undated.lanes[0].usage_units["widgets"], 250_001);
    assert!(!undated.lanes[0].usage_units.contains_key("gadgets"));
    let era = usage_ledger(&sum, Some(ERA)).unwrap();
    assert_eq!((era.requests, era.billable_requests), (0, 2));
    assert_eq!(era.lanes[0].usage_units["widgets"], 2_250_000);
    assert_eq!(era.lanes[0].usage_units["gadgets"], 3);

    // Another bucket-window is never read in.
    assert!(read_bucket(&store, "acme", WINDOW + 1)
        .await
        .unwrap()
        .sum()
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn a_nodes_rows_are_untouched_by_another_nodes_writes() {
    let (backend, store) = fixture().await;
    let mut one = Node::new(1);
    let mut two = Node::new(2);
    let (p, m, t, h) = one.candidate(&tick_deltas(1, 0));
    assert!(commit(&store, p, m).await.unwrap());
    one.applied(t, h);
    let mine = rows_of(&backend, 1);
    assert!(!mine.is_empty());
    for tick in 0..20 {
        let (p, m, t, h) = two.candidate(&tick_deltas(2, tick));
        assert!(commit(&store, p, m).await.unwrap());
        two.applied(t, h);
    }
    assert_eq!(rows_of(&backend, 1), mine);
    let read = read_bucket(&store, "acme", WINDOW).await.unwrap();
    assert_eq!(read.own(1), one.totals);
}

#[tokio::test]
async fn a_bucket_read_pages_across_seventy_nodes() {
    // The fixture store pages two rows at a time: seventy nodes take thirty-five pages.
    let (_backend, store) = fixture().await;
    let cell = widgets("acme", WINDOW, "widgets", "");
    let neighbour = widgets("acme2", WINDOW, "widgets", "");
    for node in 1..=70u64 {
        let write = node_cell_puts(node, [(&cell, i128::from(node))], &BTreeMap::new()).unwrap();
        assert!(commit(&store, Vec::new(), write.mutations).await.unwrap());
    }
    let write = node_cell_puts(1, [(&neighbour, 1_000i128)], &BTreeMap::new()).unwrap();
    assert!(commit(&store, Vec::new(), write.mutations).await.unwrap());

    let read = read_bucket(&store, "acme", WINDOW).await.unwrap();
    assert_eq!(read.nodes().len(), 70);
    assert_eq!(read.sum().unwrap(), BTreeMap::from([(cell.clone(), 2_485)]));
    assert_eq!(read.others(70).unwrap()[&cell], 2_415);
}

#[tokio::test]
async fn a_sum_that_leaves_the_count_range_is_an_error() {
    let (_backend, store) = fixture().await;
    let cell = widgets("acme", WINDOW, "widgets", "");
    for (node, delta) in [(1u64, i128::MAX), (2, 1)] {
        let write = node_cell_puts(node, [(&cell, delta)], &BTreeMap::new()).unwrap();
        assert!(commit(&store, Vec::new(), write.mutations).await.unwrap());
    }
    let read = read_bucket(&store, "acme", WINDOW).await.unwrap();
    assert!(read.sum().is_err());
    assert_eq!(read.others(1).unwrap()[&cell], 1);
}

/// Ruling M10-REFUND-AFTER-CORRECTION: a fleet sum below zero reads as 0 with its deficit, never
/// refused (B3's journal test of the same rows is not taken: AUDIT-FINAL, MW builds money's own
/// candidate). Overflow stays an error (above).
#[tokio::test]
async fn a_fleet_sum_below_zero_reads_zero_with_its_deficit() {
    let (_backend, store) = fixture().await;
    let cell = widgets("acme", WINDOW, "widgets", "");
    for (node, delta) in [(1u64, 12_000_000i128), (2, -13_000_000)] {
        let write = node_cell_puts(node, [(&cell, delta)], &BTreeMap::new()).unwrap();
        assert!(commit(&store, Vec::new(), write.mutations).await.unwrap());
    }
    let read = read_bucket(&store, "acme", WINDOW).await.unwrap();
    assert_eq!(
        read.own(2)[&cell],
        -13_000_000,
        "a negative own row round-trips"
    );
    assert_eq!(read.node_sums().unwrap()[&cell], -1_000_000);
    assert_eq!(read.sum().unwrap()[&cell], 0, "below zero reads as zero");
    assert_eq!(
        read.deficits().unwrap(),
        BTreeMap::from([(cell.clone(), 1_000_000)])
    );
    assert_eq!(
        checked_total(&[10, -3]).unwrap(),
        Total {
            value: 7,
            deficit: 0
        }
    );
    assert_eq!(
        checked_total(&[2, -3]).unwrap(),
        Total {
            value: 0,
            deficit: 1
        }
    );
    assert!(checked_total(&[i128::MAX, 1]).is_err());
}

#[tokio::test]
async fn metering_rows_are_per_node_and_readers_sum_them() {
    let (_backend, store) = fixture().await;
    let day = 1_763_942_400;
    let widgets_row = meter(day, "widgets");
    let mut calls = meter(day, "");
    calls.counter = Counter::Requests;
    for (node, delta) in [(1u64, 1_250_000i128), (2, 2)] {
        let write =
            node_cell_puts(node, [(&widgets_row, delta), (&calls, 1)], &BTreeMap::new()).unwrap();
        assert!(commit(&store, Vec::new(), write.mutations).await.unwrap());
    }
    let other_day = meter(day + 86_400, "widgets");
    let write = node_cell_puts(1, [(&other_day, 9i128)], &BTreeMap::new()).unwrap();
    assert!(commit(&store, Vec::new(), write.mutations).await.unwrap());

    let read = read_metering(&store, day).await.unwrap();
    assert_eq!(
        read.sum().unwrap(),
        BTreeMap::from([(widgets_row.clone(), 1_250_002), (calls.clone(), 2)])
    );
    assert_eq!(read.own(2)[&widgets_row], 2);
}

/// B2E (a held session's signed remainder): a node's metering row may hold a negative class; it
/// round-trips and the reader's total over a frozen base is exact (`checked_total`).
#[tokio::test]
async fn a_negative_metering_class_round_trips_and_the_reader_total_is_exact() {
    let (_backend, store) = fixture().await;
    let day = 1_763_942_400;
    let widgets_row = meter(day, "widgets");
    let write = node_cell_puts(3, [(&widgets_row, -3_000_000i128)], &BTreeMap::new()).unwrap();
    assert!(commit(&store, Vec::new(), write.mutations).await.unwrap());
    let read = read_metering(&store, day).await.unwrap();
    assert_eq!(read.own(3)[&widgets_row], -3_000_000);
    let node = read.node_sums().unwrap()[&widgets_row];
    assert_eq!(node, -3_000_000);
    assert_eq!(
        checked_total(&[10_000_000, node]).unwrap(),
        Total {
            value: 7_000_000,
            deficit: 0
        }
    );
}

#[test]
fn the_usage_horizon_keeps_the_lifetime_window_and_current_windows() {
    assert!(!expired(0, u64::MAX));
    assert!(expired(1, 2));
    assert!(!expired(2, 2));
    assert!(!expired(3, 2));
}

#[tokio::test]
async fn prune_removes_only_expired_node_windows() {
    let (_backend, store) = fixture().await;
    let before = WINDOW;
    let old = WINDOW - 40 * 86_400;
    for node in [1u64, 2] {
        for window in [0, old, WINDOW] {
            let cell = widgets("acme", window, "widgets", "");
            let write = node_cell_puts(node, [(&cell, 5i128)], &BTreeMap::new()).unwrap();
            assert!(commit(&store, Vec::new(), write.mutations).await.unwrap());
        }
    }
    // A shared ledger cell of the old window is not a node row and stays.
    let shared = UsageLedger {
        requests: 3,
        billable_requests: 3,
        lanes: Vec::new(),
    };
    store
        .ledger()
        .put_usage("acme", old, &shared)
        .await
        .unwrap();

    assert_eq!(prune_node_usage_before(&store, before).await.unwrap(), 2);
    assert!(read_bucket(&store, "acme", old)
        .await
        .unwrap()
        .nodes()
        .is_empty());
    for window in [0, WINDOW] {
        let read = read_bucket(&store, "acme", window).await.unwrap();
        assert_eq!(read.nodes(), BTreeSet::from([1, 2]), "window {window} kept");
    }
    assert_eq!(store.ledger().get_usage("acme", old).await.unwrap(), shared);
    assert_eq!(prune_node_usage_before(&store, before).await.unwrap(), 0);
}

// SIGNED ROWS (money doctor decision 1, nurse CMP): a correction of another node's usage is a
// negative delta in the correcting node's own row. Only the sum across nodes is never negative.

#[tokio::test]
async fn a_negative_own_row_is_stored_and_read_back_exactly() {
    let (backend, store) = fixture().await;
    let plain = widgets("acme", WINDOW, "widgets", "");
    let dated = widgets("acme", WINDOW, "gadgets", ERA);
    // Node 2 corrects 1.500001 widgets and 3 micro-gadgets of a dated era that node 1 accrued.
    let write = node_cell_puts(
        2,
        [(&plain, -1_500_001i128), (&dated, -3i128)],
        &BTreeMap::new(),
    )
    .unwrap();
    assert_eq!(
        write.totals,
        BTreeMap::from([(plain.clone(), -1_500_001), (dated.clone(), -3)])
    );
    assert!(commit(&store, Vec::new(), write.mutations).await.unwrap());
    assert_eq!(rows_of(&backend, 2).len(), 2);
    let read = read_bucket(&store, "acme", WINDOW).await.unwrap();
    assert_eq!(
        read.own(2),
        BTreeMap::from([(plain.clone(), -1_500_001), (dated.clone(), -3)])
    );
    // A later tick moves the negative own total on from its committed value, exactly.
    let previous = read.own(2);
    let next = node_cell_puts(2, [(&plain, 500_000i128)], &previous).unwrap();
    assert_eq!(next.totals, BTreeMap::from([(plain.clone(), -1_000_001)]));
    assert!(commit(&store, Vec::new(), next.mutations).await.unwrap());
    let read = read_bucket(&store, "acme", WINDOW).await.unwrap();
    assert_eq!(read.own(2)[&plain], -1_000_001);
    assert_eq!(read.own(2)[&dated], -3);
}

#[tokio::test]
async fn a_positive_node_and_a_negative_node_sum_exactly() {
    let (_backend, store) = fixture().await;
    let plain = widgets("acme", WINDOW, "widgets", "");
    let dated = widgets("acme", WINDOW, "widgets", ERA);
    let fee = requests("acme", WINDOW, true);
    let one = node_cell_puts(
        1,
        [(&plain, 2_250_000i128), (&dated, 7i128), (&fee, 5i128)],
        &BTreeMap::new(),
    )
    .unwrap();
    assert!(commit(&store, Vec::new(), one.mutations).await.unwrap());
    let two = node_cell_puts(
        2,
        [(&plain, -750_001i128), (&dated, -7i128), (&fee, -2i128)],
        &BTreeMap::new(),
    )
    .unwrap();
    assert!(commit(&store, Vec::new(), two.mutations).await.unwrap());
    let read = read_bucket(&store, "acme", WINDOW).await.unwrap();
    let sum = read.sum().unwrap();
    assert_eq!(sum[&plain], 1_499_999, "2.25 - 0.750001 widgets, exact");
    assert_eq!(sum[&dated], 0, "a dated era corrected to exactly zero");
    assert_eq!(sum[&fee], 3);
    // Each node's view of the others is the signed partial sum.
    assert_eq!(read.others(1).unwrap()[&plain], -750_001);
    assert_eq!(read.others(2).unwrap()[&plain], 2_250_000);
    // The dated view and the plain view keep the eras apart.
    let undated = usage_ledger(&sum, Some("")).unwrap();
    assert_eq!(undated.lanes[0].usage_units["widgets"], 1_499_999);
    let era = usage_ledger(&sum, Some(ERA)).unwrap();
    assert_eq!(era.lanes[0].usage_units["widgets"], 0);
    assert_eq!(era.billable_requests, 0);
}
