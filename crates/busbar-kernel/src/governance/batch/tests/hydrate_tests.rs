// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 B4 (hydrate half): the reader facade equals today's reader on a shared-only store and is
//! base + nodes otherwise; boot hydrate seeds the cells from it (a hard cap spent before a restart
//! stays spent, a crash loses at most one interval) and refuses on leftover custody; the per-tick
//! cold read merges other nodes' spend without counting this node's own twice. Fixtures count
//! made-up units (widgets, gadgets).

use super::*;
use crate::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use crate::cost::CostBasis;
use crate::governance::exact_debt::ExactUsageDelta;
use crate::governance::{cohort_lane, VirtualKey};
use crate::off_path::governance::persistence::node_cells::{node_cell_puts, NODE_USAGE};
use crate::persistence::commit::SubmitResult;
use busbar_contract::persistence::{
    Address, Candidate, Decision, Mutation, PreparedCandidate, CANDIDATE_VERSION,
};
use busbar_contract::Secret;
use busbar_kernel_ledger::cost::RawRateEra;

const NOW: u64 = 1_700_000_000;
const GROUP: &str = "widgets";
const KEY: &str = "vk_widgets";
const LANE: &str = "widget-lane";

async fn gov_over(core: Arc<CoreStore>) -> GovState {
    GovState::new_with_core(core, None, None)
        .await
        .expect("native Store constructs")
}

/// One group with a requests cap per day.
fn cost(cap: u64) -> CostBasis {
    let limits = vec![LimitCfg {
        selected: None,
        of: None,
        metric: LimitMetric::Requests,
        amount: cap,
        per: Some(LimitWindow::Day),
        scope: None,
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    }];
    let groups = BTreeMap::from([(
        GROUP.to_string(),
        GroupCfg {
            parent: None,
            enabled: true,
            limits,
            ..Default::default()
        },
    )]);
    CostBasis::resolve_parts(None, 0, &groups)
}

/// The group's day bucket and its current window.
fn day_bucket(cost: &CostBasis) -> (String, u64) {
    let bucket = cost
        .groups()
        .iter()
        .flat_map(|group| group.buckets.iter())
        .next()
        .expect("the group has a bucket");
    (bucket.bucket_id.clone(), budget_window(bucket.window, NOW))
}

fn key() -> VirtualKey {
    VirtualKey {
        id: KEY.into(),
        generation_hash: format!("h:{KEY}"),
        name: KEY.into(),
        enabled: true,
        group: Some(GROUP.into()),
        revision: 1,
        ..Default::default()
    }
}

/// Admissions until the first refusal (bounded by `most`).
fn admit_until_refused(g: &GovState, cost: &CostBasis, most: u64) -> u64 {
    let key = key();
    let mut admitted = 0;
    while admitted < most && g.try_admit(cost, &key, "", NOW).is_ok() {
        admitted += 1;
    }
    admitted
}

/// A dated cohort with a source day, and one without.
fn day_era() -> BudgetEra {
    BudgetEra::at(RawRateEra::legacy(1_699_000_000), NOW)
}
fn raw_era() -> BudgetEra {
    BudgetEra::from(RawRateEra::legacy(1_600_000_000))
}

fn lane(name: &str, units: &[(&str, i128)]) -> LaneTokens {
    LaneTokens {
        scale: COUNT_SCALE,
        lane: name.into(),
        usage_units: units.iter().map(|(u, n)| ((*u).to_owned(), *n)).collect(),
    }
}
fn ledger(requests: u64, billable: u64, lanes: Vec<LaneTokens>) -> UsageLedger {
    UsageLedger {
        requests,
        billable_requests: billable,
        lanes,
    }
}

fn requests_row(bucket: &str, window: u64) -> UsageCell {
    UsageCell {
        bucket: bucket.into(),
        window,
        lane: String::new(),
        counter: Counter::Requests,
        era: String::new(),
    }
}
fn fee_row(bucket: &str, window: u64, era: Option<BudgetEra>) -> UsageCell {
    UsageCell {
        bucket: bucket.into(),
        window,
        lane: String::new(),
        counter: Counter::BillableRequests,
        era: era.map(cohort_tag).unwrap_or_default(),
    }
}
fn unit_row(
    bucket: &str,
    window: u64,
    lane: &str,
    unit: &str,
    era: Option<BudgetEra>,
) -> UsageCell {
    UsageCell {
        bucket: bucket.into(),
        window,
        lane: lane.into(),
        counter: Counter::Unit(unit.into()),
        era: era.map(cohort_tag).unwrap_or_default(),
    }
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

/// A simulated node's committed own rows (the batch writer's adoption after Applied).
struct Node {
    id: u64,
    own: BTreeMap<UsageCell, i128>,
}
impl Node {
    fn new(id: u64) -> Self {
        Self {
            id,
            own: BTreeMap::new(),
        }
    }
    async fn commit(&mut self, store: &CoreStore, deltas: &[(UsageCell, i128)]) {
        let write = node_cell_puts(
            self.id,
            deltas.iter().map(|(cell, delta)| (cell, *delta)),
            &self.own,
        )
        .expect("own-row puts");
        submit(store, write.mutations).await;
        self.own.extend(write.totals);
    }
}

/// One own row at its absolute total, written by its grammar (`node_cells` module doc). The batch
/// writer refuses a negative own total today; a correction (C1) writes one, so the test writes it
/// as the stored bytes it would leave.
fn raw_row(cell: &UsageCell, node: u64, total: i128) -> Mutation {
    let window = cell.window.to_be_bytes();
    let counter = match &cell.counter {
        Counter::Requests => b"R".to_vec(),
        Counter::BillableRequests => b"B".to_vec(),
        Counter::Unit(unit) => [b"U".as_slice(), unit.as_bytes()].concat(),
    };
    let key = crate::persistence::keys::framed(
        b'N',
        &[
            &NODE_USAGE.0,
            cell.bucket.as_bytes(),
            &window,
            cell.lane.as_bytes(),
            &counter,
            cell.era.as_bytes(),
            &node.to_be_bytes(),
        ],
    )
    .expect("a framed key");
    let mut value = vec![
        1u8,
        if matches!(cell.counter, Counter::Unit(_)) {
            6
        } else {
            0
        },
    ];
    value.extend_from_slice(&total.to_be_bytes());
    Mutation::Put {
        address: Address {
            namespace: crate::persistence::partition::namespace(NODE_USAGE, &[&window]).0,
            key,
        },
        value: Secret::new(value),
    }
}

fn put_address(mutation: &Mutation) -> Address {
    match mutation {
        Mutation::Put { address, .. } => address.clone(),
        _ => panic!("a put"),
    }
}

fn cell_of(g: &GovState, bucket: &str) -> Option<BudgetCell> {
    g.budget.read(bucket).get(bucket).cloned()
}

/// A cell's comparable state: counts and flushed watermarks per segment, and its own debt.
fn view(cell: &BudgetCell) -> (BTreeMap<Segment, i128>, BTreeMap<Segment, i128>, u64) {
    (
        segments(cell, false).expect("counts"),
        segments(cell, true).expect("watermarks"),
        cell.window_start,
    )
}

#[tokio::test]
async fn the_facade_equals_today_s_reader_on_a_shared_only_store() {
    let core = crate::real_store::core().await;
    let g = gov_over(core.clone()).await;
    let window = budget_window("day", NOW);
    let (day, raw) = (day_era(), raw_era());
    // bucket, window, plain row, dated row.
    let table: Vec<(&str, u64, UsageLedger, UsageLedger)> = vec![
        (
            "widgets-plain",
            window,
            ledger(
                7,
                5,
                vec![lane(LANE, &[("widgets", 2_500_000), ("gadgets", 1)])],
            ),
            UsageLedger::default(),
        ),
        (
            "widgets-dated",
            window,
            ledger(4, 4, vec![lane(LANE, &[("widgets", 3_000_000)])]),
            ledger(
                0,
                0,
                vec![
                    lane(&cohort_lane(day, LANE), &[("widgets", 1_250_000)]),
                    lane(&cohort_tag(day), &[(ERA_FEE_UNIT, 3_000_000)]),
                    lane(&cohort_lane(raw, LANE), &[("widgets", 500_000)]),
                ],
            ),
        ),
        (
            "widgets-fractions",
            window,
            ledger(
                2,
                1,
                vec![lane(LANE, &[("widgets", 1), ("gadgets", 999_999)])],
            ),
            ledger(0, 0, vec![lane(&cohort_lane(day, LANE), &[("gadgets", 1)])]),
        ),
        (
            "widgets-lifetime",
            0,
            ledger(1, 0, Vec::new()),
            UsageLedger::default(),
        ),
        (
            "widgets-empty",
            window,
            UsageLedger::default(),
            UsageLedger::default(),
        ),
    ];
    for (bucket, at, plain, dated) in &table {
        if *plain != UsageLedger::default() {
            core.ledger().put_usage(bucket, *at, plain).await.unwrap();
        }
        if *dated != UsageLedger::default() {
            core.ledger()
                .put_usage(&era_bucket(bucket), *at, dated)
                .await
                .unwrap();
        }
    }
    for (bucket, at, _, _) in &table {
        let today = core
            .ledger()
            .get_usage_pair(bucket, &era_bucket(bucket), *at)
            .await
            .unwrap();
        let totals = bucket_totals(&core, bucket, *at).await.unwrap();
        assert_eq!(
            (&totals.plain, &totals.dated),
            (&today.0, &today.1),
            "{bucket}"
        );
        let observed = g.observation_totals_async(&[(*bucket, *at)]).await.unwrap();
        assert_eq!(
            totals.observed, observed[0],
            "{bucket}: the observation sum is today's"
        );
        let stored = g.stored_cell_async(bucket, *at).await.unwrap();
        let facade = durable_cell(bucket, totals.plain, totals.dated, *at).unwrap();
        assert_eq!(view(&facade), view(&stored), "{bucket}: the same cell");
        assert_eq!(
            (
                facade.requests,
                facade.billable_requests,
                facade.fee_eras.dated()
            ),
            (
                stored.requests,
                stored.billable_requests,
                stored.fee_eras.dated()
            ),
            "{bucket}"
        );
    }
    // Metering: no node rows, so the facade is `list_metering` itself.
    let day_bucket = crate::governance::metering_bucket(NOW);
    core.ledger()
        .add_metering(&busbar_contract::records::MeteringDelta {
            pricing: None,
            scale: COUNT_SCALE,
            key_id: KEY.into(),
            bucket: day_bucket,
            lane: LANE.into(),
            provider: "widget-works".into(),
            requests: 3,
            billable_requests: 2,
            key_group_at_use: GROUP.into(),
            pricing_version: String::new(),
            priced_from_ms: 7,
            usage_units: BTreeMap::from([("widgets".to_owned(), 1_500_000)]),
        })
        .await
        .unwrap();
    assert_eq!(
        metering_totals(&core, day_bucket).await.unwrap(),
        core.ledger().list_metering(day_bucket).await.unwrap()
    );
}

#[tokio::test]
async fn the_facade_is_the_frozen_base_plus_every_node_s_rows() {
    let core = crate::real_store::core().await;
    let window = budget_window("day", NOW);
    let bucket = "widgets-shared";
    let day = day_era();
    core.ledger()
        .put_usage(
            bucket,
            window,
            &ledger(10, 8, vec![lane(LANE, &[("widgets", 1_000_000)])]),
        )
        .await
        .unwrap();
    core.ledger()
        .put_usage(
            &era_bucket(bucket),
            window,
            &ledger(
                0,
                0,
                vec![lane(&cohort_tag(day), &[(ERA_FEE_UNIT, 2_000_000)])],
            ),
        )
        .await
        .unwrap();
    let mut one = Node::new(1);
    one.commit(
        &core,
        &[
            (requests_row(bucket, window), 3),
            (fee_row(bucket, window, Some(day)), 2),
            (unit_row(bucket, window, LANE, "widgets", None), 500_000),
        ],
    )
    .await;
    let mut two = Node::new(2);
    two.commit(
        &core,
        &[
            (requests_row(bucket, window), 1),
            (fee_row(bucket, window, None), 1),
            (
                unit_row(bucket, window, LANE, "widgets", Some(day)),
                250_000,
            ),
            (unit_row(bucket, window, "gadget-lane", "gadgets", None), 1),
        ],
    )
    .await;
    let totals = bucket_totals(&core, bucket, window).await.unwrap();
    assert_eq!(
        totals.plain,
        ledger(
            14,
            11,
            vec![
                lane(LANE, &[("widgets", 1_750_000)]),
                lane("gadget-lane", &[("gadgets", 1)]),
            ]
        )
    );
    assert_eq!(
        totals.dated,
        ledger(
            0,
            0,
            vec![
                lane(&cohort_tag(day), &[(ERA_FEE_UNIT, 4_000_000)]),
                lane(&cohort_lane(day, LANE), &[("widgets", 250_000)]),
            ]
        )
    );
    // The cell built from it keeps the eras apart: 4 dated fees, 7 undated, widgets split.
    let cell = durable_cell(bucket, totals.plain, totals.dated, window).unwrap();
    let counts = segments(&cell, false).unwrap();
    assert_eq!(counts[&Segment::Requests], 14);
    assert_eq!(
        counts[&Segment::Fee {
            era: Some(cohort_tag(day))
        }],
        4
    );
    assert_eq!(counts[&Segment::Fee { era: None }], 7);
    let widgets = |era: Option<String>| Segment::Unit {
        lane: LANE.into(),
        unit: "widgets".into(),
        era,
    };
    assert_eq!(counts[&widgets(Some(cohort_tag(day)))], 250_000);
    assert_eq!(counts[&widgets(None)], 1_500_000);
}

#[tokio::test]
async fn a_negative_own_row_from_a_correction_is_summed_and_only_the_sum_is_checked() {
    let core = crate::real_store::core().await;
    let window = budget_window("day", NOW);
    let bucket = "widgets-corrected";
    let widgets = unit_row(bucket, window, LANE, "widgets", None);
    core.ledger()
        .put_usage(
            bucket,
            window,
            &ledger(0, 0, vec![lane(LANE, &[("widgets", 10_000_000)])]),
        )
        .await
        .unwrap();
    let mut one = Node::new(1);
    one.commit(&core, &[(widgets.clone(), 4_000_000)]).await;
    // The raw grammar is the writer's own: the same address as the writer's put.
    let written = node_cell_puts(3, [(&widgets, 1i128)], &BTreeMap::new()).unwrap();
    assert_eq!(
        put_address(&raw_row(&widgets, 3, 1)),
        put_address(&written.mutations[0])
    );
    // Node 2 corrected 3 widgets of usage it never accrued: its own row is negative.
    submit(&core, vec![raw_row(&widgets, 2, -3_000_000)]).await;
    let totals = bucket_totals(&core, bucket, window).await.unwrap();
    assert_eq!(
        totals.plain.lanes,
        vec![lane(LANE, &[("widgets", 11_000_000)])]
    );
    // Its others are the base and node 1: 14; its own -3; the whole 11.
    let (others, total, deficits) = others_of(&core, bucket, window, 2).await.unwrap();
    assert_eq!(others[&segment_of(&widgets).unwrap()], 14_000_000);
    assert_eq!(total[&segment_of(&widgets).unwrap()], 11_000_000);
    assert!(deficits.is_empty());
    // A sum below zero reads as zero with its deficit (ruling M10-REFUND-AFTER-CORRECTION;
    // it was refused before the ruling): node 2's row is now -20, so 10 + 4 - 20 = -6 widgets.
    submit(&core, vec![raw_row(&widgets, 2, -20_000_000)]).await;
    let totals = bucket_totals(&core, bucket, window).await.unwrap();
    assert_eq!(totals.plain.lanes, vec![lane(LANE, &[("widgets", 0)])]);
    assert_eq!(
        totals.deficits,
        Deficits::from([(usage_at(false, LANE, widgets_unit()), 6_000_000)])
    );
}

#[tokio::test]
async fn a_restart_hydrates_a_hard_cap_spent_before_it() {
    const CAP: u64 = 5;
    let cost = cost(CAP);
    let (bucket, window) = day_bucket(&cost);
    // The same cap on one process: where admission refuses.
    let reference = gov_over(crate::real_store::core().await).await;
    let refused_at = admit_until_refused(&reference, &cost, 100);
    assert_eq!(refused_at, CAP);

    // Node 1 admits 3 and commits them as its own rows; node 7 (another host) committed 1.
    let core = crate::real_store::core().await;
    let before = gov_over(core.clone()).await;
    before.hydrate_node_budgets(&cost, 1, NOW).await.unwrap();
    assert_eq!(admit_until_refused(&before, &cost, 3), 3);
    let mut one = Node::new(1);
    one.commit(
        &core,
        &[
            (requests_row(&bucket, window), 3),
            (fee_row(&bucket, window, None), 3),
        ],
    )
    .await;
    let mut seven = Node::new(7);
    seven
        .commit(&core, &[(requests_row(&bucket, window), 1)])
        .await;
    drop(before);

    // The restart is a fresh journal node: everything stored is another node's.
    let after = gov_over(core.clone()).await;
    after.hydrate_node_budgets(&cost, 2, NOW).await.unwrap();
    assert_eq!(cell_of(&after, &bucket).unwrap().requests, 4);
    assert_eq!(
        4 + admit_until_refused(&after, &cost, 100),
        refused_at,
        "no fresh allowance: admission refuses at the same point"
    );
}

#[tokio::test]
async fn a_crash_loses_at_most_one_interval_and_hydrate_holds_every_committed_count() {
    const CAP: u64 = 50;
    const PER_TICK: u64 = 4;
    let cost = cost(CAP);
    let (bucket, window) = day_bucket(&cost);
    let core = crate::real_store::core().await;
    let before = gov_over(core.clone()).await;
    before.hydrate_node_budgets(&cost, 1, NOW).await.unwrap();
    let mut one = Node::new(1);
    // Five intervals, each committed by its tick.
    for _ in 0..5 {
        assert_eq!(admit_until_refused(&before, &cost, PER_TICK), PER_TICK);
        one.commit(&core, &[(requests_row(&bucket, window), PER_TICK as i128)])
            .await;
    }
    // Part of a sixth interval is admitted, then the process dies before its tick commits.
    let lost = 3;
    assert_eq!(admit_until_refused(&before, &cost, lost), lost);
    drop(before);

    let after = gov_over(core.clone()).await;
    after.hydrate_node_budgets(&cost, 2, NOW).await.unwrap();
    let committed = 5 * PER_TICK;
    assert!(cell_of(&after, &bucket).unwrap().requests >= committed);
    let admitted = committed + lost + admit_until_refused(&after, &cost, 100);
    let overshoot = admitted - CAP;
    assert_eq!(overshoot, lost, "only the uncommitted interval is lost");
    assert!(overshoot <= PER_TICK, "at most one interval's spend");
}

#[tokio::test]
async fn the_cold_read_merges_another_node_and_never_counts_its_own_twice() {
    let cost = cost(1_000);
    let (bucket, window) = day_bucket(&cost);
    let day = day_era();
    let core = crate::real_store::core().await;
    let g = gov_over(core.clone()).await;
    let mut reads = g.hydrate_node_budgets(&cost, 1, NOW).await.unwrap();
    assert!(
        cell_of(&g, &bucket).is_none(),
        "nothing stored, nothing installed"
    );

    // This node admits 3; its batch commits them as its own rows.
    assert_eq!(admit_until_refused(&g, &cost, 3), 3);
    let own_debt = ExactUsageDelta::of(&cell_of(&g, &bucket).unwrap(), false);
    let mut one = Node::new(1);
    one.commit(
        &core,
        &[
            (requests_row(&bucket, window), 3),
            (fee_row(&bucket, window, None), 3),
        ],
    )
    .await;
    // Node 2 committed 5 requests and 1.5 dated widgets.
    let mut two = Node::new(2);
    two.commit(
        &core,
        &[
            (requests_row(&bucket, window), 5),
            (fee_row(&bucket, window, Some(day)), 5),
            (
                unit_row(&bucket, window, LANE, "widgets", Some(day)),
                1_500_000,
            ),
        ],
    )
    .await;

    let tick = g
        .cold_read_tick(&mut reads, ColdReadPolicy::default(), |_, _| false, NOW)
        .await;
    assert_eq!((tick.read, tick.merged, tick.failed.len()), (1, 1, 0));
    let cell = cell_of(&g, &bucket).unwrap();
    assert_eq!(cell.requests, 8, "own 3 once, plus node 2's 5");
    assert_eq!(cell.billable_requests, 8);
    let counts = segments(&cell, false).unwrap();
    assert_eq!(
        counts[&Segment::Fee {
            era: Some(cohort_tag(day))
        }],
        5
    );
    let dated = Segment::Unit {
        lane: LANE.into(),
        unit: "widgets".into(),
        era: Some(cohort_tag(day)),
    };
    assert_eq!(counts[&dated], 1_500_000);
    assert_eq!(
        ExactUsageDelta::of(&cell, false),
        own_debt,
        "others never become this node's debt"
    );
    assert!(ExactUsageDelta::of(&cell, true).is_zero());

    // Node 2 adds 2 more; a read near the cap sees them once, and a second read adds nothing.
    two.commit(&core, &[(requests_row(&bucket, window), 2)])
        .await;
    for _ in 0..2 {
        g.cold_read_tick(&mut reads, ColdReadPolicy::default(), |_, _| true, NOW)
            .await;
        assert_eq!(cell_of(&g, &bucket).unwrap().requests, 10);
    }
    // This node admits 2 more and commits them: its own rows are never "others": 12, not 14.
    assert_eq!(admit_until_refused(&g, &cost, 2), 2);
    one.commit(&core, &[(requests_row(&bucket, window), 2)])
        .await;
    g.cold_read_tick(&mut reads, ColdReadPolicy::default(), |_, _| true, NOW)
        .await;
    assert_eq!(cell_of(&g, &bucket).unwrap().requests, 12);
}

#[tokio::test]
async fn the_cold_read_of_a_node_with_a_negative_own_row_merges_its_others() {
    let cost = cost(1_000);
    let (bucket, window) = day_bucket(&cost);
    let widgets = unit_row(&bucket, window, LANE, "widgets", None);
    let core = crate::real_store::core().await;
    let mut one = Node::new(1);
    one.commit(&core, &[(widgets.clone(), 10_000_000)]).await;
    let g = gov_over(core.clone()).await;
    let mut reads = g.hydrate_node_budgets(&cost, 2, NOW).await.unwrap();
    assert_eq!(
        view(&cell_of(&g, &bucket).unwrap()).0[&segment_of(&widgets).unwrap()],
        10_000_000
    );
    // This node (2) corrects away 4 widgets of node 1's usage: a negative row of its own.
    submit(&core, vec![raw_row(&widgets, 2, -4_000_000)]).await;
    // The correction's own effect reaches the cell through this node (C1's committed deltas),
    // not through the cold read: the cold read sees others unchanged (node 1's 10).
    let tick = g
        .cold_read_tick(&mut reads, ColdReadPolicy::default(), |_, _| true, NOW)
        .await;
    assert_eq!((tick.read, tick.merged, tick.failed.len()), (1, 0, 0));
    assert_eq!(
        view(&cell_of(&g, &bucket).unwrap()).0[&segment_of(&widgets).unwrap()],
        10_000_000
    );
    // Node 1 accrues 1 more: merged once.
    one.commit(&core, &[(widgets.clone(), 1_000_000)]).await;
    g.cold_read_tick(&mut reads, ColdReadPolicy::default(), |_, _| true, NOW)
        .await;
    assert_eq!(
        view(&cell_of(&g, &bucket).unwrap()).0[&segment_of(&widgets).unwrap()],
        11_000_000
    );
}

#[tokio::test]
async fn the_cold_read_reads_only_what_changed_is_near_its_cap_or_is_due() {
    let cost = cost(1_000);
    let (bucket, window) = day_bucket(&cost);
    let core = crate::real_store::core().await;
    let mut two = Node::new(2);
    two.commit(&core, &[(requests_row(&bucket, window), 1)])
        .await;
    let g = gov_over(core.clone()).await;
    let mut reads = g.hydrate_node_budgets(&cost, 1, NOW).await.unwrap();
    let policy = ColdReadPolicy { refresh_ticks: 3 };
    // The hydrated cell was touched at boot: read once.
    let first = g
        .cold_read_tick(&mut reads, policy, |_, _| false, NOW + 1)
        .await;
    assert_eq!(first.read, 1);
    // Untouched, not near its cap, not yet due: no read (O(buckets) work, no store call).
    let quiet = g
        .cold_read_tick(&mut reads, policy, |_, _| false, NOW + 2)
        .await;
    assert_eq!((quiet.read, quiet.skipped), (0, reads.tracked()));
    // Near its cap: read.
    let near = g
        .cold_read_tick(&mut reads, policy, |name, _| name == bucket, NOW + 2)
        .await;
    assert_eq!(near.read, 1);
    // Touched by an admission here: read.
    g.try_admit(&cost, &key(), "", NOW + 2).expect("admits");
    let touched = g
        .cold_read_tick(&mut reads, policy, |_, _| false, NOW + 2)
        .await;
    assert_eq!(touched.read, 1);
    // A touch in the very second of a read is read once more (whole-second stamps).
    let again = g
        .cold_read_tick(&mut reads, policy, |_, _| false, NOW + 3)
        .await;
    assert_eq!(again.read, 1);
    // Then nothing until `refresh_ticks` have passed, when every bucket is read again.
    for _ in 0..2 {
        let quiet = g
            .cold_read_tick(&mut reads, policy, |_, _| false, NOW + 3)
            .await;
        assert_eq!(quiet.read, 0);
    }
    let due = g
        .cold_read_tick(&mut reads, policy, |_, _| false, NOW + 3)
        .await;
    assert_eq!(due.read, reads.tracked());
}

#[tokio::test]
async fn hydrate_refuses_to_open_admission_when_leftover_custody_refuses() {
    let cost = cost(5);
    let (bucket, window) = day_bucket(&cost);
    let core = crate::real_store::core().await;
    let mut seven = Node::new(7);
    seven
        .commit(&core, &[(requests_row(&bucket, window), 2)])
        .await;
    // An undecided pre-release recovery head, at its writer's own address.
    let operation = [9u8; 16];
    let value = format!(
        r#"{{"version":1,"node":7,"sequence":3,"revision":0,"event_digest":{:?}}}"#,
        [5u8; 32]
    )
    .into_bytes();
    let Ok(at) = crate::governance::persistence::recovery::legacy_head_address(&operation, &value)
    else {
        panic!("a valid pre-release recovery head");
    };
    submit(
        &core,
        vec![Mutation::Put {
            address: at,
            value: Secret::new(value),
        }],
    )
    .await;
    let g = gov_over(core.clone()).await;
    match g.hydrate_node_budgets(&cost, 1, NOW).await {
        Err(HydrateRefusal::Custody(leftover)) => {
            assert_eq!(leftover.refusal().code(), 9029);
        }
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(_) => panic!("admission opened over pre-release custody"),
    }
    assert!(cell_of(&g, &bucket).is_none(), "no cell was hydrated");
}

#[tokio::test]
async fn a_journal_node_that_already_owns_rows_is_refused() {
    let cost = cost(5);
    let (bucket, window) = day_bucket(&cost);
    let core = crate::real_store::core().await;
    let mut one = Node::new(1);
    one.commit(&core, &[(requests_row(&bucket, window), 2)])
        .await;
    let g = gov_over(core.clone()).await;
    assert!(matches!(
        g.hydrate_node_budgets(&cost, 1, NOW).await,
        Err(HydrateRefusal::NodeNotFresh(1))
    ));
    assert!(matches!(
        g.hydrate_node_budgets(&cost, 0, NOW).await,
        Err(HydrateRefusal::NodeNotFresh(0))
    ));
}

/// Ruling M10-REFUND-AFTER-CORRECTION (designer 1; supersedes JOIN2b's refusal): no reader
/// refuses a total below zero. It reads as 0, and its deficit is returned for the repair row and
/// the BUSBAR-8033 report.
fn usage_at(dated: bool, lane: &str, counter: Counter) -> DeficitAt {
    DeficitAt::Usage {
        dated,
        lane: lane.to_owned(),
        counter,
    }
}
fn widgets_unit() -> Counter {
    Counter::Unit("widgets".into())
}

/// A store migrated from 1.5.5 with a frozen shared base of `base` on every counter (whole,
/// fractional, dated; and metering), then corrections whose node rows sum to -3 of each (one
/// node's rows alone, or a positive and a larger negative). Returns the three buckets.
async fn frozen_base_then_minus_three(core: &CoreStore, base: u64) -> [String; 3] {
    let window = budget_window("day", NOW);
    let day = day_era();
    let micros = |whole: u64| i128::from(whole) * 1_000_000;
    let [whole, fraction, dated] =
        ["whole", "fraction", "dated"].map(|kind| format!("widgets-{kind}-{base}"));
    // Whole counters: requests and fees, node 1 +1 and node 2 -4 (requests), node 2 -3 (fees).
    core.ledger()
        .put_usage(&whole, window, &ledger(base, base, Vec::new()))
        .await
        .unwrap();
    submit(
        core,
        vec![
            raw_row(&requests_row(&whole, window), 1, 1),
            raw_row(&requests_row(&whole, window), 2, -4),
            raw_row(&fee_row(&whole, window, None), 2, -3),
        ],
    )
    .await;
    // Fractional units: base + 0.25 widgets, node rows +0.5 and -3.75 (sum -3.25).
    core.ledger()
        .put_usage(
            &fraction,
            window,
            &ledger(
                0,
                0,
                vec![lane(LANE, &[("widgets", micros(base) + 250_000)])],
            ),
        )
        .await
        .unwrap();
    let unit = unit_row(&fraction, window, LANE, "widgets", None);
    submit(
        core,
        vec![raw_row(&unit, 1, 500_000), raw_row(&unit, 2, -3_750_000)],
    )
    .await;
    // Dated: the base's dated row holds the era's fee base and widgets; node 2 corrects 3 of each
    // in that era.
    core.ledger()
        .put_usage(
            &dated,
            window,
            &ledger(0, base, vec![lane(LANE, &[("widgets", micros(base))])]),
        )
        .await
        .unwrap();
    core.ledger()
        .put_usage(
            &era_bucket(&dated),
            window,
            &ledger(
                0,
                0,
                vec![
                    lane(&cohort_tag(day), &[(ERA_FEE_UNIT, micros(base))]),
                    lane(&cohort_lane(day, LANE), &[("widgets", micros(base))]),
                ],
            ),
        )
        .await
        .unwrap();
    submit(
        core,
        vec![
            raw_row(&fee_row(&dated, window, Some(day)), 2, -3),
            raw_row(
                &unit_row(&dated, window, LANE, "widgets", Some(day)),
                2,
                -3_000_000,
            ),
        ],
    )
    .await;
    // Metering: today's shared row, node 2's rows -3 requests, -3 fees, -3 widgets.
    let metering_day = crate::governance::metering_bucket(NOW);
    core.ledger()
        .add_metering(&busbar_contract::records::MeteringDelta {
            pricing: None,
            scale: COUNT_SCALE,
            key_id: KEY.into(),
            bucket: metering_day,
            lane: LANE.into(),
            provider: "widget-works".into(),
            requests: base,
            billable_requests: base,
            key_group_at_use: GROUP.into(),
            pricing_version: String::new(),
            priced_from_ms: 7,
            usage_units: BTreeMap::from([("widgets".to_owned(), micros(base) + 500_000)]),
        })
        .await
        .unwrap();
    let meter = |counter: Counter| MeterCell {
        day: metering_day,
        key_id: KEY.into(),
        lane: LANE.into(),
        provider: "widget-works".into(),
        priced_from_ms: 7,
        key_group_at_use: GROUP.into(),
        pricing_version: String::new(),
        counter,
    };
    let (requests, billable, units) = (
        meter(Counter::Requests),
        meter(Counter::BillableRequests),
        meter(Counter::Unit("widgets".into())),
    );
    let write = node_cell_puts(
        2,
        [(&requests, -3i128), (&billable, -3), (&units, -3_000_000)],
        &BTreeMap::new(),
    )
    .expect("signed own-row puts");
    submit(core, write.mutations).await;
    [whole, fraction, dated]
}

#[tokio::test]
async fn a_frozen_base_of_ten_and_node_rows_summing_to_minus_three_read_seven() {
    let core = crate::real_store::core().await;
    let window = budget_window("day", NOW);
    let day = day_era();
    let [whole, fraction, dated] = frozen_base_then_minus_three(&core, 10).await;

    let totals = bucket_totals(&core, &whole, window)
        .await
        .expect("base 10 + node rows -3 is a total of 7, not a refusal");
    assert_eq!(totals.plain, ledger(7, 7, Vec::new()));

    let totals = bucket_totals(&core, &fraction, window)
        .await
        .expect("10.25 - 3.25 widgets is 7");
    assert_eq!(
        totals.plain.lanes,
        vec![lane(LANE, &[("widgets", 7_000_000)])]
    );

    let totals = bucket_totals(&core, &dated, window)
        .await
        .expect("a dated era's base 10 - 3 is 7");
    assert_eq!(
        totals.plain,
        ledger(0, 7, vec![lane(LANE, &[("widgets", 7_000_000)])])
    );
    assert_eq!(
        totals.dated,
        ledger(
            0,
            0,
            vec![
                lane(&cohort_tag(day), &[(ERA_FEE_UNIT, 7_000_000)]),
                lane(&cohort_lane(day, LANE), &[("widgets", 7_000_000)]),
            ]
        )
    );

    let rows = metering_totals(&core, crate::governance::metering_bucket(NOW))
        .await
        .expect("metering base 10 - 3 is 7");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].requests, 7);
    assert_eq!(rows[0].billable_requests, 7);
    assert_eq!(
        rows[0].usage_units,
        BTreeMap::from([("widgets".to_owned(), 7_500_000)])
    );
}

#[tokio::test]
async fn a_frozen_base_of_two_and_node_rows_summing_to_minus_three_read_zero_with_a_deficit_of_one()
{
    let core = crate::real_store::core().await;
    let window = budget_window("day", NOW);
    let day = day_era();
    let [whole, fraction, dated] = frozen_base_then_minus_three(&core, 2).await;

    let totals = bucket_totals(&core, &whole, window)
        .await
        .expect("a total below zero reads as zero, never refused");
    assert_eq!(totals.plain, ledger(0, 0, Vec::new()));
    assert_eq!(
        totals.deficits,
        Deficits::from([
            (usage_at(false, "", Counter::Requests), 1),
            (usage_at(false, "", Counter::BillableRequests), 1),
        ])
    );

    let totals = bucket_totals(&core, &fraction, window)
        .await
        .expect("2.25 - 3.25 widgets reads as zero");
    assert_eq!(totals.plain.lanes, vec![lane(LANE, &[("widgets", 0)])]);
    assert_eq!(
        totals.deficits,
        Deficits::from([(usage_at(false, LANE, widgets_unit()), 1_000_000)])
    );

    let totals = bucket_totals(&core, &dated, window)
        .await
        .expect("a dated era's base 2 - 3 reads as zero");
    assert_eq!(
        totals.plain,
        ledger(0, 0, vec![lane(LANE, &[("widgets", 0)])])
    );
    assert_eq!(
        totals.dated,
        ledger(
            0,
            0,
            vec![
                lane(&cohort_tag(day), &[(ERA_FEE_UNIT, 0)]),
                lane(&cohort_lane(day, LANE), &[("widgets", 0)]),
            ]
        )
    );
    assert_eq!(
        totals.deficits,
        Deficits::from([
            (usage_at(false, "", Counter::BillableRequests), 1),
            (usage_at(false, LANE, widgets_unit()), 1_000_000),
            (
                usage_at(true, &cohort_tag(day), Counter::Unit(ERA_FEE_UNIT.into())),
                1_000_000
            ),
            (
                usage_at(true, &cohort_lane(day, LANE), widgets_unit()),
                1_000_000
            ),
        ])
    );

    let metering_day = crate::governance::metering_bucket(NOW);
    let (rows, deficits) = metering_totals_and_deficits(&core, metering_day)
        .await
        .expect("a metering total below zero reads as zero");
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].requests, rows[0].billable_requests), (0, 0));
    assert_eq!(
        rows[0].usage_units,
        BTreeMap::from([("widgets".to_owned(), 0)])
    );
    let meter = |counter: Counter| {
        DeficitAt::Meter(MeterCell {
            day: metering_day,
            key_id: KEY.into(),
            lane: LANE.into(),
            provider: "widget-works".into(),
            priced_from_ms: 7,
            key_group_at_use: GROUP.into(),
            pricing_version: String::new(),
            counter,
        })
    };
    assert_eq!(
        deficits,
        Deficits::from([
            (meter(Counter::Requests), 1),
            (meter(Counter::BillableRequests), 1),
            (meter(widgets_unit()), 500_000),
        ])
    );
    assert_eq!(
        metering_totals(&core, metering_day).await.unwrap(),
        rows,
        "the plain facade reads the same zeros"
    );
    // The report text names BUSBAR-8033.
    assert!(node_cells::negative_total_report(1).starts_with("BUSBAR-8033: "));
}

/// A backend that, armed, moves 3 widgets of `bucket` from its shared base into node 1's row
/// during the FIRST scan after arming: between the facade's base read and its node-row scan.
struct MovesDuringScan {
    actual: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
    core: std::sync::OnceLock<std::sync::Weak<CoreStore>>,
    armed: std::sync::atomic::AtomicBool,
    bucket: String,
    window: u64,
}
impl busbar_contract::persistence::PersistenceBackend for MovesDuringScan {
    fn info(&self) -> busbar_contract::persistence::BackendInfo {
        self.actual.info()
    }
    fn read(
        &self,
        request: Arc<busbar_contract::persistence::Read>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ReadResult> {
        self.actual.read(request)
    }
    fn scan(
        &self,
        request: Arc<busbar_contract::persistence::Scan>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Page> {
        Box::pin(async move {
            if self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
                if let Some(core) = self.core.get().and_then(std::sync::Weak::upgrade) {
                    core.ledger()
                        .put_usage(
                            &self.bucket,
                            self.window,
                            &ledger(0, 0, vec![lane(LANE, &[("widgets", 7_000_000)])]),
                        )
                        .await
                        .expect("the base moves");
                    let widgets = unit_row(&self.bucket, self.window, LANE, "widgets", None);
                    submit(&core, vec![raw_row(&widgets, 1, 7_000_000)]).await;
                }
            }
            self.actual.scan(request).await
        })
    }
    fn commit(
        &self,
        candidate: PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> busbar_contract::persistence::Call<'_, Decision> {
        self.actual.commit(candidate, key)
    }
    fn clock(
        &self,
        dataset: busbar_contract::persistence::DatasetId,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ClockObservation>
    {
        self.actual.clock(dataset)
    }
}

/// Designer 1 CHANGE (2): the facade's base read and its node-row scan are two reads; a commit
/// between them that moves usage from the base into node rows (before 10 + 4, after 7 + 7) must
/// never read as 10 + 7. The base is proven unchanged across the scan, else read again.
#[tokio::test]
async fn usage_moved_from_the_base_into_node_rows_during_a_read_is_never_counted_twice() {
    let window = budget_window("day", NOW);
    let bucket = "widgets-moving";
    let backend = Arc::new(MovesDuringScan {
        actual: crate::real_store::native_backend().await,
        core: std::sync::OnceLock::new(),
        armed: std::sync::atomic::AtomicBool::new(false),
        bucket: bucket.into(),
        window,
    });
    let core = crate::real_store::core_over(backend.clone()).await;
    assert!(backend.core.set(Arc::downgrade(&core)).is_ok());
    core.ledger()
        .put_usage(
            bucket,
            window,
            &ledger(0, 0, vec![lane(LANE, &[("widgets", 10_000_000)])]),
        )
        .await
        .unwrap();
    let widgets = unit_row(bucket, window, LANE, "widgets", None);
    submit(&core, vec![raw_row(&widgets, 1, 4_000_000)]).await;
    let before = bucket_totals(&core, bucket, window).await.unwrap();
    assert_eq!(
        before.plain.lanes,
        vec![lane(LANE, &[("widgets", 14_000_000)])]
    );

    backend
        .armed
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let during = bucket_totals(&core, bucket, window).await.unwrap();
    assert!(
        !backend.armed.load(std::sync::atomic::Ordering::SeqCst),
        "the move landed during the read"
    );
    assert_eq!(
        during.plain.lanes,
        vec![lane(LANE, &[("widgets", 14_000_000)])],
        "one generation: 7 + 7, never the base before and the rows after (10 + 7)"
    );
}

/// Designer 1 CHANGE (3): the cold read subtracts this node's own rows FIRST and clamps ONCE, per
/// segment of the cell: a dated fee era another node added (+3) beside this node's undated
/// correction (-6) over a base fee of 2 reads others + own = total with every total segment at
/// least zero (the undated fee at 0, deficit 4), never a negative segment the merge refuses on
/// every tick.
#[tokio::test]
async fn the_cold_read_clamps_once_per_segment_and_own_plus_others_is_the_total() {
    let core = crate::real_store::core().await;
    let window = budget_window("day", NOW);
    let day = day_era();
    let bucket = "widgets-fee-split";
    core.ledger()
        .put_usage(bucket, window, &ledger(0, 2, Vec::new()))
        .await
        .unwrap();
    let dated_fee = fee_row(bucket, window, Some(day));
    let undated_fee = fee_row(bucket, window, None);
    submit(
        &core,
        vec![raw_row(&dated_fee, 1, 3), raw_row(&undated_fee, 2, -6)],
    )
    .await;
    let (others, total, deficits) = others_of(&core, bucket, window, 2)
        .await
        .expect("a below-zero segment reads as zero, never an error");
    let (dated, undated) = (
        segment_of(&dated_fee).unwrap(),
        segment_of(&undated_fee).unwrap(),
    );
    assert!(total.values().all(|count| *count >= 0), "{total:?}");
    assert_eq!(total.get(&dated).copied().unwrap_or(0), 3);
    assert_eq!(total.get(&undated).copied().unwrap_or(0), 0);
    assert_eq!(others.get(&dated).copied().unwrap_or(0), 3);
    assert_eq!(
        others.get(&undated).copied().unwrap_or(0) - 6,
        0,
        "others + own = total"
    );
    assert_eq!(deficits, Deficits::from([(DeficitAt::Segment(undated), 4)]));
}

/// Ruling M10-REFUND-AFTER-CORRECTION through boot and the cold tick (C2): node 3 corrects node 1's
/// 5 widgets away (a correction row), then node 1 refunds the same 5 before it read the
/// correction. Boot hydrate opens (the total reads 0, its deficit noted), the first cold tick
/// lands ONE +5 repair row in the correction family, a second tick repairs nothing more, and later
/// usage counts in full. RED until the facade reads the correction rows.
#[tokio::test]
async fn the_cold_tick_repairs_a_total_a_correction_and_a_refund_drove_below_zero_once() {
    use crate::off_path::governance::correction_rows::{read_ledger_cell, NODE_CORRECTION};
    let cost = cost(1_000);
    let (bucket, window) = day_bucket(&cost);
    let widgets = unit_row(&bucket, window, LANE, "widgets", None);
    let core = crate::real_store::core().await;
    let mut one = Node::new(1);
    one.commit(&core, &[(widgets.clone(), 5_000_000)]).await;
    submit(
        &core,
        vec![
            node_cells::family_put(NODE_CORRECTION, &widgets, 3, -5_000_000).unwrap(),
            node_cells::family_index_put(NODE_CORRECTION, window).unwrap(),
        ],
    )
    .await;
    one.commit(&core, &[(widgets.clone(), -5_000_000)]).await;

    let g = gov_over(core.clone()).await;
    let mut reads = g
        .hydrate_node_budgets(&cost, 2, NOW)
        .await
        .expect("boot never refuses a total below zero");
    assert_eq!(
        reads.boot_deficits(),
        &[BucketDeficits {
            bucket: bucket.clone(),
            window,
            deficits: Deficits::from([(usage_at(false, LANE, widgets_unit()), 5_000_000)]),
        }]
    );
    let tick = g
        .cold_read_tick(&mut reads, ColdReadPolicy::default(), |_, _| true, NOW)
        .await;
    assert_eq!(
        tick.repaired,
        reads.boot_deficits().to_vec(),
        "the deficit is repaired, and reported, once"
    );
    let repaired = read_ledger_cell(&core, &bucket, window).await.unwrap();
    assert!(repaired.reading().unwrap().deficits.is_empty(), "repaired");
    let rows: Vec<(u64, i128)> = repaired
        .corrections
        .iter()
        .map(|row| (row.node, row.total))
        .collect();
    assert_eq!(
        rows,
        vec![(2, 5_000_000), (3, -5_000_000)],
        "one +5 repair row"
    );
    let tick = g
        .cold_read_tick(&mut reads, ColdReadPolicy::default(), |_, _| true, NOW)
        .await;
    assert!(tick.repaired.is_empty());
    let again = read_ledger_cell(&core, &bucket, window).await.unwrap();
    assert_eq!(again.corrections.len(), 2, "repaired once");
    one.commit(&core, &[(widgets.clone(), 4_000_000)]).await;
    let totals = bucket_totals(&core, &bucket, window).await.unwrap();
    assert_eq!(
        totals.plain.lanes,
        vec![lane(LANE, &[("widgets", 4_000_000)])]
    );
    assert!(totals.deficits.is_empty());
}
