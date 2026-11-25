// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 C2: corrections as their own signed row kind, on the real in-memory Store. The batch's own
//! rows are written here exactly as a tick writes them (`node_cell_puts`: blind Puts of absolute
//! totals); corrections go through C1's candidate over [`NodeCorrectionCells`]. Fixtures count
//! made-up units (widgets, gadgets).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use busbar_contract::count::Count;
use busbar_contract::persistence::{
    BackendInfo, Call, ClockObservation, CommitKey, DatasetId, Decision, Page, PersistenceBackend,
    Read, ReadResult, Scan,
};
use busbar_contract::records::correction::canonical_ledger;
use busbar_contract::records::{LaneTokensDelta, MeteringDelta, UsageDelta, VirtualKey};
use busbar_kernel_ledger::cost::{EntryId, RawRateEra};

use super::*;
use crate::cost::CostBasis;
use crate::governance::batch::compact::Compactor;
use crate::governance::batch::hydrate::{DeficitAt, Deficits};
use crate::governance::state::ledger_adjust::{
    adjustment_slot, AdjustRefused, Adjustment, ADJUST_DOWN_BUCKET, ADJUST_UP_BUCKET,
};
use crate::governance::{cohort_lane, metering_bucket, BudgetEra};
use crate::off_path::governance::correction_candidate::{
    apply_correction_candidate, correction_targets, plan_correction, CorrectionOutcome,
    OTHER_INTENT,
};
use crate::off_path::governance::correction_rows::{repair_below_zero, Reading};
use crate::off_path::governance::persistence::node_cells::{node_cell_puts, NODE_USAGE};
use crate::persistence::boot_identity::BootIdentity;

const KEY: &str = "vk_c2_widgets";
const BUCKET: &str = "acme-widgets";
const WINDOW: u64 = 1_764_000_000;
const LANE: &str = "widget-lane";
const WIDGETS: &str = "widgets";
const GADGETS: &str = "gadgets";
/// The corrected epoch: fixed, so a retried correction names the same intent.
const EPOCH_MS: u64 = 1_764_000_000_000;

const fn units(n: i128) -> i128 {
    n * 1_000_000
}

fn day() -> u64 {
    metering_bucket(EPOCH_MS / 1_000)
}

fn widget_cell() -> UsageCell {
    UsageCell {
        bucket: BUCKET.into(),
        window: WINDOW,
        lane: LANE.into(),
        counter: Counter::Unit(WIDGETS.into()),
        era: String::new(),
    }
}

fn delta(changes: &[(&str, i128)]) -> BTreeMap<String, Count> {
    changes
        .iter()
        .map(|(unit, micros)| ((*unit).to_owned(), Count::from_micros(*micros)))
        .collect()
}

fn adjustment(changes: &BTreeMap<String, Count>) -> Adjustment<'_, Count> {
    Adjustment {
        key_id: KEY,
        set: "",
        lane: LANE,
        entry_era: 0,
        entry_id: None,
        rate_card_epoch_ms: EPOCH_MS,
        delta: changes,
        now: crate::store::now(),
    }
}

fn unit_delta(lane: &str, unit: &str, micros: i128) -> UsageDelta {
    UsageDelta {
        lanes: vec![LaneTokensDelta {
            scale: COUNT_SCALE,
            lane: lane.to_owned(),
            usage_units: BTreeMap::from([(unit.to_owned(), micros)]),
        }],
        ..Default::default()
    }
}

/// The key and the day's metering a correction needs (frozen shared rows).
async fn admin(store: &CoreStore) {
    let key = VirtualKey {
        id: KEY.into(),
        generation_hash: format!("h:{KEY}"),
        name: KEY.into(),
        enabled: true,
        revision: 1,
        ..Default::default()
    };
    store
        .identity()
        .put_key(&key)
        .await
        .expect("the key persists");
    store
        .ledger()
        .add_metering(&MeteringDelta {
            pricing: None,
            scale: COUNT_SCALE,
            key_id: KEY.into(),
            bucket: day(),
            lane: LANE.into(),
            provider: String::new(),
            requests: 1,
            billable_requests: 1,
            key_group_at_use: String::new(),
            pricing_version: String::new(),
            priced_from_ms: 0,
            usage_units: BTreeMap::from([
                (WIDGETS.to_owned(), units(100)),
                (GADGETS.to_owned(), units(100)),
            ]),
        })
        .await
        .expect("the day's metering");
}

async fn seeded() -> Arc<CoreStore> {
    let store = crate::real_store::core().await;
    admin(&store).await;
    store
}

async fn correct(
    store: &Arc<CoreStore>,
    node: u64,
    op: OpId,
    changes: &[(&str, i128)],
) -> RecordStoreResult<Result<CorrectionOutcome, AdjustRefused>> {
    let changes = delta(changes);
    let cells = NodeCorrectionCells::new(store.clone(), node);
    apply_correction_candidate(
        &cells,
        op,
        &adjustment(&changes),
        &[(BUCKET.to_owned(), WINDOW)],
        None,
        crate::store::now_ms(),
    )
    .await
}

fn applied(outcome: &RecordStoreResult<Result<CorrectionOutcome, AdjustRefused>>) -> bool {
    matches!(outcome, Ok(Ok(CorrectionOutcome::Applied(_))))
}

/// One tick of `node` as the batch writes it: the blind absolute Put of its own widget row,
/// computed from its own committed totals `own` (no predicate on the row).
async fn batch(store: &CoreStore, node: u64, own: &mut BTreeMap<UsageCell, i128>, micros: i128) {
    let cell = widget_cell();
    let write = node_cell_puts(node, [(&cell, micros)], own).expect("the batch's rows");
    let candidate = prepare(store, Vec::new(), write.mutations).expect("a candidate");
    let result = store.submit(candidate).await.expect("admitted").result;
    assert!(
        matches!(decided(&result), Ok(Some(Landed::Applied))),
        "the batch lands: {result:?}"
    );
    own.extend(write.totals);
}

async fn reading(store: &CoreStore) -> Reading {
    read_ledger_cell(store, BUCKET, WINDOW)
        .await
        .expect("the bucket-window reads")
        .reading()
        .expect("the bucket-window sums")
}

fn units_of(row: &UsageLedger, unit: &str) -> i128 {
    row.lanes
        .iter()
        .filter(|lane| lane.lane == LANE)
        .filter_map(|lane| lane.usage_units.get(unit))
        .sum()
}

fn correction_totals(cell: &LedgerCell) -> BTreeMap<(UsageCell, u64), i128> {
    cell.corrections
        .iter()
        .map(|row| ((row.cell.clone(), row.node), row.total))
        .collect()
}

// ---- the row kind ----

/// CN4 hole 1: a correction served by node 1 is never erased by node 1's next batch, which writes
/// its own usage row as a blind absolute total built from its committed totals.
#[tokio::test]
async fn a_correction_lands_in_its_own_row_kind_and_the_same_nodes_batch_never_erases_it() {
    let store = seeded().await;
    let mut own = BTreeMap::new();
    batch(&store, 1, &mut own, units(5)).await;
    let debit = correct(&store, 1, OpId::from_parts(21, 1), &[(WIDGETS, units(-2))]).await;
    assert!(applied(&debit), "{debit:?}");
    let credit = correct(&store, 1, OpId::from_parts(21, 2), &[(WIDGETS, units(4))]).await;
    assert!(applied(&credit), "{credit:?}");
    batch(&store, 1, &mut own, units(3)).await;

    let cell = read_ledger_cell(&store, BUCKET, WINDOW)
        .await
        .expect("reads");
    assert_eq!(
        units_of(&cell.reading().expect("sums").plain, WIDGETS),
        units(5 - 2 + 4 + 3),
        "every correction survives the batch"
    );
    assert_eq!(
        cell.usage
            .iter()
            .map(|row| (row.node, row.total))
            .collect::<Vec<_>>(),
        vec![(1, units(8))],
        "the usage row is the batch's alone"
    );
    assert!(
        cell.corrections.iter().all(|row| row.node == 1),
        "the corrections are node 1's own correction rows"
    );
    assert_eq!(
        cell.corrections.iter().map(|row| row.total).sum::<i128>(),
        units(2),
        "-2 undated, +4 dated"
    );
}

/// A frozen base of 10 corrected by -3 reads 7 (base + node rows + correction rows); -11 is
/// refused with the bucket's Exceeds at the total it read, and writes nothing.
#[tokio::test]
async fn a_frozen_base_of_10_corrected_by_minus_3_reads_7_and_minus_11_is_refused_whole() {
    let store = seeded().await;
    store
        .ledger()
        .add_usage(BUCKET, WINDOW, &unit_delta(LANE, WIDGETS, units(10)))
        .await
        .expect("the frozen base");
    let first = correct(&store, 2, OpId::from_parts(22, 1), &[(WIDGETS, units(-3))]).await;
    assert!(applied(&first), "{first:?}");
    assert_eq!(units_of(&reading(&store).await.plain, WIDGETS), units(7));
    assert_eq!(
        store
            .ledger()
            .get_usage(BUCKET, WINDOW)
            .await
            .map(|row| units_of(&row, WIDGETS))
            .expect("the base reads"),
        units(10),
        "the frozen base is never written"
    );

    let before = correction_totals(
        &read_ledger_cell(&store, BUCKET, WINDOW)
            .await
            .expect("reads"),
    );
    let op = OpId::from_parts(22, 2);
    let refused = correct(&store, 2, op, &[(WIDGETS, units(-11))]).await;
    assert!(
        matches!(&refused, Ok(Err(AdjustRefused::Exceeds { bucket, count, .. }))
            if bucket == BUCKET && *count == Count::from_micros(units(7))),
        "{refused:?}"
    );
    let after = correction_totals(
        &read_ledger_cell(&store, BUCKET, WINDOW)
            .await
            .expect("reads"),
    );
    assert_eq!(before, after, "nothing written");
    assert_eq!(
        NodeCorrectionCells::new(store.clone(), 2)
            .receipt(op)
            .await
            .expect("the receipt reads"),
        None,
        "no receipt for a refusal"
    );
    assert_eq!(units_of(&reading(&store).await.plain, WIDGETS), units(7));
}

/// RACE: two nodes debit 6 each from a total of 10 at once. Each candidate guards the correction
/// partition it read: one lands, the other rebuilds from a fresh read and is refused at 4.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_nodes_debiting_at_once_never_drive_the_sum_below_zero() {
    let store = seeded().await;
    store
        .ledger()
        .add_usage(BUCKET, WINDOW, &unit_delta(LANE, WIDGETS, units(10)))
        .await
        .expect("the frozen base");
    let tasks: Vec<_> = [(3u64, 1u64), (4, 2)]
        .into_iter()
        .map(|(node, op)| {
            let store = store.clone();
            tokio::spawn(async move {
                correct(
                    &store,
                    node,
                    OpId::from_parts(23, op),
                    &[(WIDGETS, units(-6))],
                )
                .await
            })
        })
        .collect();
    let mut outcomes = Vec::new();
    for task in tasks {
        outcomes.push(task.await.expect("the task ends"));
    }
    assert_eq!(
        outcomes.iter().filter(|outcome| applied(outcome)).count(),
        1,
        "{outcomes:?}"
    );
    assert!(
        outcomes.iter().any(|outcome| matches!(outcome,
            Ok(Err(AdjustRefused::Exceeds { count, .. })) if *count == Count::from_micros(units(4)))),
        "{outcomes:?}"
    );
    assert_eq!(units_of(&reading(&store).await.plain, WIDGETS), units(4));
}

/// An operation id names one intent: reused with another delta it is refused and writes nothing;
/// reused with the same delta it applies nothing more.
#[tokio::test]
async fn a_reused_operation_id_is_refused_with_another_intent_and_applies_once_with_its_own() {
    let store = seeded().await;
    let op = OpId::from_parts(24, 1);
    assert!(applied(
        &correct(&store, 5, op, &[(WIDGETS, units(1))]).await
    ));
    let before = correction_totals(
        &read_ledger_cell(&store, BUCKET, WINDOW)
            .await
            .expect("reads"),
    );
    let other = correct(&store, 5, op, &[(WIDGETS, units(2))]).await;
    assert!(
        matches!(&other, Err(error) if error.0 == OTHER_INTENT),
        "{other:?}"
    );
    let same = correct(&store, 6, op, &[(WIDGETS, units(1))]).await;
    assert!(
        matches!(same, Ok(Ok(CorrectionOutcome::AlreadyApplied))),
        "{same:?}"
    );
    let after = correction_totals(
        &read_ledger_cell(&store, BUCKET, WINDOW)
            .await
            .expect("reads"),
    );
    assert_eq!(before, after, "nothing more written");
    assert_eq!(units_of(&reading(&store).await.plain, WIDGETS), units(1));
}

/// Designer 1 (E): a correction lives in the sibling family, never in the node's usage row that
/// each flush rewrites as a blind absolute Put: after it, ten flushes of the same node and cell
/// each leave the reader's total at usage + correction, the correction counted exactly once.
#[tokio::test]
async fn a_correction_survives_ten_flushes() {
    let store = seeded().await;
    let mut own = BTreeMap::new();
    batch(&store, 1, &mut own, units(20)).await;
    let debit = correct(&store, 1, OpId::from_parts(30, 1), &[(WIDGETS, units(-7))]).await;
    assert!(applied(&debit), "{debit:?}");
    let mut usage = units(20);
    for flush in 1..=10i128 {
        batch(&store, 1, &mut own, units(flush)).await;
        usage += units(flush);
        let cell = read_ledger_cell(&store, BUCKET, WINDOW)
            .await
            .expect("reads");
        assert_eq!(
            units_of(&cell.reading().expect("sums").plain, WIDGETS),
            usage - units(7),
            "flush {flush}: usage + the correction, once"
        );
        assert_eq!(
            cell.usage.iter().map(|row| row.total).sum::<i128>(),
            usage,
            "flush {flush}: the usage rows hold the batch's totals alone"
        );
        assert_eq!(
            cell.corrections.iter().map(|row| row.total).sum::<i128>(),
            units(-7),
            "flush {flush}: the correction row is untouched"
        );
    }
}

/// Designer 1 (C): two operators correct one cell at once through the real candidate. Both plan
/// from the same read; the first lands, the second's commit conflicts (the correction partition
/// moved) and its call re-plans from a fresh read and lands once. Each op id applies once, a retry
/// of either applies nothing more, and the total is exact.
#[tokio::test]
async fn two_operators_correcting_one_cell_at_once_each_apply_once_and_the_sum_is_exact() {
    let store = seeded().await;
    store
        .ledger()
        .add_usage(BUCKET, WINDOW, &unit_delta(LANE, WIDGETS, units(10)))
        .await
        .expect("the frozen base");
    let (first, second) = (OpId::from_parts(31, 1), OpId::from_parts(31, 2));
    let (debit, credit) = (
        delta(&[(WIDGETS, units(-3))]),
        delta(&[(WIDGETS, units(2))]),
    );
    let targets = [(BUCKET.to_owned(), WINDOW)];
    let one = NodeCorrectionCells::new(store.clone(), 8);
    let two = NodeCorrectionCells::new(store.clone(), 9);
    let planned_one = plan_correction(&one, first, &adjustment(&debit), &targets, None)
        .await
        .expect("reads")
        .expect("plans");
    let planned_two = plan_correction(&two, second, &adjustment(&credit), &targets, None)
        .await
        .expect("reads")
        .expect("plans");
    assert_eq!(
        one.commit(&planned_one).await.expect("decided"),
        Commit::Applied
    );
    assert_eq!(
        two.commit(&planned_two).await.expect("decided"),
        Commit::Conflict,
        "the second operator planned on a read the first one moved"
    );
    let replanned = correct(&store, 9, second, &[(WIDGETS, units(2))]).await;
    assert!(applied(&replanned), "re-planned and landed: {replanned:?}");
    for (node, op, changes) in [
        (8, first, [(WIDGETS, units(-3))]),
        (9, second, [(WIDGETS, units(2))]),
    ] {
        let again = correct(&store, node, op, &changes).await;
        assert!(
            matches!(again, Ok(Ok(CorrectionOutcome::AlreadyApplied))),
            "{again:?}"
        );
    }
    let cell = read_ledger_cell(&store, BUCKET, WINDOW)
        .await
        .expect("reads");
    assert_eq!(
        units_of(&cell.reading().expect("sums").plain, WIDGETS),
        units(10 - 3 + 2),
        "each correction once"
    );
    assert_eq!(
        cell.corrections.iter().map(|row| row.total).sum::<i128>(),
        units(-3 + 2)
    );
}

/// Designer point 5: THE ONE READER. No production source outside the reader (`correction_rows`),
/// the row grammar (`node_cells`) and compaction (`compact`) reads the per-node usage or correction
/// rows itself. RED until hydrate's facade reads through `read_ledger_cell`.
#[test]
fn the_per_node_ledger_rows_have_one_reader() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let allowed = [
        "off_path/governance/correction_rows.rs",
        "off_path/governance/correction_cells.rs",
        "off_path/governance/persistence/node_cells.rs",
        "governance/batch/compact.rs",
    ];
    let readers = ["read_bucket(", "family_rows", "NODE_CORRECTION"];
    let mut found = Vec::new();
    let mut pending = vec![root.clone()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).expect("a source directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                if path.file_name().is_some_and(|name| name != "tests") {
                    pending.push(path);
                }
                continue;
            }
            let relative = path
                .strip_prefix(&root)
                .expect("under src")
                .to_string_lossy()
                .replace('\\', "/");
            if !relative.ends_with(".rs")
                || relative.ends_with("_tests.rs")
                || allowed.contains(&relative.as_str())
            {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("a source file");
            // Only production code: stop at the file's test module.
            let production = text.split("#[cfg(test)]\nmod tests").next().unwrap_or("");
            for reader in readers {
                if production.contains(reader) {
                    found.push(format!("{relative}: {reader}"));
                }
            }
        }
    }
    assert!(
        found.is_empty(),
        "a second reader of the per-node ledger rows: {found:?}"
    );
}

// ---- a table of cases, each against its own written-out answer (designer point 3) ----
//
// THE SWITCH (D4) retired today's shared-row path this table was compared against (that path now
// writes per-node correction rows itself, so its shared rows no longer move): every case states
// what it must end in (CH4).

struct Case {
    historical: i128,
    dated: i128,
    metered: i128,
    changes: &'static [(&'static str, i128)],
    expected: Expected,
}

/// What one case must end in.
enum Expected {
    /// Applied: the historical and dated segments per unit afterwards; the audit rows hold the
    /// changes (a credit on `adjust:usage+`, a debit's magnitude on `adjust:usage-`).
    Applied {
        historical: &'static [(&'static str, i128)],
        dated: &'static [(&'static str, i128)],
    },
    /// Exceeds on the bucket, which held this many widgets.
    ExceedsBucket(i128),
    /// Exceeds on the day's metering, which held this many widgets.
    ExceedsMetering(i128),
    /// Unplaced: the window holds no segment of the lane.
    Unplaced,
}

const CASES: &[Case] = &[
    // A debit drains the dated day first.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(10),
        changes: &[(WIDGETS, units(-2))],
        expected: Expected::Applied {
            historical: &[(WIDGETS, units(7))],
            dated: &[(WIDGETS, units(1))],
        },
    },
    // The dated day to zero, the remainder from the historical segment.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(10),
        changes: &[(WIDGETS, units(-5))],
        expected: Expected::Applied {
            historical: &[(WIDGETS, units(5))],
            dated: &[],
        },
    },
    // A credit lands on the dated day.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(10),
        changes: &[(WIDGETS, units(4))],
        expected: Expected::Applied {
            historical: &[(WIDGETS, units(7))],
            dated: &[(WIDGETS, units(7))],
        },
    },
    // Exceeds on the bucket: a debit is never taken past the total it reads.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(20),
        changes: &[(WIDGETS, units(-11))],
        expected: Expected::ExceedsBucket(units(10)),
    },
    // Exceeds on the day's metering.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(5),
        changes: &[(WIDGETS, units(-6))],
        expected: Expected::ExceedsMetering(units(5)),
    },
    // Fractional, two classes, one never seen before.
    Case {
        historical: units(7),
        dated: units(3),
        metered: units(10),
        changes: &[(WIDGETS, -2_500_000), (GADGETS, 1_500_000)],
        expected: Expected::Applied {
            historical: &[(WIDGETS, units(7))],
            dated: &[(WIDGETS, 500_000), (GADGETS, 1_500_000)],
        },
    },
    // Unplaced: the window holds no segment of the lane.
    Case {
        historical: 0,
        dated: 0,
        metered: units(5),
        changes: &[(WIDGETS, units(-1))],
        expected: Expected::Unplaced,
    },
];

fn canonical(mut row: UsageLedger) -> UsageLedger {
    canonical_ledger(&mut row).expect("a canonical row");
    row
}

fn row_at(bucket: &str, window: u64) -> UsageAddress {
    UsageAddress {
        bucket_id: bucket.to_owned(),
        window_start: window,
    }
}

/// A row entry: (row, lane, unit, signed micro-units).
type Entry = (UsageAddress, String, String, i128);

/// The rows of the key's bucket `id` (window 0) holding `historical` on the historical segment
/// of `raw` and `dated` on its segment dated `now`: the plain row and the dated row.
fn case_rows(
    id: &str,
    raw: RawRateEra,
    now: u64,
    historical: &[(&str, i128)],
    dated: &[(&str, i128)],
) -> Vec<Entry> {
    let mut rows = Vec::new();
    for (segment, counts) in [
        (BudgetEra::from(raw), historical),
        (BudgetEra::at(raw, now), dated),
    ] {
        for (unit, micros) in counts.iter().filter(|(_, micros)| *micros != 0) {
            rows.push((row_at(id, 0), LANE.to_owned(), (*unit).to_owned(), *micros));
            rows.push((
                row_at(&era_bucket(id), 0),
                cohort_lane(segment, LANE),
                (*unit).to_owned(),
                *micros,
            ));
        }
    }
    rows
}

/// The row at `at` the entries sum to, as a fresh reader sees it.
fn ledger_of(entries: &[Entry], at: &UsageAddress) -> UsageLedger {
    let mut lanes: BTreeMap<String, BTreeMap<String, i128>> = BTreeMap::new();
    for (_, lane, unit, micros) in entries.iter().filter(|(row, ..)| row == at) {
        *lanes
            .entry(lane.clone())
            .or_default()
            .entry(unit.clone())
            .or_default() += *micros;
    }
    UsageLedger {
        requests: 0,
        billable_requests: 0,
        lanes: lanes
            .into_iter()
            .map(|(lane, mut usage_units)| {
                usage_units.retain(|_, micros| *micros != 0);
                LaneTokens {
                    scale: COUNT_SCALE,
                    lane,
                    usage_units,
                }
            })
            .filter(|lane| !lane.usage_units.is_empty())
            .collect(),
    }
}

impl Case {
    /// Every row the correction reads, as it must read afterwards: refused, as seeded with no
    /// audit row; applied, the stated segments and the changes on the day's audit rows.
    fn after(&self, id: &str, raw: RawRateEra, now: u64) -> Vec<Entry> {
        let Expected::Applied { historical, dated } = &self.expected else {
            return case_rows(
                id,
                raw,
                now,
                &[(WIDGETS, self.historical)],
                &[(WIDGETS, self.dated)],
            );
        };
        let day = metering_bucket(now);
        let slot = adjustment_slot(id, LANE, raw);
        let mut rows = case_rows(id, raw, now, historical, dated);
        for (unit, micros) in self.changes {
            let bucket = if *micros > 0 {
                ADJUST_UP_BUCKET
            } else {
                ADJUST_DOWN_BUCKET
            };
            rows.push((
                row_at(bucket, day),
                slot.clone(),
                (*unit).to_owned(),
                micros.abs(),
            ));
        }
        rows
    }

    /// The refusal the case must answer (`None`: applied), on the key's bucket `bucket`.
    fn refusal(&self, bucket: &str, day: u64) -> Option<AdjustRefused> {
        let widgets = self
            .changes
            .iter()
            .find(|(unit, _)| *unit == WIDGETS)
            .map_or(0, |(_, micros)| *micros);
        let exceeds = |bucket: String, count: i128| AdjustRefused::Exceeds {
            bucket,
            class: WIDGETS.to_owned(),
            count: Count::from_micros(count),
            delta: Count::from_micros(widgets),
        };
        match self.expected {
            Expected::Applied { .. } => None,
            Expected::ExceedsBucket(count) => Some(exceeds(bucket.to_owned(), count)),
            Expected::ExceedsMetering(count) => Some(exceeds(format!("metering@{day}"), count)),
            Expected::Unplaced => Some(AdjustRefused::Unplaced {
                bucket: bucket.to_owned(),
                window: 0,
                class: WIDGETS.to_owned(),
            }),
        }
    }
}

/// Seed one store with the case's frozen rows, as C1's equivalence test does.
async fn seed_case(store: &CoreStore, id: &str, case: &Case, raw: RawRateEra, now: u64) {
    let key = VirtualKey {
        id: id.to_owned(),
        generation_hash: format!("h:{id}"),
        name: id.to_owned(),
        enabled: true,
        revision: 1,
        ..Default::default()
    };
    store.identity().put_key(&key).await.expect("key persists");
    let plain = case.historical + case.dated;
    if plain != 0 {
        store
            .ledger()
            .add_usage(id, 0, &unit_delta(LANE, WIDGETS, plain))
            .await
            .expect("plain row");
        let mut dated = unit_delta(
            &cohort_lane(BudgetEra::from(raw), LANE),
            WIDGETS,
            case.historical,
        );
        dated.lanes.extend(
            unit_delta(
                &cohort_lane(BudgetEra::at(raw, now), LANE),
                WIDGETS,
                case.dated,
            )
            .lanes,
        );
        dated
            .lanes
            .retain(|lane| lane.usage_units.values().all(|n| *n != 0));
        store
            .ledger()
            .add_usage(&era_bucket(id), 0, &dated)
            .await
            .expect("dated row");
    }
    store
        .ledger()
        .add_metering(&MeteringDelta {
            pricing: None,
            scale: COUNT_SCALE,
            key_id: id.to_owned(),
            bucket: metering_bucket(now),
            lane: LANE.into(),
            provider: String::new(),
            requests: 1,
            billable_requests: 1,
            key_group_at_use: String::new(),
            pricing_version: EntryId([91; 12]).metering_version(),
            priced_from_ms: 0,
            usage_units: BTreeMap::from([(WIDGETS.to_owned(), case.metered)]),
        })
        .await
        .expect("metering row");
}

/// The candidate over per-node correction rows answers every case of the table as written out:
/// the same outcome, the plain and dated rows a fresh reader sums, and both audit rows (dated eras
/// and fractions included).
#[tokio::test]
async fn the_correction_rows_answer_a_table_of_cases() {
    let raw = RawRateEra::entry(0, EntryId([91; 12]));
    for (index, case) in CASES.iter().enumerate() {
        let rows_store = crate::real_store::core().await;
        let id = format!("vk_c2_eq_{index}");
        let now = crate::store::now();
        let day = metering_bucket(now);
        seed_case(&rows_store, &id, case, raw, now).await;
        let key = VirtualKey {
            id: id.clone(),
            ..Default::default()
        };
        let cost = CostBasis::resolve_parts(None, 0, &BTreeMap::new());
        let changes = delta(case.changes);
        let adjustment = Adjustment {
            key_id: &id,
            set: "",
            lane: LANE,
            entry_era: raw.effective_from,
            entry_id: raw.entry_id,
            rate_card_epoch_ms: now * 1_000,
            delta: &changes,
            now,
        };
        let targets = correction_targets(&cost, &key, "", now);
        let history = crate::rate_apply::dated_history();
        let on_rows = apply_correction_candidate(
            &NodeCorrectionCells::new(rows_store.clone(), 2),
            OpId::from_parts(25, u64::try_from(index).expect("a small index")),
            &adjustment,
            &targets,
            history.as_deref(),
            crate::store::now_ms(),
        )
        .await
        .expect("the correction rows read");
        match (case.refusal(&id, day), &on_rows) {
            (None, Ok(CorrectionOutcome::Applied(_))) => {}
            (Some(want), Err(got)) => assert_eq!(&want, got, "case {index}: the refusal"),
            (want, got) => panic!("case {index}: want {want:?}, got {got:?}"),
        }
        let after = case.after(&id, raw, now);
        let read = read_ledger_cell(&rows_store, &id, 0)
            .await
            .expect("reads")
            .reading()
            .expect("sums");
        assert!(read.deficits.is_empty(), "case {index}: no deficit");
        assert_eq!(
            canonical(read.plain),
            canonical(ledger_of(&after, &row_at(&id, 0))),
            "case {index}: plain"
        );
        assert_eq!(
            canonical(read.dated),
            canonical(ledger_of(&after, &row_at(&era_bucket(&id), 0))),
            "case {index}: dated"
        );
        for bucket in [ADJUST_UP_BUCKET, ADJUST_DOWN_BUCKET] {
            let got = read_adjustment(&rows_store, 2, bucket, day)
                .await
                .expect("the audit rows read")
                .ledger;
            assert_eq!(
                canonical(got),
                canonical(ledger_of(&after, &row_at(bucket, day))),
                "case {index}: {bucket}"
            );
        }
    }
}

// ---- one observation (designer point 1) ----

/// The real Store, a scan of one armed namespace paused before its second page until released.
struct Pausing {
    inner: Arc<dyn PersistenceBackend>,
    armed: Mutex<Option<[u8; 16]>>,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

impl PersistenceBackend for Pausing {
    fn info(&self) -> BackendInfo {
        self.inner.info()
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        self.inner.read(request)
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        Box::pin(async move {
            let pause = request.after.is_some() && {
                let mut armed = lock(&self.armed);
                let hit = *armed == Some(request.namespace.0);
                if hit {
                    *armed = None;
                }
                hit
            };
            if pause {
                self.entered.notify_one();
                self.release.notified().await;
            }
            self.inner.scan(request).await
        })
    }
    fn commit(&self, candidate: PreparedCandidate, key: CommitKey) -> Call<'_, Decision> {
        self.inner.commit(candidate, key)
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.inner.clock(dataset)
    }
}

/// A writer over `backend` whose scans page one row at a time.
async fn paged_over(backend: Arc<dyn PersistenceBackend>) -> Arc<CoreStore> {
    use crate::persistence::startup::{Progress, Startup};
    let mut startup = Startup::new(
        backend,
        crate::persistence::facade::Limits {
            pending_operations: 1024,
            conflict_retries: 8,
            scan_items: 1,
            scan_bytes: 1024 * 1024,
        },
        true,
    )
    .expect("valid native test storage authority");
    loop {
        match startup.advance().await.expect("native storage startup") {
            Progress::Advanced => {}
            Progress::Admitted => break,
            other => panic!("test startup did not admit: {other:?}"),
        }
    }
    startup.store().expect("admitted core store")
}

/// A correction committed while a reader pages through the correction rows is seen whole or not
/// at all: never one of its two cells without the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_correction_committed_during_a_paged_read_is_seen_whole_or_not_at_all() {
    let backend = Arc::new(Pausing {
        inner: crate::real_store::native_backend().await,
        armed: Mutex::new(None),
        entered: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    });
    let shared: Arc<dyn PersistenceBackend> = backend.clone();
    let writer = crate::writer_takeover::started_over(shared.clone()).await;
    admin(&writer).await;
    let both = [(WIDGETS, units(1)), (GADGETS, units(1))];
    assert!(applied(
        &correct(&writer, 7, OpId::from_parts(26, 1), &both).await
    ));
    let paged = paged_over(shared).await;
    *lock(&backend.armed) = Some(time_partition(NODE_CORRECTION, WINDOW).0);
    let reader = tokio::spawn({
        let paged = paged.clone();
        async move {
            read_ledger_cell(&paged, BUCKET, WINDOW)
                .await
                .and_then(|cell| cell.reading())
        }
    });
    backend.entered.notified().await;
    assert!(applied(
        &correct(&writer, 7, OpId::from_parts(26, 2), &both).await
    ));
    backend.release.notify_one();
    let read = reader
        .await
        .expect("the reader ends")
        .expect("the reader reads");
    let (widgets, gadgets) = (
        units_of(&read.plain, WIDGETS),
        units_of(&read.plain, GADGETS),
    );
    assert_eq!(widgets, gadgets, "never half a correction");
    assert!(
        widgets == units(1) || widgets == units(2),
        "{widgets} {gadgets}"
    );
}

// ---- compaction ----

/// Two dead nodes' correction rows of one cell fold into one anchor row: every sum is kept.
#[tokio::test]
async fn a_dead_correcting_nodes_rows_compact_and_every_sum_is_kept() {
    let backend = crate::real_store::native_backend().await;
    let dead = crate::writer_takeover::started_over(backend.clone()).await;
    admin(&dead).await;
    let registry = Arc::new(BootIdentity::new(dead.clone()).expect("registry opens"));
    let mut nodes = Vec::new();
    for host in ["widget-host-1", "widget-host-2"] {
        nodes.push(registry.take_node(host).await.expect("node taken").id);
    }
    for (at, node) in nodes.iter().enumerate() {
        let op = OpId::from_parts(27, u64::try_from(at).expect("small"));
        let outcome = correct(&dead, *node, op, &[(WIDGETS, units(2))]).await;
        assert!(applied(&outcome), "{outcome:?}");
    }
    let before = reading(&dead).await;
    let live = crate::writer_takeover::started_over(backend).await;
    let authority = dead.authority().expect("the writer's authority");
    crate::writer_takeover::take_over(&live, authority)
        .await
        .expect("the takeover");
    let compacted = Compactor::new(&live, None)
        .compact_usage(&live, &[NODE_USAGE, NODE_CORRECTION])
        .await;
    assert!(compacted.is_ok(), "{compacted:?}");
    let cell = read_ledger_cell(&live, BUCKET, WINDOW)
        .await
        .expect("reads");
    assert_eq!(cell.reading().expect("sums"), before, "every sum is kept");
    assert_eq!(cell.corrections.len(), 1, "one anchor row per cell");
    assert_eq!(units_of(&before.plain, WIDGETS), units(4));
}

// ---- a refund racing a correction (designer M10-REFUND-AFTER-CORRECTION) ----

/// Node 2 accrues 5; node 1 corrects it away (-5); node 2, not yet having read the correction,
/// refunds the same 5. The cell sums to -5: it reads 0 with deficit 5, never a refusal.
async fn refund_race() -> (Arc<CoreStore>, BTreeMap<UsageCell, i128>) {
    let store = seeded().await;
    let mut own = BTreeMap::new();
    batch(&store, 2, &mut own, units(5)).await;
    let debit = correct(&store, 1, OpId::from_parts(28, 1), &[(WIDGETS, units(-5))]).await;
    assert!(applied(&debit), "{debit:?}");
    batch(&store, 2, &mut own, units(-5)).await;
    (store, own)
}

/// The aggregate widgets total of the bucket-window read below zero by `n` widgets.
fn widget_deficit(n: i128) -> Deficits {
    Deficits::from([(
        DeficitAt::Usage {
            dated: false,
            lane: LANE.into(),
            counter: Counter::Unit(WIDGETS.into()),
        },
        units(n),
    )])
}

#[tokio::test]
async fn the_refund_race_reads_zero_and_one_repair_row_settles_it() {
    let (store, mut own) = refund_race().await;
    let read = reading(&store).await;
    assert_eq!(
        units_of(&read.plain, WIDGETS),
        0,
        "below zero reads as zero"
    );
    assert_eq!(read.deficits, widget_deficit(5), "the deficit beside it");
    let repairs = repair_below_zero(&store, 3, BUCKET, WINDOW)
        .await
        .expect("the repair lands");
    assert_eq!(repairs, widget_deficit(5), "what this repair credited");
    let cell = read_ledger_cell(&store, BUCKET, WINDOW)
        .await
        .expect("reads");
    assert!(cell.reading().expect("sums").deficits.is_empty());
    assert!(
        cell.corrections
            .iter()
            .any(|row| row.node == 3 && row.cell == widget_cell() && row.total == units(5)),
        "one signed +5 row in the correction family"
    );
    assert_eq!(
        repair_below_zero(&store, 3, BUCKET, WINDOW)
            .await
            .expect("reads"),
        Deficits::new(),
        "repaired once"
    );
    batch(&store, 2, &mut own, units(4)).await;
    assert_eq!(
        units_of(&reading(&store).await.plain, WIDGETS),
        units(4),
        "later usage counts in full, not 4 - 5"
    );
}

#[tokio::test]
async fn two_nodes_detecting_one_deficit_at_once_land_one_repair() {
    let (store, _) = refund_race().await;
    let (three, four) = tokio::join!(
        repair_below_zero(&store, 3, BUCKET, WINDOW),
        repair_below_zero(&store, 4, BUCKET, WINDOW)
    );
    let landed = three.expect("node 3").len() + four.expect("node 4").len();
    assert_eq!(landed, 1, "one repair");
    let read = reading(&store).await;
    assert!(read.deficits.is_empty());
    assert_eq!(units_of(&read.plain, WIDGETS), 0);
}

/// RED until step J3's readers re-point at [`read_ledger_cell`] (designer points 4 and 5): hydrate's
/// bucket reader still sums base + usage rows only, so it reads node 2's 5 while the correction
/// rows say 0, and it must never refuse the race.
#[tokio::test]
async fn hydrate_reads_the_correction_rows_and_never_refuses_the_refund_race() {
    let store = seeded().await;
    let mut own = BTreeMap::new();
    batch(&store, 2, &mut own, units(5)).await;
    let debit = correct(&store, 1, OpId::from_parts(29, 1), &[(WIDGETS, units(-5))]).await;
    assert!(applied(&debit), "{debit:?}");
    let totals = crate::governance::batch::hydrate::bucket_totals(&store, BUCKET, WINDOW)
        .await
        .expect("hydrate's reader reads");
    assert_eq!(
        units_of(&totals.plain, WIDGETS),
        0,
        "a hard limit sees the correction no later than the usage"
    );
    batch(&store, 2, &mut own, units(-5)).await;
    let totals = crate::governance::batch::hydrate::bucket_totals(&store, BUCKET, WINDOW)
        .await
        .expect("below zero is read as zero, never refused");
    assert_eq!(units_of(&totals.plain, WIDGETS), 0);
}

// ---- the Store-only check, per segment (CH4) ----

/// A plain row (`BUCKET`, `WINDOW`) and its dated row as the Store alone holds them: `plain`
/// widgets on the plain lane, `dated` of them on one dated era (the rest undated).
fn stored_pair(plain: i128, dated: i128) -> Vec<RowsSeen> {
    let era = BudgetEra::at(RawRateEra::legacy(1), WINDOW);
    let row = |lane: String, micros: i128| UsageLedger {
        requests: 0,
        billable_requests: 0,
        lanes: vec![LaneTokens {
            scale: COUNT_SCALE,
            lane,
            usage_units: BTreeMap::from([(WIDGETS.to_owned(), micros)]),
        }],
    };
    vec![
        RowsSeen {
            stored: Some((row_at(BUCKET, WINDOW), row(LANE.to_owned(), plain))),
            ..RowsSeen::default()
        },
        RowsSeen {
            stored: Some((
                row_at(&era_bucket(BUCKET), WINDOW),
                row(cohort_lane(era, LANE), dated),
            )),
            ..RowsSeen::default()
        },
    ]
}

/// A candidate over `guards` that moves the plain lane's widgets by `plain` and the dated era's by
/// `dated` (0: no dated delta).
fn leaning(guards: Vec<RowsSeen>, plain: i128, dated: i128) -> CorrectionCandidate<RowsSeen> {
    let era = BudgetEra::at(RawRateEra::legacy(1), WINDOW);
    let mut deltas = vec![CellDelta {
        address: row_at(BUCKET, WINDOW),
        lane: LANE.to_owned(),
        unit: WIDGETS.to_owned(),
        micros: plain,
    }];
    if dated != 0 {
        deltas.push(CellDelta {
            address: row_at(&era_bucket(BUCKET), WINDOW),
            lane: cohort_lane(era, LANE),
            unit: WIDGETS.to_owned(),
            micros: dated,
        });
    }
    CorrectionCandidate {
        op: OpId::from_parts(31, 1),
        receipt: [0; 32],
        guards,
        deltas,
    }
}

/// Area 4 (CHANGE): the Store-only check judges every segment, the derived undated one included.
/// The committed rows hold 5 widgets, all on a dated era; a debit of 5 on the undated segment
/// (plain -5, no dated delta) passes a check of the plain row (5 - 5 = 0), yet the undated
/// segment holds 0 on the committed rows: sent, it would take that segment below zero and the
/// below-zero repair would erase the correction. It leans on memory.
#[test]
fn the_store_only_check_judges_the_undated_segment_too() {
    assert!(
        NodeCorrectionCells::leans_on_memory(&leaning(
            stored_pair(units(5), units(5)),
            units(-5),
            0
        ))
        .expect("judged"),
        "a debit of the undated segment beyond what the committed rows hold there leans on memory"
    );
    // Controls: the undated segment holds the debit; a dated debit the dated era holds.
    assert!(
        !NodeCorrectionCells::leans_on_memory(&leaning(
            stored_pair(units(10), units(5)),
            units(-5),
            0
        ))
        .expect("judged"),
        "the undated segment holds 5"
    );
    assert!(
        !NodeCorrectionCells::leans_on_memory(&leaning(
            stored_pair(units(5), units(5)),
            units(-5),
            units(-5)
        ))
        .expect("judged"),
        "the dated era holds 5 and the undated segment is not moved"
    );
    // Both moved: plain -7 with the era -2 takes 5 undated, which it holds; plain -8 with the era
    // -2 takes 6 undated, past its 5 (while the plain row, 10 - 8, and the era, 5 - 2, both hold).
    assert!(
        !NodeCorrectionCells::leans_on_memory(&leaning(
            stored_pair(units(10), units(5)),
            units(-7),
            units(-2)
        ))
        .expect("judged"),
        "5 undated of the 5 held"
    );
    assert!(
        NodeCorrectionCells::leans_on_memory(&leaning(
            stored_pair(units(10), units(5)),
            units(-8),
            units(-2)
        ))
        .expect("judged"),
        "6 undated of the 5 held leans on memory"
    );
}

/// Area 4 (CHANGE): the waits for a money commit (correction_cells.rs `settle`) are admin-only
/// (only the admin correction's plan makes them; no request path reads or waits on any of it) and
/// bounded: each by the money stall limit, at most [`PLAN_ATTEMPTS`] in one call, and the next is
/// refused ([`LEANING`]) without waiting. A candidate that keeps leaning on memory while every
/// wait's commit lands just inside the stall limit holds the call about PLAN_ATTEMPTS x the stall
/// limit, never more. The clock is paused (tokio advances it while every task waits).
#[tokio::test(start_paused = true)]
async fn the_waits_for_the_money_commit_are_bounded_by_plan_attempts_stall_limits() {
    let store = crate::real_store::core().await;
    let cells = NodeCorrectionCells::new(store, 2);
    // The committed rows hold nothing: a debit of 1 leans on memory at every judgement.
    let candidate = leaning(stored_pair(0, 0), units(-1), 0);
    let limit = stall_limit(crate::config::limits::flush_interval());
    let late = limit - limit / 8;
    let attempts = u32::try_from(PLAN_ATTEMPTS).expect("a small bound");
    let started = tokio::time::Instant::now();
    for wait in 0..PLAN_ATTEMPTS {
        // No memory was read, so the wait is for the current generation; its commit lands late.
        let generation = seam::generation();
        let commit = tokio::spawn(async move {
            tokio::time::sleep(late).await;
            seam::mark_committed(generation + 1);
        });
        let rebuild = cells
            .settle(Some(&candidate))
            .await
            .unwrap_or_else(|error| panic!("wait {wait}: committed in time, got {error}"));
        assert!(rebuild, "wait {wait}: rebuilt from a fresh read");
        commit.await.expect("the commit ran");
        seam::advance_generation();
    }
    let waited = started.elapsed();
    assert!(
        waited >= late * attempts,
        "every wait waited for its commit: {waited:?}"
    );
    assert!(
        waited <= limit * attempts,
        "about PLAN_ATTEMPTS x the stall limit, never more: {waited:?}"
    );
    let refused_at = tokio::time::Instant::now();
    match cells.settle(Some(&candidate)).await {
        Err(error) => assert!(
            error
                .to_string()
                .contains("past every money commit it waited for"),
            "refused as leaning: {error}"
        ),
        Ok(rebuild) => panic!("a wait past PLAN_ATTEMPTS must be refused, got {rebuild}"),
    }
    assert_eq!(
        refused_at.elapsed(),
        std::time::Duration::ZERO,
        "refused without another wait"
    );
}
