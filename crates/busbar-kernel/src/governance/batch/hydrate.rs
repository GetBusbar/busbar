// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 money cold path, step B4 (the hydrate half): ONE reader facade over the new ledger layout,
//! the boot hydrate that seeds the in-memory budget cells from it, and the per-tick cold read that
//! merges other nodes' spend into those cells.
//!
//! LIVE since the switch: the governance readers read through the one reader (`stored_cell_async`
//! through `read_ledger_cells` and the shaping [`bucket_totals`] uses, without its observation
//! total; `metering_for_async` through [`metering_totals`]), root boot hydrates with
//! [`GovState::hydrate_node_budgets`], and root's cold-read loop (`root/durability`
//! `run_cold_reads`) runs [`GovState::cold_read_tick`] on every tick.
//!
//! THE FACADE. A bucket-window's totals are the FROZEN SHARED BASE (today's `busbar.usage.v1`
//! plain row and its dated `era_bucket` row: after the switch nothing writes them again; a store
//! migrated from 1.5.5 keeps its totals there) PLUS the SUM of every node's own usage row PLUS the
//! SUM of every node's correction row (step C2: a correction is its own signed row kind the batch
//! never writes, never a usage row), all read as ONE observation by
//! `correction_rows::read_ledger_cell`, the one reader. Node rows are SIGNED (a refund, a held
//! session's signed remainder, or a correction may take one below zero): nodes are summed first, the sum
//! is added to the base PER SEGMENT of the cell (requests; the fee base per era; a unit on a lane
//! per era), and each segment's result is read ONCE through `node_cells::checked_total` in THE ONE
//! CLAMP ([`segment_totals`], join3 designer 1A RULING): every reader (this facade, the cold read,
//! the repair) reads through it, and a whole counter is the sum of its clamped segments, never
//! clamped again. Past the count range is an error; a segment below zero reads as 0 with its deficit returned ([`Deficits`],
//! ruling M10-REFUND-AFTER-CORRECTION), never refused, so boot opens and the cold tick can repair
//! it with a signed row. Eras are kept: a node row's era is its cohort tag, it adds to the plain row's lane (the
//! aggregate of every era) and, when dated, to the dated row's `cohort_lane` (units) or
//! `cohort_tag` lane (the fee base, as `billable_requests` micro-units), exactly the shape today's
//! flush writes. The dormant observation store shares the usage namespace and every reader today
//! adds its total; the facade returns it beside the cell, read as today, so that sum is unchanged
//! (it is zero in production; the deletion step removes it with the store). Metering the same:
//! today's shared rows plus every node's rows per identity, read at one generation of both
//! partitions ([`metering_totals_and_deficits`]).
//!
//! BOOT ORDER (`crates/busbar/src/root/boot.rs` `BookPreparation::run`):
//! 1. owner claim: `take_node` (AllocateNode) registers this process as a FRESH journal node and
//!    fences its predecessor's writer, so no commit of a previous process can land after step 4;
//! 2. leftover custody: root boot's own scan (`boot_app::refuse_leftover_custody` over
//!    `custody_leftover::leftover_custody`, BUSBAR-9029) at the OpenJournal phase, before the
//!    journal opens and before the cold path writes: a pre-release store's unsettled units are not
//!    in the cells, so hydrating it would understate spend. It is the ONE scan: hydrate does not
//!    repeat it (a configuration reload keeps its governance and never hydrates);
//! 3. journal open: `RuntimeJournal::open(core, node, ..)` (OpenJournal), the same node id;
//! 4. hydrate: [`GovState::hydrate_node_budgets`] at the Hydrate phase, before Ready; it reads only
//!    COMMITTED rows (a store read never returns an uncommitted candidate, this process has none
//!    yet, and the predecessor is fenced by step 1);
//! 5. fleet leases: opened in memory by the first admission on a capped bucket
//!    (`fleet_cap.rs` `open_fleet_leases`), so after hydrate: a lease's `base` is the hydrated
//!    cell's figures;
//! 6. first tick: the money flusher, the core flusher and root's cold-read loop
//!    (`root/durability` `run_cold_reads`), which calls [`GovState::cold_read_tick`] with the
//!    [`ColdReads`] hydrate returned;
//! 7. admission: the listeners bind only after the book is Ready (`main.rs` takes the Ready book
//!    from `BootApp::take`, then serves): hydrate runs inside the book's preparation and an `Err`
//!    from it refuses boot, and the [`ColdReads`] the tick needs exists only on `Ok`.
//!
//! THE COLD READ (soft budgets; hard fleet caps are the fleet ledger's grants, B5). Each tick, per
//! tracked budgeted bucket at its CURRENT window, at most one facade read, and only when the
//! bucket-window (a) has not been read in this window yet, (b) was touched by this node since its
//! last read (an admission or an accrual stamps `last_touch`), (c) is near its cap (the caller's
//! predicate), or (d) was last read `refresh_ticks` ticks ago. Work per tick is O(tracked buckets)
//! store reads at most, never O(requests). The read's OTHERS (the base plus every node's rows but
//! this node's) replace the others the cell already holds: the difference is added to the cell's
//! counts AND to its flushed watermarks, so this node's own counts (live or committed) are never
//! counted twice and others' spend never becomes this node's debt. This node's OWN CORRECTION
//! rows are read beside the others: no accrual put them in the cell, so the cell is shifted by the
//! change of their totals the same way (`shift_own_corrections`, the one shift; the admin
//! correction's early copy goes through it too, so it is never counted twice).
//!
//! STALENESS BOUND. Let `I` be the flush interval (`advanced.usage_flush_interval_ms`), `L` one
//! commit plus one read, and `T` the cold-read tick's OWN LENGTH: its reads are serial (at most
//! one per tracked bucket, and one repair per bucket-window read below zero: the BOUND of
//! [`GovState::cold_read_tick`]), and the loop sleeps `I` only after a tick ends, so a bucket read
//! every tick is read again `I + T` after its last read, not `I`. For such a bucket, the spend of
//! another node j that this node does not yet see is at most what j admits in `I + T + L` when the
//! nodes' ticks are aligned (this node reads right after j's commit), and in `2I + T + L` when
//! misaligned (j's uncommitted interval plus this node's period since its read); while j's store is
//! stalled add up to j's stall limit of j's spend (`final_flush::commit::stall_limit`, max(2 s,
//! 3 x I); then j refuses billable work). A dead node adds nothing (its rows are final). A bucket
//! read only by rule (d) is stale by at most `refresh_ticks * (I + T) + I + T + L`, and only while
//! it was below the near-cap threshold at its last read and this node admitted nothing to it (its
//! first admission makes it due on the next tick). A soft budget can therefore be overshot
//! fleet-wide by at most the sum over other nodes of that unseen spend.
use std::collections::BTreeMap;
use std::sync::Arc;

use busbar_contract::count::Count;
use busbar_contract::count::COUNT_SCALE;
use busbar_contract::records::{
    LaneTokens, MeteringRow, RecordStoreError, RecordStoreResult, UsageLedger,
};
use busbar_kernel_ledger::usage::FeeEras;

use super::Segment;
use crate::governance::state::durable_cell;
use crate::governance::{
    budget_window, cohort_tag, parse_cohort_tag, BudgetCell, BudgetEra, GovState, LaneCell,
    LiveAdmissions, ERA_FEE_UNIT, ERA_LANE_SEP,
};
use crate::off_path::governance::correction_rows::{
    changing, failure, generation, predicates, read_ledger_cell, repair_below_zero, time_partition,
    LedgerCell,
};
use crate::off_path::governance::persistence::ledger as shared;
use crate::off_path::governance::persistence::node_cells::{
    self, checked_total, Counter, MeterCell, Total, UsageCell, NODE_METERING,
};
use crate::persistence::facade::CoreStore;
use crate::persistence::observations::{BudgetTotal, ObservationStore};

fn overflow() -> RecordStoreError {
    RecordStoreError::fixed("a bucket's summed count leaves the exact count range")
}
fn negative() -> RecordStoreError {
    RecordStoreError::fixed("a bucket's summed count is negative")
}
fn corrupt_era() -> RecordStoreError {
    RecordStoreError::fixed("a per-node row names an era that is not a canonical dated cohort")
}
fn observation_error(error: impl std::fmt::Display) -> RecordStoreError {
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_macros,
            reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request: one owned error text per failed observation read"
        )
    )]
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request: one owned error text per failed observation read"
        )
    )]
    RecordStoreError::from(format!("observation read: {error}"))
}

/// One bucket-window as every reader sees it: the shared rows' shapes with every node's rows
/// added, and the dormant observation store's total beside them (today's readers add it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketTotals {
    /// The aggregate row (every era summed), in the shape `Ledger::get_usage_pair` returns.
    pub plain: UsageLedger,
    /// The dated row (`era_bucket`), in the shape `Ledger::get_usage_pair` returns.
    pub dated: UsageLedger,
    /// The observation store's total for the bucket-window (zero when it keeps no accounting).
    pub observed: BudgetTotal,
    /// Every total of `plain` and `dated` that read below zero (read there as 0), with its deficit.
    pub deficits: Deficits,
}

/// Where a total read below zero (ruling M10-REFUND-AFTER-CORRECTION: read as 0, never refused).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeficitAt {
    /// ONE SEGMENT of the bucket-window's cell (join3 designer 1A RULING: the clamp is per
    /// segment), named as the reader rows shape it ([`segment_at`]): `dated: false` is an undated
    /// segment (`lane` empty for the whole counters `Requests` / `BillableRequests`, else the
    /// unit's lane); `dated: true` is a dated era's segment under its stored dated lane name (the
    /// era's fee base as `ERA_FEE_UNIT`, its deficit in micro-units as that lane stores it, or a
    /// unit as `cohort_lane`). Whole counters are never keyed: they are sums of these.
    Usage {
        dated: bool,
        lane: String,
        counter: Counter,
    },
    /// A counter of one metering identity, as its per-node row's cell (the UTC day included).
    Meter(MeterCell),
}

/// Each total that read below zero, with its deficit (> 0): what a signed repair row must add and
/// what the BUSBAR-8037 report names (`node_cells::negative_total_report`). Empty when none did.
pub type Deficits = BTreeMap<DeficitAt, i128>;

/// A whole request in micro-units (a dated era's fee lane stores its fee base this way).
const MICROS: i128 = 1_000_000;

/// The key a segment's deficit is noted under, and the factor its deficit is noted at (a dated
/// fee era's in micro-units, as its dated lane stores it; every other in the segment's own unit).
fn segment_at(segment: &Segment) -> (DeficitAt, i128) {
    let at = |dated: bool, lane: String, counter: Counter| DeficitAt::Usage {
        dated,
        lane,
        counter,
    };
    match segment {
        Segment::Requests => (at(false, String::new(), Counter::Requests), 1),
        Segment::Fee { era: None } => (at(false, String::new(), Counter::BillableRequests), 1),
        Segment::Fee { era: Some(tag) } => (
            {
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request: one owned deficit key per segment noted below zero, at most one per segment of a configured bucket's cell"
                    )
                )]
                at(true, tag.clone(), Counter::Unit(ERA_FEE_UNIT.to_owned()))
            },
            MICROS,
        ),
        Segment::Unit {
            lane,
            unit,
            era: None,
        } => (at(false, lane.clone(), Counter::Unit(unit.clone())), 1),
        Segment::Unit {
            lane,
            unit,
            era: Some(tag),
        } => (
            at(
                true,
                {
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_methods,
                            reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request: one owned deficit key per segment noted below zero, at most one per segment of a configured bucket's cell"
                        )
                    )]
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_macros,
                            reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request: one owned deficit key per segment noted below zero, at most one per segment of a configured bucket's cell"
                        )
                    )]
                    let key = format!("{tag}{ERA_LANE_SEP}{lane}");
                    key
                },
                Counter::Unit(unit.clone()),
            ),
            1,
        ),
    }
}

/// THE ONE CLAMP (join3 designer 1A BLOCKER 1, RULING: per segment, in ONE function every reader
/// calls). A bucket-window's total per SEGMENT of its cell (requests; the fee base per era; a
/// unit on a lane per era): the frozen base's segment (`durable_cell`, as hydrate reads it) plus
/// every node's signed rows of that segment (usage and correction rows, already summed across
/// the nodes in `sums`), read ONCE by [`checked_total`]: below zero reads 0, its deficit noted
/// under [`segment_at`]. Every segment either source names is returned, a clamped one at 0. The
/// facade ([`with_node_sums`]) shapes its rows from these totals, a whole counter being the sum
/// of its clamped segments, never clamped again; the cold read ([`others_and_own`]) merges them; the
/// repair (`correction_rows::repair_below_zero`) credits exactly the deficits noted here. So two
/// readers of one fact cannot disagree.
pub(crate) fn segment_totals(
    bucket: &str,
    window: u64,
    plain: &UsageLedger,
    dated: &UsageLedger,
    sums: &BTreeMap<UsageCell, i128>,
    deficits: &mut Deficits,
) -> RecordStoreResult<BTreeMap<Segment, i128>> {
    let mut raw = segments(
        &durable_cell(bucket, plain.clone(), dated.clone(), window)?,
        false,
    )?;
    for (cell, count) in sums {
        let slot = raw.entry(segment_of(cell)?).or_default();
        *slot = slot.checked_add(*count).ok_or_else(overflow)?;
    }
    let mut totals = BTreeMap::new();
    for (segment, sum) in raw {
        let total = checked_total(&[sum])?;
        if total.deficit != 0 {
            let (at, factor) = segment_at(&segment);
            let deficit = total.deficit.checked_mul(factor).ok_or_else(overflow)?;
            note(deficits, at, Total { value: 0, deficit })?;
        }
        totals.insert(segment, total.value);
    }
    Ok(totals)
}

/// A total's value, its deficit (if any) recorded under `at`.
fn note(deficits: &mut Deficits, at: DeficitAt, total: Total) -> RecordStoreResult<i128> {
    if total.deficit != 0 {
        let slot = deficits.entry(at).or_default();
        *slot = slot.checked_add(total.deficit).ok_or_else(overflow)?;
    }
    Ok(total.value)
}

/// One bucket-window's deficits ([`ColdTick::deficits`], [`ColdReads::boot_deficits`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketDeficits {
    pub bucket: String,
    pub window: u64,
    pub deficits: Deficits,
}

/// THE reader facade of one bucket-window: frozen shared base + the sum of every node's rows,
/// exact, signed-aware, era-preserving; plus the observation total, read as today. On a store
/// holding only shared cells it returns exactly what today's reader reads.
pub async fn bucket_totals(
    store: &Arc<CoreStore>,
    bucket: &str,
    window: u64,
) -> RecordStoreResult<BucketTotals> {
    let read = BucketRead::of(store, bucket, window).await?;
    let mut deficits = Deficits::new();
    let (plain, dated) = read.with(&read.node_sums()?, &mut deficits)?;
    let observed = match observation_store(store).await? {
        Some(observations) => observations
            .budget(&crate::plane_driver::observation_budget_id(bucket, window))
            .await
            .map_err(observation_error)?,
        None => BudgetTotal::default(),
    };
    Ok(BucketTotals {
        plain,
        dated,
        observed,
        deficits,
    })
}

/// The metering facade of one UTC day: today's shared rows (`Ledger::list_metering`) plus every
/// node's rows, summed per identity, in `list_metering`'s order. On a store holding only shared
/// rows it returns exactly what `list_metering` returns. A node row has no
/// accounting role (selected-session money is deleted, rule a): it adds to the unselected row.
/// A total below zero reads as 0, and is counted and reported (see
/// [`metering_totals_and_deficits`]); its deficit is returned there.
pub async fn metering_totals(store: &CoreStore, day: u64) -> RecordStoreResult<Vec<MeteringRow>> {
    Ok(metering_totals_and_deficits(store, day).await?.0)
}

/// Every metering total the reader read below zero since the process started (one per counter
/// and read): each was also reported as BUSBAR-8037.
static METERING_BELOW_ZERO_READS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Metering totals read below zero since the process started ([`metering_totals_and_deficits`]).
pub fn metering_below_zero_reads() -> u64 {
    METERING_BELOW_ZERO_READS.load(std::sync::atomic::Ordering::Relaxed)
}

/// [`metering_totals`] and every metering total of the day that read below zero, with its
/// deficit (ruling M10-REFUND-AFTER-CORRECTION).
///
/// PINNED (join3 designer 1A BLOCKER 3): the shared rows and the node rows are two reads, so the
/// reader takes the generation of BOTH partitions of the day first, reads, and proves both
/// unchanged after (`guards_hold`); a commit in between (a mover writing the shared row and the
/// node rows in one candidate) makes it read again, at most `conflict_retries + 1` times, then
/// fail closed. It never sums two generations into one invoice row.
///
/// NEVER SILENT (designer 1A ANSWER, metering deficits): there is no metering correction family.
/// A signed remainder is written under the day of the tails it corrects, so a deficit cannot be
/// made by a day boundary; a metering total that still reads below zero is read as 0 for that
/// counter, COUNTED ([`metering_below_zero_reads`]) and REPORTED (BUSBAR-8037) by this reader,
/// the production reader every metering view calls, on every read that sees it.
pub async fn metering_totals_and_deficits(
    store: &CoreStore,
    day: u64,
) -> RecordStoreResult<(Vec<MeteringRow>, Deficits)> {
    let (rows, deficits) = metering_read(store, day).await?;
    for (at, deficit) in &deficits {
        METERING_BELOW_ZERO_READS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        tracing::warn!(day, ?at, "{}", node_cells::negative_total_report(*deficit));
    }
    Ok((rows, deficits))
}

/// One pinned read of a day's metering (see [`metering_totals_and_deficits`]).
async fn metering_read(
    store: &CoreStore,
    day: u64,
) -> RecordStoreResult<(Vec<MeteringRow>, Deficits)> {
    for _ in 0..=store.limits().conflict_retries {
        let seen = [
            generation(store, shared::metering_partition(day)).await?,
            generation(store, time_partition(NODE_METERING, day)).await?,
        ];
        let rows = store.ledger().list_metering(day).await?;
        let nodes = node_cells::read_metering(store, day).await?.node_sums()?;
        if !store
            .guards_hold(&predicates(&seen))
            .await
            .map_err(failure)?
        {
            continue;
        }
        let mut deficits = Deficits::new();
        let rows = with_meters(rows, &nodes, day, &mut deficits)?;
        return Ok((rows, deficits));
    }
    Err(changing())
}

/// The observation store when it keeps accounting (as today's readers decide), else `None`.
async fn observation_store(store: &Arc<CoreStore>) -> RecordStoreResult<Option<ObservationStore>> {
    if !ObservationStore::supports(store) {
        return Ok(None);
    }
    let observations = ObservationStore::open(store.clone()).map_err(observation_error)?;
    if !observations
        .has_accounting()
        .await
        .map_err(observation_error)?
    {
        return Ok(None);
    }
    Ok(Some(observations))
}

/// One read of a bucket-window through THE ONE READER (`correction_rows::read_ledger_cell`, step
/// C2): the frozen shared rows, every node's usage rows and every node's correction rows, as one
/// observation, not yet summed. A correction is seen in the same read as the usage it corrects,
/// so a hard limit never sees a refund before the bill or the reverse (designer point 4). Each
/// node-row family is ONE generation-pinned scan; the base is a separate read in another
/// namespace, so the reader PROVES it unchanged across those scans (`guards_hold` on the base
/// rows, every usage row and the correction partition's generation after the scans) rather than
/// assuming it frozen, and reads again while anything moved (join3 designer CHANGE 2): it never
/// mixes two generations into one total.
struct BucketRead {
    cell: LedgerCell,
}

impl BucketRead {
    async fn of(store: &CoreStore, bucket: &str, window: u64) -> RecordStoreResult<Self> {
        Ok(Self {
            cell: read_ledger_cell(store, bucket, window).await?,
        })
    }

    /// Every node's usage and correction rows, summed per cell (signed addends).
    fn node_sums(&self) -> RecordStoreResult<BTreeMap<UsageCell, i128>> {
        self.cell.node_sums()
    }

    /// The base with `sums` (node rows already summed across the nodes wanted) added.
    fn with(
        &self,
        sums: &BTreeMap<UsageCell, i128>,
        deficits: &mut Deficits,
    ) -> RecordStoreResult<(UsageLedger, UsageLedger)> {
        with_node_sums(&self.cell.base_plain, &self.cell.base_dated, sums, deficits)
    }
}

/// A node row's era: `None` for the undated legacy-zero cohort (the empty tag), else the tag,
/// which must be a canonical dated cohort exactly as `cohort_tag` renders it.
fn node_era(tag: &str) -> RecordStoreResult<Option<&str>> {
    if tag.is_empty() {
        return Ok(None);
    }
    match parse_cohort_tag(tag) {
        Ok(Some(cohort)) if cohort != BudgetEra::from(0) && cohort_tag(cohort) == tag => {
            Ok(Some(tag))
        }
        _ => Err(corrupt_era()),
    }
}

/// A reader row's lanes in today's order: the base's lanes (each at scale 6), then each lane and
/// unit a non-zero node row names, in the order the rows name them (as today's flush adds them);
/// counts are filled from the segment totals ([`Shape::filled`]).
struct Shape(Vec<LaneTokens>);

impl Shape {
    fn of(base: &[LaneTokens]) -> RecordStoreResult<Self> {
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request: one copy of one row's base lanes (the configured lanes of the cell) and one owned error text on a bad scale"
            )
        )]
        let mut lanes = base.to_vec();
        for row in &mut lanes {
            if row.scale != COUNT_SCALE {
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request: one copy of one row's base lanes (the configured lanes of the cell) and one owned error text on a bad scale"
                    )
                )]
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_macros,
                        reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request: one copy of one row's base lanes (the configured lanes of the cell) and one owned error text on a bad scale"
                    )
                )]
                row.normalize_scale6()
                    .map_err(|error| RecordStoreError::from(format!("usage row scale: {error}")))?;
            }
        }
        Ok(Self(lanes))
    }

    /// Name `unit` on `lane` (added at 0 when new).
    fn name(&mut self, lane: &str, unit: &str) {
        let at = match self.0.iter().position(|row| row.lane == lane) {
            Some(at) => at,
            None => {
                self.0.push(LaneTokens {
                    scale: COUNT_SCALE,
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_methods,
                            reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request: one owned lane and unit name per lane and unit the stored rows of one bucket-window name"
                        )
                    )]
                    lane: lane.to_owned(),
                    usage_units: BTreeMap::new(),
                });
                self.0.len() - 1
            }
        };
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request: one owned lane and unit name per lane and unit the stored rows of one bucket-window name"
            )
        )]
        self.0[at].usage_units.entry(unit.to_owned()).or_insert(0);
    }

    /// Every named count set to its summed segment total (`totals`, by lane and unit); a count no
    /// segment maps to keeps its base value (a dated entry hydrate does not read as a segment).
    fn filled(mut self, totals: &BTreeMap<(String, String), i128>) -> Vec<LaneTokens> {
        for ((lane, unit), total) in totals {
            if *total != 0 {
                self.name(lane, unit);
            }
        }
        for row in &mut self.0 {
            let lane = row.lane.clone();
            for (unit, count) in &mut row.usage_units {
                if let Some(total) = totals.get(&(lane.clone(), unit.clone())) {
                    *count = *total;
                }
            }
        }
        self.0
    }
}

fn add_to<K: Ord>(map: &mut BTreeMap<K, i128>, key: K, by: i128) -> RecordStoreResult<()> {
    let slot = map.entry(key).or_default();
    *slot = slot.checked_add(by).ok_or_else(overflow)?;
    Ok(())
}

/// A whole counter's reader total: the frozen base and its node addends, summed and read once
/// ([`checked_total`]); below zero reads as 0 with its deficit noted under `at`.
fn whole_total(
    base: u64,
    addends: &[i128],
    at: DeficitAt,
    deficits: &mut Deficits,
) -> RecordStoreResult<u64> {
    let mut all = Vec::with_capacity(addends.len() + 1);
    all.push(i128::from(base));
    all.extend_from_slice(addends);
    u64::try_from(note(deficits, at, checked_total(&all)?)?).map_err(|_| overflow())
}

fn whole(base: u64, add: i128) -> RecordStoreResult<u64> {
    let total = i128::from(base).checked_add(add).ok_or_else(overflow)?;
    if total < 0 {
        return Err(negative());
    }
    u64::try_from(total).map_err(|_| overflow())
}

/// The shared rows' shapes with summed node rows added, read through THE ONE CLAMP
/// ([`segment_totals`]): every reader cell is the SUM OF ITS CLAMPED SEGMENTS, never clamped
/// again (join3 designer 1A BLOCKER 1). The plain row's whole counters and lanes sum every era;
/// the dated row carries each dated era under its stored lane name (the fee base as
/// `ERA_FEE_UNIT` micro-units, units under `cohort_lane`); the dated row's own whole counters are
/// kept as stored. Nothing is added when no node row exists, so a shared-only store reads back
/// byte for byte. Read back as a cell (`durable_cell`), the rows are exactly the segment totals:
/// the cold read ([`others_and_own`]) and this facade read one total.
pub(crate) fn with_node_sums(
    plain: &UsageLedger,
    dated: &UsageLedger,
    sums: &BTreeMap<UsageCell, i128>,
    deficits: &mut Deficits,
) -> RecordStoreResult<(UsageLedger, UsageLedger)> {
    let Some(scope) = sums.keys().next() else {
        return Ok((plain.clone(), dated.clone()));
    };
    let totals = segment_totals(&scope.bucket, scope.window, plain, dated, sums, deficits)?;
    // The lanes and units today's shape names, in today's order.
    let mut lanes = Shape::of(&plain.lanes)?;
    let mut eras = Shape::of(&dated.lanes)?;
    for (cell, count) in sums {
        if *count == 0 {
            continue;
        }
        let era = node_era(&cell.era)?;
        match &cell.counter {
            Counter::Requests => {}
            Counter::BillableRequests => {
                if let Some(tag) = era {
                    eras.name(tag, ERA_FEE_UNIT);
                }
            }
            Counter::Unit(unit) => {
                lanes.name(&cell.lane, unit);
                if let Some(tag) = era {
                    {
                        #[cfg_attr(
                            not(test),
                            expect(
                                clippy::disallowed_methods,
                                reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request: one owned lane and unit name per lane and unit the stored rows of one bucket-window name (the configured lanes, units and eras)"
                            )
                        )]
                        #[cfg_attr(
                            not(test),
                            expect(
                                clippy::disallowed_macros,
                                reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request: one owned lane and unit name per lane and unit the stored rows of one bucket-window name (the configured lanes, units and eras)"
                            )
                        )]
                        eras.name(&format!("{tag}{ERA_LANE_SEP}{}", cell.lane), unit)
                    };
                }
            }
        }
    }
    // Every reader cell: the sum of its clamped segments.
    let (mut requests, mut billable) = (0i128, 0i128);
    let mut plain_units: BTreeMap<(String, String), i128> = BTreeMap::new();
    let mut dated_units: BTreeMap<(String, String), i128> = BTreeMap::new();
    for (segment, total) in &totals {
        let total = *total;
        match segment {
            Segment::Requests => {
                requests = requests.checked_add(total).ok_or_else(overflow)?;
            }
            Segment::Fee { era } => {
                billable = billable.checked_add(total).ok_or_else(overflow)?;
                if let Some(tag) = era {
                    let micros = total.checked_mul(MICROS).ok_or_else(overflow)?;
                    add_to(
                        &mut dated_units,
                        {
                            #[cfg_attr(
                                not(test),
                                expect(
                                    clippy::disallowed_methods,
                                    reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request: one owned lane and unit name per lane and unit the stored rows of one bucket-window name (the configured lanes, units and eras)"
                                )
                            )]
                            (tag.clone(), ERA_FEE_UNIT.to_owned())
                        },
                        micros,
                    )?;
                }
            }
            Segment::Unit { lane, unit, era } => {
                add_to(&mut plain_units, (lane.clone(), unit.clone()), total)?;
                if let Some(tag) = era {
                    add_to(
                        &mut dated_units,
                        {
                            #[cfg_attr(
                                not(test),
                                expect(
                                    clippy::disallowed_methods,
                                    reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request: one owned lane and unit name per lane and unit the stored rows of one bucket-window name (the configured lanes, units and eras)"
                                )
                            )]
                            #[cfg_attr(
                                not(test),
                                expect(
                                    clippy::disallowed_macros,
                                    reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request: one owned lane and unit name per lane and unit the stored rows of one bucket-window name (the configured lanes, units and eras)"
                                )
                            )]
                            (format!("{tag}{ERA_LANE_SEP}{lane}"), unit.clone())
                        },
                        total,
                    )?;
                }
            }
        }
    }
    let plain = UsageLedger {
        requests: u64::try_from(requests).map_err(|_| overflow())?,
        billable_requests: u64::try_from(billable).map_err(|_| overflow())?,
        lanes: lanes.filled(&plain_units),
    };
    let dated = UsageLedger {
        requests: dated.requests,
        billable_requests: dated.billable_requests,
        lanes: eras.filled(&dated_units),
    };
    Ok((plain, dated))
}

/// One metering identity's summed node counters.
#[derive(Default)]
struct MeterSum {
    requests: i128,
    billable: i128,
    units: BTreeMap<String, i128>,
}

type MeterId = (String, String, String, u64, String, String);

fn with_meters(
    mut rows: Vec<MeteringRow>,
    nodes: &BTreeMap<MeterCell, i128>,
    day: u64,
    deficits: &mut Deficits,
) -> RecordStoreResult<Vec<MeteringRow>> {
    if nodes.is_empty() {
        return Ok(rows);
    }
    let mut sums: BTreeMap<MeterId, MeterSum> = BTreeMap::new();
    for (cell, total) in nodes {
        let id = (
            cell.key_id.clone(),
            cell.lane.clone(),
            cell.provider.clone(),
            cell.priced_from_ms,
            cell.key_group_at_use.clone(),
            cell.pricing_version.clone(),
        );
        let sum = sums.entry(id).or_default();
        let slot = match &cell.counter {
            Counter::Requests => &mut sum.requests,
            Counter::BillableRequests => &mut sum.billable,
            Counter::Unit(unit) => sum.units.entry(unit.clone()).or_default(),
        };
        *slot = slot.checked_add(*total).ok_or_else(overflow)?;
    }
    for ((key_id, lane, provider, priced_from_ms, group, version), sum) in sums {
        let at = rows.iter().position(|row| {
            row.pricing.is_none()
                && row.key_id == key_id
                && row.lane == lane
                && row.provider == provider
                && row.priced_from_ms == priced_from_ms
                && row.key_group_at_use == group
                && row.pricing_version == version
        });
        let any = sum.requests != 0 || sum.billable != 0 || sum.units.values().any(|n| *n != 0);
        let row = match at {
            Some(at) => &mut rows[at],
            None if !any => continue,
            None => {
                rows.push(MeteringRow {
                    pricing: None,
                    scale: COUNT_SCALE,
                    key_id,
                    lane,
                    provider,
                    requests: 0,
                    billable_requests: 0,
                    key_group_at_use: group,
                    pricing_version: version,
                    priced_from_ms,
                    usage_units: BTreeMap::new(),
                });
                let last = rows.len() - 1;
                &mut rows[last]
            }
        };
        if row.scale != COUNT_SCALE {
            return Err(RecordStoreError::fixed(
                "metering row is not at the exact scale",
            ));
        }
        let cell = |counter: Counter| {
            DeficitAt::Meter(MeterCell {
                day,
                key_id: row.key_id.clone(),
                lane: row.lane.clone(),
                provider: row.provider.clone(),
                priced_from_ms: row.priced_from_ms,
                key_group_at_use: row.key_group_at_use.clone(),
                pricing_version: row.pricing_version.clone(),
                counter,
            })
        };
        let (at_requests, at_billable) = (cell(Counter::Requests), cell(Counter::BillableRequests));
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request: one bucket-day's metering rows, at most one per configured key, lane and provider metered that day, ordered once per read"
            )
        )]
        let at_units: Vec<(String, i128, DeficitAt)> = sum
            .units
            .into_iter()
            .filter(|(_, count)| *count != 0)
            .map(|(unit, count)| {
                let at = cell(Counter::Unit(unit.clone()));
                (unit, count, at)
            })
            .collect();
        row.requests = whole_total(row.requests, &[sum.requests], at_requests, deficits)?;
        row.billable_requests = whole_total(
            row.billable_requests,
            &[sum.billable],
            at_billable,
            deficits,
        )?;
        for (unit, count, at) in at_units {
            let slot = row.usage_units.entry(unit).or_default();
            *slot = note(deficits, at, checked_total(&[*slot, count])?)?;
        }
    }
    // `list_metering`'s order.
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request: one bucket-day's metering rows, at most one per configured key, lane and provider metered that day, ordered once per read"
        )
    )]
    rows.sort_by(|a, b| {
        (
            &a.key_id,
            &a.lane,
            &a.provider,
            a.priced_from_ms,
            &a.key_group_at_use,
            &a.pricing_version,
            a.pricing.as_ref().map(|pricing| pricing.identity()),
        )
            .cmp(&(
                &b.key_id,
                &b.lane,
                &b.provider,
                b.priced_from_ms,
                &b.key_group_at_use,
                &b.pricing_version,
                b.pricing.as_ref().map(|pricing| pricing.identity()),
            ))
    });
    Ok(rows)
}

/// Why boot hydration refused to open admission.
#[derive(Debug)]
pub enum HydrateRefusal {
    /// The journal node is zero or already owns rows: a restart must be a fresh journal node,
    /// whose own totals start empty (everything stored counts as another node's).
    NodeNotFresh(u64),
    /// A read or a stored row refused hydration (today's "budget hydration failed").
    Store(RecordStoreError),
}

impl std::fmt::Display for HydrateRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NodeNotFresh(node) => write!(
                f,
                "journal node {node} is not a fresh node: a restart must start empty"
            ),
            Self::Store(error) => write!(f, "budget hydration: {error}"),
        }
    }
}

impl From<RecordStoreError> for HydrateRefusal {
    fn from(error: RecordStoreError) -> Self {
        Self::Store(error)
    }
}

/// The cold-read selection policy. `refresh_ticks` bounds the staleness of a bucket no other rule
/// makes due (rule (d) of the module doc); zero is read as one (every tick).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColdReadPolicy {
    pub refresh_ticks: u64,
}

impl Default for ColdReadPolicy {
    /// One second at the default 100 ms interval.
    fn default() -> Self {
        Self { refresh_ticks: 10 }
    }
}

/// What one cold-read tick did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ColdTick {
    /// Facade reads made (at most one per tracked bucket).
    pub read: usize,
    /// Cells whose counts the read changed.
    pub merged: usize,
    /// Tracked buckets not due this tick.
    pub skipped: usize,
    /// Buckets whose read or merge failed; each keeps its previous view and is retried.
    pub failed: Vec<String>,
    /// Bucket-windows read this tick with a total below zero (read as 0): for the repair row.
    pub deficits: Vec<BucketDeficits>,
    /// The deficits THIS tick repaired (one signed correction row each, reported once as
    /// BUSBAR-8037). The switch's caller appends one admin audit line per entry when audit is on,
    /// through the path admin corrections use (ruling: no separate sink).
    pub repaired: Vec<BucketDeficits>,
}

/// The others' spend a cell already holds, as of the read that put it there. This node's own
/// correction totals the cell holds are kept beside it, per cell ([`shift_own_corrections`]): the
/// admin correction's early copy reaches them too, and it holds no `ColdReads`.
struct Seen {
    window: u64,
    others: BTreeMap<Segment, i128>,
    tick: u64,
    at_secs: u64,
    /// The cell instance the others went into (its live-admissions handle): a cell made again
    /// since (a sweep, a group reclaim) is another instance and holds none of them.
    /// `Weak::new()` when no cell was installed (FX-FLEET2: then no cell is "made again").
    cell: std::sync::Weak<LiveAdmissions>,
}

struct Tracked {
    period: String,
    seen: Option<Seen>,
}

/// This node's cold-read state: the budgeted buckets it tracks and, per bucket, the others'
/// spend its cell already holds. Built only by a successful [`GovState::hydrate_node_budgets`].
pub struct ColdReads {
    node: u64,
    tick: u64,
    buckets: BTreeMap<String, Tracked>,
    deficits: Vec<BucketDeficits>,
    /// What [`GovState::track_budgeted`] last tracked from: the cost scheme (held weakly, so its
    /// address is never reused while held), and the key cache's size and revision.
    budgeted: Option<(std::sync::Weak<crate::cost::CostBasis>, usize, u64)>,
}

impl ColdReads {
    /// The journal node whose own rows are excluded from "others".
    pub fn node(&self) -> u64 {
        self.node
    }

    /// The bucket-windows boot hydrate read with a total below zero (read as 0), for the first
    /// repair (ruling M10-REFUND-AFTER-CORRECTION).
    pub fn boot_deficits(&self) -> &[BucketDeficits] {
        &self.deficits
    }

    /// The buckets tracked.
    pub fn tracked(&self) -> usize {
        self.buckets.len()
    }

    /// Track a bucket budgeted after boot (a new key or group), read at its next tick.
    pub fn track(&mut self, bucket: &str, period: &str) {
        // Looked up before the id is copied: a tracked bucket costs no allocation per tick.
        if self.buckets.contains_key(bucket) {
            return;
        }
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "cold read tracking only (boot hydrate and track_budgeted on the tick): one owned bucket and period per configured budgeted bucket, copied when first tracked"
            )
        )]
        self.buckets.insert(
            bucket.to_owned(),
            Tracked {
                period: period.to_owned(),
                seen: None,
            },
        );
    }
}

/// A cell's counts per segment (`cur`), or its flushed watermarks (`flushed`). The fee base's
/// undated remainder is the billable total less the dated eras, as `FeeEras::split` reads it.
fn segments(cell: &BudgetCell, flushed: bool) -> RecordStoreResult<BTreeMap<Segment, i128>> {
    let mut out: BTreeMap<Segment, i128> = BTreeMap::new();
    let mut put = |segment: Segment, count: i128| -> RecordStoreResult<()> {
        if count != 0 {
            let slot = out.entry(segment).or_default();
            *slot = slot.checked_add(count).ok_or_else(overflow)?;
        }
        Ok(())
    };
    let (requests, billable, fees) = if flushed {
        (
            cell.flushed_requests,
            cell.flushed_billable_requests,
            &cell.flushed_fee_eras,
        )
    } else {
        (cell.requests, cell.billable_requests, &cell.fee_eras)
    };
    put(Segment::Requests, i128::from(requests))?;
    let mut dated = 0i128;
    for &(cohort, n) in fees.dated() {
        dated = dated.checked_add(i128::from(n)).ok_or_else(overflow)?;
        put(
            Segment::Fee {
                era: Some(cohort_tag(cohort)),
            },
            i128::from(n),
        )?;
    }
    put(Segment::Fee { era: None }, i128::from(billable) - dated)?;
    for lane in &cell.lanes {
        let cohort = lane.cohort();
        let era = (cohort != BudgetEra::from(0)).then(|| cohort_tag(cohort));
        let counts = if flushed { &lane.flushed } else { &lane.cur };
        for (unit, count) in counts {
            put(
                Segment::Unit {
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_methods,
                            reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request (and fleet_cap's cold-read merge): one owned lane name per lane of one cell, at most one per configured lane"
                        )
                    )]
                    lane: lane.lane.to_string(),
                    unit: unit.clone(),
                    era: era.clone(),
                },
                count.micros(),
            )?;
        }
    }
    Ok(out)
}

/// c12 (change c2): the per-segment change of a cell's counts from `before` to `after` (`None`,
/// or a cell older than `window`: nothing), as the fleet hook is shown a merge of the others.
/// `None`: a count cannot be read.
pub(crate) fn segment_change(
    before: Option<&BudgetCell>,
    after: Option<&BudgetCell>,
    window: u64,
) -> Option<BTreeMap<Segment, i128>> {
    let read = |cell: Option<&BudgetCell>| match cell.filter(|cell| cell.window_start >= window) {
        Some(cell) => segments(cell, false).ok(),
        None => Some(BTreeMap::new()),
    };
    difference(&read(before)?, &read(after)?).ok()
}

/// c12 (change c2): a cell of `window` counting, per segment, how far `net` reads below zero, and
/// nothing else. `None`: it cannot be built.
pub(crate) fn below_zero(window: u64, net: &BTreeMap<Segment, i128>) -> Option<BudgetCell> {
    let mut cell = BudgetCell::fresh(window);
    for (segment, count) in net.iter().filter(|(_, count)| **count < 0) {
        shift(&mut cell, segment, count.checked_neg()?).ok()?;
    }
    Some(cell)
}

/// `to - from`, non-zero entries only.
fn difference(
    from: &BTreeMap<Segment, i128>,
    to: &BTreeMap<Segment, i128>,
) -> RecordStoreResult<BTreeMap<Segment, i128>> {
    let mut out = BTreeMap::new();
    for (segment, count) in to {
        let change = count
            .checked_sub(from.get(segment).copied().unwrap_or(0))
            .ok_or_else(overflow)?;
        if change != 0 {
            out.insert(segment.clone(), change);
        }
    }
    for (segment, count) in from {
        if !to.contains_key(segment) && *count != 0 {
            out.insert(segment.clone(), count.checked_neg().ok_or_else(overflow)?);
        }
    }
    Ok(out)
}

fn cohort_of(era: Option<&String>) -> RecordStoreResult<BudgetEra> {
    match era {
        None => Ok(BudgetEra::from(0)),
        Some(tag) => match parse_cohort_tag(tag) {
            Ok(Some(cohort)) if cohort != BudgetEra::from(0) => Ok(cohort),
            _ => Err(corrupt_era()),
        },
    }
}

fn shift_count(
    counts: &mut BTreeMap<String, Count>,
    unit: &str,
    by: i128,
) -> RecordStoreResult<()> {
    let now = counts.get(unit).map_or(0, |count| count.micros());
    let next = now.checked_add(by).ok_or_else(overflow)?;
    if next < 0 {
        return Err(negative());
    }
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request: one owned unit name per shifted unit count, at most one per configured unit of the cell"
        )
    )]
    counts.insert(unit.to_owned(), Count::from_micros(next));
    Ok(())
}

fn shift_fee(
    eras: &FeeEras<BudgetEra>,
    cohort: BudgetEra,
    by: i128,
) -> RecordStoreResult<FeeEras<BudgetEra>> {
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request: one copy of one cell's dated era list (the configured rate-card eras of the window)"
        )
    )]
    let mut list = eras.dated().to_vec();
    match list.iter_mut().find(|(era, _)| *era == cohort) {
        Some((_, n)) => *n = whole(*n, by)?,
        None => list.push((cohort, whole(0, by)?)),
    }
    Ok(FeeEras::of(list))
}

/// Move one segment of a cell, its count and its flushed watermark together, so the cell's own
/// debt (`cur - flushed`) is unchanged.
fn shift(cell: &mut BudgetCell, segment: &Segment, by: i128) -> RecordStoreResult<()> {
    match segment {
        Segment::Requests => {
            cell.requests = whole(cell.requests, by)?;
            cell.flushed_requests = whole(cell.flushed_requests, by)?;
        }
        Segment::Fee { era } => {
            cell.billable_requests = whole(cell.billable_requests, by)?;
            cell.flushed_billable_requests = whole(cell.flushed_billable_requests, by)?;
            if era.is_some() {
                let cohort = cohort_of(era.as_ref())?;
                cell.fee_eras = shift_fee(&cell.fee_eras, cohort, by)?;
                cell.flushed_fee_eras = shift_fee(&cell.flushed_fee_eras, cohort, by)?;
            }
        }
        Segment::Unit { lane, unit, era } => {
            let cohort = cohort_of(era.as_ref())?;
            let at = cell
                .lanes
                .iter()
                .position(|row| *row.lane == **lane && row.cohort() == cohort);
            match at {
                Some(at) => {
                    let row = &mut cell.lanes[at];
                    shift_count(&mut row.cur, unit, by)?;
                    shift_count(&mut row.flushed, unit, by)?;
                    shift_count(&mut row.flushed_era, unit, by)?;
                }
                None => {
                    if by < 0 {
                        return Err(negative());
                    }
                    let counts = BTreeMap::from([(unit.clone(), Count::from_micros(by))]);
                    if let Some(row) = LaneCell::in_cohort(
                        Arc::from(lane.as_str()),
                        cohort,
                        counts.clone(),
                        counts.clone(),
                        counts,
                    ) {
                        cell.lanes.push(row);
                    }
                }
            }
        }
    }
    Ok(())
}

/// A node row's segment: the B1 cell segment its counter and era name.
fn segment_of(cell: &UsageCell) -> RecordStoreResult<Segment> {
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request: one owned era tag per stored row, and node_era admits only a canonical cohort tag (cohort_tag of a parsed BudgetEra), so the copy is one formatted era number"
        )
    )]
    let era = node_era(&cell.era)?.map(str::to_owned);
    Ok(match &cell.counter {
        Counter::Requests => Segment::Requests,
        Counter::BillableRequests => Segment::Fee { era },
        Counter::Unit(unit) => Segment::Unit {
            lane: cell.lane.clone(),
            unit: unit.clone(),
            era,
        },
    })
}

/// [`others_and_own`] without this node's own correction totals.
#[cfg(test)]
async fn others_of(
    store: &CoreStore,
    bucket: &str,
    window: u64,
    node: u64,
) -> RecordStoreResult<(BTreeMap<Segment, i128>, BTreeMap<Segment, i128>, Deficits)> {
    let (others, _, total, deficits) = others_and_own(store, bucket, window, node).await?;
    Ok((others, total, deficits))
}

/// One cold read of a bucket-window, per SEGMENT of the cell (designer 1 CHANGE 3), through THE
/// ONE CLAMP ([`segment_totals`], the same function the facade reads through: join3 designer 1A
/// BLOCKER 1): the TOTAL per segment is the frozen base plus every node's rows, clamped ONCE at
/// zero (its deficit noted under [`segment_at`]); this node's own rows are never in the others:
/// the others the cell takes are that total less the own rows, so own + others is always the
/// total and no merge ever shifts a segment below zero.
///
/// SW-CORR round 3: beside the others, THIS node's own correction totals per segment (its
/// correction rows, admin corrections and below-zero repairs alike): no accrual of this node ever
/// put them in its cell, so the merge shifts the cell by their change ([`shift_own_corrections`]).
async fn others_and_own(
    store: &CoreStore,
    bucket: &str,
    window: u64,
    node: u64,
) -> RecordStoreResult<(
    BTreeMap<Segment, i128>,
    BTreeMap<Segment, i128>,
    BTreeMap<Segment, i128>,
    Deficits,
)> {
    let read = BucketRead::of(store, bucket, window).await?;
    let mut corrections: BTreeMap<Segment, i128> = BTreeMap::new();
    for (cell, count) in read.cell.own_corrections(node) {
        add_to(&mut corrections, segment_of(&cell)?, count)?;
    }
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request: one sweep of one bucket-window's correction totals, at most one entry per segment of the cell"
        )
    )]
    corrections.retain(|_, count| *count != 0);
    // This node's own rows (usage AND correction rows: its own committed counts) per segment.
    let mut own: BTreeMap<Segment, i128> = BTreeMap::new();
    for (cell, count) in read.cell.own(node)? {
        add_to(&mut own, segment_of(&cell)?, count)?;
    }
    let mut deficits = Deficits::new();
    let totals = segment_totals(
        bucket,
        window,
        &read.cell.base_plain,
        &read.cell.base_dated,
        &read.node_sums()?,
        &mut deficits,
    )?;
    let mut total = BTreeMap::new();
    let mut others = BTreeMap::new();
    for (segment, value) in totals {
        let mine = own.get(&segment).copied().unwrap_or(0);
        let theirs = value.checked_sub(mine).ok_or_else(overflow)?;
        if value != 0 {
            total.insert(segment.clone(), value);
        }
        if theirs != 0 {
            others.insert(segment, theirs);
        }
    }
    Ok((others, corrections, total, deficits))
}

/// Whether `cell` can still hold the others `from` describes. Hydrate and every merge put the
/// others' spend into the flushed watermarks, and after the switch nothing else moves them, so a
/// cell holding others has a non-empty flushed side; a cell dropped by the sweep and made again by
/// admission has an empty one and gets the whole of the others' spend. A cell made again is also
/// told apart by its instance (`Seen::cell`), which `merge_others` checks first.
fn holds(cell: &BudgetCell, from: &BTreeMap<Segment, i128>) -> RecordStoreResult<bool> {
    Ok(from.is_empty() || !segments(cell, true)?.is_empty())
}

/// This node's own correction totals one cell instance holds of one window (SW-CORR round 3).
struct OwnHeld {
    /// The cell instance: its live-admissions handle, made with the cell and kept by a roll and by
    /// every clone, never shared with another cell. Held weakly, so the address is never reused
    /// while the entry lives; a dropped cell's entry is let go.
    cell: std::sync::Weak<LiveAdmissions>,
    window: u64,
    totals: BTreeMap<Segment, i128>,
}

/// THE OWN CORRECTIONS EACH CELL HOLDS, beside the others' spend each cold read remembers
/// (`Seen`). Per cell instance, not per bucket: a cell the sweep dropped and admission made again,
/// or a cell that rolled to a later window, holds none (so it takes the whole totals at the next
/// merge), exactly. Touched only under the cell's shard write lock (lock order: shard, then this),
/// by the cold read's merge and by the admin correction's early copy; never on the request path.
static OWN_HELD: std::sync::Mutex<Vec<OwnHeld>> = std::sync::Mutex::new(Vec::new());

fn own_held_lock() -> std::sync::MutexGuard<'static, Vec<OwnHeld>> {
    OWN_HELD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn is_cell(entry: &OwnHeld, cell: &BudgetCell) -> bool {
    std::ptr::eq(entry.cell.as_ptr(), Arc::as_ptr(&cell.live))
}

/// The own correction totals `cell` holds of its current window (none when unrecorded).
fn own_held(cell: &BudgetCell) -> BTreeMap<Segment, i128> {
    own_held_lock()
        .iter()
        .find(|entry| is_cell(entry, cell) && entry.window == cell.window_start)
        .map(|entry| entry.totals.clone())
        .unwrap_or_default()
}

/// What a shifted cell holds of this node's own corrections: recorded by [`Self::keep`] once the
/// shifted cell is installed (under the same shard write lock), never before, so a merge refused
/// after the shift records nothing.
#[must_use = "recorded only by keep(), once the shifted cell is installed"]
pub(crate) struct OwnShift {
    cell: std::sync::Weak<LiveAdmissions>,
    window: u64,
    totals: BTreeMap<Segment, i128>,
}

impl OwnShift {
    /// `cell` (as installed) holds `totals` of its window.
    fn of(cell: &BudgetCell, totals: &BTreeMap<Segment, i128>) -> Self {
        Self {
            cell: Arc::downgrade(&cell.live),
            window: cell.window_start,
            totals: totals.clone(),
        }
    }

    /// Record it: the cell's entry is replaced (any earlier window of it goes), and every entry of
    /// a dropped cell is let go.
    pub(crate) fn keep(self) {
        let mut held = own_held_lock();
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request: one sweep of the own-held list, at most one entry per live budgeted cell of the configured buckets"
            )
        )]
        held.retain(|entry| {
            entry.cell.strong_count() != 0 && !std::ptr::eq(entry.cell.as_ptr(), self.cell.as_ptr())
        });
        if !self.totals.is_empty() {
            held.push(OwnHeld {
                cell: self.cell,
                window: self.window,
                totals: self.totals,
            });
        }
    }
}

/// Where the own correction totals a cell must hold come from.
#[derive(Clone, Copy)]
pub(crate) enum OwnTotals<'a> {
    /// A cold read's: every own correction total of the bucket-window (absent: zero).
    Read(&'a BTreeMap<Segment, i128>),
    /// The admin correction's EARLY COPY: the absolute totals of the own correction rows it just
    /// committed in the cell's bucket-window (only the rows it touched; the others are kept).
    Committed(&'a BTreeMap<UsageCell, i128>),
}

/// THE ONE SHIFT of this node's own correction totals into its cell (SW-CORR round 3, designer
/// 1A-switch 16:22 RULE). No accrual of this node puts a correction in its cell, so the cell is
/// shifted by the CHANGE of the totals it holds ([`own_held`]) to `totals`, as the others' spend
/// is: its count and its flushed watermarks together (a correction is never this node's debt).
/// The merge passes what it read; the admin correction passes what it committed (an early copy
/// the next merge then finds already held: never counted twice, and a correction whose reply was
/// lost, or that found no cell of its window, reaches the cell at the next merge). The caller
/// installs the shifted cell and then [`OwnShift::keep`]s the answer, under one shard write lock.
///
/// A watermark is never taken below zero: a correction of counts committed but not yet
/// acknowledged in this cell stops it at zero (the cell's own debt then reads less, and the
/// acknowledgement sets it to the count). The count stops at zero too: only a cell that does not
/// hold this node's committed counts (made again by admission after the sweep dropped it) can hold
/// less than a refund lowers, and refusing would stop every later merge of the others' spend.
pub(crate) fn shift_own_corrections(
    cell: &mut BudgetCell,
    totals: OwnTotals<'_>,
) -> RecordStoreResult<OwnShift> {
    let from = own_held(cell);
    let mut to = match totals {
        OwnTotals::Read(read) => read.clone(),
        OwnTotals::Committed(rows) => {
            let mut to = from.clone();
            for (row, total) in rows {
                if row.window != cell.window_start {
                    return Err(RecordStoreError::fixed(
                        "a committed correction names another window than the cell's",
                    ));
                }
                to.insert(segment_of(row)?, *total);
            }
            to
        }
    };
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request: one sweep of one cell's own correction totals, at most one entry per segment of the cell"
        )
    )]
    to.retain(|_, count| *count != 0);
    for (segment, by) in difference(&from, &to)? {
        shift_own(cell, &segment, by)?;
    }
    Ok(OwnShift::of(cell, &to))
}

/// Move one segment of a cell by an own correction: its count and its flushed watermarks together,
/// each stopped at zero (see [`shift_own_corrections`]).
fn shift_own(cell: &mut BudgetCell, segment: &Segment, by: i128) -> RecordStoreResult<()> {
    let Segment::Unit { lane, unit, era } = segment else {
        return shift(cell, segment, by);
    };
    let cohort = cohort_of(era.as_ref())?;
    let Some(at) = cell
        .lanes
        .iter()
        .position(|row| *row.lane == **lane && row.cohort() == cohort)
    else {
        // No lane: nothing of it to lower; a raise makes it.
        return if by > 0 {
            shift(cell, segment, by)
        } else {
            Ok(())
        };
    };
    let row = &mut cell.lanes[at];
    for counts in [&mut row.cur, &mut row.flushed, &mut row.flushed_era] {
        let now = counts.get(unit).map_or(0, |count| count.micros());
        let next = now.checked_add(by).ok_or_else(overflow)?.max(0);
        counts.insert(unit.clone(), Count::from_micros(next));
    }
    Ok(())
}

impl GovState {
    /// THE BUCKETS BUDGETED AFTER BOOT (designer 1A-SWITCH bar 2): track every budgeted bucket the
    /// cost scheme `cost` and this node's key cache name ([`ColdReads::track`]), by the rule boot
    /// hydrate tracks them (`state_hydration_buckets`: every key's own bucket, every group bucket),
    /// so a group or key budgeted after boot is read fleet-wide from the next cold read, not per
    /// node until a restart. The cold-read loop calls it before each `cold_read_tick`, with the
    /// cost scheme of the generation this governance serves. In memory, no store call; the key
    /// cache is copied only when the cost scheme, or the cache's size or revision, changed since
    /// the last call, so an unchanged tick costs one read lock. Answers how many buckets it newly
    /// tracked.
    pub fn track_budgeted(
        &self,
        reads: &mut ColdReads,
        cost: &Arc<crate::cost::CostBasis>,
    ) -> usize {
        let keys: Vec<crate::governance::VirtualKey> = {
            let caches = self.caches.read().unwrap_or_else(|p| p.into_inner());
            let (size, revision) = (caches.by_id.len(), caches.revision);
            let unchanged = reads.budgeted.as_ref().is_some_and(|(basis, was, at)| {
                std::ptr::eq(basis.as_ptr(), Arc::as_ptr(cost)) && *was == size && *at == revision
            });
            if unchanged {
                return 0;
            }
            reads.budgeted = Some((Arc::downgrade(cost), size, revision));
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "cold read tick only (durability loop, before each cold_read_tick): copies the key cache only when the cost scheme or the cache changed; one key per configured key"
                )
            )]
            caches
                .by_id
                .values()
                .map(|key| key.as_ref().clone())
                .collect()
        };
        let tracked = reads.buckets.len();
        let buckets = crate::off_path::governance::state::state_hydration_buckets(&keys, cost);
        for (bucket, period, _) in buckets {
            reads.track(&bucket, period);
        }
        reads.buckets.len() - tracked
    }

    /// BOOT HYDRATE over the new layout (replaces `hydrate_budgets_async` at the switch). For each
    /// budgeted bucket at its current window, the facade total (everything stored counts as
    /// others': `node` is a fresh journal node, so its own totals start empty) seeded into the
    /// in-memory cell exactly as today's hydrate seeds it. The pre-release custody refusal
    /// (BUSBAR-9029) is root boot's, before the journal opens (module doc, BOOT ORDER step 2): it
    /// is not repeated here. The `ColdReads` returned is the tick's state; on `Err` no cell
    /// was installed by the refusal and admission must not open.
    pub async fn hydrate_node_budgets(
        &self,
        cost: &crate::cost::CostBasis,
        node: u64,
        now: u64,
    ) -> Result<ColdReads, HydrateRefusal> {
        if node == 0 {
            return Err(HydrateRefusal::NodeNotFresh(node));
        }
        let keys = self.core_store()?.identity().list_keys().await?;
        let buckets = crate::off_path::governance::state::state_hydration_buckets(&keys, cost);
        let mut reads = ColdReads {
            node,
            tick: 0,
            buckets: BTreeMap::new(),
            deficits: Vec::new(),
            budgeted: None,
        };
        for (bucket_id, period, group) in buckets {
            let window = budget_window(period, now);
            let read = BucketRead::of(&self.core, &bucket_id, window).await?;
            if read.cell.holds_rows_of(node) {
                return Err(HydrateRefusal::NodeNotFresh(node));
            }
            let mut deficits = Deficits::new();
            let (plain, dated) = read.with(&read.node_sums()?, &mut deficits)?;
            if !deficits.is_empty() {
                reads.deficits.push(BucketDeficits {
                    bucket: bucket_id.clone(),
                    window,
                    deficits,
                });
            }
            self.observed_as_today(&bucket_id, window).await?;
            let mut cell = durable_cell(&bucket_id, plain, dated, window)?;
            let installed = cell.requests != 0 || !cell.lanes.is_empty();
            reads.buckets.insert(
                bucket_id.clone(),
                Tracked {
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_methods,
                            reason = "boot hydrate only (once per boot): one owned period per budgeted bucket of the configured cost scheme"
                        )
                    )]
                    period: period.to_owned(),
                    seen: Some(Seen {
                        window,
                        others: segments(&cell, false)?,
                        tick: 0,
                        at_secs: now,
                        // FX-FLEET2: no instance when none is installed, so the cell admission
                        // makes first is never read as one made again.
                        cell: if installed {
                            Arc::downgrade(&cell.live)
                        } else {
                            std::sync::Weak::new()
                        },
                    }),
                },
            );
            if !installed {
                continue;
            }
            cell.last_touch = now;
            let mut cells = self.budget.write(&bucket_id);
            if let Some(group) = group {
                cell.group_owners.insert(group);
            }
            if let Some(previous) = cells.get(bucket_id.as_str()) {
                if previous.dirty {
                    return Err(HydrateRefusal::Store(RecordStoreError(
                        "budget hydration has unresolved raw usage custody".into(),
                    )));
                }
                cell.group_owners
                    .extend(previous.group_owners.iter().cloned());
            }
            crate::governance::sharded::put(&mut cells, &bucket_id, cell);
        }
        Ok(reads)
    }

    /// Today's hydrate reads (and caches) each bucket's observation total under its claim; kept.
    async fn observed_as_today(&self, bucket: &str, window: u64) -> RecordStoreResult<BudgetTotal> {
        let Some(observations) = observation_store(&self.core).await? else {
            return Ok(BudgetTotal::default());
        };
        let id = crate::plane_driver::observation_budget_id(bucket, window);
        let _claim = self.observation_claims.claim_async(id.clone()).await;
        let total = observations.budget(&id).await.map_err(observation_error)?;
        self.cache_observation_total(bucket, window, total.clone());
        Ok(total)
    }

    /// THE PER-TICK COLD READ of other nodes' spend (soft budgets). Reads each tracked bucket's
    /// current window when it is due (module doc: unread this window, touched here since its last
    /// read, `near_cap(bucket, window)`, or `policy.refresh_ticks` old), at most once, and merges
    /// the others' spend into the cell without touching this node's own counts. Then every bucket-window
    /// that read below zero (this tick, or at boot on the first tick) is repaired once
    /// (`correction_rows::repair_below_zero`, ruling M10-REFUND-AFTER-CORRECTION): the node whose
    /// repair lands reports each deficit once (BUSBAR-8037) and lists it in [`ColdTick::repaired`].
    ///
    /// BOUND (join3 designer 1A ALSO; the cap, if any, is the switch's): the buckets are read
    /// SERIALLY, so one tick costs at most `tracked()` facade reads plus one repair per
    /// bucket-window that read below zero, each read at most `conflict_retries + 1` attempts of
    /// (one generation probe per partition, two point reads, two prefix scans, one guard check).
    /// Nothing here is per request; a tick over many tracked buckets delays the next tick, never
    /// an admission.
    pub async fn cold_read_tick(
        &self,
        reads: &mut ColdReads,
        policy: ColdReadPolicy,
        near_cap: impl Fn(&str, u64) -> bool,
        now: u64,
    ) -> ColdTick {
        reads.tick += 1;
        let (tick_no, node) = (reads.tick, reads.node);
        let mut tick = ColdTick::default();
        for (bucket, tracked) in &mut reads.buckets {
            let window = budget_window(&tracked.period, now);
            let touched = {
                let cells = self.budget.read(bucket);
                cells.get(bucket.as_str()).map(|cell| cell.last_touch)
            };
            let seen = tracked.seen.as_ref().filter(|seen| seen.window == window);
            let due = match seen {
                None => true,
                Some(seen) => {
                    touched.is_some_and(|touch| touch >= seen.at_secs)
                        || near_cap(bucket.as_str(), window)
                        || tick_no.saturating_sub(seen.tick) >= policy.refresh_ticks.max(1)
                }
            };
            if !due {
                tick.skipped += 1;
                continue;
            }
            tick.read += 1;
            let read = others_and_own(&self.core, bucket, window, node).await;
            let from = seen.map(|seen| (&seen.others, &seen.cell));
            let merged = read.and_then(|(others, own, total, deficits)| {
                if !deficits.is_empty() {
                    tick.deficits.push(BucketDeficits {
                        bucket: bucket.clone(),
                        window,
                        deficits,
                    });
                }
                let merged = self.merge_others(bucket, window, from, &others, &own, &total, now)?;
                Ok((merged, others))
            });
            match merged {
                Ok((Some((changed, cell)), others)) => {
                    if changed {
                        tick.merged += 1;
                    }
                    tracked.seen = Some(Seen {
                        window,
                        others,
                        tick: tick_no,
                        at_secs: now,
                        cell,
                    });
                }
                // The cell is ahead of this tick's window: nothing merged, nothing remembered.
                Ok((None, _)) => {}
                Err(error) => {
                    tracing::warn!(%bucket, %error, "cold read: other nodes' spend not merged; retried next tick");
                    tick.failed.push(bucket.clone());
                }
            }
        }
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "cold read tick only (durability loop): the due buckets, at most one per tracked budgeted bucket of the configured cost scheme, ordered once per tick"
            )
        )]
        let mut due: Vec<(String, u64)> = tick
            .deficits
            .iter()
            .map(|found| (found.bucket.clone(), found.window))
            .collect();
        if tick_no == 1 {
            due.extend(
                reads
                    .deficits
                    .iter()
                    .map(|found| (found.bucket.clone(), found.window)),
            );
        }
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "cold read tick only (durability loop): the due buckets, at most one per tracked budgeted bucket of the configured cost scheme, ordered once per tick"
            )
        )]
        due.sort();
        due.dedup();
        for (bucket, window) in due {
            match repair_below_zero(&self.core, node, &bucket, window).await {
                Ok(repaired) if repaired.is_empty() => {}
                Ok(repaired) => {
                    for (at, deficit) in &repaired {
                        tracing::warn!(
                            %bucket,
                            window,
                            ?at,
                            "{}",
                            node_cells::negative_total_report(*deficit)
                        );
                    }
                    tick.repaired.push(BucketDeficits {
                        bucket,
                        window,
                        deficits: repaired,
                    });
                }
                Err(error) => {
                    tracing::warn!(%bucket, %error, "below-zero repair not landed; retried when read again");
                    tick.failed.push(bucket);
                }
            }
        }
        tick
    }

    /// Replace the others a cell holds (`from`, as last merged into the cell instance it names) by
    /// `to`. With no cell yet, the bucket-window's whole committed `total` is installed (this
    /// node's committed rows too, as hydrate installs them). `Ok(None)`: the cell is on a later
    /// window than `window`. `Ok(Some((changed, cell)))` otherwise, `cell` the instance now
    /// holding the others (dangling: none). All or nothing. A cell made again since `from` (another
    /// instance) holds none of it and takes the whole of `to`, and this node's own committed rows
    /// of the window it lacks (FX-FLEET2, as hydrate seeds a cell). This node's own correction totals
    /// `own` (in `total` too) are shifted in by [`shift_own_corrections`], the one shift they have.
    fn merge_others(
        &self,
        bucket: &str,
        window: u64,
        from: Option<(&BTreeMap<Segment, i128>, &std::sync::Weak<LiveAdmissions>)>,
        to: &BTreeMap<Segment, i128>,
        own: &BTreeMap<Segment, i128>,
        total: &BTreeMap<Segment, i128>,
        now: u64,
    ) -> RecordStoreResult<Option<(bool, std::sync::Weak<LiveAdmissions>)>> {
        let none = BTreeMap::new();
        let mut cells = self.budget.write(bucket);
        if cells.get(bucket).is_none() {
            if total.is_empty() {
                if self.fleet.enabled() {
                    // FX-FLEET2: the store holds nothing for the window and no cell is installed.
                    // A live lease last measured the others as merged (`from`); they are gone, so
                    // its base moves by their fall, and it measures "no cell" from here on.
                    let before = measured(
                        BudgetCell::fresh(window),
                        from.map_or(&none, |(from, _)| from),
                    )?;
                    self.fleet
                        .others_merged(bucket, window, Some(&before), None);
                }
                return Ok(Some((false, std::sync::Weak::new())));
            }
            let mut cell = BudgetCell::fresh(window);
            for (segment, by) in total {
                shift(&mut cell, segment, *by)?;
            }
            if segments(&cell, false)?.values().any(|count| *count < 0) {
                return Err(negative());
            }
            cell.last_touch = now;
            // `total` holds this node's own correction totals: the new cell holds them.
            let held = OwnShift::of(&cell, own);
            let instance = Arc::downgrade(&cell.live);
            if self.fleet.enabled() {
                // SW-FLEET BLOCKER 2: the installed total holds this node's own committed rows
                // (its own corrections too), which are its consumption, never the others'. A live
                // lease last measured this cell as those own rows (the total less the others)
                // plus the others it held as last merged (`from`, this window's): only the
                // others' change since moves its base.
                let mut own_rows = difference(to, total)?;
                for (segment, count) in from.map(|(from, _)| from).into_iter().flatten() {
                    let slot = own_rows.entry(segment.clone()).or_default();
                    *slot = slot.checked_add(*count).ok_or_else(overflow)?;
                }
                let before = measured(BudgetCell::fresh(window), &own_rows)?;
                self.fleet
                    .others_merged(bucket, window, Some(&before), Some(&cell));
            }
            crate::governance::sharded::put(&mut cells, bucket, cell);
            held.keep();
            return Ok(Some((true, instance)));
        }
        let Some(live) = cells.get_mut(bucket) else {
            return Ok(Some((false, std::sync::Weak::new())));
        };
        if live.window_start > window {
            return Ok(None);
        }
        let mut cell = live.clone();
        if cell.window_start < window {
            cell.roll(window);
        }
        // A rolled cell holds nothing of this window yet; a remade cell (another instance than
        // the one `from` went into) holds none of `from`.
        let kept = match from {
            Some((from, instance))
                if cell.window_start == live.window_start
                    && std::ptr::eq(instance.as_ptr(), Arc::as_ptr(&live.live)) =>
            {
                holds(&cell, from)?
            }
            _ => false,
        };
        // The others a live lease last measured this bucket-window's cell as holding: `from` as
        // last merged (this window's), whether or not this cell instance still holds it.
        let measured_others = from.map(|(from, _)| from);
        // FX-FLEET2: a cell MADE AGAIN in this window (a group deleted, its clean cell reclaimed,
        // and re-created) holds none of this node's own committed rows of the window either: it
        // is another instance than the installed one `from` went into, or than the one this
        // node's live fleet lease measures ([`FleetCaps::lost_cell`]: a cell made and lost
        // between two reads). It is seeded with them, as boot hydrate and the no-cell branch seed
        // a cell from the store: the rows this node committed (the total less the others, less
        // its own corrections, which the one shift below brings) less the own counts the cell
        // already holds (its counts less the own corrections it holds), per segment where that is
        // above zero. A live fleet lease refuses on a lost cell until this read, so the remade
        // cell holds no admission of the lease and the seed is exact; without a lease, what the
        // remade cell admitted and has not yet committed is seeded short by at most that (the soft
        // budget's own staleness). Counts and flushed watermarks move together: committed rows
        // are never this node's debt.
        let installed_elsewhere = from.is_some_and(|(_, instance)| {
            !std::sync::Weak::ptr_eq(instance, &std::sync::Weak::new())
                && !std::ptr::eq(instance.as_ptr(), Arc::as_ptr(&live.live))
        });
        let remade = installed_elsewhere || self.fleet.lost_cell(bucket, window, live);
        let seed = if remade {
            let rows = difference(to, total)?;
            let committed = difference(own, &rows)?;
            let holds_own = difference(&own_held(&cell), &segments(&cell, false)?)?;
            let mut seed = difference(&holds_own, &committed)?;
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "cold read only (the durability loop's cold_read_tick, boot hydrate and the off-path correction readers), never per request: one sweep of one bucket's per-segment seed, at most one entry per segment of its cell"
                )
            )]
            seed.retain(|_, by| *by > 0);
            seed
        } else {
            BTreeMap::new()
        };
        let from = match from {
            Some((from, _)) if kept => from,
            _ => &none,
        };
        let change = difference(from, to)?;
        // The others' raises (and the remade cell's own committed rows), then this node's own
        // corrections, then the others' falls: a segment whose others fall while its own
        // corrections rise (or the reverse) never passes through a count below zero on its way
        // to a total that is not.
        for (segment, by) in change.iter().filter(|(_, by)| **by > 0) {
            shift(&mut cell, segment, *by)?;
        }
        for (segment, by) in &seed {
            shift(&mut cell, segment, *by)?;
        }
        let before = own_held(&cell);
        let held = shift_own_corrections(&mut cell, OwnTotals::Read(own))?;
        for (segment, by) in change.iter().filter(|(_, by)| **by < 0) {
            shift(&mut cell, segment, *by)?;
        }
        if segments(&cell, false)?.values().any(|count| *count < 0) {
            return Err(negative());
        }
        let changed = !change.is_empty()
            || !seed.is_empty()
            || before != held.totals
            || cell.window_start != live.window_start;
        // SW-FLEET CHANGE 4: a merge that changed nothing moves no lease (and clones no cell). A
        // remade cell always tells the lease (FX-FLEET2): it measures the cell from here on, and
        // the others it last measured may have fallen to nothing.
        if (changed || remade) && self.fleet.enabled() {
            // This node's own corrections are its consumption, never the others' (as in the
            // no-cell branch): the lease is shown the cell before the merge with their change
            // already in it, so only the others' change moves its base.
            let mut shown = live.clone();
            if shown.window_start < window {
                shown.roll(window);
            }
            for (segment, by) in difference(&before, &held.totals)? {
                shift_own(&mut shown, &segment, by)?;
            }
            // A cell that no longer holds `from` (made again under a live lease after a group
            // delete and re-create, FX-FLEET CHANGE area 3) takes the whole of `to`, but the lease
            // already moved `from` into its base when it was merged: it is shown the cell with
            // `from` in it, as in the no-cell branch, so only the others' change since moves its
            // base, never `from` a second time. A lease opened on the remade cell, which never
            // counted `from`, then reads its consumption higher by it (early refusal, never late).
            if !kept {
                if let Some(others) = measured_others {
                    shown = measured(shown, others)?;
                }
            }
            // FX-FLEET2: this node's own committed rows seeded into a remade cell are its
            // consumption, never the others': shown in the cell before, they never move its base.
            shown = measured(shown, &seed)?;
            self.fleet
                .others_merged(bucket, window, Some(&shown), Some(&cell));
        }
        let instance = Arc::downgrade(&live.live);
        *live = cell;
        held.keep();
        Ok(Some((changed, instance)))
    }
}

/// The cell a lease of this node last measured, for the fleet hook (SW-FLEET BLOCKER 2): `cell`
/// with `held` added per segment, where it is above zero. A segment below zero is left out: that
/// reads `before` higher than the lease measured it, so the merge moves the lease's base less and
/// this node's consumption reads higher (early refusal, never late).
fn measured(mut cell: BudgetCell, held: &BTreeMap<Segment, i128>) -> RecordStoreResult<BudgetCell> {
    for (segment, count) in held {
        if *count > 0 {
            shift(&mut cell, segment, *count)?;
        }
    }
    Ok(cell)
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/hydrate_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/hydrate_track_cases.rs"]
mod track_cases;
