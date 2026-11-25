// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::count::{Count, CountError, COUNT_SCALE};
use busbar_contract::kept::Text;
use busbar_kernel_ledger::cost::{EntryId, RawRateEra};
use foldhash::{HashMap, HashMapExt};
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};

/// The serving rate card and the UTC day in which the underlying unit arrived.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct BudgetEra {
    pub(crate) raw: RawRateEra,
    pub(crate) day: Option<u64>,
}

impl BudgetEra {
    pub(crate) fn at(raw: RawRateEra, arrival_secs: u64) -> Self {
        Self {
            raw,
            day: Some(metering_bucket(arrival_secs)),
        }
    }
}

impl From<RawRateEra> for BudgetEra {
    fn from(raw: RawRateEra) -> Self {
        Self { raw, day: None }
    }
}

impl From<u64> for BudgetEra {
    fn from(start: u64) -> Self {
        RawRateEra::legacy(start).into()
    }
}

type RawFeeEras = busbar_kernel_ledger::usage::FeeEras<BudgetEra>;

pub mod batch;
pub mod current_credential;
pub mod drain;

#[cfg(test)]
#[path = "tests/current_credential_tests.rs"]
mod current_credential_tests;
#[cfg(test)]
#[path = "tests/delegate_use_tests.rs"]
mod delegate_use_tests;
pub(crate) mod exact_debt;
pub mod fee_debt;
// Fleet-exact hard caps on a shared store (BUDGET-FLEET-CAP).
pub(crate) mod fleet_cap;
pub mod persistence;
pub mod principal_transition;
pub mod recovery;
use exact_debt::{BudgetFlushFlight, BudgetFlushRunner, ExactUsageDelta};
mod metering_flush;
pub(crate) mod raw_recovery;
pub mod selected_policy;
pub(crate) mod selected_resource;
pub mod unit_checkpoint;
mod unit_checkpoint_counts;
pub mod unit_window;
pub mod units;
pub use crate::off_path::governance::unit_checkpoint_store;

use crate::diagnostics::{
    diag_debug, diag_warn, GOVERNANCE_KEY_RESERVED_NAMESPACE_COLLISION, LIMIT_WINDOW_UNRECOGNIZED,
};

pub const WINDOW_TOTAL: &str = "total";

pub const WINDOW_DAY: &str = "day";

pub const WINDOW_MONTH: &str = "month";

pub const WINDOW_MINUTE: &str = "minute";

pub const WINDOW_HOUR: &str = "hour";

pub(crate) const VK_ID_PREFIX: &str = "vk_";

pub(crate) const BINDING_MARKER_PREFIX: &str = "binding:";

pub const SELF_KEY_GROUP_PREFIX: &str = "user:";

pub const SELF_KEY_BINDING_MODE: &str = "user-bound";

pub const SELF_KEY_BINDING_MODE_APP: &str = "time-bound";

// Rendered only off the request path (key mints, rotation, revocation): see its doc there.
pub use crate::off_path::governance::state::binding_marker;

pub fn binding_generation(generation_hash: &str) -> Option<&str> {
    generation_hash
        .strip_prefix(BINDING_MARKER_PREFIX)?
        .split_once(':')
        .map(|(_id, generation)| generation)
}

pub fn generation_matches(generation_hash: &str, presented: Option<&str>) -> bool {
    match (binding_generation(generation_hash), presented) {
        (Some(held), Some(claimed)) => busbar_contract::redacted::constant_time_eq(held, claimed),
        (held, claimed) => held.is_none() && claimed.is_none(),
    }
}

/// One lane's in-cell unit counters: the CURRENT counts plus the last durably-ACKNOWLEDGED
/// (flushed) counts - the additive-flush baseline, per lane. The lane name is an
/// `Arc<str>` interned ONCE per (bucket, lane) on first sight (allocate-on-miss); the per-request
/// accrual after that is a linear scan over the few lanes the bucket actually used plus integer
/// adds - no hashing, no allocation.
#[derive(Clone)]
pub(crate) struct LaneCell {
    pub(crate) lane: std::sync::Arc<str>,
    /// The rate card start and optional exact entry identity captured for these counts (Q14, #79).
    /// Only legacy zero is undated; a known opening entry remains distinct. One cell per
    /// (lane, era), including distinct entries that share a start.
    pub(crate) era: RawRateEra,
    /// UTC day start in seconds, when the writer recorded it.
    pub(crate) day: Option<u64>,
    /// (1.6.0 M1b) The name-keyed CURRENT unit counters — the reserved four
    /// (the legacy plane's four classes) are ordinary keys beside any open unit, the
    /// sole representation now that `TierTokens` is dissolved. Sparse (a zero unit is absent).
    pub(crate) cur: std::collections::BTreeMap<String, Count>,
    /// The last durably-ACKNOWLEDGED (flushed) unit counters — the additive-flush baseline.
    pub(crate) flushed: std::collections::BTreeMap<String, Count>,
    pub(crate) flushed_era: std::collections::BTreeMap<String, Count>,
    /// Zero-sized and never read: only the checked constructors can build one or write a
    /// `LaneCell` literal. The leading `_` marks it a marker field, like a `PhantomData`.
    _seal: lane_cell_seal::Seal,
}

mod lane_cell_seal {
    use super::Count;
    use std::collections::BTreeMap;

    /// The checked constructors own the `LaneCell` literal.
    #[derive(Clone, Copy)]
    pub(super) struct Seal(());

    impl super::LaneCell {
        /// Build a day-unknown row. Refuses the poison shape: an unnamed lane with no count in
        /// `cur`, `flushed` or `flushed_era` (it prices as LaneUnpriced and carries nothing).
        /// A NAMED lane with all-empty maps is allowed (dated-era split on load; correction
        /// baselines). An unnamed lane WITH counts is still built: it must stay visible and fail
        /// closed as LaneUnpriced, never be dropped (UPG-H2, lint `laneless-ledger-row`).
        pub(crate) fn new(
            lane: std::sync::Arc<str>,
            era: super::RawRateEra,
            cur: BTreeMap<String, Count>,
            flushed: BTreeMap<String, Count>,
            flushed_era: BTreeMap<String, Count>,
        ) -> Option<Self> {
            Self::in_cohort(lane, era.into(), cur, flushed, flushed_era)
        }

        pub(crate) fn cohort(&self) -> super::BudgetEra {
            super::BudgetEra {
                raw: self.era,
                day: self.day,
            }
        }

        pub(crate) fn in_cohort(
            lane: std::sync::Arc<str>,
            cohort: super::BudgetEra,
            cur: BTreeMap<String, Count>,
            flushed: BTreeMap<String, Count>,
            flushed_era: BTreeMap<String, Count>,
        ) -> Option<Self> {
            let empty = !super::has_units(&cur)
                && !super::has_units(&flushed)
                && !super::has_units(&flushed_era);
            if lane.is_empty() && empty {
                return None;
            }
            Some(super::LaneCell {
                lane,
                era: cohort.raw,
                day: cohort.day,
                cur,
                flushed,
                flushed_era,
                _seal: Seal(()),
            })
        }
    }
}

/// In-memory TOKEN-LEDGER cell for a bucket's CURRENT window - the AUTHORITATIVE hot-path
/// enforcement state. A bucket is a key's own budget bucket OR a budget-group bucket (same shape).
/// NO SPEND FIELD: money is derived at check time as `cell tokens x the rate card IN FORCE WHEN EACH WAS
/// EARNED` (+ the flat fee x requests per admission era). The counts are
/// segmented by rate card era and each era prices at the rate card the dated history resolves for it, so an
/// edit prices what follows it and a signed back-dated correction reprices the window it names,
/// with no data fix either way. The durable store is a write-behind
/// layer flushed off the request path. One cell per bucket (current window only; reset on
/// rollover), so growth is bucket-count-bounded (keys + group-window buckets).
#[derive(Clone, Default)]
pub(crate) struct BudgetCell {
    pub(crate) group_owners: std::collections::BTreeSet<String>,
    pub(crate) flushing: usize,
    /// Window identities still owned by off-lock flush snapshots.
    pub(crate) flushing_windows: std::collections::BTreeMap<u64, usize>,
    /// Both possible raw states of an unresolved correction. Ordinary mutations update both.
    pub(crate) correction: Option<Box<CorrectionBranch>>,
    pub(crate) window_start: u64,
    /// ADMISSION count: incremented once per admitted request, NEVER refunded. This backs the
    /// `requests`-LIMIT metric, so a caller cannot escape the requests cap by hammering failing
    /// requests (each still consumed a request slot at admission).
    pub(crate) requests: u64,
    /// BILLABLE request count: admitted requests MINUS non-2xx refunds. This backs the flat
    /// per-request-FEE component of the `budget` metric (the fee bills 2xx only), so budget spend
    /// derives from this, never from `requests`. Charged with `requests` at admission; a non-2xx
    /// outcome decrements ONLY this via `refund_bucket`.
    pub(crate) billable_requests: u64,
    /// The additive-flush watermark: durably acknowledged counts, or counts whose exact outbound
    /// debt has transferred to `budget_flushes`. That owner retains every unconfirmed chunk. Each
    /// flush transfers only the delta (current - flushed) into an owned native ledger request.
    /// Unknown outcomes retain the original operation, body and first-send custody; retries
    /// resolve that same logical receipt before publishing acknowledgement.
    pub(crate) flushed_requests: u64,
    /// The billable-request flush watermark (twin of `flushed_requests` for the fee-base counter).
    pub(crate) flushed_billable_requests: u64,
    /// Per-(lane, era, unit) counters + flush baselines. Small Vec (the lanes this bucket
    /// actually used), scanned linearly.
    pub(crate) lanes: Vec<LaneCell>,
    /// The fee base split by the rate card era each billable request was admitted under, so each fee
    /// prices at the rate card in force when that request was admitted.
    pub(crate) fee_eras: RawFeeEras,
    /// The fee eras' flush watermark (twin of `flushed_billable_requests`, per dated era).
    pub(crate) flushed_fee_eras: RawFeeEras,
    /// THE ROLLED WINDOWS' UNACKNOWLEDGED DELTAS, each under the window it was earned in. A roll to
    /// a newer window moves what the old window held past its last acknowledged flush here
    /// ([`BudgetCell::roll`]) instead of discarding it; `flush_budgets` drains them to the store
    /// under their OWN window and parks a failed one back, so a store outage across a boundary
    /// loses nothing. Empty in steady state.
    pub(crate) rolled: Vec<(u64, ExactUsageDelta)>,
    pub(crate) rolled_eras: Vec<(u64, ExactUsageDelta)>,
    pub(crate) dirty: bool,
    /// THE SWITCH (RT F3): the money generation (`batch::seam::generation`: one relaxed load, no
    /// clock) the last change that set `dirty` read. The change's counts left in a money tail when
    /// it was applied; the cell is clean again only once the node's money flusher committed every
    /// tail of a later generation (`batch::seam::committed_before`), never before: a group delete
    /// or a sweep must not drop a cell whose charge is still in flight.
    pub(crate) dirtied: u64,
    /// THE SWITCH (parallel review, fees net at end): the admissions charged on this cell that are
    /// still live. An in-flight admission's charge is in no tail until its unit ends, so no removal
    /// (key delete, sweep, group cleanup) may drop the cell while one lives, nor before the commit
    /// watermark passed the last one's end ([`LiveAdmissions::idle`]). Shared with each live grant;
    /// a roll keeps it.
    pub(crate) live: std::sync::Arc<LiveAdmissions>,
    /// Wall-clock of the last accrual or admission charge. The eviction sweep ages cells by
    /// `window_start`, but a key's own bucket and a synthesized SSO principal's bucket both live in
    /// the all-time window (`window_start == 0`), which never ages — so those cells were retained
    /// for the process lifetime even after the key was deleted or the principal stopped appearing.
    /// `dirty` alone cannot substitute: the flusher clears it every 100ms, so a busy cell is
    /// legitimately clean and would be swept mid-use.
    pub(crate) last_touch: u64,
    /// FEE-DEBT r1: this cell's identity within its GovState, assigned only when an observed
    /// original charge first reaches it (0: none). Rollover keeps it; a recreated cell gets another.
    pub(crate) fee_incarnation: u64,
    /// Checked monotonic sequence of observed original fee mutations on this cell.
    pub(crate) fee_sequence: u64,
    /// The sequence frozen by this cell's latest flush capture.
    pub(crate) fee_captured: u64,
    /// Live native fee observer targets on this cell; eviction keeps the cell while nonzero.
    pub(crate) fee_obligations: usize,
    /// Per window, the capture whose deferred residual is parked in `rolled` here: the next
    /// original capture that unparks that window consumes its witness ([`fee_debt::FeeCapture`]).
    pub(crate) fee_deferred: std::collections::BTreeMap<u64, std::sync::Weak<fee_debt::FeeCapture>>,
}

/// THE SWITCH: a cell's live admissions and the generation the last one ended in.
#[derive(Debug, Default)]
pub(crate) struct LiveAdmissions {
    count: std::sync::atomic::AtomicU32,
    /// The money generation the last admission ended in; 0 before any ended.
    ended: std::sync::atomic::AtomicU64,
}

impl LiveAdmissions {
    /// One more admission charged on the cell.
    pub(crate) fn enter(&self) {
        self.count.fetch_add(1, Ordering::AcqRel);
    }

    /// The admission ended (its grant dropped): stamped BEFORE the count falls, so a reader that
    /// sees zero also sees the end.
    pub(crate) fn leave(&self) {
        self.ended
            .fetch_max(batch::seam::generation(), Ordering::AcqRel);
        self.count.fetch_sub(1, Ordering::AcqRel);
    }

    /// Whether the cell may be removed: no live admission, and the last admission's end (its
    /// unit's tail) is below the node's money commit watermark.
    pub(crate) fn idle(&self) -> bool {
        if self.count.load(Ordering::Acquire) != 0 {
            return false;
        }
        let ended = self.ended.load(Ordering::Acquire);
        ended == 0 || ended < batch::seam::committed_before()
    }
}

#[derive(Clone)]
pub(crate) struct CorrectionBranch {
    pub(crate) op_id: busbar_contract::records::OpId,
    pub(crate) window: u64,
    pub(crate) accepted: BudgetCell,
}

impl BudgetCell {
    /// Mark the cell changed since its counts last committed, stamped with the money generation
    /// (THE SWITCH, RT F3: one relaxed load, no clock read).
    #[inline]
    pub(crate) fn mark_dirty(&mut self) {
        self.dirty = true;
        self.dirtied = batch::seam::generation();
    }

    /// THE SWITCH (C3/C4): every count this cell holds is committed in the node's rows (it left in
    /// a money tail the money writer committed): its baselines catch up, its rolled windows are let
    /// go and it is clean. Nothing is written: no writer of the shared cells remains.
    /// The release pass may acknowledge a cell while an admission charged on it is live (no live
    /// check, by ruling): the watermark then covers a charge still in flight, in no tail. Nothing is
    /// lost (the grant carries the charge by value to its one tail, and every remover checks
    /// `LiveAdmissions::idle`); readers of `requests - flushed` (exact_debt.rs:170,
    /// ledger_correction_recovery.rs:216) are old-path and go with it (freeze bar 8).
    pub(crate) fn acknowledge_tailed(&mut self) {
        self.flushed_requests = self.requests;
        self.flushed_billable_requests = self.billable_requests;
        self.flushed_fee_eras = self.fee_eras.clone();
        for lane in &mut self.lanes {
            lane.flushed = lane.cur.clone();
            lane.flushed_era = lane.cur.clone();
        }
        self.rolled.clear();
        self.rolled_eras.clear();
        self.dirty = false;
    }

    fn mutate(&mut self, mut operation: impl FnMut(&mut Self)) {
        let mut branch = self.correction.take();
        operation(self);
        if let Some(branch) = branch.as_mut() {
            operation(&mut branch.accepted);
        }
        self.correction = branch;
    }

    pub(crate) fn fresh(window_start: u64) -> Self {
        Self {
            window_start,
            ..Self::default()
        }
    }

    pub(crate) fn roll(&mut self, window: u64) {
        self.mutate(|cell| {
            let (old, unacked, eras) = (
                cell.window_start,
                ExactUsageDelta::of(cell, false),
                ExactUsageDelta::of(cell, true),
            );
            let rolled = std::mem::take(&mut cell.rolled);
            let rolled_eras = std::mem::take(&mut cell.rolled_eras);
            let owners = std::mem::take(&mut cell.group_owners);
            let flushing = cell.flushing;
            let flushing_windows = std::mem::take(&mut cell.flushing_windows);
            let fee_deferred = std::mem::take(&mut cell.fee_deferred);
            // THE SWITCH: a roll keeps the live admissions and the last change's stamp.
            let (live, dirtied) = (std::sync::Arc::clone(&cell.live), cell.dirtied);
            let fee = (
                cell.fee_incarnation,
                cell.fee_sequence,
                cell.fee_captured,
                cell.fee_obligations,
            );
            *cell = Self::fresh(window);
            (cell.live, cell.dirtied) = (live, dirtied);
            cell.group_owners = owners;
            cell.flushing = flushing;
            (
                cell.fee_incarnation,
                cell.fee_sequence,
                cell.fee_captured,
                cell.fee_obligations,
            ) = fee;
            cell.flushing_windows = flushing_windows;
            cell.fee_deferred = fee_deferred;
            cell.rolled = rolled;
            cell.rolled_eras = rolled_eras;
            park_window(&mut cell.rolled, old, unacked);
            park_window(&mut cell.rolled_eras, old, eras);
            cell.dirty = !cell.rolled.is_empty() || !cell.rolled_eras.is_empty();
        });
    }

    // `mutate` runs its closure on the cell and, when a correction branch exists, once more on
    // the branch's copy, so the debt cannot move into the closure: the branch's run gets a copy
    // made only when a branch exists. The debt arrives exact, as its caller built it.
    fn park(&mut self, window: u64, exact: ExactUsageDelta) {
        let mut branch_copy = self.correction.is_some().then(|| exact.clone());
        let mut first = Some(exact);
        self.mutate(|cell| {
            if let Some(exact) = first.take().or_else(|| branch_copy.take()) {
                park_window(&mut cell.rolled, window, exact);
            }
        });
    }

    fn park_eras(&mut self, window: u64, exact: ExactUsageDelta) {
        let mut branch_copy = self.correction.is_some().then(|| exact.clone());
        let mut first = Some(exact);
        self.mutate(|cell| {
            if let Some(exact) = first.take().or_else(|| branch_copy.take()) {
                park_window(&mut cell.rolled_eras, window, exact);
            }
        });
    }

    #[cfg(test)]
    fn unflushed(&self) -> UsageDelta {
        ExactUsageDelta::of(self, false)
            .signed()
            .expect("legacy flush checks raw debt representability")
    }

    #[cfg(test)]
    fn unflushed_eras(&self) -> UsageDelta {
        ExactUsageDelta::of(self, true)
            .signed()
            .expect("legacy flush checks raw debt representability")
    }

    #[cfg(test)]
    fn accrue(&mut self, lane: &str, era: u64, units: &std::collections::BTreeMap<String, u64>) {
        let era = RawRateEra::legacy(era);
        let counts = whole_counts(units);
        // The real accrual path: an all-zero report interns no row (UPG-H2, LINT-RULES R35).
        self.accrue_raw(lane, era, &counts)
            .expect("test count accrual");
    }

    #[cfg(test)]
    fn accrue_raw(
        &mut self,
        lane: &str,
        era: RawRateEra,
        units: &std::collections::BTreeMap<String, Count>,
    ) -> Result<(), CountError> {
        self.accrue_cohort(lane, era.into(), units)
    }

    fn accrue_cohort(
        &mut self,
        lane: &str,
        era: BudgetEra,
        units: &std::collections::BTreeMap<String, Count>,
    ) -> Result<(), CountError> {
        self.check_accrual(lane, units)?;
        if let Some(branch) = self.correction.as_deref() {
            branch.accepted.check_accrual(lane, units)?;
        }
        self.mutate(|cell| cell.add_checked_cohort(lane, era, units));
        Ok(())
    }

    fn check_accrual(
        &self,
        lane: &str,
        units: &std::collections::BTreeMap<String, Count>,
    ) -> Result<(), CountError> {
        for (k, v) in units {
            if v.is_negative() {
                return Err(CountError::Negative);
            }
            if !v.is_zero() {
                // The durable plain row sums every day and era for this lane and class.
                self.lanes
                    .iter()
                    .filter(|m| &*m.lane == lane)
                    .filter_map(|m| m.cur.get(k))
                    .try_fold(*v, |total, n| total.checked_add(*n))?;
            }
        }
        Ok(())
    }

    fn add_checked_cohort(
        &mut self,
        lane: &str,
        era: BudgetEra,
        units: &std::collections::BTreeMap<String, Count>,
    ) {
        let at = self
            .lanes
            .iter()
            .position(|m| &*m.lane == lane && m.cohort() == era);
        let checked = "sum checked before the cell changed";
        let Some(i) = at else {
            // An all-zero accrual leaves the cell alone: a row with no count carries nothing,
            // and an unnamed one would price as LaneUnpriced for the whole bucket (UPG-H2).
            let mut cur = std::collections::BTreeMap::new();
            for (k, v) in units {
                if !v.is_zero() {
                    let first = Count::default().checked_add(*v).expect(checked);
                    cur.insert(k.clone(), first);
                }
            }
            if !cur.is_empty() {
                self.lanes.extend(LaneCell::in_cohort(
                    lane.into(),
                    era,
                    cur,
                    Default::default(),
                    Default::default(),
                ));
            }
            return;
        };
        let cur = &mut self.lanes[i].cur;
        for (k, v) in units {
            if v.is_zero() {
                continue;
            }
            match cur.get_mut(k) {
                Some(slot) => *slot = slot.checked_add(*v).expect(checked),
                None => {
                    let first = Count::default().checked_add(*v).expect(checked);
                    cur.insert(k.clone(), first);
                }
            }
        }
    }

    fn spend(
        &self,
        cost: &crate::cost::CostBasis,
        include_fee: bool,
    ) -> Result<busbar_kernel_ledger::cost::Money, busbar_kernel_ledger::cost::MoneyError> {
        use busbar_kernel_ledger::usage::{price_dated_cohorts_raw, DatedHistory};
        let history = crate::rate_apply::dated_history();
        let dated = history.as_deref().map(DatedHistory::of);
        let fees = self
            .fee_eras
            .split(self.billable_requests)
            .filter(|_| include_fee)
            .map(|(cohort, n)| (cohort.raw, cohort.day, n));
        let rows = self.lanes.iter().map(|m| (&*m.lane, m.era, m.day, &m.cur));
        let start_ms = self.window_start.saturating_mul(1_000);
        price_dated_cohorts_raw(rows, fees, start_ms, cost.rate_card(), dated)
    }

    /// The periodic shard sweep's lane prune, on one cell (the sweep itself is off-path).
    #[cfg(test)]
    fn prune_dead_models(&mut self) {
        crate::off_path::governance::state::mod_prune_dead_lanes(self);
    }

    #[cfg(test)]
    fn advance_model_baselines(&mut self, acked: &[LaneCell], dated: bool) {
        self.mutate(|cell| {
            for s in acked {
                let at =
                    (cell.lanes.iter()).position(|m| m.lane == s.lane && m.cohort() == s.cohort());
                match at {
                    Some(i) => {
                        if dated {
                            cell.lanes[i].flushed_era = s.cur.clone();
                        } else {
                            cell.lanes[i].flushed = s.cur.clone();
                        }
                    }
                    None if has_units(&s.cur) => {
                        let (flushed, flushed_era) = if dated {
                            (Default::default(), s.cur.clone())
                        } else {
                            (s.cur.clone(), Default::default())
                        };
                        cell.lanes.extend(LaneCell::in_cohort(
                            s.lane.clone(),
                            s.cohort(),
                            std::collections::BTreeMap::new(),
                            flushed,
                            flushed_era,
                        ));
                        cell.mark_dirty();
                    }
                    None => {}
                }
            }
        });
    }

    /// The count of the unit named `total` held in this window: every lane row's counts of the
    /// classes that count toward it on that row's lane ([`units::counts_toward`]). A unit's name
    /// comes from the declarations, never from core.
    pub(crate) fn unit_total(&self, total: &str) -> Count {
        self.checked_unit_total(total)
            .expect("validated hot cell totals fit Count")
    }

    fn checked_unit_total(&self, total: &str) -> Result<Count, CountError> {
        Count::total(self.lanes.iter().flat_map(|m| {
            m.cur
                .iter()
                .filter(|(class, _)| units::counts_toward(total, &m.lane, class))
                .map(|(_, n)| *n)
        }))
    }

    #[cfg(test)]
    fn total_tier(&self, unit: &str) -> Count {
        Count::total(
            self.lanes
                .iter()
                .map(|m| class_total(&m.lane, &m.cur, unit).expect("validated class total")),
        )
        .expect("total raw counts exceed Count range")
    }
}

pub(crate) const ERA_FEE_UNIT: &str = "billable_requests";

const ERA_BUCKET_PREFIX: &str = "e:";

pub(crate) const ERA_LANE_SEP: char = '\u{1f}';

const RAW_ERA_PREFIX: &str = "busbar.raw-era.v1:";

/// An era's stored tag, written straight into whatever text holds it (no intermediate String).
struct EraTag(RawRateEra);

impl std::fmt::Display for EraTag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0.entry_id {
            Some(id) => write!(f, "{RAW_ERA_PREFIX}{}:{id}", self.0.effective_from),
            None => write!(f, "{}", self.0.effective_from),
        }
    }
}

pub(crate) fn era_tag(era: RawRateEra) -> String {
    era_text(EraTag(era))
}

/// The one owned rendering of a stored ledger name (era tag, era-qualified lane, dated bucket).
/// Each is a key of a durable ledger row, built when that row is written, read or corrected.
pub(crate) fn era_text(name: impl std::fmt::Display) -> String {
    crate::off_path::governance::state::mod_era_text(&name)
}

pub(crate) fn parse_era_tag(tag: &str) -> RecordStoreResult<Option<RawRateEra>> {
    if let Some(body) = tag.strip_prefix(RAW_ERA_PREFIX) {
        let parsed = body.split_once(':').and_then(|(at, id)| {
            Some(RawRateEra::entry(at.parse().ok()?, EntryId::parse_hex(id)?))
        });
        return parsed
            .map(Some)
            .ok_or_else(|| RecordStoreError("malformed versioned raw rate provenance".into()));
    }
    Ok(tag.parse::<u64>().ok().map(RawRateEra::legacy))
}

#[cfg(test)]
pub(crate) fn era_lane(era: RawRateEra, model: &str) -> String {
    era_text(format_args!("{}{ERA_LANE_SEP}{model}", EraTag(era)))
}

/// Format 2 writes one disjoint contribution per recorded day and original rate card.
const BUDGET_DAY_PREFIX: &str = "busbar.budget-day.v1:";

struct CohortTag(BudgetEra);

impl std::fmt::Display for CohortTag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(day) = self.0.day {
            write!(f, "{BUDGET_DAY_PREFIX}{day}:")?;
        }
        EraTag(self.0.raw).fmt(f)
    }
}

pub(crate) fn cohort_tag(cohort: BudgetEra) -> String {
    era_text(CohortTag(cohort))
}

pub(crate) fn cohort_lane(cohort: BudgetEra, lane: &str) -> String {
    era_text(format_args!("{}{ERA_LANE_SEP}{lane}", CohortTag(cohort)))
}

pub(crate) fn parse_cohort_tag(tag: &str) -> RecordStoreResult<Option<BudgetEra>> {
    let Some(rest) = tag.strip_prefix(BUDGET_DAY_PREFIX) else {
        return parse_era_tag(tag).map(|era| era.map(BudgetEra::from));
    };
    let invalid = || RecordStoreError("malformed UTC-day budget provenance".into());
    let (day_text, raw_text) = rest.split_once(':').ok_or_else(invalid)?;
    let day = day_text.parse::<u64>().map_err(|_| invalid())?;
    if day != metering_bucket(day)
        || day_text.is_empty()
        || !day_text.bytes().all(|c| c.is_ascii_digit())
        || (day_text.len() > 1 && day_text.starts_with('0'))
    {
        return Err(invalid());
    }
    let raw = parse_era_tag(raw_text)?.ok_or_else(invalid)?;
    if raw_text != era_tag(raw) {
        return Err(invalid());
    }
    Ok(Some(BudgetEra {
        raw,
        day: Some(day),
    }))
}

#[cfg(test)]
fn dated_delta(delta: &UsageDelta, era: RawRateEra) -> UsageDelta {
    crate::off_path::governance::state::mod_dated_delta(delta, era)
}

fn park_window(parked: &mut Vec<(u64, ExactUsageDelta)>, window: u64, delta: ExactUsageDelta) {
    if delta.is_zero() {
        return;
    }
    if let Some(index) = parked.iter().position(|(at, _)| *at == window) {
        parked[index].1.merge(&delta);
        if parked[index].1.is_zero() {
            // Order is immaterial: every reader selects a parked window by its identity.
            parked.swap_remove(index);
        }
    } else {
        parked.push((window, delta));
    }
}

pub(crate) fn era_bucket(bucket: &str) -> String {
    let digest = busbar_contract::crypto::sha256(bucket.as_bytes());
    era_text(EraBucket(&digest[..16]))
}

/// A dated bucket's stored name: the prefix, then the lowercase hex of the digest prefix.
struct EraBucket<'a>(&'a [u8]);

impl std::fmt::Display for EraBucket<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(ERA_BUCKET_PREFIX)?;
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

/// Project one class's raw disjoint count plus its descendants, in its owning plane only.
/// This is a reporting/cap view: never persist or price the result as raw usage.
pub fn class_total(
    lane: &str,
    counts: &std::collections::BTreeMap<String, Count>,
    class: &str,
) -> Result<Count, CountError> {
    let owner = class_owner(lane);
    Count::total(
        counts
            .iter()
            .filter(|(raw, _)| {
                if raw.as_str() == class {
                    return true;
                }
                let Some(owner) = owner else {
                    return false;
                };
                let mut child = raw.as_str();
                // Bound traversal even for an internal fixture that bypassed declaration admission.
                for _ in 0..owner.class_parents.len() {
                    let Some(edge) = owner.class_parents.iter().find(|edge| edge.child == child)
                    else {
                        break;
                    };
                    if edge.parent == class {
                        return true;
                    }
                    child = edge.parent;
                }
                false
            })
            .map(|(_, count)| *count),
    )
}

pub(crate) fn class_owner(lane: &str) -> Option<&'static crate::plane_driver::registry::PlaneDecl> {
    let (plane, _) = busbar_kernel_ledger::cost::split_plane_lane(lane);
    crate::plane_driver::registry::plane_decls()
        .iter()
        .copied()
        .find(|d| {
            if plane.is_empty() {
                d.fallback
            } else {
                d.key == plane
            }
        })
}

/// Per-class reporting views of the classes that count toward the unit named `total` on `lane`,
/// each with its declared descendants. The views overlap, so a cap or a price reads the disjoint
/// raw counts, never these.
pub fn unit_series(
    total: &str,
    lane: &str,
    counts: &std::collections::BTreeMap<String, Count>,
) -> Vec<(String, Count)> {
    crate::off_path::governance::state::mod_unit_series(total, lane, counts)
}

pub(crate) fn has_units(units: &std::collections::BTreeMap<String, Count>) -> bool {
    units.values().any(|count| !count.is_zero())
}

pub(crate) fn whole_count(n: u64) -> Count {
    Count::from_integer(i128::from(n)).expect("u64 whole units fit Count")
}
// The whole-unit recorders live off the request path (`off_path::governance::test_recorders`).
#[cfg(test)]
use crate::off_path::governance::test_recorders::whole_counts;

/// Why an admission was refused by the group limit chain - carried to ingress so the rejection
/// NAMES the exact blocking bucket (group + metric + window). Built only on the rejection path
/// (cold). Every name is the cost scheme's shared text, or the key's own name for a refusal that
/// names the key's bucket or group: a refusal copies no configured name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LimitBlocked {
    /// A specific limit bucket blocked: the owning group, the metric (`requests` | `tokens` |
    /// `budget` | `concurrent`), the window word (`None` for the instantaneous `concurrent`
    /// gauge), the scope value (`Some` when a scope-qualified limit blocked - only that scope's
    /// traffic is capped), and - for a windowed limit - the seconds until its window rolls
    /// (`None` for `total`, which never rolls).
    Limit {
        group: Text,
        metric: &'static str,
        window: Option<&'static str>,
        scope: Option<Text>,
        /// For a BUDGET block whose limit declared `on_exhaust: downgrade`: the member set
        /// the ingress should re-admit + dispatch through instead of refusing. `None` = block.
        downgrade_to: Option<Text>,
        retry_after: Option<u64>,
        /// For a `budget` block, the unit the budget counts (`{ budget: N, of: <unit> }`), as the
        /// registry states its name; `None` for money and for every other metric. A budget of a
        /// unit is refused exactly as money is (same status, reason and wait); only the text
        /// names the unit.
        of: Option<&'static str>,
    },
    /// A group in the chain is FROZEN (`enabled: false`): every request charging through it is
    /// rejected while its history is kept.
    Disabled(Text),
    /// The key names a `group` that does not exist in this node's config - FAIL-CLOSED
    /// (mint and boot validate this; it can only arise from a shared durable store whose keys
    /// reference a group another node's config no longer has).
    MissingGroup(Text),
    /// The gateway is shutting down: governed admission closed at the drain's request cut.
    Draining,
    /// The terminal backlog (finished units awaiting settlement) reached its cap.
    CustodyFull { backlog: u64, cap: u64 },
}

/// WHAT ONE ADMISSION'S FEE CHARGE REACHED, carried from the charge to its refund (the design's
/// money section: a refund returns the bucket actually charged). Per bucket, the window of the cell
/// the fee landed on — the request's own window, or the newer one a concurrent admission had
/// already rolled the cell to — the fee lane it landed on (`None`: the flat fee base), and the rate card
/// era it was charged under (`era_at` of the admission instant). Read back only by
/// [`GovState::refund_charge`]; a refund never re-derives any of it from a clock.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FeeCharge {
    lane: Option<String>,
    era: BudgetEra,
    /// Each bucket by the budget map's own key (shared, never copied) and the window it landed on.
    cells: Vec<(Text, u64)>,
    chain: Option<crate::cost::ChainPlan>,
}

impl FeeCharge {
    /// The exact fee lane charged by the original admission; `None` is the flat base.
    pub(crate) fn fee_lane(&self) -> Option<&str> {
        self.lane.as_deref()
    }

    pub fn raw_era(&self) -> RawRateEra {
        self.era.raw
    }

    /// The key's budget chain the admission charged through, resolved once and carried to the
    /// unit's settlement (SINGLE-PATH SP-AD1).
    pub fn chain(&self) -> Option<&crate::cost::ChainPlan> {
        self.chain.as_ref()
    }
}

/// The in-flight HOLD an admission acquires on every `concurrent`-capped group in the key's chain,
/// and the [`FeeCharge`] its fee reached.
/// RAII: dropping the grant releases the gauges, so the in-flight count can never leak - the grant
/// rides inside the request's `UsageSink` (dropped when the response stream completes / the request
/// context unwinds on any error path). The Vec is EMPTY (no allocation) for the common chain with
/// no concurrent caps.
///
/// THE SLOTS ARE FREE AT SETTLEMENT (SESSION-SLOT-ORDER): the admission's money owner frees them
/// ([`Self::settled`]) in the step that settles the admission's last unit, so a unit that has
/// settled no longer counts against its group while an owner of its answer (the delivery, a
/// session's relay) still holds the grant. The drop frees whatever settlement did not.
#[derive(Default)]
pub struct AdmitGrant {
    gauges: Vec<Arc<std::sync::atomic::AtomicI64>>,
    /// The gauges were given back: by settlement or by the drop, whichever came first.
    freed: std::sync::atomic::AtomicBool,
    charge: FeeCharge,
    /// M10 net at end: the charge was reported into a tail already (by the admission's last unit
    /// end, [`Self::end_charge_in_tail`]); the drop then reports nothing.
    charge_reported: std::sync::atomic::AtomicBool,
    /// The governed admission gate's count (SHUTDOWN-HANG F4a), released when the grant drops,
    /// which is after its unit's terminal checkpoint is staged.
    hold: Option<drain::GateHold>,
    /// The unit of work's hold on the capped windows of its budgets of a unit (design d): its
    /// estimate, reserved at admission inside the all-or-nothing critical section. `None` holds
    /// nothing (no estimate, or no budget of a unit it reaches). Given back after the unit's
    /// counts are posted ([`GovState::record_counts_settled`]; on the plane driver's path by the
    /// admission's last fee participant in the step that publishes its counts, else by
    /// `GovState::settle_unit_hold` once that participant ended), resized by a retry
    /// ([`GovState::resize_unit_hold`]), and released by the drop on every other end (a refund,
    /// a cancel, a drain, a panic). A selected unit's hold leaves the grant at its terminal
    /// transfer ([`Self::take_units`]): from then on its pending checkpoint entry owns it, because
    /// its counts may post after the grant's last participant ended.
    unit_hold: std::sync::Mutex<Option<unit_window::UnitHold>>,
    /// THE SWITCH: the live-admission counts of the cells this admission charged, left when the
    /// grant drops (the admission's end).
    live_cells: Vec<std::sync::Arc<LiveAdmissions>>,
}

impl AdmitGrant {
    pub fn charge(&self) -> &FeeCharge {
        &self.charge
    }

    /// M10 net at end (designer ruling M10-RT-FINDINGS B): report the admission's charge NOW, into
    /// the tail open on this thread (the end of the admission's LAST unit), once; the drop then
    /// reports nothing. Admission reports nothing (`GovState::try_admit_observed_as`: the charge is
    /// in memory only), so this call, or the drop of a grant no end reported (a rollback, an
    /// abandoned admission), is the ONE place the charge enters a tail.
    pub fn end_charge_in_tail(&self) {
        if !self.charge_reported.swap(true, Ordering::AcqRel) {
            batch::seam::add(|tail| batch::build::admitted(tail, &self.charge));
        }
    }

    /// The unit of work's hold, locked. Taken inside the budget shard guards of the cells it
    /// holds (the hold table's lock rule), never around a shard guard.
    fn unit_hold(&self) -> std::sync::MutexGuard<'_, Option<unit_window::UnitHold>> {
        self.unit_hold
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// SETTLED (design d): the unit of work's hold on capped windows is given back. Called only
    /// where the admission's last counts were just posted, inside the budget shard guards that
    /// posted them (the hold table's lock rule), so no admission reads a window with the hold
    /// gone and the counts not yet there. A grant holding nothing gives nothing back.
    pub(crate) fn give_back_units(&self) {
        let hold = self.unit_hold().take();
        if let Some(hold) = hold {
            hold.release();
        }
    }

    /// The unit of work's hold, taken out of the grant (nothing is released): a selected unit's
    /// terminal transfer hands it to the checkpoint entry that will post its counts. `None`: the
    /// grant holds nothing (or already handed its hold on).
    pub(crate) fn take_units(&self) -> Option<unit_window::UnitHold> {
        self.unit_hold().take()
    }

    /// Whether the grant holds part of a capped window.
    #[cfg(test)]
    #[must_use]
    pub fn holds_units(&self) -> bool {
        self.unit_hold()
            .as_ref()
            .is_some_and(|hold| !hold.is_empty())
    }

    /// THE ADMISSION SETTLED: its `concurrent` slots are free from now. Called only by the money
    /// owner once the admission's last unit (the unit and every child sharing its grant) is
    /// settled, never earlier: a slot freed before settlement would let the group run over its
    /// cap. Once only: a second call, or the drop after it, gives nothing back.
    pub(crate) fn settled(&self) {
        if !self.freed.swap(true, Ordering::AcqRel) {
            for g in &self.gauges {
                g.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    #[cfg(test)]
    pub fn held(&self) -> usize {
        self.gauges.len()
    }
}

impl Drop for AdmitGrant {
    fn drop(&mut self) {
        // M10 net at end: the admission ends with its last holder. Its charge rides the end tail
        // open here (the admission's last unit's), or, with none open, one tail of its own; once
        // only: skipped when the last unit's end already reported it. Reported before the live
        // counts are left, so no cell is let go while its charge is in no tail.
        self.end_charge_in_tail();
        self.settled();
        for live in self.live_cells.drain(..) {
            live.leave();
        }
    }
}

impl std::fmt::Debug for AdmitGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdmitGrant")
            .field("gauges", &self.gauges.len())
            .finish()
    }
}

pub const REVOCATION_SYNC_TTL_SECS: u64 = 5;

pub(crate) const GOV_SHARDS: usize = 64;

pub(crate) mod sharded;
use sharded::Sharded;

#[derive(Default)]
pub(crate) struct GovCaches {
    pub(crate) revision: u64,
    pub(crate) key_revisions: HashMap<String, u64>,
    pub(crate) credential_revisions: HashMap<String, u64>,
    pub(crate) by_id: HashMap<String, Arc<VirtualKey>>,

    pub(crate) by_credential: CredentialIndex,
}

pub(crate) type CredentialIndex = HashMap<(String, String), (Arc<VirtualKey>, CredentialSecret)>;

pub struct GovState {
    pub(crate) observation_claims: claims::AsyncClaimSet<String>,
    /// The last authoritative observation total per bucket, per window.
    observation_view:
        RwLock<HashMap<String, HashMap<u64, crate::persistence::observations::BudgetTotal>>>,
    pub(crate) core: Arc<crate::persistence::facade::CoreStore>,
    identity_claims: claims::AsyncClaimSet<IdentityClaimKey>,

    caches: Arc<RwLock<GovCaches>>,

    /// The in-flight gauges, keyed by the cost scheme's shared group name.
    concurrent: RwLock<HashMap<Text, Arc<std::sync::atomic::AtomicI64>>>,

    /// The budget cells, keyed by the bucket's name as shared text: a charge, a flush flight and
    /// a fee capture name their bucket by sharing this key.
    pub(crate) budget: Sharded<BudgetCell, Text>,

    /// This node's credit on the fleet's hard caps (BUDGET-FLEET-CAP); off unless enabled.
    pub(crate) fleet: fleet_cap::FleetCaps,

    selected_rates: Arc<selected_resource::SelectedRates>,

    /// The process's live holds on capped unit windows (design d), kept across configuration
    /// reloads as the governor is: a reload never forgets a unit in flight.
    pub(crate) unit_windows: Arc<unit_window::UnitWindows>,

    pub(crate) recovery_book: recovery::RecoveryBook,

    pub(crate) unit_checkpoints: unit_checkpoint::UnitCheckpointBook,

    /// The one governed admission gate (SHUTDOWN-HANG F4a).
    admissions: Arc<drain::AdmissionGate>,

    pub(crate) correction_claims: claims::AsyncClaimSet<String>,

    pub(crate) corrections:
        std::sync::Mutex<HashMap<String, state::ledger_adjust::PendingCorrection>>,
    ticket_operations: tickets::TicketOperations,

    pub(crate) budget_flushes:
        std::sync::Mutex<std::collections::BTreeMap<(Text, u64), Arc<BudgetFlushFlight>>>,

    pub(crate) budget_flush_runner: BudgetFlushRunner,

    /// FEE-DEBT r1 original producer identity, cell incarnations and the bound Node callback.
    fee_debt: fee_debt::FeeDebtProducer,

    /// The config names no `store:` (UD-09): [`Self::core`] is this process's table, so a verb that
    /// would keep a record past the process answers its refusal naming `store:`.
    storeless: bool,

    pub(crate) deleting_budget_buckets: std::sync::Mutex<std::collections::BTreeSet<String>>,

    pub(crate) pending_metering: PendingMetering,

    pub(crate) money_view: state::money_view::MoneyView,

    signing: RwLock<Option<Arc<SigningMaterial>>>,

    at_rest: RwLock<Option<Arc<at_rest::AtRestKeys>>>,

    pub(crate) denylist: Arc<revocation::RevocationSync>,
    /// The delegated-mint rate, per node, in memory (`delegate_mint::MintRate`).
    pub(crate) delegate_rate: delegate_mint::MintRate,

    pub(crate) refresh_order: Arc<CacheOrder>,

    #[cfg(test)]
    identity_wait_observer: std::sync::Mutex<Option<Arc<std::sync::atomic::AtomicBool>>>,

    transition_self_holds: RwLock<std::collections::BTreeSet<String>>,

    caller_refs: crate::plane_driver::CallerRefs,

    deployment_caller_ref: RwLock<Option<[u8; 32]>>,

    amendments: Arc<crate::audit::amend::NodeAmendments>,

    boot_caller_ref: busbar_contract::secure::SecureArray<32>,
}

/// The order of the key caches' writes (see `GovState::refresh_order`). Every reload takes a
/// TICKET before it reads the store and every targeted patch takes one when it applies, from one
/// counter, so a higher ticket means a later start. A reload swaps only if no reload with a later
/// ticket already swapped (that one began after this caller's mutation, so it carries it) and no
/// patch with a later ticket was applied (this load may predate the patch's writes, so it reloads).
/// The mutex is held only to take a ticket and to swap or patch, never across a store call.
#[derive(Default)]
pub(crate) struct CacheOrder {
    seq: std::sync::Mutex<CacheSeq>,
}

#[derive(Default)]
struct CacheSeq {
    /// The last ticket handed out.
    next: u64,
    /// The ticket of the reload whose snapshot is in the caches.
    swapped: u64,
    /// The ticket of the last targeted patch applied.
    patched: u64,
}

pub(crate) enum CacheTurn<'a> {
    Swap(CacheTurnGuard<'a>),

    Stale,

    Reload,
}

pub(crate) struct CacheTurnGuard<'a> {
    seq: std::sync::MutexGuard<'a, CacheSeq>,
    ticket: u64,
}

impl Drop for CacheTurnGuard<'_> {
    fn drop(&mut self) {
        self.seq.swapped = self.ticket;
    }
}

impl CacheOrder {
    fn lock(&self) -> std::sync::MutexGuard<'_, CacheSeq> {
        self.seq.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn ticket(&self) -> u64 {
        let mut seq = self.lock();
        seq.next += 1;
        seq.next
    }

    pub(crate) fn turn(&self, ticket: u64) -> CacheTurn<'_> {
        let seq = self.lock();
        if ticket < seq.swapped {
            CacheTurn::Stale
        } else if ticket < seq.patched {
            CacheTurn::Reload
        } else {
            CacheTurn::Swap(CacheTurnGuard { seq, ticket })
        }
    }

    pub(crate) fn patch<R>(&self, apply: impl FnOnce() -> R) -> R {
        let mut seq = self.lock();
        seq.next += 1;
        seq.patched = seq.next;
        apply()
    }
}

/// The resolved `auth.signing_key` and `auth.signing_keys_verify_only` secrets as one value: the
/// signer mints and verifies every core credential; the verify-only secrets only widen the delegate
/// (`bbd_`) keyset while a signing-key rotation is in progress (A2 design s8).
pub struct SigningKeys {
    pub signer: crate::governance::signing::TokenSigner,
    /// The verify-only delegate secrets (config validation bounds them); empty when no rotation is
    /// in progress.
    pub verify_only: Vec<[u8; 32]>,
}

impl From<crate::governance::signing::TokenSigner> for SigningKeys {
    /// A signer with no rotation in progress.
    fn from(signer: crate::governance::signing::TokenSigner) -> Self {
        Self {
            signer,
            verify_only: Vec::new(),
        }
    }
}

pub struct SigningMaterial {
    pub(crate) signer: crate::governance::signing::TokenSigner,
    verifier: crate::governance::signing::TokenVerifier,
    /// The delegate (`bbd_`) keyset of the signing secret and the verify-only secrets, built once
    /// with this material. `None` only when the derivation failed: every delegated token is then
    /// refused.
    delegates: Option<crate::governance::delegate_token::DelegateKeyset>,
}

impl SigningMaterial {
    fn new(keys: SigningKeys) -> Self {
        let SigningKeys {
            signer,
            verify_only,
        } = keys;
        let verifier =
            crate::governance::signing::TokenVerifier::single(signer.kid(), signer.verifying_key());
        let delegates = crate::governance::delegate_token::DelegateKeyset::new(
            &signer.secret_bytes(),
            &verify_only,
        )
        .ok();
        Self {
            signer,
            verifier,
            delegates,
        }
    }

    /// The delegate keyset the data plane verifies a `bbd_` token with.
    pub(crate) fn delegates(&self) -> Option<&crate::governance::delegate_token::DelegateKeyset> {
        self.delegates.as_ref()
    }
}

pub struct RotatedCredential {
    pub key: VirtualKey,
    pub token: busbar_contract::redacted::Secret<String>,
    pub exp: u64,
}

pub mod revocation;

pub mod claims;

pub mod at_rest;

pub mod mint_policy;

pub mod group_provision;

pub(crate) mod state;
pub use state::admitted_view::{
    AdmissionViewUnavailable, AdmittedView, SessionRemaining, UnitRemaining,
};
pub(crate) use state::identity_runtime::{
    admit_key_row, cache_snapshot, committed_key, install_live_key,
};
pub use state::identity_runtime::{IdentityClaimKey, IdentityMutationGuard};
pub(crate) use state::key_row_expired;
pub(crate) use state::native_runtime::{lanes, KeyScrape};
pub use state::{
    metering_lane, self_subject_id, AdjustRefused, Adjustment, KeyEdit, KeyMutationError,
    MintError, PricedBucket, UsageAdjustment, ADJUST_DOWN_BUCKET, ADJUST_UP_BUCKET,
};
pub(crate) use state::{money_refusal, money_view};

pub(crate) mod tickets;
pub(crate) use tickets::VerifiedTicket;
pub use tickets::{
    TicketRefusal, DELEGATED_MINTS_NO_TICKET, TICKET_RECORD_KIND, TICKET_SPENT_KIND,
};

/// Which native asynchronous self-serve mint operation to perform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelfMintOp {
    Issue,
    Refresh,
}

/// Why the self-serve mint refused to issue: an admin's, another provider's or the subject's own
/// hold, never a store failure. The token exchange answers each one 403 with BUSBAR-4043 and the
/// reason ([`SelfMintRefusal::message`]); the hosted login shows it on its own page. Only an admin
/// clears a hold: `PATCH {enabled:true}` for a disabled key, `DELETE` (the reset) for any key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelfMintRefusal {
    /// The subject holds a self-serve binding an admin disabled and has not deleted. A login or
    /// refresh must not re-enable it or route around it with a fresh key.
    Disabled,
    /// The subject's binding was minted through a different identity provider
    /// ([`busbar_contract::records::VirtualKey::idp_provider`]).
    OtherProvider,
    /// The subject's binding was revoked (denylisted). Revoked is terminal: no login, refresh or
    /// admin PATCH brings that key back; only an admin DELETE resets the subject.
    Revoked,
    /// The subject itself is held (a principal transition today), whatever its keys say.
    Held,
}

/// A hold's user-facing reason, written once: [`SelfMintRefusal::reason`] answers it and
/// [`SelfMintRefusal::message`] wraps it.
macro_rules! self_mint_reason {
    (disabled) => {
        "an administrator disabled it; ask your Busbar administrator to re-enable or delete it"
    };
    (revoked) => {
        "an administrator revoked it, and a revoked key is never re-enabled; ask your Busbar \
         administrator to delete it so your next sign-in issues a new key"
    };
    (other_provider) => {
        "it was issued through a different sign-in provider; sign in with that provider, or ask \
         your Busbar administrator to delete it"
    };
    (held) => {
        "your account is on hold; ask your Busbar administrator"
    };
}

/// A hold's coded refusal (BUSBAR-4043) over its reason, as one fixed text.
macro_rules! self_mint_message {
    ($hold:ident) => {
        concat!(
            "BUSBAR-4043: your self-serve key is on hold: ",
            self_mint_reason!($hold),
            ". See https://getbusbar.com/docs/1.6/errors/BUSBAR-4043"
        )
    };
}

impl SelfMintRefusal {
    /// The stable token naming this hold in the admin log (`key:<id>#<token>`) and in diagnostics.
    #[must_use]
    pub fn token(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::OtherProvider => "other_provider",
            Self::Revoked => "revoked",
            Self::Held => "on_hold",
        }
    }

    /// The user-facing reason. Names no other party: not the admin, not the other provider.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::Disabled => self_mint_reason!(disabled),
            Self::Revoked => self_mint_reason!(revoked),
            Self::OtherProvider => self_mint_reason!(other_provider),
            Self::Held => self_mint_reason!(held),
        }
    }

    /// The coded refusal the exchange body and the hosted page carry (BUSBAR-4043): fixed text,
    /// one per hold, exactly what `diagnostics::coded` renders for `SELF_MINT_HELD` over the
    /// reason (a test holds the two equal). Answering a held subject builds no message.
    #[must_use]
    pub fn message(self) -> &'static str {
        match self {
            Self::Disabled => self_mint_message!(disabled),
            Self::Revoked => self_mint_message!(revoked),
            Self::OtherProvider => self_mint_message!(other_provider),
            Self::Held => self_mint_message!(held),
        }
    }

    /// Which hold a subject with several held rows answers: the most final one.
    pub(crate) fn precedence(self) -> u8 {
        match self {
            Self::OtherProvider => 1,
            Self::Disabled => 2,
            Self::Revoked => 3,
            Self::Held => 4,
        }
    }
}

/// A self-serve mint failure: a typed refusal, or the store failing underneath the mint.
#[derive(Debug)]
pub enum SelfMintError {
    /// The mint was refused (see [`SelfMintRefusal`]); nothing was written.
    Refused(SelfMintRefusal),
    /// The store failed.
    Store(RecordStoreError),
}

impl From<RecordStoreError> for SelfMintError {
    fn from(e: RecordStoreError) -> Self {
        SelfMintError::Store(e)
    }
}

impl std::fmt::Display for SelfMintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SelfMintError::Refused(SelfMintRefusal::Disabled) => {
                f.write_str("self-serve mint refused: the subject's binding is disabled")
            }
            SelfMintError::Refused(SelfMintRefusal::OtherProvider) => f.write_str(
                "self-serve mint refused: the subject's binding was minted by another identity \
                 provider",
            ),
            SelfMintError::Refused(SelfMintRefusal::Revoked) => {
                f.write_str("self-serve mint refused: the subject's binding is revoked")
            }
            SelfMintError::Refused(SelfMintRefusal::Held) => {
                f.write_str("self-serve mint refused: the subject is on hold")
            }
            SelfMintError::Store(e) => e.fmt(f),
        }
    }
}

pub async fn mint_self_offloaded(
    gov: Arc<GovState>,
    op: SelfMintOp,
    user_sub: &str,
    provider: &str,
    allowed_scopes: Option<Vec<busbar_contract::records::ScopeRef>>,
    exp: u64,
    now: u64,
) -> Result<(VirtualKey, String), SelfMintError> {
    match op {
        SelfMintOp::Issue => {
            gov.issue_self_scoped(user_sub, provider, allowed_scopes, exp, now)
                .await
        }
        SelfMintOp::Refresh => {
            gov.refresh_self_scoped(user_sub, provider, allowed_scopes, exp, now)
                .await
        }
    }
}

pub const PRINCIPAL_MARKER_PREFIX: &str = "principal:";

pub fn synthesize_bound_key(
    module: &str,
    principal: &crate::auth::Principal,
    role_bindings: &crate::config::RoleBindings,
) -> Option<Arc<VirtualKey>> {
    /// The bound marker's JSON, serialized from borrows (keys in the order `json!` sorted them).
    #[derive(serde::Serialize)]
    struct Marker<'a> {
        id: &'a str,
        module: &'a str,
        roles: &'a [String],
    }
    let mut key = synthesize_key(principal, role_bindings.get(module))?;
    // The synthesized key carries no marker yet: write the prefix and serialize the marker
    // straight after it, into the key's own generation text.
    let mut marker = std::mem::take(&mut key.generation_hash).into_bytes();
    marker.extend_from_slice(PRINCIPAL_MARKER_PREFIX.as_bytes());
    let fields = Marker {
        id: &principal.id,
        module,
        roles: &principal.roles,
    };
    busbar_contract::json::to_writer(&mut marker, &fields)
        .expect("a borrowed marker always serializes");
    key.generation_hash = String::from_utf8(marker).expect("the JSON writer writes UTF-8");
    Some(Arc::new(key))
}

pub fn bound_admission(key: &VirtualKey) -> Option<(String, crate::auth::Principal)> {
    #[derive(serde::Deserialize)]
    struct Marker {
        id: String,
        module: String,
        roles: Vec<String>,
    }
    let json = key.generation_hash.strip_prefix(PRINCIPAL_MARKER_PREFIX)?;
    let m: Marker = busbar_contract::json::parse_str(json).ok()?;
    if m.id != key.id {
        return None;
    }
    Some((
        m.module,
        crate::auth::Principal {
            id: m.id,
            name: Some(key.name.clone()),
            roles: m.roles,
            ttl_secs: None,
        },
    ))
}

pub struct LiveResolve<'a> {
    pub governance: Option<&'a GovState>,

    pub role_bindings: &'a crate::config::RoleBindings,
}

impl crate::trust::validate::GovResolve for LiveResolve<'_> {
    fn resolve_by_sub(&self, sub: &str) -> Option<Arc<VirtualKey>> {
        self.governance.and_then(|g| g.lookup_by_sub(sub))
    }

    fn resolve_bound(
        &self,
        module: &str,
        principal: &crate::auth::Principal,
    ) -> Option<Arc<VirtualKey>> {
        synthesize_bound_key(module, principal, self.role_bindings)
    }
}

pub(crate) fn granting_bindings<'a>(
    principal: &crate::auth::Principal,
    table: &'a std::collections::BTreeMap<String, crate::config::RoleBindingCfg>,
) -> GrantingBindings<'a> {
    let ungoverned = crate::config::auth::UNGOVERNED_ROLE;
    let named = |role: &&String| role.as_str() != ungoverned;
    // A principal holds a handful of roles: the granting list stays inline on the stack.
    let mut granting = GrantingBindings::new();
    granting.extend(
        principal
            .roles
            .iter()
            .filter(named)
            .filter_map(|role| table.get(role)),
    );

    let roleless = !principal.roles.iter().any(|r| named(&r));
    let only_ungoverned = table.keys().all(|r| r == ungoverned);
    match table.get(ungoverned) {
        Some(binding) if granting.is_empty() && (roleless || only_ungoverned) => {
            granting.push(binding);
            granting
        }
        _ => granting,
    }
}

/// The role bindings that grant a principal access, inline for ordinary role counts.
pub(crate) type GrantingBindings<'a> = smallvec::SmallVec<[&'a crate::config::RoleBindingCfg; 4]>;

pub(crate) fn grant_union(
    granting: &[&crate::config::RoleBindingCfg],
) -> Option<Vec<busbar_contract::records::ScopeRef>> {
    let Some((first, rest)) = granting.split_first() else {
        return Some(Vec::new());
    };
    // The first binding's own grant list is the union's storage: de-duplicated in place (first
    // seen order kept), then the other bindings' new scopes appended. Nothing is copied over.
    let mut union = first.scope_grant()?;
    let mut kept = 0;
    for at in 0..union.len() {
        if !union[..kept].contains(&union[at]) {
            union.swap(kept, at);
            kept += 1;
        }
    }
    union.truncate(kept);
    for b in rest {
        for scope in b.scope_grant()? {
            if !union.contains(&scope) {
                union.push(scope);
            }
        }
    }
    Some(union)
}

// Read only off the request path, by configuration parse and validation and the admin mint.
pub use crate::off_path::governance::state::plane_grant_kinds;

/// Whether `field` has the shape of a plane grant: `allowed_` and a nonempty root term. Every grant
/// is one (a plane's member sets are granted under its generated field like its other kinds): no
/// field is core's own. What a configuration parse holds before any plane is loaded; whether a
/// loaded plane's root term is named is validation's to say ([`plane_grant_kinds`]).
pub fn is_plane_grant_field(field: &str) -> bool {
    field
        .strip_prefix("allowed_")
        .is_some_and(|term| !term.is_empty())
}

/// Whether a loaded plane declares `kind` (a registered plane's scope kind, or a kind a mounted or
/// described plane states). No kind is core's own, so none is excluded.
pub fn plane_declares_kind(kind: &str) -> bool {
    !kind.is_empty()
        && (crate::plane_driver::registry::scope_kind_index(kind).is_some()
            || crate::plane_driver::port_routes::kind_stated(kind))
}

fn synthesize_key(
    principal: &crate::auth::Principal,
    bindings: Option<&std::collections::BTreeMap<String, crate::config::RoleBindingCfg>>,
) -> Option<VirtualKey> {
    if principal.id.starts_with(crate::cost::GROUP_BUCKET_PREFIX)
        || principal.id.starts_with(VK_ID_PREFIX)
    {
        diag_debug!(
            GOVERNANCE_KEY_RESERVED_NAMESPACE_COLLISION,
            principal = %principal.id,
            "refusing to synthesize a governance key: principal id collides with a reserved bucket \
             namespace (group: or vk_)"
        );
        return None;
    }
    let granting = granting_bindings(principal, bindings?);
    if granting.is_empty() {
        return None;
    }

    let allowed_scopes = match grant_union(&granting) {
        Some(list) if list.is_empty() => return None,
        union => union,
    };

    let group = granting.iter().find_map(|b| b.group.clone());
    Some(VirtualKey {
        id: principal.id.clone(),

        // The caller writes the bound marker.
        generation_hash: String::new(),
        name: principal
            .name
            .clone()
            .unwrap_or_else(|| principal.id.clone()),
        allowed_scopes,
        enabled: true,
        created_at: 0,
        group,
        labels: std::collections::BTreeMap::new(),
        expires_at: None,
        deleted_at: None,
        revision: 0,
        ..Default::default()
    })
}

pub use busbar_contract::records::PlaneRequestCtx;

pub type GovCtx = busbar_contract::records::PlaneRequestCtx;

pub(crate) fn issue_credential(
    shape: &busbar_contract::auth_calls::IssuedShape,
) -> Result<(String, String), busbar_contract::crypto::RngError> {
    crate::off_path::governance::state::mod_issue_credential(shape)
}

/// Whether `key` reaches the member set `member_set` of core's own table, judged by the one
/// Approve rule ([`crate::plane_grants::grant::Grants::permits`]): deny by default, `["*"]` alone
/// is every member set, an admin credential holds no data-plane grant.
pub fn set_allowed(key: &VirtualKey, member_set: &str) -> bool {
    crate::plane_grants::grant::Grants::of(key)
        .permits(crate::endpoints::core_table_kind(), member_set)
}

pub fn budget_window(period: &str, now: u64) -> u64 {
    match period {
        WINDOW_MINUTE => now / 60 * 60,
        WINDOW_HOUR => now / 3600 * 3600,
        WINDOW_DAY => now / SECS_PER_DAY * SECS_PER_DAY,
        WINDOW_MONTH => month_window_days(now).0 * SECS_PER_DAY,
        WINDOW_TOTAL => 0,

        other => {
            diag_warn!(
                LIMIT_WINDOW_UNRECOGNIZED,
                window = other,
                "unrecognized limit window; enforcing as all-time ('total') window"
            );
            0
        }
    }
}

pub fn window_end(period: &str, now: u64) -> Option<u64> {
    match period {
        WINDOW_MINUTE => Some(now / 60 * 60 + 60),
        WINDOW_HOUR => Some(now / 3600 * 3600 + 3600),
        WINDOW_DAY => Some(now / SECS_PER_DAY * SECS_PER_DAY + SECS_PER_DAY),
        WINDOW_MONTH => Some(month_window_days(now).1 * SECS_PER_DAY),
        _ => None,
    }
}

/// The calendar month holding `now`, as (first day, first day of the next month) in days since the
/// epoch, on the `time` calendar (DEPENDENCY-LADDER C10).
fn month_window_days(now: u64) -> (u64, u64) {
    let days = now / SECS_PER_DAY;
    let date = busbar_contract::civil::date_from_days(i64::try_from(days).unwrap_or(i64::MAX));
    let start = days.saturating_sub(u64::from(date.day()) - 1);
    (start, start + u64::from(date.month().length(date.year())))
}

pub use busbar_contract::records::{
    CredentialMeta, CredentialSecret, MeteringDelta, MeteringRow, RecordStoreError,
    RecordStoreResult, SecretForm, UsageDelta, VirtualKey,
};

#[cfg(test)]
pub use busbar_contract::records::UsageLedger;

#[cfg(test)]
pub use busbar_contract::records::ScopeRef;

pub use busbar_kernel_ledger::cost::PLANE_LANE_SEP;

/// One `pending_metering` entry: the counters `MeteringDelta` carries, accumulated in-memory across
/// every metered request and every unit accrual that lands on this key before the next flush.
/// Every count is a class count in [`Self::usage_units`], under the class name its plane declared:
/// the entry has no fixed count member, so no class is filed apart from any other.
#[derive(Default, Clone)]
pub struct MeterCounts {
    pub pricing: Option<busbar_contract::records::MeteringPricingV1>,
    pub requests: u64,
    pub usage_units: std::collections::BTreeMap<String, Count>,
}

impl MeterCounts {
    /// One metered request and no class count. A request's class counts reach its cell through
    /// the one unit accrual that ledgered them (`GovState::meter_classes`, or the terminal
    /// checkpoint's own transfer), so the metered request never adds them a second time.
    #[must_use]
    pub fn request() -> Self {
        Self {
            pricing: None,
            requests: 1,
            usage_units: std::collections::BTreeMap::new(),
        }
    }
    pub(crate) fn try_merge(&mut self, other: &Self) -> Result<(), CountError> {
        other.validate()?;
        let pricing = match (&self.pricing, &other.pricing) {
            (None, None) => None,
            (Some(before), Some(add)) => Some(before.checked_add(add)?),
            _ => return Err(CountError::Malformed),
        };
        // Every sum is checked before any field changes, so a refused merge leaves `self` exactly
        // as it was without copying it first.
        let requests = self
            .requests
            .checked_add(other.requests)
            .ok_or(CountError::Overflow)?;
        for (class, n) in &other.usage_units {
            let held = self.usage_units.get(class).copied().unwrap_or_default();
            held.checked_add(*n)?;
        }
        self.pricing = pricing;
        self.requests = requests;
        let checked = "unit sum checked before the counts changed";
        for (class, n) in &other.usage_units {
            match self.usage_units.get_mut(class) {
                Some(cur) => *cur = cur.checked_add(*n).expect(checked),
                None => {
                    let first = Count::default().checked_add(*n).expect(checked);
                    self.usage_units.insert(class.clone(), first);
                }
            }
        }
        Ok(())
    }
    /// Add unit counts lent by the caller, as [`Self::try_merge`] adds a unit-only count: the
    /// same refusals in the same order (a negative count, a priced cell, a sum out of range),
    /// every sum checked before any count changes. Nothing is copied but the name of a class
    /// this cell counts for the first time.
    pub(crate) fn try_merge_units<'u>(
        &mut self,
        units: impl Iterator<Item = (&'u String, Count)> + Clone,
    ) -> Result<(), CountError> {
        if units.clone().any(|(_, n)| n.is_negative()) {
            return Err(CountError::Negative);
        }
        if self.pricing.is_some() {
            return Err(CountError::Malformed);
        }
        for (class, n) in units.clone() {
            let held = self.usage_units.get(class).copied().unwrap_or_default();
            held.checked_add(n)?;
        }
        let checked = "unit sum checked before the counts changed";
        for (class, n) in units {
            match self.usage_units.get_mut(class) {
                Some(cur) => *cur = cur.checked_add(n).expect(checked),
                None => {
                    let first = Count::default().checked_add(n).expect(checked);
                    self.usage_units.insert(class.clone(), first);
                }
            }
        }
        Ok(())
    }
    pub fn merge(&mut self, other: impl std::borrow::Borrow<MeterCounts>) {
        self.try_merge(other.borrow())
            .expect("metering count accumulation exceeds Count range");
    }
    fn validate(&self) -> Result<(), CountError> {
        if let Some(pricing) = &self.pricing {
            pricing.validate_counts(self.requests, self.requests, has_units(&self.usage_units))?;
        }
        if self.usage_units.values().any(|n| n.is_negative()) {
            Err(CountError::Negative)
        } else {
            Ok(())
        }
    }
    pub fn is_zero(&self) -> bool {
        self.requests == 0
            && !self
                .pricing
                .as_ref()
                .is_some_and(|pricing| pricing.has_fee_evidence())
            && !has_units(&self.usage_units)
    }
}

pub type MeterKey = (String, u64, String, String, u64, String, String);

/// Full pending identity; the unchanged common tuple remains the legacy public accrual API.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MeterIdentity {
    pub common: MeterKey,
    pub role: Option<busbar_contract::records::MeteringRole>,
}

impl From<MeterKey> for MeterIdentity {
    fn from(common: MeterKey) -> Self {
        Self { common, role: None }
    }
}
impl std::ops::Deref for MeterIdentity {
    type Target = MeterKey;
    fn deref(&self) -> &Self::Target {
        &self.common
    }
}
impl std::ops::DerefMut for MeterIdentity {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.common
    }
}

pub const MAX_PENDING_METERING: usize = 262_144;

pub const MAX_PENDING_METERING_PER_SHARD: usize = MAX_PENDING_METERING / GOV_SHARDS;

pub(crate) const METERING_OVERFLOW_KEY_ID: &str = "__busbar_pending_overflow__";

pub(crate) const METERING_OVERFLOW_LABEL: &str = "__aggregated__";

/// A metering cell's identity, borrowed from the request that accrues to it.
#[derive(Clone, Copy)]
pub(crate) struct MeterKeyRef<'a> {
    pub(crate) key_id: &'a str,
    pub(crate) bucket: u64,
    pub(crate) lane: &'a str,
    pub(crate) provider: &'a str,
    pub(crate) priced_from_ms: u64,
    pub(crate) key_group_at_use: &'a str,
    pub(crate) version: Option<EntryId>,
}

impl MeterKeyRef<'_> {
    /// Write this identity into `probe`, reusing its buffers (`version` as
    /// `EntryId::metering_version` spells it).
    fn fill(self, probe: &mut MeterIdentity) {
        use std::fmt::Write as _;
        probe.role = None;
        probe.0.clear();
        probe.0.push_str(self.key_id);
        probe.1 = self.bucket;
        probe.2.clear();
        probe.2.push_str(self.lane);
        probe.3.clear();
        probe.3.push_str(self.provider);
        probe.4 = self.priced_from_ms;
        probe.5.clear();
        probe.5.push_str(self.key_group_at_use);
        probe.6.clear();
        if let Some(id) = self.version {
            let _ = write!(probe.6, "{}{id}", EntryId::METERING_VERSION_PREFIX);
        }
    }
}

/// The key an accrual looks its cell up by: an owned key, or the thread's reused probe, which is
/// copied only when its cell is first created.
enum PendingKey<'a> {
    Owned(MeterIdentity),
    Probe(&'a mut MeterIdentity),
}

impl PendingKey<'_> {
    fn get(&self) -> &MeterIdentity {
        match self {
            Self::Owned(key) => key,
            Self::Probe(key) => key,
        }
    }

    /// Make this key its bucket's overflow sentinel in the key's own storage: the fixed key id
    /// and labels, no group, the bucket, price date and version kept. A lookup by it then finds
    /// the sentinel cell, and an owned key is made only when that cell is first created.
    fn become_overflow_sentinel(&mut self) {
        let key = match self {
            Self::Owned(key) => key,
            Self::Probe(key) => &mut **key,
        };
        busbar_contract::kept::set_text(&mut key.0, METERING_OVERFLOW_KEY_ID);
        busbar_contract::kept::set_text(&mut key.2, METERING_OVERFLOW_LABEL);
        busbar_contract::kept::set_text(&mut key.3, METERING_OVERFLOW_LABEL);
        key.5.clear();
    }

    fn into_key(self) -> MeterIdentity {
        match self {
            Self::Owned(key) => key,
            Self::Probe(key) => MeterIdentity {
                common: crate::cold::governance::state::mod_meter_key_first(&key.common),
                role: key.role.clone(),
            },
        }
    }
}

fn accrue_pending_checked(
    pending: &mut HashMap<MeterIdentity, MeterCounts>,
    mut key: PendingKey<'_>,
    add: MeterCounts,
    cap: usize,
    coalesced: &Coalesced,
) -> Result<(), CountError> {
    add.validate()?;
    if key.get().role != add.pricing.as_ref().map(|pricing| pricing.identity()) {
        return Err(CountError::Malformed);
    }
    if let Some(cell) = pending.get_mut(key.get()) {
        cell.try_merge(&add)?;
        return Ok(());
    }
    if pending.len() < cap {
        pending.insert(key.into_key(), add);
        return Ok(());
    }
    // The accumulator is at cap (a store outage): coalesce into the bucket's overflow sentinel.
    if key.get().role.is_some() {
        return Err(CountError::OutOfRange);
    }
    let bucket = key.get().1;
    key.become_overflow_sentinel();
    match pending.get_mut(key.get()) {
        Some(cell) => cell.try_merge(&add)?,
        None => pending.entry(key.into_key()).or_default().try_merge(&add)?,
    }
    metrics::counter!(crate::snapshot::METERING_PENDING_COALESCED_TOTAL).increment(1);
    coalesced.note(bucket);
    Ok(())
}

/// The overflow coalesces not yet reported. The accrual only counts (no clock, no lock of its
/// own); the metering flusher reports the count from its pass, judged at its own reading, at most
/// once per [`COALESCE_WARN_WINDOW`] (see [`PendingMetering::report_coalesced`]). If no flusher
/// runs, nothing is logged; `METERING_PENDING_COALESCED_TOTAL` still counts every coalesce.
#[derive(Default)]
pub(crate) struct Coalesced {
    /// Coalesces since the last report.
    count: std::sync::atomic::AtomicU64,
    /// The bucket of the latest coalesce, named by the report.
    bucket: std::sync::atomic::AtomicU64,
}

impl Coalesced {
    fn note(&self, bucket: u64) {
        use std::sync::atomic::Ordering::Relaxed;
        self.bucket.store(bucket, Relaxed);
        self.count.fetch_add(1, Relaxed);
    }
}

pub(crate) const COALESCE_WARN_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

pub struct PendingMetering {
    pub(crate) shards: Box<[std::sync::Mutex<HashMap<MeterIdentity, MeterCounts>>; GOV_SHARDS]>,
    coalesced: Coalesced,
    /// The flusher's monotonic reading (nanoseconds) at its last coalesce report. Only the flush
    /// pass takes this lock; the accrual never does.
    coalesce_reported: std::sync::Mutex<Option<u64>>,

    pub(crate) flight: std::sync::Mutex<std::collections::VecDeque<metering_flush::MeteringWrite>>,
    pub(crate) flush_runner: BudgetFlushRunner,
}

impl Default for PendingMetering {
    fn default() -> Self {
        Self::new()
    }
}

impl PendingMetering {
    /// All rows of one selected unit, staged before any mutation. Selected attribution never
    /// enters the overflow sentinel; the caller retains the whole terminal on refusal.
    fn try_accrue_selected(
        &self,
        principal: &str,
        additions: impl IntoIterator<Item = (MeterIdentity, MeterCounts)>,
    ) -> Result<std::sync::MutexGuard<'_, HashMap<MeterIdentity, MeterCounts>>, CountError> {
        let mut map = self
            .shard_for(principal)
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let mut staged = std::collections::BTreeMap::<MeterIdentity, MeterCounts>::new();
        for (key, add) in additions {
            if key.0 != principal
                || key.role != add.pricing.as_ref().map(|pricing| pricing.identity())
            {
                return Err(CountError::Malformed);
            }
            let value = staged.entry(key).or_insert_with_key(|key| {
                map.get(key).cloned().unwrap_or_else(|| MeterCounts {
                    pricing: add.pricing.as_ref().map(|pricing| pricing.zeroed()),
                    ..Default::default()
                })
            });
            value.try_merge(&add)?;
        }
        let added = staged.keys().filter(|key| !map.contains_key(*key)).count();
        if map
            .len()
            .checked_add(added)
            .is_none_or(|count| count > MAX_PENDING_METERING_PER_SHARD)
        {
            return Err(CountError::OutOfRange);
        }
        map.extend(staged);
        Ok(map)
    }

    pub fn new() -> Self {
        Self {
            shards: Box::new(std::array::from_fn(|_| {
                std::sync::Mutex::new(HashMap::new())
            })),
            coalesced: Coalesced::default(),
            coalesce_reported: std::sync::Mutex::new(None),
            flight: std::sync::Mutex::new(std::collections::VecDeque::new()),
            flush_runner: BudgetFlushRunner::default(),
        }
    }

    #[inline]
    fn shard_for(&self, key_id: &str) -> &std::sync::Mutex<HashMap<MeterIdentity, MeterCounts>> {
        &self.shards[(busbar_kernel::store::key_hash_u64(key_id) as usize) & (GOV_SHARDS - 1)]
    }

    pub fn accrue(&self, key: MeterKey, add: MeterCounts) {
        self.try_accrue(key, add)
            .expect("metering accumulation exceeds Count range");
    }

    fn try_accrue(&self, key: MeterKey, add: MeterCounts) -> Result<(), CountError> {
        // M10 seam: the row as accrued.
        let report = (MeterIdentity::from(key.clone()), add.clone());
        let mut map = self
            .shard_for(&key.0)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let accrued = accrue_pending_checked(
            &mut map,
            PendingKey::Owned(key.into()),
            add,
            MAX_PENDING_METERING_PER_SHARD,
            &self.coalesced,
        );
        if accrued.is_ok() {
            let (identity, add) = report;
            batch::seam::add(|tail| batch::build::metered(tail, identity, &add));
        }
        accrued
    }

    /// [`Self::try_accrue`] for an identity borrowed from the request: the lookup key is this
    /// thread's reused probe, and an owned key is made only when the cell is first created.
    pub(crate) fn try_accrue_ref(
        &self,
        key: MeterKeyRef<'_>,
        add: MeterCounts,
    ) -> Result<(), CountError> {
        // M10 seam: the row as accrued.
        let report = add.clone();
        let accrued = self.with_probe(key, |map, probe| {
            accrue_pending_checked(
                map,
                PendingKey::Probe(probe),
                add,
                MAX_PENDING_METERING_PER_SHARD,
                &self.coalesced,
            )
        });
        if accrued.is_ok() {
            batch::seam::add(|tail| {
                batch::build::metered(tail, batch::build::meter_identity(key), &report)
            });
        }
        accrued
    }

    /// [`Self::try_accrue_ref`] for unit counts lent by the caller: a cell that already exists
    /// adds them in place, and only an identity's first accrual makes counts of its own (they
    /// become the cell).
    pub(crate) fn try_accrue_units_ref<'u>(
        &self,
        key: MeterKeyRef<'_>,
        units: impl Iterator<Item = (&'u String, Count)> + Clone,
    ) -> Result<(), CountError> {
        // M10 seam: the units as accrued.
        let mut report = MeterCounts::default();
        for (class, n) in units.clone() {
            report.usage_units.insert(class.clone(), n);
        }
        let accrued = self.try_accrue_units_probe(key, units);
        if accrued.is_ok() {
            batch::seam::add(|tail| {
                batch::build::metered(tail, batch::build::meter_identity(key), &report)
            });
        }
        accrued
    }

    fn try_accrue_units_probe<'u>(
        &self,
        key: MeterKeyRef<'_>,
        units: impl Iterator<Item = (&'u String, Count)> + Clone,
    ) -> Result<(), CountError> {
        self.with_probe(key, |map, probe| {
            if let Some(cell) = map.get_mut(&*probe) {
                return cell.try_merge_units(units);
            }
            let mut first = MeterCounts::default();
            first.try_merge_units(units)?;
            accrue_pending_checked(
                map,
                PendingKey::Probe(probe),
                first,
                MAX_PENDING_METERING_PER_SHARD,
                &self.coalesced,
            )
        })
    }

    /// Run `accrue` on `key`'s shard, under its lock, with this thread's reused probe filled
    /// from `key` as the lookup identity.
    fn with_probe<R>(
        &self,
        key: MeterKeyRef<'_>,
        accrue: impl FnOnce(&mut HashMap<MeterIdentity, MeterCounts>, &mut MeterIdentity) -> R,
    ) -> R {
        thread_local! {
            static PROBE: std::cell::RefCell<MeterIdentity> = const {
                std::cell::RefCell::new(MeterIdentity { common: (
                    String::new(),
                    0,
                    String::new(),
                    String::new(),
                    0,
                    String::new(),
                    String::new(),
                ), role: None })
            };
        }
        PROBE.with(|probe| {
            let mut probe = probe.borrow_mut();
            key.fill(&mut probe);
            let mut map = self
                .shard_for(key.key_id)
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            accrue(&mut map, &mut probe)
        })
    }

    /// Take every shard's pending counts, one shard at a time as the caller consumes them, so
    /// they move straight into the caller's flight without an intermediate list.
    pub fn drain(&self) -> impl Iterator<Item = (MeterIdentity, MeterCounts)> + '_ {
        self.shards.iter().flat_map(|shard| {
            let mut map = shard.lock().unwrap_or_else(|e| e.into_inner());
            if map.is_empty() {
                HashMap::new()
            } else {
                std::mem::take(&mut *map)
            }
        })
    }

    /// Whether any overflow coalesce awaits a report (the flusher reads its clock only then).
    fn coalesced_unreported(&self) -> bool {
        self.coalesced
            .count
            .load(std::sync::atomic::Ordering::Relaxed)
            != 0
    }

    /// The flusher's report of the coalesces counted since its last one, judged at `now_ns` (the
    /// pass's monotonic reading): one warning carrying the count, at most once per
    /// [`COALESCE_WARN_WINDOW`]; the final (shutdown) pass reports whatever is left. Returns the
    /// count reported. Never on the request path.
    pub(crate) fn report_coalesced(&self, now_ns: u64, last_pass: bool) -> Option<u64> {
        use std::sync::atomic::Ordering::Relaxed;
        let mut reported = self
            .coalesce_reported
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if !last_pass
            && reported.is_some_and(|at| {
                u128::from(now_ns.saturating_sub(at)) < COALESCE_WARN_WINDOW.as_nanos()
            })
        {
            return None;
        }
        let coalesced = self.coalesced.count.swap(0, Relaxed);
        if coalesced == 0 {
            return None;
        }
        *reported = Some(now_ns);
        drop(reported);
        let cap = MAX_PENDING_METERING_PER_SHARD;
        crate::diagnostics::diag_warn!(
            crate::diagnostics::METERING_PENDING_OVERFLOW_COALESCED,
            overflow_bucket = self.coalesced.bucket.load(Relaxed),
            coalesced,
            "metering accumulator at cap ({cap}); coalesced {coalesced} cell(s) into the per-bucket \
             overflow sentinel — totals preserved, per-key attribution collapsed until the store \
             recovers"
        );
        Some(coalesced)
    }

    #[cfg(test)]
    pub fn totals(&self) -> (usize, MeterCounts) {
        let mut len = 0usize;
        let mut sum = MeterCounts::default();
        for shard in self.shards.iter() {
            let map = shard.lock().unwrap_or_else(|e| e.into_inner());
            len += map.len();
            for counts in map.values() {
                sum.merge(counts.clone());
            }
        }
        let flight = self.flight.lock().unwrap_or_else(|p| p.into_inner());
        len += flight.len();
        for write in flight.iter() {
            sum.merge(write.counts());
        }
        (len, sum)
    }
}

trait IntoStoreResult<T> {
    fn store(self) -> RecordStoreResult<T>;
}
impl<T> IntoStoreResult<T> for Result<T, busbar_contract::crypto::RngError> {
    fn store(self) -> RecordStoreResult<T> {
        self.map_err(|e| {
            rendered_error(
                RecordStoreError::from,
                format_args!("OS CSPRNG unavailable: {e}"),
            )
        })
    }
}

/// Wrap a failure's rendered text in one of the owned-message error types (`RecordStoreError`,
/// `RecoveryError::*`, ..). The text is the error's own payload, rendered once the operation has
/// already failed; a `format_args!` carries any context without an intermediate String.
pub(crate) fn rendered_error<E>(
    wrap: impl FnOnce(String) -> E,
    error: impl std::fmt::Display,
) -> E {
    wrap(crate::cold::governance::state::mod_error_text(&error))
}

/// The ascending, de-duplicated union of two ascending sequences (two maps' keys), merged lazily:
/// the same sequence as collecting both into a `BTreeSet`, without building one.
pub(crate) fn sorted_union<T: Ord, A, B>(a: A, b: B) -> impl Iterator<Item = T>
where
    A: IntoIterator<Item = T>,
    B: IntoIterator<Item = T>,
{
    let (mut a, mut b) = (a.into_iter().peekable(), b.into_iter().peekable());
    std::iter::from_fn(move || match (a.peek(), b.peek()) {
        (Some(x), Some(y)) => match x.cmp(y) {
            std::cmp::Ordering::Less => a.next(),
            std::cmp::Ordering::Greater => b.next(),
            std::cmp::Ordering::Equal => {
                b.next();
                a.next()
            }
        },
        (Some(_), None) => a.next(),
        (None, _) => b.next(),
    })
}

/// The SHA-256 of `tag` followed by `value`'s JSON. The JSON is fed to the digest in fixed
/// stack chunks ([`DigestChunks`]), never held whole in a per-call buffer. The bytes hashed
/// are exactly those the incremental writer produces (the same serializer and formatter, only the
/// sink differs): a byte array is written element by element, and feeding each element to the
/// digest as an update of its own cost more than the hashing itself (SPEED-USAGECUST).
pub(crate) fn json_digest<T: serde::Serialize + ?Sized>(
    tag: &[u8],
    value: &T,
) -> Result<[u8; 32], busbar_contract::json::Error> {
    let mut sink = DigestChunks {
        digest: crate::hashing::Sha256::new(),
        chunk: [0; DIGEST_CHUNK],
        held: 0,
    };
    sink.digest.update(tag);
    busbar_contract::json::to_writer(&mut sink, value)?;
    Ok(sink.finish())
}

/// The bytes [`DigestChunks`] gathers before one digest update.
const DIGEST_CHUNK: usize = 512;

/// A JSON sink that feeds the digest in fixed chunks held on the stack: the serializer's many
/// small writes become one update per chunk, and no per-call heap buffer holds the whole text.
struct DigestChunks {
    digest: crate::hashing::Sha256,
    chunk: [u8; DIGEST_CHUNK],
    held: usize,
}

impl DigestChunks {
    fn finish(mut self) -> [u8; 32] {
        self.digest.update(&self.chunk[..self.held]);
        self.digest.finalize()
    }
}

impl std::io::Write for DigestChunks {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let mut rest = bytes;
        while !rest.is_empty() {
            if self.held == 0 && rest.len() >= DIGEST_CHUNK {
                // A write at least a chunk long goes straight in: nothing is held ahead of it.
                self.digest.update(rest);
                break;
            }
            let (taken, after) = rest.split_at(rest.len().min(DIGEST_CHUNK - self.held));
            self.chunk[self.held..self.held + taken.len()].copy_from_slice(taken);
            self.held += taken.len();
            rest = after;
            if self.held == DIGEST_CHUNK {
                self.digest.update(self.chunk);
                self.held = 0;
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// [`rendered_error`] into the store's error type: `.map_err(store_error)`.
pub(crate) fn store_error(error: impl std::fmt::Display) -> RecordStoreError {
    rendered_error(RecordStoreError::from, error)
}

pub fn spawn_budget_flusher(
    gov: std::sync::Arc<GovState>,
    shutdown: tokio::sync::broadcast::Receiver<()>,
    app: Option<Arc<crate::state::AppHandle>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(run_budget_flusher(gov, shutdown, app, None, None))
}

/// The drain-mode pass's idle wait between passes (SHUTDOWN-HANG F4 [M]).
pub const DRAIN_PASS_IDLE: std::time::Duration = std::time::Duration::from_millis(10);

/// Run in the root's host maintenance scope. Keeping every flush on this future
/// preserves that scope across awaits and avoids recursively metering journal IO.
/// A shutdown signal never cancels an in-flight native write: it is observed at
/// the next loop boundary, then the same task performs the final custody drain.
///
/// With a drain `clock` (SHUTDOWN-HANG F4 [M]) the shutdown arm is the money driver: it passes
/// back to back from the first broadcast until `money_stop` (or expiry), reading the stop before
/// every unit item, then runs the final budget and metering flushes and returns. Without one
/// (tests and callers that never drain) it runs one pass and the final flushes, as before.
pub async fn run_budget_flusher(
    gov: std::sync::Arc<GovState>,
    mut shutdown: tokio::sync::broadcast::Receiver<()>,
    app: Option<Arc<crate::state::AppHandle>>,
    clock: Option<Arc<drain::DrainClock>>,
    mut tick: Option<crate::core_watch::Tick>,
) {
    purge_usage_windows(&gov).await;
    // The purge cadence rides the runtime's timer: its first tick completes at once (the boot
    // purge above is that tick); later ticks are checked, never awaited, on each flush tick.
    let mut purge_due = tokio::time::interval(USAGE_PURGE_EVERY);
    purge_due.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    purge_due.tick().await;
    loop {
        // Read on every wait: `advanced.usage_flush_interval_ms` is patchable on a running engine,
        // and the wait already in progress when it is applied is the last one on the old value.
        let interval = std::time::Duration::from_millis(crate::limits::usage_flush_interval_ms());
        tokio::select! {
            _ = tokio::time::sleep(interval) => {
                // The housekeeping tick's other riders (the core watch): synchronous, never awaited.
                if let Some(tick) = tick.as_mut() {
                    tick();
                }
                if futures::FutureExt::now_or_never(purge_due.tick()).is_some() {
                    purge_usage_windows(&gov).await;
                }
                // THE SWITCH (D2, one-way): money rides the node's money writer. This tick settles
                // ticket operations, lets go of what the writer committed, renews fleet grants
                // (their own candidate) and sweeps. No correction custody, no unit sink, no
                // writer of the shared cells.
                let _settled = gov.settle_ticket_operations().await;
                gov.release_tailed_budgets();
                gov.release_tailed_metering();
                renew_current_fleet_grants(&gov, app.as_ref()).await;
                sweep_current_budgets(&gov, app.as_ref());
            }
            _ = shutdown.recv() => {
                if let Some(clock) = &clock {
                    drain_money(&gov, app.as_ref(), clock, interval).await;                    break;
                }
                // THE SWITCH: the node's final money batch (root shutdown) carries the money.
                release_current_fleet_caps(&gov, app.as_ref()).await;
                break;
            }
        }
    }
}

/// SHUTDOWN-HANG F4 [M]: money persists concurrently with the request drain, from the first
/// broadcast until `money_stop`. The unit pass reads the halt before every item, so the final
/// budget and metering flushes are never starved by a backlog that cannot drain in the budget.
async fn drain_money(
    gov: &Arc<GovState>,
    app: Option<&Arc<crate::state::AppHandle>>,
    clock: &Arc<drain::DrainClock>,
    interval: std::time::Duration,
) {
    // THE SWITCH (D2/D3, one-way): the drain writes no money (the node's final money batch does).
    // Until money_stop it keeps ticket operations settled; then it hands fleet leases back.
    let halt = || clock.money_stopped() || clock.expired();
    let mut money_stop = clock.money_stop_rx();
    let mut expired = clock.expired_rx();
    loop {
        if halt() {
            break;
        }
        let _settled = gov.settle_ticket_operations().await;
        clock.note_pass();
        tokio::select! {
            _ = tokio::time::sleep(interval.min(DRAIN_PASS_IDLE)) => {}
            _ = money_stop.wait_for(|s| *s) => {}
            _ = expired.wait_for(|e| *e) => {}
        }
    }
    if !clock.expired() {
        release_current_fleet_caps(gov, app).await;
    }
}

/// THE SWITCH (D2, B5 part B): the tick's fleet grant renewal, its own candidate (never riding a
/// money or audit commit), against the cost scheme of the generation this ledger serves. `fee`
/// is one request's flat fee unit (1): renewal asks for one more admission plus what was used.
/// A renewal in doubt is kept and re-driven identically by the next tick (B5D ruling 4).
async fn renew_current_fleet_grants(
    gov: &Arc<GovState>,
    app: Option<&Arc<crate::state::AppHandle>>,
) {
    let Some(app) = app else {
        return;
    };
    let snapshot = app.load();
    if snapshot
        .governance
        .as_ref()
        .is_some_and(|current| Arc::ptr_eq(current, gov))
    {
        if let Err(error) = gov
            .renew_fleet_grants(&snapshot.cost, 1, crate::store::now_ms() / 1_000)
            .await
        {
            tracing::warn!(?error, "fleet grant renewal failed; retried next tick");
        }
    }
}

/// BUDGET-FLEET-CAP: at graceful shutdown, hand the fleet back the credit this node was granted
/// and never spent, against the cost scheme of the generation this ledger serves.
async fn release_current_fleet_caps(
    gov: &Arc<GovState>,
    app: Option<&Arc<crate::state::AppHandle>>,
) {
    let Some(app) = app else {
        return;
    };
    let snapshot = app.load();
    if snapshot
        .governance
        .as_ref()
        .is_some_and(|current| Arc::ptr_eq(current, gov))
    {
        gov.release_fleet_caps(&snapshot.cost).await;
    }
}

/// The tick's budget sweep, against the cost scheme of the generation this ledger serves (a
/// superseded ledger, or one with no published generation, is not swept: nothing says which
/// buckets still enforce a cap).
fn sweep_current_budgets(gov: &Arc<GovState>, app: Option<&Arc<crate::state::AppHandle>>) {
    let Some(app) = app else {
        return;
    };
    let snapshot = app.load();
    if snapshot
        .governance
        .as_ref()
        .is_some_and(|current| Arc::ptr_eq(current, gov))
    {
        gov.sweep_budgets(&snapshot.cost, crate::store::now());
    }
}

pub(crate) const USAGE_WINDOW_HORIZON_SECS: u64 = 31 * SECS_PER_DAY;

pub(crate) const USAGE_PURGE_EVERY: std::time::Duration = std::time::Duration::from_secs(60 * 60);

pub(crate) async fn purge_usage_windows(gov: &GovState) {
    let Ok(core) = gov.core_store() else {
        return;
    };
    let now = crate::store::now();
    let before = now.saturating_sub(USAGE_WINDOW_HORIZON_SECS);
    match core.ledger().prune_usage_before(before).await {
        Ok(purged) => tracing::debug!(
            purged,
            before,
            "usage ledger: windows past the horizon purged"
        ),
        Err(e) => tracing::warn!(
            error = %e,
            "usage ledger: pruning beyond the {}-day horizon failed; retained for retry",
            USAGE_WINDOW_HORIZON_SECS / SECS_PER_DAY
        ),
    }
}

#[cfg(test)]
#[path = "tests/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/metering_flush_custody.rs"]
mod metering_flush_custody_tests;

#[cfg(test)]
#[path = "tests/native_ledger_fixture.rs"]
mod native_ledger_fixture;

#[cfg(test)]
#[path = "tests/limits_tests.rs"]
mod limits_tests;

#[cfg(test)]
#[path = "tests/budget_cell_tests.rs"]
mod budget_cell_tests;

#[cfg(test)]
#[path = "tests/unit_budget_admission_tests.rs"]
mod unit_budget_admission_tests;

#[cfg(test)]
#[path = "tests/unit_reserve_tests.rs"]
mod unit_reserve_tests;

#[cfg(test)]
#[path = "tests/unit_total_tests.rs"]
mod unit_total_tests;

#[cfg(test)]
#[path = "tests/unit_checkpoint_race_tests.rs"]
mod unit_checkpoint_race_tests;

#[cfg(test)]
#[path = "tests/budget_shard_flush_tests.rs"]
mod budget_shard_flush_tests;

#[cfg(test)]
#[path = "tests/model_cell_constructor_rule.rs"]
mod model_cell_constructor_rule;

#[cfg(test)]
#[path = "tests/metering_recovery_live_append_tests.rs"]
mod metering_recovery_live_append_tests;

#[cfg(test)]
#[path = "tests/batch_retry_safety.rs"]
mod batch_retry_safety;

#[cfg(test)]
#[path = "../tests/key_expires_at_tests.rs"]
mod key_expires_at_tests;

pub mod delegate_mint;

pub mod delegate_revoke;

pub mod delegate_token;

pub mod signing;

/// Parameters for minting a new virtual key (from the management API) - PURE AUTH: identity,
/// member set grants, at most one group binding, labels. No limits: they live on the bound group.
///
/// `Default` (1.6.0) is a construction convenience so a call site names the fields it cares about and
/// leaves the 1.6.0 provenance/mode additions (`minted_by`/`binding_mode`) at `None` via
/// `..Default::default()` — an omitted-provenance mint is byte-identical to a pre-1.6.0 one.
#[derive(Default)]
pub struct NewKeySpec {
    pub name: String,
    /// The key's grant, every kind alike (each plane's `allowed_<root term>` at mint, a plane's member
    /// sets among them): `None` = the mint named no grant field, and the key is stored unscoped;
    /// `Some(list)` = it named at least one (the list possibly empty), and the key's grant is exactly
    /// the scopes named, across every kind (`Some([])` = none).
    pub plane_scopes: Option<Vec<busbar_contract::records::ScopeRef>>,
    /// Optional `groups:` binding (validated to exist at mint).
    pub group: Option<String>,
    /// Optional mint-time labels echoed onto metrics (never interpreted by enforcement).
    pub labels: std::collections::BTreeMap<String, String>,
    /// PROVENANCE (1.6.0): the principal that minted this key, recorded on
    /// [`busbar_contract::records::VirtualKey::minted_by`]. `Some` for an APP/service token minted through the
    /// admin API by a (possibly delegated) admin — the token OUTLIVES its minter (review H2/H3), and
    /// this enables "list tokens minted-by X" re-attestation + mint-ceiling accounting. `None` leaves
    /// the field unset (byte-identical to a pre-1.6.0 mint).
    pub minted_by: Option<String>,
    /// The BINDING MODE (1.6.0, wire spelling) recorded on [`busbar_contract::records::VirtualKey::binding_mode`].
    /// `Some("time-bound")` for an admin-minted app/service token (bounded by `exp`, no IdP tie);
    /// `None` leaves it unset.
    pub binding_mode: Option<String>,
    /// The admin grant (ADMIN-API r5 section 2.1), recorded on [`busbar_contract::records::VirtualKey::admin`].
    /// `None` for a data-plane key.
    pub admin: Option<busbar_contract::records::AdminGrant>,
}

pub const METERING_BUCKET_SECS: u64 = 86_400;

pub fn metering_bucket(now: u64) -> u64 {
    now - (now % METERING_BUCKET_SECS)
}

/// A derived (read-time) usage view for admin/metrics consumers: `spend_cents` is COMPUTED from
/// the token ledger, each era at the rate card in force when it was earned, at the moment of the
/// read - never stored.
///
/// A pure figure with no engine dependency at all, so it lives HERE (the neutral
/// governance vocabulary) rather than in the engine: a plane's tests read it back off the neutral
/// registry seam (`testkit::engine_kit::GovKit::usage_for`), and the engine re-exports this very
/// type as `busbar_kernel::governance::DerivedUsage` — the same type, one home.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DerivedUsage {
    /// The spend derived from the token ledger at the rate card in force per era, truncated to whole
    /// cents.
    pub spend_cents: i64,
    /// The admission count the ledger holds for the bucket.
    pub requests: u64,
    /// The bucket's count of every sum in the one list ([`units::each_unit_name`] filtered by
    /// [`units::is_sum`]), in the list's order, under the name the declaration gives it.
    pub units: UnitCounts,
}

/// One count per sum of the list, in the list's order (see [`DerivedUsage::units`]). A bucket
/// sees a handful of sums: they stay inline.
pub type UnitCounts = smallvec::SmallVec<[(&'static str, Count); 2]>;

impl DerivedUsage {
    /// The report's count of the sum named `unit` ([`Self::units`]); zero when the report holds no
    /// count under that name.
    #[must_use]
    pub fn unit_count(&self, unit: &str) -> Count {
        self.units
            .iter()
            .find(|(name, _)| *name == unit)
            .map_or(Count::ZERO, |&(_, count)| count)
    }
}

pub const SECS_PER_DAY: u64 = 86_400;

#[cfg(test)]
trait TestWholeCount {
    fn whole_for_test(self) -> u64;
}
#[cfg(test)]
impl TestWholeCount for Count {
    fn whole_for_test(self) -> u64 {
        assert_eq!(
            self.micros() % 1_000_000,
            0,
            "expected an exact whole test quantity"
        );
        u64::try_from(self.micros() / 1_000_000).expect("nonnegative test count fits u64")
    }
}

#[cfg(test)]
trait TestLedgerCounts {
    fn tokens_for_whole_test(&self, lane: &str) -> Option<u64>;
    fn total_whole_tokens_for_test(&self, counts: impl Fn(&str) -> bool) -> u64;
}
#[cfg(test)]
impl TestLedgerCounts for busbar_contract::records::UsageLedger {
    fn tokens_for_whole_test(&self, lane: &str) -> Option<u64> {
        self.lanes.iter().find(|row| row.lane == lane).map(|row| {
            Count::total(
                row.usage_units
                    .values()
                    .map(|n| Count::from_stored(*n, row.scale).unwrap()),
            )
            .unwrap()
            .whole_for_test()
        })
    }
    fn total_whole_tokens_for_test(&self, counts: impl Fn(&str) -> bool) -> u64 {
        let counts = &counts;
        Count::total(self.lanes.iter().flat_map(|row| {
            row.usage_units
                .iter()
                .filter(move |(name, _)| counts(name.as_str()))
                .map(|(_, n)| Count::from_stored(*n, row.scale).unwrap())
        }))
        .unwrap()
        .whole_for_test()
    }
}

#[cfg(test)]
fn stored_whole_for_test(raw: i128, scale: u32) -> u64 {
    Count::from_stored(raw, scale).unwrap().whole_for_test()
}

/// The whole count of `class` a metering row stores (the row carries every count by class).
#[cfg(test)]
fn metered_whole_for_test(row: &MeteringRow, class: &str) -> u64 {
    stored_whole_for_test(row.usage_units.get(class).copied().unwrap_or(0), row.scale)
}
