// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! FLEET-EXACT HARD CAPS (BUDGET-FLEET-CAP). On a store several nodes share, a node's own cells
//! hold only what it charged since its last hydration, so the per-node cap check alone lets N
//! nodes admit up to ~N times a cap between flushes. Here each node spends only CREDIT the fleet
//! ledger ([`crate::persistence::fleet_caps`]) granted it: per capped (bucket, window) a lease
//! remembers the cell's figures when it opened (`base`) and the credit granted since
//! (`granted`), and admission additionally requires `consumption + this charge <= granted`,
//! where `consumption = figures(cell) - base`. The cold read's merge of OTHER nodes' spend into
//! the cell moves `base` by the same figures, recorded in the merge's critical section
//! ([`FleetCaps::others_merged`]), so consumption is only ever this node's own. The ledger grants
//! only while the fleet's total stays within the cap, so the fleet's admissions stay within the
//! cap however they interleave.
//!
//! The check is synchronous and in memory, inside the admission's own shard critical section;
//! the store round trip that tops a lease up runs before admission. The native allocation
//! carries the claim lock through that admission, so another request cannot spend its credit
//! between preparation and the check. The per-node cap check is kept as it was. A store that
//! is one node's own memory (`Durability::Ephemeral`) never turns this on.
//!
//! A lease is topped up only when it cannot cover the next admission, and then asks for that
//! need plus as much again as this node has consumed on the lease: a busy node's claims grow
//! with its own traffic (fewer store round trips), an idle node holds little. Once the fleet
//! answers "exhausted" the lease stays exhausted for its window: admissions wait out the window.
//!
//! EVERY NAMED UNIT. A bucket's first named count cap is the lease's count figure; each further
//! named cap and each budget of a unit is one more figure ([`Extras`]), leased, granted, judged and
//! returned by the same rule as the count figure, and refused under its unit's name. In the
//! ledger record every one of them, the first included, is an entry under its unit's NAME (never
//! a slot of whichever cap is listed first), so a reordered or replaced cap list mid-window keeps
//! each unit's granted count. A budget of a unit is judged as the count cap it is (design c3:
//! the hard mode of a count cap); a unit both capped and budgeted is one entry at the smaller of
//! the two.

use super::{budget_window, whole_count, BudgetCell, BudgetEra, GovState};
use crate::persistence::fleet_caps::{
    Ask, Capped, Caps, Claimed, Figures, FleetCapStore, Redriven, Renewal, RenewalCustody, Renewed,
    UnitFigures,
};
use busbar_kernel_ledger::cost::{Money, MoneyError, MICROS_PER_CENT};
use foldhash::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// One node's credit on one capped bucket's current window.
#[derive(Debug, Clone)]
struct Lease {
    window: u64,
    /// The bucket's window word ([`crate::cost::ChainBucket::window`]): the tick renews a lease only
    /// while `window` is the one this word names now.
    kind: &'static str,
    caps: Caps,
    /// The name of the unit whose count the lease's count figure holds ([`unit_of`]).
    unit: &'static str,
    /// The bucket's further named units and their caps ([`extras_of`]): [`Figures::units`] of
    /// `base` and `granted` are in this order.
    extras: Extras,
    /// The bucket cell's figures when the lease opened: consumption is measured from here.
    base: Figures,
    granted: Figures,
    /// The fleet answered that it has no room for this node's need in this window.
    exhausted: bool,
    /// The metric the fleet had no room in when it answered "exhausted" (its word as
    /// [`short_metric`] says it: a count cap by its unit's name). An exhausted claim grants
    /// nothing in ANY metric, so the lease can then be short in several; the refusal names the one
    /// the fleet ran out of, not merely the first the lease lacks.
    exhausted_on: Option<&'static str>,
    /// The fleet's ungranted budget credit (the cap's minor units) as the ledger answered this
    /// node's last claim; `None` until a claim is answered. Other nodes' claims only lower it.
    room_spend: Option<u128>,
    /// The ledger refused this bucket for the lease's window whatever is retried (a pre-release
    /// record, or a cap list naming a unit twice: `fleet_caps::Error::refuses_bucket`).
    /// Reported once, when it is first answered; no further claim is made in this window, and
    /// admission refuses on the lease (it holds no credit the ledger did not grant).
    refused: bool,
    /// The cold read's merges of OTHER nodes' spend into the cell since the lease opened
    /// ([`FleetCaps::others_merged`]): moved into `base` before `base` is read, so consumption
    /// stays this node's own.
    merged: Merged,
    /// The lease could not move a cold-read merge into `base` (its figures could not be derived,
    /// or more than [`MERGES_HELD`] were held and every one lowered a figure): it can no longer
    /// tell this node's consumption from the others', so it refuses every admission, asks for
    /// nothing and returns nothing (fails closed, SW-FLEET BLOCKER 1). A restart in the same
    /// window keeps it ([`Lease::reopened`]). It clears at the window's roll, or (c2: a `total`
    /// window never rolls) when the tick re-bases the lease ([`GovState::rebase_blind_leases`]):
    /// a fresh `base` read off the cell, its grant forfeited, its first claim reading the fleet's
    /// floor.
    blind: bool,
    /// What the leases this one replaced in the same window judged and this one does not, by
    /// metric key ([`CarriedMetric`]): kept in memory until the window rolls, so a cap removed and
    /// restored inside the window comes back with its node's base and grant ([`Lease::reopened`]).
    dropped: Carry,
    /// A claim on this lease has been answered over the fleet's floor (the store's figures for the
    /// window) since the lease opened or restarted. Until then its next claim reads that floor,
    /// whatever the lease already holds: a restarted lease can keep one metric's grant and judge
    /// another newly, and the new one's entry must open at the FLEET's count, never this node's.
    floored: bool,
    /// How many times this lease restarted ([`Lease::reopened`]) since the bucket's lease first
    /// opened on this node: an answer asked for one generation goes to that generation only
    /// ([`adopt`]), whatever the lease serves now.
    generation: u64,
    /// FC-r6: credit the fleet ledger counts for this node in the lease's window that no lease of
    /// it will spend, by metric key ([`CarriedMetric::key`]): what a restart left ungranted
    /// ([`Lease::reopened`]) and a grant answered for a generation of the lease that is gone
    /// ([`adopt`], [`GovState::prepare_fleet_admission`]). The tick's renewal gives it back first
    /// ([`GovState::renew_fleet_grants`]), as the shutdown's release does; the window's roll
    /// clears it (the next window is a new record). A metric in [`Lease::dropped`] owes what it
    /// holds unspent the same way, measured when it is given back.
    owed: Owed,
    /// FX-FLEET2, THE CELL THE LEASE MEASURES: the bucket cell instance (its live-admissions
    /// handle, kept by a roll and by every clone) whose figures `base` is measured against; `None`
    /// while the bucket has no cell (the next cell seen is adopted: it holds only what was
    /// admitted under this lease). Once that instance is GONE (a group deleted and re-created in
    /// the window: the delete reclaimed the clean cell, and admission or anything else may make
    /// it again), no cell in memory holds this node's committed spend of the window nor the
    /// others' spend `base` already counts, so consumption read from it would read low. The lease
    /// then refuses, claims nothing and returns nothing ([`Lease::lost_cell`]) until the cold read
    /// puts the window's committed rows back into the bucket's cell, this node's own included, as
    /// boot hydrate seeds a cell (hydrate's `merge_others`, which hands the lease the cell it
    /// installed: [`FleetCaps::others_merged`]). Off the request path; no store call. A restart in
    /// the same window keeps it ([`Lease::reopened`]).
    cell: Option<std::sync::Weak<super::LiveAdmissions>>,
    /// R10-GRANT, THE FEE THE LEASE IS RENEWED FOR: the HIGH-WATER of the fees admissions on this
    /// bucket charged, as each judged against the lease ([`FleetCaps::check`], `try_admit`'s own
    /// fee: the one source; the downgrade read, [`FleetCaps::check_read`], records nothing). Never
    /// priced separately: the tick's renewal asks room for one more admission at exactly this fee
    /// ([`GovState::renew_fleet_grants`]), never a fee of its own. Kept by every restart
    /// ([`Lease::reopened`], [`Lease::rebased`]): the bucket's admissions still pay it in the next
    /// window. 0 until an admission judged on the lease (the renewal then asks for one minor unit,
    /// [`demand`]).
    /// Not seeded at open (R10-LEASE, review c-c): a warmed lease belongs to no request and no
    /// plane, and a bucket's admissions may charge several planes' fees, so any seed would be a
    /// fee priced apart from admission. The warm first ask does not need it: it asks for the
    /// node's share of the room ([`GovState::first_share`]), the whole room on a fleet of one.
    fee: i64,
    /// R10-LEASE, THE IDLE RETURN: this node's consumption on the lease as the tick last read it
    /// (`None`: not read yet), and how many ticks in a row since then read it unchanged
    /// ([`GovState::return_idle`]). Once `idle_ticks` reaches R (`refresh_ticks`), the lease
    /// gives back what it holds unspent above one admission. A restart starts both afresh.
    seen_used: Option<Figures>,
    idle_ticks: u64,
    /// R10-LEASE2 (1A BLOCKER 2): the tick that last read `seen_used` found this node had admitted
    /// on the lease since the tick before. Only a SPENDING lease renews ahead ("as much again as
    /// used", [`renewal_ask`]); one that admitted nothing asks for its next admission alone, so
    /// the tick never re-claims the room its idle return just gave back.
    spent: bool,
}

/// How many cold-read merges a lease holds unsettled. Every admission check and every tick settles
/// them (the tick settles every lease of the current window, exhausted and refused ones too), so
/// this is reached only by a bucket idle through that many merges with the tick stalled. Past it a
/// merge that lowers no figure is dropped (its others' spend stays counted as this node's: early
/// refusal, never late); a merge that lowers one is never dropped: when every merge held lowers
/// one, the lease goes blind ([`Lease::blind`]).
const MERGES_HELD: usize = 16;

/// c12: what a re-base forfeited ([`GovState::rebase_blind_leases`]): the blind lease's bucket,
/// window and capped metrics, and the part of its grant provably unspent (`unused`: the grant
/// less the cell's figures as read at the re-base, the others in it counted at least zero,
/// masked to its caps), for [`GovState::return_unspent_forfeits`].
struct Forfeit {
    bucket_id: String,
    window: u64,
    caps: Caps,
    unit: &'static str,
    extras: Extras,
    unused: Figures,
}

/// c12 (reviewer 1 change c2): the net change, per segment, of the OTHER nodes' counts the cold
/// read merged into one bucket's cell in `window` ([`FleetCaps::others_merged`], lease or none),
/// since this process first merged into it. Boot hydrate installs the others at or above zero
/// with no merge, so this reads the others in the cell at most as high as they are. `unknown`: a
/// merge's counts could not be read (nothing is then provably unspent).
#[derive(Debug, Default)]
struct OthersNet {
    window: u64,
    net: std::collections::BTreeMap<super::batch::Segment, i128>,
    unknown: bool,
}

/// THE COLD READ AND THE LEASE (SW-FLEET). A lease's consumption is `figures(cell) - base`; the
/// cold read (hydrate's `merge_others`) shifts OTHER nodes' committed spend into the same cell
/// counts, which is no spend of this node's grant. Each merge is recorded here, under the cell's
/// shard lock, as the cell before and after it, and moved into `base` ([`Lease::settle`]) with the
/// cost basis the next reader of `base` holds (the merge itself has none). Counts move exactly.
///
/// Spend moves by the others' exact spend in micros ([`cell_spend`], the one spend rule), carried
/// across merges, in whole cents rounded DOWN and one cent less once any moved. THE REAL SLACK: the
/// spend figure is the cell's spend in whole cents (truncated) at open and now, so consumption's
/// spend reads at least this node's own spend and LESS THAN 3 CENTS above it (under 1 cent for each
/// of the two whole-cent figures, under 2 for the carry's rounding down and its cent less), per
/// lease, not growing with merges. One exception: `base` saturates at zero, so when the exact base
/// is under 3 cents and the rounding would take it below zero, consumption can read under 1 cent
/// below this node's own spend.
///
/// The others' spend is priced with the cost basis of the reader that settles it; a price change
/// between that settle and a later read reprices the cell's counts but not what was moved into
/// `base`: the same class as `base` itself, priced when the lease opened.
#[derive(Clone, Default)]
struct Merged {
    /// (the cell before the merge, `None` when there was none; the cell after it), oldest first.
    pending: Vec<(Option<BudgetCell>, BudgetCell)>,
    /// The others' net spend moved so far, exact, in micros.
    spend_micros: i128,
    /// The whole cents of it already moved into `base.spend`.
    spend_cents: i128,
}

impl std::fmt::Debug for Merged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Merged")
            .field("pending", &self.pending.len())
            .field("spend_micros", &self.spend_micros)
            .field("spend_cents", &self.spend_cents)
            .finish()
    }
}

/// FX-FLEET2: a merge's cell as a lease holds it ([`Merged::pending`]): its figures only, never its
/// instance. A held copy sharing the cell's live-admissions handle would keep that instance alive
/// after the cell is gone, so [`Lease::lost_cell`] could not see it lost and the lease would adopt
/// a cell made again in the window (holding none of the window's committed rows) as its own.
pub(super) fn figures_only(cell: &BudgetCell) -> BudgetCell {
    BudgetCell {
        live: Arc::default(),
        ..cell.clone()
    }
}

/// Why the lease refused one admission: the metric it is short in, and whether the fleet has
/// no more credit to grant (`true`) or this node has yet to top its lease up (`false`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Short {
    pub(crate) metric: &'static str,
    pub(crate) exhausted: bool,
}

#[derive(Debug, Default)]
pub(crate) struct FleetCaps {
    enabled: AtomicBool,
    /// Keyed by the bucket id; one lease per bucket, for the window it last served.
    leases: Mutex<HashMap<String, Lease>>,
    /// c12: per bucket, the others' net change merged into its cell ([`OthersNet`]). Lock order:
    /// the shard lock, then the leases, then this; never held while the leases are taken.
    others: Mutex<HashMap<String, OthersNet>>,
    /// One preparation through admission at a time: credit seen by a preparation must still
    /// cover that request when its synchronous admission runs. The tick's renewal holds it
    /// too, from its first lease read through the adoption of its answers
    /// ([`GovState::renew_fleet_grants`]), so no preparation reads a lease between the store commit
    /// of a grant to this node and its adoption.
    claiming: Arc<tokio::sync::Mutex<()>>,
    /// M10 cold path: the tick's renewal left in doubt, with the asks it was planned for, re-driven
    /// identically by the next tick before anything new is planned
    /// ([`GovState::renew_fleet_grants`]). In memory only: it dies with the process.
    renewal: RenewalCustody<Vec<Asked>>,
    /// R10-LEASE (FLEET-FIRST-LEASE (i)): a config apply asks the housekeeping tick, the
    /// renewal's ONE caller, to warm and claim now rather than at its next interval
    /// ([`GovState::wake_fleet_warm`]). A permit: an apply before the loop
    /// waits is not lost.
    warm: tokio::sync::Notify,
    /// TEST ONLY: run once where a lease is opened or restarted, after the cell's figures it opens
    /// at are read ([`LeaseGap`]).
    #[cfg(test)]
    gap: LeaseGap,
    /// TEST ONLY: the roster's live nodes as the tick reads them (0: read the roster). A kernel
    /// test runs several nodes in one process with no boot identity.
    #[cfg(test)]
    nodes: std::sync::atomic::AtomicUsize,
    /// TEST ONLY: run once by the tick's renewal after its grants are committed to the fleet
    /// ledger and before they are adopted into the leases ([`RenewalGap`]).
    #[cfg(test)]
    committed: RenewalGap,
}

/// TEST ONLY: an async hook run once inside the tick's renewal, between the store commit of its
/// grants and their adoption into this node's leases: the instant a request's top-up must not see
/// (CLAIM-THROUGH-ADOPTION).
/// TEST ONLY: the hook a [`RenewalGap`] holds.
#[cfg(test)]
type RenewalHook = Box<dyn FnOnce() -> futures::future::BoxFuture<'static, ()> + Send>;

#[cfg(test)]
#[derive(Default)]
struct RenewalGap(Mutex<Option<RenewalHook>>);

#[cfg(test)]
impl std::fmt::Debug for RenewalGap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RenewalGap")
    }
}

/// TEST ONLY: a hook run once at the point a lease opens or restarts, after the bucket cell's
/// figures it opens at (`current`) are read and before the leases are locked. A test lands a cold
/// read's merge there from another thread: the lease must still measure it (FX-FLEET, designer
/// 1A-switch BLOCKER 3).
#[cfg(test)]
#[derive(Default)]
struct LeaseGap(Mutex<Option<Box<dyn FnOnce() + Send>>>);

#[cfg(test)]
impl std::fmt::Debug for LeaseGap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LeaseGap")
    }
}

#[cfg(test)]
impl FleetCaps {
    /// Run `hook` once, at the next lease open or restart, between its read of the cell and its
    /// lock of the leases.
    pub(crate) fn on_lease_gap(&self, hook: impl FnOnce() + Send + 'static) {
        *self.gap.0.lock().unwrap_or_else(|p| p.into_inner()) = Some(Box::new(hook));
    }

    /// The tick reads `nodes` live nodes in the roster from now on.
    pub(crate) fn roster_for_test(&self, nodes: usize) {
        self.nodes.store(nodes, Ordering::Release);
    }

    fn in_the_gap(&self) {
        let hook = self.gap.0.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Run `hook` once, in the next renewal, after its grants are committed and before they are
    /// adopted.
    pub(crate) fn on_renewal_committed(
        &self,
        hook: impl FnOnce() -> futures::future::BoxFuture<'static, ()> + Send + 'static,
    ) {
        *self.committed.0.lock().unwrap_or_else(|p| p.into_inner()) = Some(Box::new(hook));
    }

    async fn renewal_committed(&self) {
        let hook = self
            .committed
            .0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if let Some(hook) = hook {
            hook().await;
        }
    }
}

/// One lease's ask in a tick's renewal, kept with the renewal while it is in doubt so its answer
/// is adopted against what was asked, whenever it settles.
#[derive(Debug, Clone)]
struct Asked {
    bucket_id: String,
    /// The lease as it was when asked: the answer goes to the lease only while it is still that
    /// generation of it ([`Lease::generation`]), serving the same window, caps and units.
    lease: Lease,
    ask: Ask,
}

impl FleetCaps {
    pub(crate) fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    /// Whether this node holds a fleet lease of `bucket` for `window` (FX-SWEEP: a group delete
    /// keeps the cell such a lease measures). Lock order as admission's: the shard lock, then the leases.
    pub(crate) fn holds_lease(&self, bucket: &str, window: u64) -> bool {
        self.enabled()
            && self
                .leases()
                .get(bucket)
                .is_some_and(|lease| lease.window == window)
    }

    fn leases(&self) -> std::sync::MutexGuard<'_, HashMap<String, Lease>> {
        self.leases.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// THE ADMISSION CHECK, under the bucket's shard lock: `Ok` when this node's lease covers
    /// the bucket's consumption plus one more admission charging `fee`. A bucket with no cap
    /// passes; with fleet caps off everything passes. `fee` is the fee the admission charges
    /// (`GovState::try_admit`'s): the one source of [`Lease::fee`], recorded here.
    pub(crate) fn check(
        &self,
        bucket: &crate::cost::ChainBucket<'_>,
        cell: Option<&BudgetCell>,
        window: u64,
        cost: &crate::cost::CostBasis,
        fee: i64,
    ) -> Result<(), Short> {
        self.judge(bucket, cell, window, cost, fee, true)
    }

    /// [`Self::check`] as a READ (the up-front downgrade read, which admits nothing): the same
    /// judgement, recording no fee, so [`Lease::fee`] is only ever an admission's fee.
    pub(crate) fn check_read(
        &self,
        bucket: &crate::cost::ChainBucket<'_>,
        cell: Option<&BudgetCell>,
        window: u64,
        cost: &crate::cost::CostBasis,
        fee: i64,
    ) -> Result<(), Short> {
        self.judge(bucket, cell, window, cost, fee, false)
    }

    fn judge(
        &self,
        bucket: &crate::cost::ChainBucket<'_>,
        cell: Option<&BudgetCell>,
        window: u64,
        cost: &crate::cost::CostBasis,
        fee: i64,
        admitting: bool,
    ) -> Result<(), Short> {
        if !self.enabled() {
            return Ok(());
        }
        let Some(caps) = caps_of(bucket) else {
            return Ok(());
        };
        let unit = unit_of(bucket);
        let extras = extras_of(bucket);
        let first = Short {
            metric: first_metric_with(&caps, unit, &extras),
            exhausted: false,
        };
        let Some(current) = figures_with(&caps, unit, &extras, cell, window, cost) else {
            return Err(first);
        };
        let mut leases = self.leases();
        let Some(lease) = leases
            .get_mut(bucket.bucket_id)
            .filter(|lease| lease.serves(window, caps, unit, &extras))
        else {
            return Err(first);
        };
        // R10-GRANT: the fee this admission pays is the one the tick renews the lease for
        // ([`Lease::fee`]); recorded before any refusal, so a lease no grant reached yet is
        // renewed for the fee its admissions need. A read records nothing.
        if admitting {
            lease.fee = lease.fee.max(fee);
        }
        lease.settle(cost);
        if lease.blind {
            return Err(Short {
                metric: first.metric,
                exhausted: true,
            });
        }
        // FX-FLEET2: a lost cell (made again in the window) holds neither this node's committed
        // spend nor the others' `base` counts: refused until the cold read re-seeds it.
        if !lease.measures(cell) {
            return Err(first);
        }
        let need = demand(&caps, &extras, &current.less(&lease.base), fee);
        match short_metric(&caps, unit, &extras, &need, &lease.granted) {
            None => Ok(()),
            Some(metric) => Err(Short {
                // Only the NAME of a refusal already decided: the metric the fleet ran out of
                // when it is one this lease is short in, else the first the lease lacks.
                metric: lease
                    .exhausted_on
                    .filter(|&on| {
                        lease.exhausted && is_short(&caps, unit, &extras, &need, &lease.granted, on)
                    })
                    .unwrap_or(metric),
                exhausted: lease.exhausted,
            }),
        }
    }

    /// The child's read (a nested unit charges no request and no fee): `true` when the fleet's
    /// budget credit is spent, i.e. the fleet answered this node "no more credit" and this
    /// node's own credit is used up (as one node refuses a child once its spend reaches the
    /// cap). A node that merely has yet to top up does not refuse its parent's child.
    pub(crate) fn budget_spent(
        &self,
        bucket: &crate::cost::ChainBucket<'_>,
        cell: Option<&BudgetCell>,
        window: u64,
        cost: &crate::cost::CostBasis,
    ) -> bool {
        if !self.enabled() || bucket.budget_cap.is_none() {
            return false;
        }
        let Some(caps) = caps_of(bucket) else {
            return false;
        };
        let unit = unit_of(bucket);
        let extras = extras_of(bucket);
        let Some(current) = figures_with(&caps, unit, &extras, cell, window, cost) else {
            return true;
        };
        let mut leases = self.leases();
        let Some(lease) = leases
            .get_mut(bucket.bucket_id)
            .filter(|lease| lease.serves(window, caps, unit, &extras))
        else {
            return false;
        };
        lease.settle(cost);
        // A lost cell (FX-FLEET2) cannot tell what this node spent: read as spent until re-seeded.
        lease.blind
            || !lease.measures(cell)
            || (lease.exhausted
                && current.spend.saturating_sub(lease.base.spend) >= lease.granted.spend)
    }

    /// [`Self::budget_spent`] for the bucket's budgets of a unit: the first budget (in the
    /// bucket's order) whose fleet credit is spent, read off the same lease by the same rule
    /// (the fleet answered this node "no more credit" and its own credit on the unit is used up).
    /// A unit both capped and budgeted is one ledger entry at the smaller cap; it reads as the
    /// budget only when the budget's cap is that entry's cap (no named cap of the unit is
    /// smaller), as a child is never refused on a named cap. A spend that cannot be derived is
    /// the money budget's to refuse ([`Self::budget_spent`]), never a budget of a unit's.
    pub(crate) fn unit_budget_spent(
        &self,
        bucket: &crate::cost::ChainBucket<'_>,
        cell: Option<&BudgetCell>,
        window: u64,
        cost: &crate::cost::CostBasis,
    ) -> Option<&'static str> {
        if !self.enabled() || bucket.unit_budgets.is_empty() {
            return None;
        }
        let caps = caps_of(bucket)?;
        let unit = unit_of(bucket);
        let extras = extras_of(bucket);
        let current = figures_with(&caps, unit, &extras, cell, window, cost)?;
        let mut leases = self.leases();
        let lease = leases
            .get_mut(bucket.bucket_id)
            .filter(|lease| lease.serves(window, caps, unit, &extras))?;
        lease.settle(cost);
        if lease.blind || !lease.measures(cell) {
            // The lease cannot judge any figure (blind, or its cell lost until the cold read
            // re-seeds it, FX-FLEET2): the bucket's first budget of a unit refuses.
            return bucket.unit_budgets.first().map(|budget| budget.unit);
        }
        if !lease.exhausted {
            return None;
        }
        let used = current.less(&lease.base);
        let spent = |name: &str| {
            if name == unit {
                return used.tokens_micros >= lease.granted.tokens_micros;
            }
            extras
                .iter()
                .position(|&(have, _)| have == name)
                .is_some_and(|at| {
                    let figure = |figures: &Figures| figures.units.get(at).copied().unwrap_or(0);
                    figure(&used) >= figure(&lease.granted)
                })
        };
        bucket
            .unit_budgets
            .iter()
            .find(|budget| {
                bucket
                    .unit_caps
                    .iter()
                    .all(|&(name, cap)| name != budget.unit || budget.cap <= cap)
                    && spent(budget.unit)
            })
            .map(|budget| budget.unit)
    }

    /// A live session's read (SESSION-BUDGET-CUT): the most this node can still spend on the
    /// bucket's budget cap, in micros: its own credit left plus the fleet's room as of its last
    /// claim. `None`: no fleet bound (no claim answered in this window). The caller has checked
    /// that fleet caps are on and the bucket caps a budget. A spend that cannot be derived reads
    /// `Some(0)`, as admission refuses it.
    fn session_room_micros(
        &self,
        bucket: &crate::cost::ChainBucket<'_>,
        cell: Option<&BudgetCell>,
        window: u64,
        cost: &crate::cost::CostBasis,
    ) -> Option<i64> {
        let caps = caps_of(bucket)?;
        let unit = unit_of(bucket);
        let extras = extras_of(bucket);
        let Some(current) = figures_with(&caps, unit, &extras, cell, window, cost) else {
            return Some(0);
        };
        let mut leases = self.leases();
        let lease = leases
            .get_mut(bucket.bucket_id)
            .filter(|lease| lease.serves(window, caps, unit, &extras))?;
        lease.settle(cost);
        if lease.blind || !lease.measures(cell) {
            return Some(0);
        }
        let left = lease
            .granted
            .spend
            .saturating_sub(current.spend.saturating_sub(lease.base.spend))
            .saturating_add(lease.room_spend?);
        Some(i64::try_from(left).map_or(i64::MAX, |cents| cents.saturating_mul(MICROS_PER_CENT)))
    }

    /// M10 COLD PATH: the cold read (hydrate's `merge_others`) moved `bucket`'s cell from `before`
    /// (`None`: no cell yet) to `after` by OTHER nodes' committed spend for `window`, under the
    /// cell's shard lock. Called in that same critical section, so no admission reads the merged
    /// cell against a `base` the merge has not moved ([`Merged`]): the lease of `window` on
    /// `bucket` records the merge and moves its others' counts into `base` before `base` is next
    /// read. A lease of another window ignores it (it restarts from the cell as it then is).
    /// Lock order as admission's: the shard lock, then the leases.
    ///
    /// FX-FLEET2: `after` is the cell the merge installs (`None`: none, the store holding nothing
    /// for the window), which every merge seeds with the window's committed rows, this node's own
    /// included: the lease measures it from here on ([`Lease::cell`]), so a lease whose cell was
    /// lost judges again.
    pub(crate) fn others_merged(
        &self,
        bucket: &str,
        window: u64,
        before: Option<&BudgetCell>,
        after: Option<&BudgetCell>,
    ) {
        if !self.enabled() {
            return;
        }
        self.record_others(bucket, window, before, after);
        let mut leases = self.leases();
        let Some(lease) = leases
            .get_mut(bucket)
            .filter(|lease| lease.window == window && !lease.blind)
        else {
            return;
        };
        lease.cell = after.map(|after| Arc::downgrade(&after.live));
        if lease.merged.pending.len() >= MERGES_HELD {
            // NOTHING THAT LOWERS A FIGURE IS EVER DROPPED (BLOCKER 1 (b)): dropped unmoved, a
            // lowering merge leaves `base` too high and this node's consumption reads low.
            let droppable = lease
                .merged
                .pending
                .iter()
                .position(|(before, after)| !lowers(before.as_ref(), after, window));
            match droppable {
                Some(at) => {
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_methods,
                            reason = "cold read only (hydrate's merge_others): the held-merge list is capped at MERGES_HELD and its order is load-bearing, so the drop shifts at most MERGES_HELD entries"
                        )
                    )]
                    lease.merged.pending.remove(at);
                }
                None => {
                    lease.go_blind(
                        Some(bucket),
                        "more cold-read merges held than the bound, each lowering a figure",
                    );
                    return;
                }
            }
        }
        let after = after.map_or_else(|| BudgetCell::fresh(window), figures_only);
        lease.merged.pending.push((before.map(figures_only), after));
    }

    /// c12: add the others' change `before` -> `after` of `window` on `bucket` to [`OthersNet`]
    /// (a later window starts afresh; an earlier one is ignored). Under the cell's shard lock.
    fn record_others(
        &self,
        bucket: &str,
        window: u64,
        before: Option<&BudgetCell>,
        after: Option<&BudgetCell>,
    ) {
        let change = super::batch::hydrate::segment_change(before, after, window);
        let mut others = self.others.lock().unwrap_or_else(|p| p.into_inner());
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "cold read only (hydrate's merge_others): one owned key per configured capped bucket, copied when the bucket's others entry is first made"
            )
        )]
        let seen = others.entry(bucket.to_owned()).or_default();
        if window < seen.window {
            return;
        }
        if window > seen.window {
            *seen = OthersNet {
                window,
                ..OthersNet::default()
            };
        }
        let Some(change) = change else {
            seen.unknown = true;
            return;
        };
        for (segment, by) in change {
            let slot = seen.net.entry(segment).or_default();
            match slot.checked_add(by) {
                Some(sum) => *slot = sum,
                None => seen.unknown = true,
            }
        }
    }

    /// c12 (reviewer 1 change c2): a cell of `window` counting how far the others merged into
    /// `bucket`'s cell read below zero, per segment ([`OthersNet`]; empty when none was merged).
    /// `None`: not known. Under the bucket's shard lock, after the leases.
    fn others_below(&self, bucket: &str, window: u64) -> Option<BudgetCell> {
        let others = self.others.lock().unwrap_or_else(|p| p.into_inner());
        match others.get(bucket).filter(|seen| seen.window == window) {
            Some(seen) if seen.unknown => None,
            Some(seen) => super::batch::hydrate::below_zero(window, &seen.net),
            None => Some(BudgetCell::fresh(window)),
        }
    }

    /// c12: retire `bucket`'s [`OthersNet`] of any window before `window`, as its lease opens or
    /// restarts in `window` (a roll): the cell of a later window holds none of those others. One
    /// of `window` itself is kept: the cell still holds them, and a re-base reads them. Lock
    /// order: the shard lock, then the leases, then this.
    fn retire_others_before(&self, bucket: &str, window: u64) {
        let mut others = self.others.lock().unwrap_or_else(|p| p.into_inner());
        if others.get(bucket).is_some_and(|seen| seen.window < window) {
            others.remove(bucket);
        }
    }

    /// FX-FLEET2: whether this node's lease of `window` on `bucket` lost the cell it measures and
    /// `cell` is not it ([`Lease::lost_cell`]): `cell` was made again in the window and holds none
    /// of its committed rows. The cold read's merge asks, under the cell's shard lock (the shard
    /// lock, then the leases), before it seeds the cell.
    pub(crate) fn lost_cell(&self, bucket: &str, window: u64, cell: &BudgetCell) -> bool {
        self.enabled()
            && self
                .leases()
                .get(bucket)
                .is_some_and(|lease| lease.window == window && lease.lost_cell(Some(cell)))
    }
}

impl GovState {
    /// Turn fleet-exact hard caps on: the composition root does this when its store is shared
    /// by several nodes (any store that is not `Durability::Ephemeral`).
    pub fn enable_fleet_caps(&self) {
        self.fleet.enabled.store(true, Ordering::Release);
    }

    /// TEST ENTRY for the cold read's merge (hydrate's `merge_others`): apply other nodes' counts
    /// to `bucket`'s cell with `merge` (a fresh cell of `window` when there is none) and call the
    /// fleet hook [`FleetCaps::others_merged`] in the same shard critical section, as
    /// `merge_others` does.
    #[cfg(test)]
    pub(crate) fn merge_others_for_test(
        &self,
        bucket: &str,
        window: u64,
        now: u64,
        merge: impl FnOnce(&mut BudgetCell),
    ) {
        let mut cells = self.budget.write(bucket);
        let before = cells.get(bucket).cloned();
        let mut cell = before.clone().unwrap_or_else(|| BudgetCell::fresh(window));
        merge(&mut cell);
        cell.last_touch = now;
        self.fleet
            .others_merged(bucket, window, before.as_ref(), Some(&cell));
        crate::governance::sharded::put(&mut cells, bucket, cell);
    }

    /// CONFIG APPLY (FC-r5), off the request path: the publication of a generation whose cost
    /// scheme is `cost` restarts every lease this node holds on a bucket the scheme caps under a
    /// different cap list than the lease serves, in the lease's own window, as [`Lease::reopened`]
    /// says: each metric keeps its base, a changed or restored one no more grant than its node
    /// consumed, and the restarted lease's next claim reads the fleet's floor. So a node IDLE on
    /// the bucket through a cap's removal and restoration restarts at both changes, as a busy one
    /// does on its next request, and never spends credit granted before the removal against a cap
    /// other nodes' uncapped work has since used.
    ///
    /// A bucket the scheme no longer has keeps its lease as it is. A present bucket is always
    /// capped (every windowed limit sets a cap on the bucket it makes, `cost.rs` `project_groups`),
    /// so "every cap removed" is "the bucket is gone": no key's chain charges it and no node's work
    /// reaches its cell meanwhile. When it returns under the same caps, each node's base still
    /// counts what it consumed and every grant is still bounded by the one record, so the credit
    /// the lease kept stays within the cap (FC-r5 B1); under other caps it restarts here.
    ///
    /// Run INSIDE the publication ([`crate::state::AppHandle`]'s `swap_with_commit`, before the
    /// App is stored), synchronously: no caller can drop it between the store and the restart. A
    /// top-up's claim in flight across a restart, and a tick's renewal answer, are adopted only by
    /// the generation of the lease they were asked for. Lock order as on the request path and
    /// the cold read's merge: a bucket's shard lock, then the leases, held together while the cell
    /// is read and the lease restarted; never a shard lock under the leases. No clock read, no
    /// await and no store call.
    pub(crate) fn apply_fleet_cap_lists(&self, cost: &crate::cost::CostBasis) {
        if !self.fleet.enabled() || self.fleet.leases().is_empty() {
            return;
        }
        for group in cost.groups() {
            for capped in &group.buckets {
                let bucket = crate::cost::ChainBucket {
                    bucket_id: &capped.bucket_id,
                    window: capped.window,
                    requests_cap: capped.requests_cap,
                    unit_caps: &capped.unit_caps,
                    unit_budgets: &capped.unit_budgets,
                    budget_cap: capped.budget_cap,
                    ..crate::cost::ChainBucket::default()
                };
                let Some(caps) = caps_of(&bucket) else {
                    continue;
                };
                let unit = unit_of(&bucket);
                let extras = extras_of(&bucket);
                let changed = |lease: &&mut Lease| !lease.serves(lease.window, caps, unit, &extras);
                let Some(window) = self
                    .fleet
                    .leases()
                    .get_mut(bucket.bucket_id)
                    .filter(changed)
                    .map(|lease| lease.window)
                else {
                    continue;
                };
                // The cell read and the restart are ONE section, the shard lock then the leases, as
                // the cold read's merge takes them (FX-FLEET, BLOCKER 3; see
                // [`Self::prepare_fleet_admission`]).
                let cells = self.budget.read(bucket.bucket_id);
                // A spend that cannot be derived is refused at admission; the next top-up restarts
                // the lease as it does today.
                let Some(current) = figures_with(
                    &caps,
                    unit,
                    &extras,
                    cells.get(bucket.bucket_id),
                    window,
                    cost,
                ) else {
                    continue;
                };
                let mut leases = self.fleet.leases();
                if let Some(lease) = leases
                    .get_mut(bucket.bucket_id)
                    .filter(|lease| lease.window == window)
                    .filter(changed)
                {
                    // SW-FLEET: the merges held are moved into the old base before it is carried.
                    lease.settle(cost);
                    *lease = lease.reopened(window, bucket.window, caps, unit, extras, current);
                }
            }
        }
    }

    /// The fleet's bound on a live session's remaining budget on `bucket` in `window` (this
    /// node's credit left plus the fleet's room as of its last claim); `None` when it sets none.
    pub(crate) fn fleet_session_room_micros(
        &self,
        cost: &crate::cost::CostBasis,
        bucket: &crate::cost::ChainBucket<'_>,
        window: u64,
    ) -> Option<i64> {
        if !self.fleet.enabled() || bucket.budget_cap.is_none() {
            return None;
        }
        let cells = self.budget.read(bucket.bucket_id);
        self.fleet
            .session_room_micros(bucket, cells.get(bucket.bucket_id), window, cost)
    }

    /// TOP UP before admission: for every capped bucket on `key`'s chain, make sure this node's
    /// lease covers one more admission charging the `plane`'s request fee,
    /// claiming more from the fleet ledger when it does not. Never refuses by itself: admission
    /// ([`FleetCaps::check`]) decides, so a failed top-up can only make admission refuse.
    pub async fn prepare_fleet_caps(
        &self,
        cost: &crate::cost::CostBasis,
        key: &busbar_contract::records::VirtualKey,
        plane: &str,
        now: u64,
    ) {
        let _claiming = self.prepare_fleet_admission(cost, key, plane, now).await;
    }

    /// Carry the existing claim lock through the synchronous admission. Dropping the guard
    /// after admission (or cancellation) lets the next request prepare against the new usage.
    /// Public for the stdio line admission (root `serve_lines`), which admits outside a
    /// `RequestAllocation` and must hold the same lock through its own `try_admit`.
    pub async fn prepare_fleet_admission(
        &self,
        cost: &crate::cost::CostBasis,
        key: &busbar_contract::records::VirtualKey,
        plane: &str,
        now: u64,
    ) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        if !self.fleet.enabled() {
            return None;
        }
        // The unit's member set may be qualified by its plane or not, and its route may charge any
        // of the plane's fee units: cover the largest admission fee (the admission itself records
        // its route's own fee on the lease, `FleetCaps::check`).
        let every = busbar_kernel_ledger::cost::FeeUnits::EVERY;
        let fee = cost
            .request_fee_on(plane, every)
            .max(cost.request_fee_on("", every));
        // The capped buckets are read straight off the cost scheme's chain: their ids are the
        // member's, borrowed for the whole top-up, never copied for it. The walk is a plain slice
        // loop: no closure-typed iterator is held across the awaits below, so the future stays
        // `Send` for every caller's lifetimes.
        let Ok(chain) = cost.chain_carried(key, None) else {
            return None;
        };
        if chain.iter().all(|bucket| caps_of(bucket).is_none()) {
            return None;
        }
        let claiming = Arc::clone(&self.fleet.claiming).lock_owned().await;
        let ledger = FleetCapStore::new(self.core.clone());
        for bucket in chain.iter() {
            let Some(caps) = caps_of(bucket) else {
                continue;
            };
            let unit = unit_of(bucket);
            let extras = extras_of(bucket);
            let bucket_id = bucket.bucket_id;
            let window = budget_window(bucket.window, now);
            // THE CELL READ AND THE LEASE OPEN ARE ONE SECTION (FX-FLEET, BLOCKER 3): the shard
            // lock, then the leases, the order the cold read's merge takes them
            // ([`FleetCaps::others_merged`]). A merge lands before the read, or after the lease is
            // there to record it; never between, where it would find no lease and leave `base` at
            // figures the merge lowered. No await inside: the guards drop at the section's end.
            let (current, base, granted, floored, generation) = {
                let cells = self.budget.read(bucket_id);
                // A spend that cannot be derived is refused at admission: nothing to claim.
                let Some(current) =
                    figures_with(&caps, unit, &extras, cells.get(bucket_id), window, cost)
                else {
                    continue;
                };
                #[cfg(test)]
                self.fleet.in_the_gap();
                let mut leases = self.fleet.leases();
                // c12: the bucket's others of an earlier window retire with that window's lease.
                self.fleet.retire_others_before(bucket_id, window);
                // A lease is looked up by the borrowed id; only a bucket's first lease keys the
                // map with its own copy of the id (the map outlives the cost scheme it came from).
                let (base, granted, floored, exhausted, refused, generation) = match leases
                    .get_mut(bucket_id)
                {
                    Some(lease) => {
                        // SW-FLEET: the merges held are moved into the old base before
                        // a restart carries it.
                        lease.settle(cost);
                        if !lease.serves(window, caps, unit, &extras) {
                            // A new window, or a changed cap list: the lease restarts.
                            // In the same window each metric keeps its base, a count by
                            // its unit's name, and its grant up to what the new cap
                            // allows ([`Lease::reopened`]).
                            *lease = lease.reopened(
                                window,
                                bucket.window,
                                caps,
                                unit,
                                extras.clone(),
                                current.clone(),
                            );
                        }
                        lease.settle(cost);
                        // A blind lease claims nothing more: admission refuses on it anyway.
                        (
                            lease.base.clone(),
                            lease.granted.clone(),
                            lease.floored,
                            lease.exhausted,
                            lease.refused || lease.blind,
                            lease.generation,
                        )
                    }
                    None => {
                        let lease = Lease::open_with(
                            window,
                            bucket.window,
                            caps,
                            unit,
                            extras.clone(),
                            current.clone(),
                        );
                        let opened = (
                            lease.base.clone(),
                            lease.granted.clone(),
                            lease.floored,
                            lease.exhausted,
                            lease.refused,
                            lease.generation,
                        );
                        #[cfg_attr(
                            not(test),
                            expect(
                                clippy::disallowed_methods,
                                reason = "one owned key per configured capped bucket: copied only when the bucket opens its first lease (the leases map outlives the cost scheme it borrows from)"
                            )
                        )]
                        leases.insert(bucket_id.to_owned(), lease);
                        opened
                    }
                };
                // FX-FLEET2: a lease whose cell is lost claims nothing (admission refuses on it
                // until the cold read re-seeds the cell); otherwise it measures the cell read here.
                let measured = leases
                    .get_mut(bucket_id)
                    .is_some_and(|lease| lease.measures(cells.get(bucket_id)));
                if exhausted || refused || !measured {
                    continue;
                }
                (current, base, granted, floored, generation)
            };
            let used = mask(&caps, &extras, &current.less(&base));
            let need_total = demand(&caps, &extras, &used, fee);
            if short_metric(&caps, unit, &extras, &need_total, &granted).is_none() {
                continue;
            }
            let need = mask(&caps, &extras, &need_total.less(&granted));
            let ask = Ask {
                want: need.plus(&used),
                need,
            };
            let floor = match self
                .claim_floor(
                    bucket_id, window, &caps, unit, &extras, floored, base, &current, cost,
                )
                .await
            {
                Ok(floor) => floor,
                Err(error) => {
                    tracing::warn!(bucket = %bucket_id, %error, "fleet cap: the store's spend for this window could not be read; no credit claimed");
                    continue;
                }
            };
            let claimed = ledger
                .claim_named(
                    bucket_id,
                    window,
                    Capped {
                        caps,
                        count: unit,
                        units: &extras,
                    },
                    &ask,
                    &floor,
                )
                .await;
            // The answer goes to the lease it was asked for: a publication may have restarted it
            // meanwhile, even back to the same cap list ([`GovState::apply_fleet_cap_lists`]). A
            // grant no lease takes is owed back in its window (FC-r6): the tick returns it.
            let mut leases = self.fleet.leases();
            let Some(lease) = leases.get_mut(bucket_id) else {
                continue;
            };
            if lease.generation != generation || !lease.serves(window, caps, unit, &extras) {
                if let Ok((Claimed::Granted(more), _)) = &claimed {
                    if lease.window == window {
                        owe_figures(&mut lease.owed, &caps, unit, &extras, more);
                    }
                }
                continue;
            }
            match claimed {
                Ok((Claimed::Granted(more), room)) => {
                    lease.granted = lease.granted.plus(&more);
                    lease.exhausted = false;
                    lease.exhausted_on = None;
                    lease.room_spend = Some(room.spend);
                    lease.floored = true;
                }
                Ok((Claimed::Exhausted(_), room)) => {
                    lease.exhausted = true;
                    // The ledger refuses at the first metric whose room is under the need, in
                    // `short_metric`'s order, under the unit's name; read here the same way.
                    lease.exhausted_on = short_metric(&caps, unit, &extras, &ask.need, &room);
                    lease.room_spend = Some(room.spend);
                    lease.floored = true;
                }
                Err(error) if error.refuses_bucket() => refuse_bucket(lease, bucket_id, &error),
                Err(error) => {
                    tracing::warn!(bucket = %bucket_id, %error, "fleet cap: no credit claimed; admissions on this bucket are refused until a claim succeeds");
                }
            }
        }
        Some(claiming)
    }

    /// THE FLEET FLOOR a lease's next claim passes the ledger, one rule for a top-up
    /// ([`Self::prepare_fleet_admission`]) and the tick's renewal ([`Self::renew_fleet_grants`]).
    /// A lease's first claim since it opened or restarted (`floored` false) reads the fleet's
    /// floor, whatever it already holds: a restarted lease may keep one metric's grant and judge
    /// another newly, and an entry the record lacks opens at this floor, so it must be the FLEET's
    /// count, never this node's own (FC-r1): the store's figures for the window, `current` when
    /// they cannot be derived, never below `base`. Later claims of the lease pass its `base`: the
    /// record already holds an entry for every metric the lease judges. `Err`: the store could not
    /// be read, and the caller claims nothing.
    async fn claim_floor(
        &self,
        bucket_id: &str,
        window: u64,
        caps: &Caps,
        unit: &str,
        extras: &[(&'static str, u128)],
        floored: bool,
        base: Figures,
        current: &Figures,
        cost: &crate::cost::CostBasis,
    ) -> busbar_contract::records::RecordStoreResult<Figures> {
        if floored {
            return Ok(base);
        }
        let stored = self.stored_cell_async(bucket_id, window).await?;
        Ok(
            figures_with(caps, unit, extras, Some(&stored), window, cost)
                .unwrap_or_else(|| current.clone())
                .max(&base),
        )
    }

    /// Return every lease's unspent credit to the fleet ledger (graceful shutdown), so the other
    /// nodes can spend it: what each lease holds unspent, what it owes ([`Lease::owed`]) and what
    /// its carried metrics hold unspent, by the one floored return the tick uses
    /// ([`Self::give_back`]). A failed return leaves it counted: the fleet admits less, never more.
    pub async fn release_fleet_caps(&self, cost: &crate::cost::CostBasis) {
        if !self.fleet.enabled() {
            return;
        }
        // The leases are taken out whole: each is handed back once, with no copy of the map.
        let leases = std::mem::take(&mut *self.fleet.leases());
        let ledger = FleetCapStore::new(self.core.clone());
        for (bucket_id, mut lease) in leases {
            lease.settle(cost);
            // A blind lease cannot tell what it spent: it returns nothing (fails closed).
            if lease.blind {
                continue;
            }
            let debts = {
                let cells = self.budget.read(&bucket_id);
                lease_debts(&lease, cells.get(bucket_id.as_str()), cost, true)
            };
            let Some(debts) = debts else {
                continue;
            };
            self.give_back(&ledger, &bucket_id, lease.window, lease.unit, &debts, cost)
                .await;
        }
    }

    /// FC-r6, THE TICK'S RETURN, off the request path: every lease of this node in its current
    /// window gives back what it owes the fleet ledger ([`Lease::owed`]: credit a restart left
    /// ungranted, a grant answered for a generation of the lease that is gone) and what its carried
    /// metrics hold unspent, by the one floored return ([`Self::give_back`]); so a cap change, a
    /// cap list dropping a metric or an answer that came too late never leaves the fleet refusing
    /// under its cap until the window rolls. A return that fails is tried again on the next tick.
    /// Then an idle lease's credit above one admission goes back ([`Self::return_idle`]).
    /// SINGLE FLIGHT (designer 1, c1): its ONE caller is [`Self::renew_fleet_grants`] (through
    /// `renew_leases`), which runs it first on every tick it plans, and the housekeeping tick is
    /// that renewal's one caller;
    /// two returns racing would each give back the same debt (over-admission). Nothing here runs
    /// on a request.
    async fn return_owed(&self, ledger: &FleetCapStore, cost: &crate::cost::CostBasis, now: u64) {
        // The leases that may owe, copied out: no lock is held across the store. A blind lease
        // cannot tell what it spent: it returns nothing (fails closed, as at shutdown).
        let mut owing: Vec<(String, Lease)> = Vec::new();
        for (bucket_id, lease) in self.fleet.leases().iter() {
            if !lease.refused
                && !lease.blind
                && lease.window == budget_window(lease.kind, now)
                && (!lease.owed.is_empty() || !lease.dropped.is_empty())
            {
                owing.push((bucket_id.clone(), lease.clone()));
            }
        }
        for (bucket_id, lease) in owing {
            let debts = {
                let cells = self.budget.read(&bucket_id);
                lease_debts(&lease, cells.get(bucket_id.as_str()), cost, false)
            };
            let Some(debts) = debts else {
                continue;
            };
            if debts.iter().all(|debt| debt.owed == 0 && debt.carried == 0) {
                continue;
            }
            // R10-LEASE2: a return in doubt may have applied: it is settled as given (retried, it
            // could be taken off the record twice). Known unwritten: tried again next tick.
            if self
                .give_back(ledger, &bucket_id, lease.window, lease.unit, &debts, cost)
                .await
                == Given::Unwritten
            {
                continue;
            }
            // Given back: the lease of that window, whatever it has become since, owes it no more.
            let mut leases = self.fleet.leases();
            if let Some(now_held) = leases
                .get_mut(bucket_id.as_str())
                .filter(|now_held| now_held.window == lease.window)
            {
                settle_debts(now_held, &debts);
            }
        }
        // R10-LEASE: an idle lease's credit above one admission goes back in this same return.
        self.return_idle(ledger, cost, now).await;
    }

    /// Give `debts` back to the fleet ledger's record of `(bucket_id, window)` by THE ONE FLOORED
    /// RETURN ([`FleetCapStore::release_named`]): each metric's entry becomes
    /// `max(entry - given, floor)`, the floor being the store's flushed figure of the metric for
    /// the window, read now, plus what this node's lease still holds unspent of it ([`Debt::held`]:
    /// credit the record must keep counting, as it does the window's work). So a return never lowers
    /// the record below what the window has counted, even after a claim's floor raise has already
    /// absorbed what is owed (FC-r6). Every unit is given back under its own name: `count` (the
    /// lease's count unit) names no figure here. Answers whether the record took it ([`Given`]):
    /// taken; known to have written nothing (the credit stays counted: the fleet admits less, never
    /// more); or in doubt (it may have applied, so the caller treats it as returned and never
    /// spends it again). Every failure is logged.
    async fn give_back(
        &self,
        ledger: &FleetCapStore,
        bucket_id: &str,
        window: u64,
        count: &'static str,
        debts: &[Debt],
        cost: &crate::cost::CostBasis,
    ) -> Given {
        let stored = match self.stored_cell_async(bucket_id, window).await {
            Ok(stored) => stored,
            Err(error) => {
                tracing::warn!(bucket = %bucket_id, %error, "fleet cap: the store's figures for this window could not be read; unspent credit not returned, it stays counted");
                return Given::Unwritten;
            }
        };
        let mut names = Extras::new();
        let mut given = Figures::default();
        let mut floor = Figures::default();
        for debt in debts {
            let give = debt.owed.saturating_add(debt.carried);
            if give == 0 {
                continue;
            }
            let Some(counted) = key_figure(debt.key, Some(&stored), window, cost) else {
                tracing::warn!(bucket = %bucket_id, "fleet cap: the store's spend for this window could not be derived; unspent credit not returned, it stays counted");
                return Given::Unwritten;
            };
            let at_least = counted.saturating_add(debt.held);
            if debt.key == REQUESTS_KEY {
                given.requests = u64::try_from(give).unwrap_or(u64::MAX);
                floor.requests = u64::try_from(at_least).unwrap_or(u64::MAX);
            } else if debt.key == SPEND_KEY {
                given.spend = give;
                floor.spend = at_least;
            } else {
                names.push((debt.key, 0));
                given.units.push(give);
                floor.units.push(at_least);
            }
        }
        match ledger
            .release_named(bucket_id, window, count, &names, &given, &floor)
            .await
        {
            Ok(()) => Given::Taken,
            // R10-LEASE2 (1A BLOCKER 1): the commit's outcome is unknown (release_named maps every
            // failure past its submit to `Unsettled`): it may have applied.
            Err(crate::persistence::fleet_caps::Error::Unsettled) => {
                tracing::warn!(bucket = %bucket_id, "fleet cap: the return of unspent credit is in doubt; it is held as returned, never spent again");
                Given::InDoubt
            }
            Err(error) => {
                tracing::warn!(bucket = %bucket_id, %error, "fleet cap: unspent credit not returned; it stays counted until the window rolls");
                Given::Unwritten
            }
        }
    }

    /// M10 COLD PATH (live since the switch; `RequestAllocation::prepare_fleet_caps` calls it):
    /// admission's half with NO store call. Open, in memory, this node's lease on every capped
    /// bucket on `key`'s chain for the window `now` falls in (a lease of another window or of
    /// changed caps restarts as [`Lease::reopened`] says; unspent credit it drops is owed back on
    /// the tick, FC-r6). A lease opens holding nothing: admission ([`FleetCaps::check`]) spends
    /// only credit a tick renewed into it ([`Self::renew_fleet_grants`]), so a node holding no
    /// grant refuses rather than overshoots. A request never claims: the capped buckets of the
    /// scheme are warmed off the request path ([`Self::warm_fleet_leases`]).
    pub fn open_fleet_leases(
        &self,
        cost: &crate::cost::CostBasis,
        key: &busbar_contract::records::VirtualKey,
        now: u64,
    ) {
        if !self.fleet.enabled() {
            return;
        }
        let Ok(chain) = cost.chain_carried(key, None) else {
            return;
        };
        for bucket in chain.iter() {
            self.open_lease(cost, bucket, now);
        }
    }

    /// R10-LEASE, WARM AT APPLY AND ON EVERY TICK (designer 1A FLEET-FIRST-LEASE (i)): open, in
    /// memory, this node's lease on EVERY capped bucket of `cost` (its capped group buckets,
    /// [`crate::cost::CostBasis::bucket_enforces_a_cap`]: a group bucket needs no key) for the
    /// window `now` falls in, by the one open rule ([`Self::open_lease`], under the shard lock
    /// then the leases, as every open). Off the request path: every tick's renewal calls it first
    /// (a config apply wakes that tick at once, [`Self::wake_fleet_warm`], so a bucket first capped by
    /// a reload is warmed by that apply), then claims for each lease. No store call, no await.
    pub(crate) fn warm_fleet_leases(&self, cost: &crate::cost::CostBasis, now: u64) {
        if !self.fleet.enabled() {
            return;
        }
        for group in cost.groups() {
            for capped in &group.buckets {
                if !cost.bucket_enforces_a_cap(&capped.bucket_id) {
                    continue;
                }
                let bucket = crate::cost::ChainBucket {
                    bucket_id: &capped.bucket_id,
                    window: capped.window,
                    requests_cap: capped.requests_cap,
                    unit_caps: &capped.unit_caps,
                    unit_budgets: &capped.unit_budgets,
                    budget_cap: capped.budget_cap,
                    ..crate::cost::ChainBucket::default()
                };
                self.open_lease(cost, &bucket, now);
            }
        }
    }

    /// R10-LEASE: a config apply published a scheme: wake the housekeeping tick to warm a lease on
    /// every capped bucket and claim for it now ([`Self::renew_fleet_grants`]), its one caller.
    pub(crate) fn wake_fleet_warm(&self) {
        if self.fleet.enabled() {
            self.fleet.warm.notify_one();
        }
    }

    /// R10-LEASE: resolves once a config apply asked the tick to claim ([`Self::wake_fleet_warm`]).
    pub(crate) async fn fleet_warm_wanted(&self) {
        self.fleet.warm.notified().await;
    }

    /// THE ONE LEASE OPEN: this node's lease on `bucket` for the window `now` falls in, opened or
    /// restarted in memory (nothing when the bucket caps nothing). The cell read and the lease
    /// open are ONE section, the shard lock then the leases, as the cold read's merge takes them
    /// (FX-FLEET, BLOCKER 3; see [`Self::prepare_fleet_admission`]).
    fn open_lease(
        &self,
        cost: &crate::cost::CostBasis,
        bucket: &crate::cost::ChainBucket<'_>,
        now: u64,
    ) {
        let Some(caps) = caps_of(bucket) else {
            return;
        };
        let unit = unit_of(bucket);
        let extras = extras_of(bucket);
        let window = budget_window(bucket.window, now);
        let cells = self.budget.read(bucket.bucket_id);
        let Some(current) = figures_with(
            &caps,
            unit,
            &extras,
            cells.get(bucket.bucket_id),
            window,
            cost,
        ) else {
            return;
        };
        #[cfg(test)]
        self.fleet.in_the_gap();
        let mut leases = self.fleet.leases();
        // c12: the bucket's others of an earlier window retire with that window's lease.
        self.fleet.retire_others_before(bucket.bucket_id, window);
        match leases.get_mut(bucket.bucket_id) {
            Some(lease) if lease.serves(window, caps, unit, &extras) => {}
            Some(lease) => {
                // SW-FLEET: the merges held are moved into the old base before it is carried.
                lease.settle(cost);
                *lease = lease.reopened(window, bucket.window, caps, unit, extras, current);
            }
            None => {
                let lease = Lease::open_with(window, bucket.window, caps, unit, extras, current);
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "one owned key per configured capped bucket: copied only when the bucket opens its first lease (the leases map outlives the cost scheme it borrows from)"
                    )
                )]
                leases.insert(bucket.bucket_id.to_owned(), lease);
            }
        }
        // FX-FLEET2: the lease measures the cell read here (adopted when it measures none yet); a
        // lost one stays lost, and admission refuses on it.
        if let Some(lease) = leases.get_mut(bucket.bucket_id) {
            lease.measures(cells.get(bucket.bucket_id));
        }
    }

    /// M10 COLD PATH (live since the switch): THE TICK'S FLEET GRANT RENEWAL. From this node's
    /// in-memory spend on each lease it holds for the current window, ask the fleet ledger for what
    /// one more admission charging the lease's fee ([`Lease::fee`], decided at admission, never a
    /// fee of the tick's own) needs plus as much again as the node has used (renewing AHEAD, so
    /// admission finds credit already held and makes no store call), and commit every
    /// ask as ONE candidate of its own, fleet cap rows only, keyed by (bucket, window) with every
    /// count under its unit's name ([`FleetCapStore::renew_retaining`]): grants never ride the
    /// line batch, and a conflict re-reads and retries those rows alone. Answers how many leases
    /// were granted more. An exhausted lease is asked again on every tick for what its next
    /// admission needs: room an idle node or a restart gave back reaches it within the window.
    ///
    /// R10-LEASE (designer 1A FLEET-FIRST-LEASE): the tick first warms a lease on every capped
    /// bucket ([`Self::warm_fleet_leases`]); a lease's FIRST ask (no claim answered since it
    /// opened or restarted) is `max(one admission, ceil(room / N))`, N the roster's live nodes
    /// ([`Self::fleet_nodes`]): with N = 1 the whole room, never the whole room of a fleet;
    /// every later ask is the ruled renewal (renewing ahead only while the lease is spending,
    /// [`Lease::spent`]), capped by the room. A lease idle over its last R
    /// ticks gives back what it holds above one admission first ([`Self::return_idle`]).
    ///
    /// EXACTLY ONCE (ruling 4): a renewal whose outcome is uncertain answers
    /// [`crate::persistence::fleet_caps::Error::Unsettled`] and is kept, with its asks, in this
    /// node's fleet caps; the next tick re-drives that IDENTICAL candidate before it reads or
    /// plans anything ([`FleetCapStore::redrive`]), so a grant is adopted once or never, and never
    /// granted a second time on a record that already holds it. A second tick racing a renewal in
    /// flight sends nothing. A writer fenced while its renewal is in doubt adopts nothing.
    ///
    /// THE STRANDED BOUND: a grant counts against the fleet from the moment it commits. A node
    /// that dies holding unspent credit never returns it, so the fleet admits less than its cap in
    /// that window, by at most what the dead node held unspent, and never more; the window's end
    /// retires the record, and the next window is granted from nothing.
    ///
    /// c2: whatever the renewal answers, the tick then re-bases every blind lease of the current
    /// window ([`Self::rebase_blind_leases`]); its floored claim is the next tick's.
    pub async fn renew_fleet_grants(
        &self,
        cost: &crate::cost::CostBasis,
        now: u64,
    ) -> Result<usize, crate::persistence::fleet_caps::Error> {
        if !self.fleet.enabled() {
            return Ok(0);
        }
        // CLAIM-THROUGH-ADOPTION: the ONE claim lock, held from the first lease read through the adoption
        // of every answer. A request-path top-up (the stdio line admission,
        // `prepare_fleet_admission`) claims under the same lock, so it never reads a lease whose
        // grant this renewal has committed to the fleet ledger but not yet adopted: it would find
        // the lease short, claim, be answered "exhausted" by room this node already holds, and
        // refuse. It waits for this renewal instead and judges the lease as adopted. Outermost,
        // as on the request path: shard locks and the leases are taken under it, never around it.
        let _claiming = self.fleet.claiming.lock().await;
        // R10-LEASE (FLEET-FIRST-LEASE (i)): every capped bucket of the scheme holds a lease of the
        // current window before anything is planned, so this tick claims for each: a bucket no
        // request reached yet is warm before its first request.
        self.warm_fleet_leases(cost, now);
        let renewed = self.renew_leases(cost, now).await;
        let forfeits = self.rebase_blind_leases(cost, now);
        self.return_unspent_forfeits(forfeits, cost).await;
        renewed
    }

    /// c12, A BLIND FORFEIT RETURNS WHAT IS PROVABLY UNSPENT, off the request path, under the
    /// tick's claim lock, on a fleet of any size (no roster read): of what the re-base forfeited
    /// ([`Lease::rebased`]) only `unused = granted - counted` goes back, `counted` the cell as read
    /// at the re-base (this node's own spend and every merge in it, the others counted at least
    /// zero: change c2), floored at the store's figures for the window. This node's blind spend is
    /// at most `counted`, so the record `R` it returns from (its own grant `G` and whatever the
    /// others hold) becomes `max(R - (G - counted), stored)`, which is at least `counted` plus
    /// every other node's grant, even when a node joins and claims, or a conflicting commit
    /// re-decides, between the re-base and the return: the cap never admits more. Without it a
    /// fleet of one forfeits its first share, the whole room, and a `total` bucket refuses for
    /// good. A return that fails or is in doubt is never retried: the credit stays counted
    /// (admits less, never more).
    async fn return_unspent_forfeits(&self, forfeits: Vec<Forfeit>, cost: &crate::cost::CostBasis) {
        let ledger = FleetCapStore::new(self.core.clone());
        for forfeit in forfeits {
            let Forfeit {
                bucket_id,
                window,
                caps,
                unit,
                extras,
                unused,
            } = forfeit;
            let stored = match self.stored_cell_async(&bucket_id, window).await {
                Ok(stored) => stored,
                Err(error) => {
                    tracing::warn!(bucket = %bucket_id, %error, "fleet cap: the store's figures for this window could not be read; the blind lease's grant stays forfeited");
                    continue;
                }
            };
            let Some(stored) = figures_with(&caps, unit, &extras, Some(&stored), window, cost)
            else {
                tracing::warn!(bucket = %bucket_id, "fleet cap: the store's spend for this window could not be derived; the blind lease's grant stays forfeited");
                continue;
            };
            let floor = mask(&caps, &extras, &stored);
            match ledger
                .release_named(&bucket_id, window, unit, &extras, &unused, &floor)
                .await
            {
                Ok(()) => {
                    tracing::info!(bucket = %bucket_id, window, "fleet cap: the blind lease's provably unspent grant went back to the ledger, floored at the store's figures");
                }
                Err(error) => {
                    tracing::warn!(bucket = %bucket_id, %error, "fleet cap: the blind lease's forfeited grant could not be returned (or the return is in doubt); it stays counted");
                }
            }
        }
    }

    /// c2, A BLIND LEASE CLEARS ON THE TICK, off the request path: every blind lease of the
    /// current window that is not refused and whose cell is not lost (that one waits for the cold
    /// read to re-seed the cell) restarts as [`Lease::rebased`] says, measuring from the cell's
    /// figures read now. A rolling window would clear it at the roll anyway; a `total` window
    /// never rolls (`budget_window` is 0 for ever), so without this its blind lease refused until
    /// the process restarted. The re-based lease holds nothing and refuses until its first claim,
    /// on the next tick, reads the fleet's floor and is answered; as any restart's first ask
    /// (FLEET-FIRST-LEASE (ii)) that claim asks for the per-node share of the room
    /// ([`Self::first_share`]), never the whole room of a fleet. Lock order as everywhere: the
    /// bucket's shard lock, then the leases, held together while the cell is read and the lease
    /// replaced, so no cold-read merge lands between the read and the new `base`. No await and
    /// no store call. Its one caller is [`Self::renew_fleet_grants`] (single flight), which hands
    /// what each re-base forfeited ([`Forfeit`]) to [`Self::return_unspent_forfeits`] (c12).
    fn rebase_blind_leases(&self, cost: &crate::cost::CostBasis, now: u64) -> Vec<Forfeit> {
        let mut forfeits = Vec::new();
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "tick only (renew_fleet_grants): snapshots the blind lease ids, at most one per configured capped bucket, so the leases lock is retaken per bucket"
            )
        )]
        let blind: Vec<String> = self
            .fleet
            .leases()
            .iter()
            .filter(|(_, lease)| {
                lease.blind && !lease.refused && lease.window == budget_window(lease.kind, now)
            })
            .map(|(bucket_id, _)| bucket_id.clone())
            .collect();
        for bucket_id in blind {
            let cells = self.budget.read(&bucket_id);
            let cell = cells.get(bucket_id.as_str());
            let mut leases = self.fleet.leases();
            let Some(lease) = leases.get_mut(bucket_id.as_str()).filter(|lease| {
                lease.blind && !lease.refused && lease.window == budget_window(lease.kind, now)
            }) else {
                continue;
            };
            if lease.lost_cell(cell) {
                continue;
            }
            // A cell whose figures cannot be derived is refused at admission anyway: the lease
            // stays blind and the next tick tries again.
            let Some(current) = figures_with(
                &lease.caps,
                lease.unit,
                &lease.extras,
                cell,
                lease.window,
                cost,
            ) else {
                continue;
            };
            // c12 (reviewer 1 change c2): what the cell counts is this node's own spend plus the
            // others, which read below zero when other nodes' refund rows outweigh their spend;
            // a refund also frees credit inside its node's grant, so the others count at least
            // zero here: counted = current + how far they read below zero, clamped once per
            // segment (at least the per-metric clamp: only ever conservative). Not known: nothing
            // goes back.
            let counted = self
                .fleet
                .others_below(&bucket_id, lease.window)
                .and_then(|below| {
                    figures_with(
                        &lease.caps,
                        lease.unit,
                        &lease.extras,
                        Some(&below),
                        lease.window,
                        cost,
                    )
                })
                .map(|below| current.plus(&below));
            let unused = counted
                .map(|counted| mask(&lease.caps, &lease.extras, &lease.granted.less(&counted)));
            if let Some(unused) = unused.filter(|unused| !unused.is_zero()) {
                forfeits.push(Forfeit {
                    bucket_id: bucket_id.clone(),
                    window: lease.window,
                    caps: lease.caps,
                    unit: lease.unit,
                    extras: lease.extras.clone(),
                    unused,
                });
            }
            *lease = lease.rebased(current, cell);
            tracing::warn!(bucket = %bucket_id, window = lease.window, "fleet cap: a blind lease re-based on this node's cell; its grant is forfeited (what the cell does not count goes back to the fleet), and its next claim reads the fleet's floor");
        }
        forfeits
    }

    /// The renewal itself, [`Self::renew_fleet_grants`]'s first half (fleet caps on).
    async fn renew_leases(
        &self,
        cost: &crate::cost::CostBasis,
        now: u64,
    ) -> Result<usize, crate::persistence::fleet_caps::Error> {
        // SW-FLEET BLOCKER 1 (a), FIRST, before any early return below: EVERY lease of the current
        // window settles the cold read's merges it holds, exhausted and refused ones too (a refused one is
        // never renewed, so nothing else settles it while idle), so a lease reaches its bound of
        // merges held only while this tick is stalled.
        for lease in self.fleet.leases().values_mut() {
            if lease.window == budget_window(lease.kind, now) {
                lease.settle(cost);
            }
        }
        let ledger = FleetCapStore::new(self.core.clone());
        // RULING 4, BEFORE reading or planning anything: a renewal left in doubt by an earlier
        // tick is re-driven as the IDENTICAL candidate. Applied: adopt its answers, once, against
        // the asks it was planned for. A definite conflict: it never applied, so plan afresh from
        // the records as stored. Still in doubt or driven by another tick: nothing new this tick.
        // Fenced (a takeover): stop and adopt nothing.
        match ledger.redrive(&self.fleet.renewal).await? {
            Redriven::Clear | Redriven::NotApplied => {}
            Redriven::Applied { context, answers } => {
                return Ok(self.adopt_redriven(&context, answers));
            }
            Redriven::Driven => return Ok(0),
            Redriven::InDoubt | Redriven::Stopped => {
                return Err(crate::persistence::fleet_caps::Error::Unsettled);
            }
        }
        // FC-r6: what the leases owe the fleet goes back first, on its own store trip, so this
        // tick's renewals are decided on a record that no longer counts it.
        self.return_owed(&ledger, cost, now).await;
        // The leases to renew, copied out: no lock is held across the store.
        // R10-LEASE: an EXHAUSTED lease is asked again too (its need alone fits once room flows
        // back: an idle node's return, a restart's owed credit); the ledger answers it without a
        // write while the room stays short.
        let mut held: Vec<(String, Lease)> = Vec::new();
        for (bucket_id, lease) in self.fleet.leases().iter_mut() {
            if !lease.refused && !lease.blind && lease.window == budget_window(lease.kind, now) {
                lease.settle(cost);
                held.push((bucket_id.clone(), lease.clone()));
            }
        }
        // The roster's live nodes, read at most once per tick, only for a first ask.
        let mut nodes: Option<Option<usize>> = None;
        let mut asks = Vec::with_capacity(held.len());
        for (bucket_id, lease) in held {
            let current = {
                let cells = self.budget.read(&bucket_id);
                // FX-FLEET2: a lease whose cell is lost cannot tell what it used: nothing asked.
                if lease.lost_cell(cells.get(bucket_id.as_str())) {
                    continue;
                }
                figures_with(
                    &lease.caps,
                    lease.unit,
                    &lease.extras,
                    cells.get(bucket_id.as_str()),
                    lease.window,
                    cost,
                )
            };
            // A spend that cannot be derived is refused at admission; there is nothing to ask.
            let Some(current) = current else {
                continue;
            };
            let used = current.less(&lease.base);
            // R10-LEASE2 (1A BLOCKER 2): spending = admitted since the tick before, as this tick's
            // idle reading found it ([`Lease::spent`]), or since that reading.
            let spending = lease.spent
                || lease.seen_used.as_ref() != Some(&mask(&lease.caps, &lease.extras, &used));
            let Some(ask) = renewal_ask(
                &lease.caps,
                &lease.extras,
                &used,
                &lease.granted,
                lease.fee,
                spending,
            ) else {
                continue;
            };
            let floor = match self
                .claim_floor(
                    &bucket_id,
                    lease.window,
                    &lease.caps,
                    lease.unit,
                    &lease.extras,
                    lease.floored,
                    lease.base.clone(),
                    &current,
                    cost,
                )
                .await
            {
                Ok(floor) => floor,
                Err(error) => {
                    tracing::warn!(bucket = %bucket_id, %error, "fleet cap: the store's spend for this window could not be read; no credit renewed");
                    continue;
                }
            };
            // R10-LEASE (FLEET-FIRST-LEASE (ii)): a lease no claim has answered since it opened or
            // restarted asks for its PER-NODE SHARE of the room as well, never the whole room
            // (one idle node would hold the fleet's room). The room is the ledger's own answer
            // to an empty claim on the same record and floor (one rule, `claim_named`; no write),
            // and N the roster's live nodes, read once per tick and only when a first ask needs
            // it. Unknown roster: the ruled renewal ask alone.
            let ask = if lease.floored {
                ask
            } else {
                if nodes.is_none() {
                    nodes = Some(self.fleet_nodes().await);
                }
                match nodes.flatten() {
                    Some(nodes) => {
                        let share = self.first_share(&ledger, &bucket_id, &lease, &floor, nodes);
                        match share.await {
                            Some(share) => Ask {
                                want: ask.want.max(&share),
                                need: ask.need,
                            },
                            None => ask,
                        }
                    }
                    None => ask,
                }
            };
            asks.push((bucket_id, lease, ask, floor));
        }
        if asks.is_empty() {
            return Ok(0);
        }
        let mut renewals: Vec<Renewal<'_>> = Vec::with_capacity(asks.len());
        for (bucket_id, lease, ask, floor) in &asks {
            renewals.push(Renewal {
                bucket: bucket_id,
                window: lease.window,
                capped: Capped {
                    caps: lease.caps,
                    count: lease.unit,
                    units: &lease.extras,
                },
                ask: ask.clone(),
                floor: floor.clone(),
            });
        }
        let mut asked: Vec<Asked> = Vec::with_capacity(asks.len());
        for (bucket_id, lease, ask, _) in &asks {
            asked.push(Asked {
                bucket_id: bucket_id.clone(),
                lease: lease.clone(),
                ask: ask.clone(),
            });
        }
        let answers = ledger
            .renew_retaining(&self.fleet.renewal, &renewals, asked)
            .await?;
        #[cfg(test)]
        self.fleet.renewal_committed().await;
        let mut renewed = 0;
        let mut leases = self.fleet.leases();
        for ((bucket_id, held, ask, _), answer) in asks.iter().zip(answers) {
            renewed += adopt(&mut leases, bucket_id, held, ask, answer);
        }
        Ok(renewed)
    }

    /// R10-LEASE: the roster's live nodes as the tick reads them, off the request path: the node
    /// lease rows the boot identity registers (`nodes`, state `live`), at least 1 (this node). A
    /// process with no boot node serves alone. `None`: the roster could not be read now.
    async fn fleet_nodes(&self) -> Option<usize> {
        #[cfg(test)]
        {
            let nodes = self.fleet.nodes.load(Ordering::Acquire);
            if nodes != 0 {
                return Some(nodes);
            }
        }
        let Some(live) = crate::persistence::boot_identity::live() else {
            return Some(1);
        };
        match live.nodes().await {
            Ok(nodes) => Some(
                nodes
                    .iter()
                    .filter(|node| node.state == "live")
                    .count()
                    .max(1),
            ),
            Err(error) => {
                tracing::warn!(%error, "fleet cap: the node roster could not be read; a first lease asks for one admission this tick");
                None
            }
        }
    }

    /// R10-LEASE: the per-node share of the room on `lease`'s record (its bucket and window): per
    /// capped metric `ceil(room / nodes)`. The room is the ledger's answer to an EMPTY claim with
    /// `floor`, the floor the renewal passes (the one rule of the room,
    /// [`FleetCapStore::claim_named`]; an empty claim writes nothing). `None`: not read (the
    /// ruled ask alone; a bucket the ledger refuses is refused by the renewal itself).
    async fn first_share(
        &self,
        ledger: &FleetCapStore,
        bucket_id: &str,
        lease: &Lease,
        floor: &Figures,
        nodes: usize,
    ) -> Option<Figures> {
        let empty = Ask {
            need: Figures::default(),
            want: Figures::default(),
        };
        let capped = Capped {
            caps: lease.caps,
            count: lease.unit,
            units: &lease.extras,
        };
        match ledger
            .claim_named(bucket_id, lease.window, capped, &empty, floor)
            .await
        {
            Ok((_, room)) => Some(mask(&lease.caps, &lease.extras, &share_of(&room, nodes))),
            Err(error) => {
                tracing::warn!(bucket = %bucket_id, %error, "fleet cap: the fleet's room could not be read; the first lease asks for one admission");
                None
            }
        }
    }

    /// R10-LEASE, THE IDLE RETURN (designer 1A FLEET-FIRST-LEASE (ii)), on the tick, inside its
    /// one return ([`Self::return_owed`], single flight): a lease of the current window that
    /// admitted nothing over its last R ticks (R = `ColdReadPolicy::refresh_ticks`: this node's
    /// consumption on it read unchanged that many ticks in a row, [`Lease::idle_ticks`]) gives
    /// back what it holds unspent above one admission at its fee ([`demand`]), through the one
    /// floored return ([`Self::give_back`]). So the room a node took and does not use flows back
    /// within R ticks, not only at its restart.
    ///
    /// The credit leaves the lease FIRST, in one section with the consumption it is measured
    /// from (the bucket's shard lock, then the leases: admission's order), so no admission can
    /// spend credit being returned. A return known to have written nothing ([`Given::Unwritten`])
    /// puts it back on the lease it left, while that lease is still the same generation (otherwise
    /// the credit stays counted unspent: the fleet admits less, never more). A return in doubt
    /// ([`Given::InDoubt`]) is never put back (R10-LEASE2, 1A BLOCKER 1).
    async fn return_idle(&self, ledger: &FleetCapStore, cost: &crate::cost::CostBasis, now: u64) {
        let refresh = super::batch::ColdReadPolicy::default().refresh_ticks.max(1);
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "tick only (renew_fleet_grants): snapshots the lease ids, at most one per configured capped bucket, so the leases lock is not held across the store awaits"
            )
        )]
        let ids: Vec<String> = self
            .fleet
            .leases()
            .iter()
            .filter(|(_, lease)| {
                !lease.refused && !lease.blind && lease.window == budget_window(lease.kind, now)
            })
            .map(|(bucket_id, _)| bucket_id.clone())
            .collect();
        for bucket_id in ids {
            let (window, generation, unit, debts, excess) = {
                let cells = self.budget.read(&bucket_id);
                let cell = cells.get(bucket_id.as_str());
                let mut leases = self.fleet.leases();
                let Some(lease) = leases.get_mut(bucket_id.as_str()) else {
                    continue;
                };
                lease.settle(cost);
                if lease.refused || lease.blind || lease.lost_cell(cell) {
                    continue;
                }
                let Some(current) = figures_with(
                    &lease.caps,
                    lease.unit,
                    &lease.extras,
                    cell,
                    lease.window,
                    cost,
                ) else {
                    continue;
                };
                let used = mask(&lease.caps, &lease.extras, &current.less(&lease.base));
                if lease.seen_used.as_ref() != Some(&used) {
                    // Spending since the last tick (a first reading: whatever it has used).
                    lease.spent = lease.seen_used.is_some() || !used.is_zero();
                    lease.seen_used = Some(used);
                    lease.idle_ticks = 0;
                    continue;
                }
                lease.spent = false;
                lease.idle_ticks = lease.idle_ticks.saturating_add(1);
                if lease.idle_ticks < refresh {
                    continue;
                }
                let one_more = demand(&lease.caps, &lease.extras, &used, lease.fee);
                let excess = mask(&lease.caps, &lease.extras, &lease.granted.less(&one_more));
                if excess.is_zero() {
                    continue;
                }
                lease.granted = lease.granted.less(&excess);
                lease.idle_ticks = 0;
                let kept = mask(&lease.caps, &lease.extras, &lease.granted.less(&used));
                let debts = figure_debts(&lease.caps, lease.unit, &lease.extras, &excess, &kept);
                (lease.window, lease.generation, lease.unit, debts, excess)
            };
            // R10-LEASE2 (1A BLOCKER 1): put back ONLY what is known never to have left: a return
            // that was taken or is in doubt (it may have applied) stays off the lease. Put back
            // after an applied return, it would be credit the record no longer counts while this
            // node still spends it, and another node could be granted the same room.
            if self
                .give_back(ledger, &bucket_id, window, unit, &debts, cost)
                .await
                != Given::Unwritten
            {
                continue;
            }
            let mut leases = self.fleet.leases();
            if let Some(lease) = leases
                .get_mut(bucket_id.as_str())
                .filter(|lease| lease.window == window && lease.generation == generation)
            {
                lease.granted = lease.granted.plus(&excess);
            }
        }
    }

    /// Adopt the answers of a re-driven renewal that applied, against the asks it was planned
    /// for (not this tick's): its credit is this node's, once.
    fn adopt_redriven(&self, asked: &[Asked], answers: Vec<Renewed>) -> usize {
        let mut renewed = 0;
        let mut leases = self.fleet.leases();
        for (asked, answer) in asked.iter().zip(answers) {
            renewed += adopt(
                &mut leases,
                &asked.bucket_id,
                &asked.lease,
                &asked.ask,
                answer,
            );
        }
        renewed
    }
}

/// One renewal's answer adopted into this node's lease on `bucket_id`: credit the ledger granted
/// this node is this node's, and goes to the lease that still serves what was asked for (`held`,
/// the lease as it was when asked; to a lease restarted since in the same window a grant is owed
/// back, [`Lease::owed`], and the tick returns it). Answers 1 when the lease was granted more.
///
/// A lease restarted since is told by its [`Lease::generation`], never by what it serves alone: a
/// cap list that went A -> B -> A while the answer was in flight leaves a lease serving the same
/// window, caps and units as `held`, restarted twice, whose next claim must read the fleet's floor
/// (FC-r5). Adopting the answer would mark it floored and hand it credit judged against a record
/// that never saw the work done meanwhile.
///
/// A REFUSED BUCKET AND A RETAINED RENEWAL. A refusal ([`Error::refuses_bucket`]) is an answer
/// with no row: the candidate never claims for that bucket, and the lease is marked refused once
/// here, so no later tick plans a claim for it in its window. A renewal already SENT is still
/// re-driven whole whatever its leases have become (it is one atomic candidate; the store may
/// have applied it), so a grant that landed is adopted once or proven not landed. A landed grant
/// adopted into a lease refused since is credit the ledger counted for this node: spending it
/// stays within the cap, and the refusal still stops every further claim.
///
/// [`Error::refuses_bucket`]: crate::persistence::fleet_caps::Error::refuses_bucket
fn adopt(
    leases: &mut HashMap<String, Lease>,
    bucket_id: &str,
    held: &Lease,
    ask: &Ask,
    answer: Renewed,
) -> usize {
    let Some(lease) = leases.get_mut(bucket_id) else {
        return 0;
    };
    if lease.generation != held.generation
        || !lease.serves(held.window, held.caps, held.unit, &held.extras)
    {
        // A grant the lease asked for no longer takes is owed back in its window (FC-r6).
        if let Ok((Claimed::Granted(more), _)) = &answer {
            if lease.window == held.window {
                owe_figures(&mut lease.owed, &held.caps, held.unit, &held.extras, more);
            }
        }
        return 0;
    }
    match answer {
        Ok((Claimed::Granted(more), room)) => {
            lease.granted = lease.granted.plus(&more);
            lease.exhausted = false;
            lease.exhausted_on = None;
            lease.room_spend = Some(room.spend);
            lease.floored = true;
            usize::from(!more.is_zero())
        }
        Ok((Claimed::Exhausted(_), room)) => {
            lease.exhausted = true;
            lease.exhausted_on =
                short_metric(&held.caps, held.unit, &held.extras, &ask.need, &room);
            lease.room_spend = Some(room.spend);
            lease.floored = true;
            0
        }
        Err(error) if error.refuses_bucket() => {
            refuse_bucket(lease, bucket_id, &error);
            0
        }
        Err(error) => {
            tracing::warn!(bucket = %bucket_id, %error, "fleet cap: no credit renewed; admissions on this bucket spend only what the node already holds");
            0
        }
    }
}

/// The tick's ask on one lease (M10 cold path), from `used`, what this node has charged since the
/// lease opened, and `granted`, what it holds: at least what one more admission charging `fee`
/// needs (`need`, zero when the lease already covers it), ideally, for a `spending` lease (one this
/// node admitted on since the tick before), that plus as much again as the node has used (`want`,
/// renewing ahead). A lease that admitted nothing asks `need` alone (R10-LEASE2, 1A BLOCKER 2: the
/// tick never re-claims the room an idle return just gave back). `None`: nothing to ask.
fn renewal_ask(
    caps: &Caps,
    extras: &[(&'static str, u128)],
    used: &Figures,
    granted: &Figures,
    fee: i64,
    spending: bool,
) -> Option<Ask> {
    let used = mask(caps, extras, used);
    let need_total = demand(caps, extras, &used, fee);
    let need = mask(caps, extras, &need_total.less(granted));
    let want = if spending {
        mask(caps, extras, &need_total.plus(&used).less(granted)).max(&need)
    } else {
        need.clone()
    };
    (!want.is_zero()).then_some(Ask { need, want })
}

/// The ledger refused `bucket_id` for the lease's window whatever is retried: mark the lease and
/// report it ONCE for this bucket and window, coded BUSBAR-8032 and audited with the bucket, the
/// window and the cause (`crate::cold::governance::fleet_cap::fleet_cap_bucket_refused`). This is
/// the single refusal site: the lease restarts with its window, and a refused lease makes no
/// further claim, so the report cannot repeat within it. Admission keeps refusing on the lease: it
/// holds no credit the ledger did not grant. (After the switch this runs on the tick only,
/// MONEY-COLD-PATH-SWITCH E3.)
fn refuse_bucket(
    lease: &mut Lease,
    bucket_id: &str,
    error: &crate::persistence::fleet_caps::Error,
) {
    if lease.refused {
        return;
    }
    lease.refused = true;
    crate::cold::governance::fleet_cap::fleet_cap_bucket_refused(bucket_id, lease.window, error);
}

impl Lease {
    #[cfg(test)]
    fn open(window: u64, caps: Caps, unit: &'static str, base: Figures) -> Self {
        Self::open_with(window, "", caps, unit, Extras::new(), base)
    }

    fn open_with(
        window: u64,
        kind: &'static str,
        caps: Caps,
        unit: &'static str,
        extras: Extras,
        base: Figures,
    ) -> Self {
        Self {
            window,
            kind,
            caps,
            unit,
            extras,
            base,
            granted: Figures::default(),
            exhausted: false,
            exhausted_on: None,
            room_spend: None,
            refused: false,
            dropped: Carry::new(),
            floored: false,
            generation: 0,
            owed: Owed::new(),
            merged: Merged::default(),
            blind: false,
            cell: None,
            fee: 0,
            seen_used: None,
            idle_ticks: 0,
            spent: false,
        }
    }

    /// FX-FLEET2: the cell instance this lease measures is gone and `cell` (the bucket's cell
    /// now, if any) is not it: until the cold read re-seeds the bucket's cell, consumption cannot
    /// be read ([`Lease::cell`]).
    fn lost_cell(&self, cell: Option<&BudgetCell>) -> bool {
        let Some(held) = &self.cell else {
            return false;
        };
        held.strong_count() == 0
            && !cell.is_some_and(|cell| std::ptr::eq(held.as_ptr(), Arc::as_ptr(&cell.live)))
    }

    /// FX-FLEET2: whether this lease can judge on `cell` (the bucket's cell now, read under its
    /// shard lock): `false` while its measured cell is lost ([`Lease::lost_cell`]). Otherwise a
    /// cell it does not yet measure is adopted (the bucket's first cell under this lease).
    fn measures(&mut self, cell: Option<&BudgetCell>) -> bool {
        if self.lost_cell(cell) {
            return false;
        }
        if let Some(cell) = cell {
            let same = self
                .cell
                .as_ref()
                .is_some_and(|held| std::ptr::eq(held.as_ptr(), Arc::as_ptr(&cell.live)));
            if !same {
                self.cell = Some(Arc::downgrade(&cell.live));
            }
        }
        true
    }

    /// The lease goes blind until the tick re-bases it or its window rolls ([`Lease::blind`]): the
    /// merges it holds are dropped (nothing can move them any more), and it is reported once.
    fn go_blind(&mut self, bucket_id: Option<&str>, why: &'static str) {
        self.merged.pending.clear();
        if self.blind {
            return;
        }
        self.blind = true;
        tracing::warn!(bucket = bucket_id.unwrap_or("(read on settle)"), window = self.window, why, "fleet cap: other nodes' spend cannot be told from this node's; admissions on this bucket are refused until the tick re-bases the lease and its floored claim lands");
    }

    /// c2, THE RE-BASE OF A BLIND LEASE: the lease that replaces this blind one in its own window,
    /// measuring from `current`, the figures of `cell` read under its shard lock (the bucket's
    /// cell now, which the lease measures from here on). It carries nothing the blind event made
    /// unreadable: no `base`, no grant, no merge, no carried metric and nothing owed. MONEY-SAFE:
    /// what this node spent under the blind lease is bounded by the grant it held (every admission
    /// settled its merges before it judged, so the blind event came before any misjudged one), and
    /// that grant is FORFEITED by the lease: of it only what the cell does not count goes back to
    /// the fleet ledger ([`GovState::return_unspent_forfeits`], c12), the rest stays counted, so
    /// the fleet admits less, never more, by what the blind lease held unspent beyond that (as a
    /// dead node's stranded credit). From `current` on, consumption is this node's
    /// spend since the re-base plus the others' merges recorded from here, and the first claim
    /// reads the fleet's floor (`floored` false: the store's figures for the window, never below
    /// `current`), so the record counts everything the cell already holds before anything more is
    /// granted. A refused or exhausted answer of the window stands; a new generation, so an answer
    /// asked for the blind one is owed back, never adopted. As every restart it keeps
    /// [`Lease::fee`] (no fact of the window or of the cell) and starts the idle reading afresh
    /// (`seen_used`, `idle_ticks`, `spent`: it holds nothing to return, and its first claim is a
    /// first ask).
    fn rebased(&self, current: Figures, cell: Option<&BudgetCell>) -> Self {
        let mut lease = Self::open_with(
            self.window,
            self.kind,
            self.caps,
            self.unit,
            self.extras.clone(),
            current,
        );
        lease.generation = self.generation.wrapping_add(1);
        lease.fee = self.fee;
        lease.exhausted = self.exhausted;
        lease.exhausted_on = self.exhausted_on;
        lease.room_spend = self.room_spend;
        lease.refused = self.refused;
        lease.cell = cell.map(|cell| Arc::downgrade(&cell.live));
        lease
    }

    /// Move every cold-read merge recorded on this lease ([`Merged`]) into `base`, with the cost
    /// basis the reader of `base` holds. A merge whose figures cannot be derived is never skipped
    /// (SW-FLEET BLOCKER 1 (c): skipped, a merge that lowered the others leaves `base` too high):
    /// the lease goes blind and refuses until the tick re-bases it ([`Lease::rebased`]).
    fn settle(&mut self, cost: &crate::cost::CostBasis) {
        if self.merged.pending.is_empty() {
            return;
        }
        let pending = std::mem::take(&mut self.merged.pending);
        if self.blind {
            return;
        }
        let (caps, unit, window) = (self.caps, self.unit, self.window);
        let extras = self.extras.clone();
        for (before, after) in &pending {
            let figures =
                |cell: Option<&BudgetCell>| figures_with(&caps, unit, &extras, cell, window, cost);
            let micros = |cell: Option<&BudgetCell>| {
                cell_spend(&caps, cell, window, cost, Money::micros_i64).map(i128::from)
            };
            let (Some(was), Some(now), Some(was_micros), Some(now_micros)) = (
                figures(before.as_ref()),
                figures(Some(after)),
                micros(before.as_ref()),
                micros(Some(after)),
            ) else {
                self.go_blind(None, "a cold-read merge whose spend cannot be derived");
                return;
            };
            // The counts move exactly: base + after - before, per figure.
            let spend = self.base.spend;
            let mut base = self.base.plus(&now).less(&was);
            // The spend moves by the others' exact micros carried across merges, in whole cents
            // rounded down and one cent less once any moved (never read below this node's own).
            let moved = self
                .merged
                .spend_micros
                .saturating_add(now_micros.saturating_sub(was_micros));
            let cents = moved.div_euclid(i128::from(MICROS_PER_CENT)) - i128::from(moved != 0);
            base.spend = shifted(spend, cents.saturating_sub(self.merged.spend_cents));
            self.merged.spend_micros = moved;
            self.merged.spend_cents = cents;
            self.base = base;
        }
    }

    /// Whether this lease is the credit for `window` under exactly these caps on exactly these
    /// units: anything else restarts the lease.
    fn serves(&self, window: u64, caps: Caps, unit: &str, extras: &[(&'static str, u128)]) -> bool {
        self.window == window && self.caps == caps && self.unit == unit && *self.extras == *extras
    }

    /// The lease that replaces this one for `window` under `caps`, `unit` and `extras` (a new
    /// window, or a changed cap list). A new window starts from `current` holding nothing. In the
    /// SAME window every metric the new lease judges that this lease judged, or that a lease this
    /// one replaced judged ([`Lease::dropped`]), keeps its `base`, a count by its unit's NAME
    /// wherever either list places it: what this node consumed past its grant before the change
    /// stays consumed. Restarting such a metric at `current` would forget the unit of work this
    /// node already settled past its grant, and the next one-micro-unit need would fit the
    /// fleet's leftover room: every reorder, or removal and restoration, of a cap would let each
    /// node cross a spent cap once more. The metric keeps its whole grant only under the SAME cap
    /// value (the window's ledger record still holds it under the same key); under a changed cap
    /// it keeps no more than it has consumed, so credit granted under a higher cap is never spent
    /// under a lower one, and any further need is claimed against the new cap. A metric restored
    /// from [`Lease::dropped`] (its cap removed, then restored) keeps no more than it has consumed
    /// under any cap: while it was removed other nodes' work of it reached no ledger entry, and
    /// the restarted lease's first claim charges that work through the fleet's floor. A metric no
    /// lease of the window judged opens at `current`, granted nothing (its first claim reads the
    /// floor).
    /// What a lease drops is OWED back to the fleet (FC-r6): per metric, what the old lease held
    /// unspent less what the new one keeps unspent ([`Lease::owed`], carried with the lease until
    /// the tick gives it back or the window rolls); a metric the new lease does not judge is kept
    /// as [`Lease::dropped`] until the window rolls, and owes what it holds unspent the same way.
    /// A new window starts owing nothing: the old window's record is retired.
    fn reopened(
        &self,
        window: u64,
        kind: &'static str,
        caps: Caps,
        unit: &'static str,
        extras: Extras,
        current: Figures,
    ) -> Self {
        let mut lease = Self::open_with(window, kind, caps, unit, extras, current);
        lease.generation = self.generation.wrapping_add(1);
        // The fee the bucket's admissions pay is no fact of the window: kept by every restart.
        lease.fee = self.fee;
        if self.window != window || self.kind != kind {
            return lease;
        }
        // A blind lease stays blind across a restart in its window (FX-FLEET, BLOCKER 4): the
        // bases it carries are the ones the blind event proved it can no longer correct, so a
        // restart in the same window (a cap change at config apply or at admission) must not judge
        // on them again. Only the tick's re-base ([`Lease::rebased`]), which carries none of
        // them, clears it inside the window.
        lease.blind = self.blind;
        // FX-FLEET2: the carried bases are measured against the same cell: a lost one stays lost
        // until the cold read re-seeds the bucket's cell.
        lease.cell.clone_from(&self.cell);
        lease.owed.clone_from(&self.owed);
        // This lease's own metrics first: a key found here is newer than one it dropped. Each
        // metric kept answers its base, its grant and what it now owes the fleet.
        let judged = self.judged();
        let keep = |key: &str, cap: u128, current: u128| -> Option<(u128, u128, u128)> {
            let used = |carried: &CarriedMetric| current.saturating_sub(carried.base);
            if let Some(carried) = judged.iter().find(|carried| carried.key == key) {
                let granted = if carried.cap == cap {
                    carried.granted
                } else {
                    carried.granted.min(used(carried))
                };
                let unspent = carried.granted.saturating_sub(used(carried));
                let kept = granted.saturating_sub(used(carried));
                return Some((carried.base, granted, unspent.saturating_sub(kept)));
            }
            // A metric restored from the carry was uncapped for a while: other nodes' work of it
            // then reached no ledger entry, so this node's unspent credit no longer fits the cap
            // as granted. It keeps its base and no more grant than it has consumed, whatever the
            // cap; any further need is claimed against the record raised to the fleet's floor
            // (FC-r3). The credit dropped is owed back (FC-r6).
            let carried = self.dropped.iter().find(|carried| carried.key == key)?;
            Some((
                carried.base,
                carried.granted.min(used(carried)),
                carried.granted.saturating_sub(used(carried)),
            ))
        };
        lease.granted.units = UnitFigures::from_elem(0, lease.extras.len());
        if let Some(cap) = caps.requests {
            if let Some((base, granted, owed)) = keep(
                REQUESTS_KEY,
                u128::from(cap),
                u128::from(lease.base.requests),
            ) {
                lease.base.requests = u64::try_from(base).unwrap_or(u64::MAX);
                lease.granted.requests = u64::try_from(granted).unwrap_or(u64::MAX);
                owe(&mut lease.owed, REQUESTS_KEY, owed);
            }
        }
        if let Some(cap) = caps.tokens_micros {
            if let Some((base, granted, owed)) = keep(unit, cap, lease.base.tokens_micros) {
                lease.base.tokens_micros = base;
                lease.granted.tokens_micros = granted;
                owe(&mut lease.owed, unit, owed);
            }
        }
        for (at, &(name, cap)) in lease.extras.iter().enumerate() {
            let now = lease.base.units.get(at).copied().unwrap_or(0);
            let Some((base, granted, owed)) = keep(name, cap, now) else {
                continue;
            };
            if let Some(slot) = lease.base.units.get_mut(at) {
                *slot = base;
            }
            if let Some(slot) = lease.granted.units.get_mut(at) {
                *slot = granted;
            }
            owe(&mut lease.owed, name, owed);
        }
        if let Some(cap) = caps.spend {
            if let Some((base, granted, owed)) = keep(SPEND_KEY, cap, lease.base.spend) {
                lease.base.spend = base;
                lease.granted.spend = granted;
                owe(&mut lease.owed, SPEND_KEY, owed);
            }
        }
        for carried in judged.iter().chain(self.dropped.iter()) {
            if !lease.judges(carried.key) && !lease.dropped.iter().any(|d| d.key == carried.key) {
                lease.dropped.push(*carried);
            }
        }
        lease
    }

    /// Every metric this lease judges, by its key, with its cap, base and grant.
    fn judged(&self) -> Carry {
        let mut judged = Carry::new();
        if let Some(cap) = self.caps.requests {
            judged.push(CarriedMetric {
                key: REQUESTS_KEY,
                cap: u128::from(cap),
                base: u128::from(self.base.requests),
                granted: u128::from(self.granted.requests),
            });
        }
        if let Some(cap) = self.caps.tokens_micros {
            judged.push(CarriedMetric {
                key: self.unit,
                cap,
                base: self.base.tokens_micros,
                granted: self.granted.tokens_micros,
            });
        }
        for (at, &(name, cap)) in self.extras.iter().enumerate() {
            judged.push(CarriedMetric {
                key: name,
                cap,
                base: self.base.units.get(at).copied().unwrap_or(0),
                granted: self.granted.units.get(at).copied().unwrap_or(0),
            });
        }
        if let Some(cap) = self.caps.spend {
            judged.push(CarriedMetric {
                key: SPEND_KEY,
                cap,
                base: self.base.spend,
                granted: self.granted.spend,
            });
        }
        judged
    }

    /// Whether this lease judges the metric of `key` ([`CarriedMetric::key`]).
    fn judges(&self, key: &str) -> bool {
        (key == REQUESTS_KEY && self.caps.requests.is_some())
            || (key == SPEND_KEY && self.caps.spend.is_some())
            || (self.caps.tokens_micros.is_some() && self.unit == key)
            || self.extras.iter().any(|&(name, _)| name == key)
    }
}

/// One metric a lease judged, as a later lease of the same window carries it
/// ([`Lease::reopened`]): its key (a count by its unit's name; requests and spend under
/// [`REQUESTS_KEY`] and [`SPEND_KEY`]), its cap in ledger units, and the lease's base and grant.
#[derive(Debug, Clone, Copy)]
struct CarriedMetric {
    key: &'static str,
    cap: u128,
    base: u128,
    granted: u128,
}

/// The metrics a lease carries ([`CarriedMetric`]).
type Carry = smallvec::SmallVec<[CarriedMetric; 2]>;

/// What a lease owes the fleet ledger ([`Lease::owed`]), as (metric key, figure in ledger units),
/// one entry per key, none at zero.
type Owed = smallvec::SmallVec<[(&'static str, u128); 2]>;

/// Owe `amount` more of the metric of `key`.
fn owe(owed: &mut Owed, key: &'static str, amount: u128) {
    if amount == 0 {
        return;
    }
    match owed.iter_mut().find(|(have, _)| *have == key) {
        Some((_, have)) => *have = have.saturating_add(amount),
        None => owed.push((key, amount)),
    }
}

/// Owe `amount` less of the metric of `key` (given back), never below zero.
fn owe_less(owed: &mut Owed, key: &str, amount: u128) {
    if let Some(at) = owed.iter().position(|&(have, _)| have == key) {
        owed[at].1 = owed[at].1.saturating_sub(amount);
        if owed[at].1 == 0 {
            owed.remove(at);
        }
    }
}

/// Owe a grant answered for a lease generation that is gone: `figures` laid out as a lease under
/// `caps`, `unit` and `extras` holds them.
fn owe_figures(
    owed: &mut Owed,
    caps: &Caps,
    unit: &'static str,
    extras: &[(&'static str, u128)],
    figures: &Figures,
) {
    if caps.requests.is_some() {
        owe(owed, REQUESTS_KEY, u128::from(figures.requests));
    }
    if caps.tokens_micros.is_some() {
        owe(owed, unit, figures.tokens_micros);
    }
    for (at, &(name, _)) in extras.iter().enumerate() {
        owe(owed, name, figures.units.get(at).copied().unwrap_or(0));
    }
    if caps.spend.is_some() {
        owe(owed, SPEND_KEY, figures.spend);
    }
}

/// R10-LEASE2 (designer 1A BLOCKER 1): what one floored return ([`GovState::give_back`]) did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Given {
    /// The fleet record took it.
    Taken,
    /// Known to have written nothing (the store's figures could not be read or derived, the ledger
    /// read failed, the record did not decode, or the backend answered with no effect): the credit
    /// is still counted for this node, so a lease it left may hold it again.
    Unwritten,
    /// The commit's outcome is unknown: it may have applied. Treated as returned: the credit is
    /// never put back on a lease nor returned a second time (counted at worst: the fleet admits
    /// less, never more).
    InDoubt,
}

/// One metric of a lease as the fleet ledger is given credit back ([`lease_debts`]): what the
/// lease owes ([`Lease::owed`]), what it gives back of a carried metric's unspent grant (the
/// [`Lease::dropped`] ones; at shutdown every metric's), and what it still holds unspent and keeps
/// (a live lease's judged metrics, at the tick), which the return's floor keeps counted.
#[derive(Debug, Clone, Copy)]
struct Debt {
    key: &'static str,
    owed: u128,
    carried: u128,
    held: u128,
}

type Debts = smallvec::SmallVec<[Debt; 2]>;

/// The debt of `key` in `debts`, added at zero when absent.
fn debt_of<'a>(debts: &'a mut Debts, key: &'static str) -> &'a mut Debt {
    let at = match debts.iter().position(|debt| debt.key == key) {
        Some(at) => at,
        None => {
            debts.push(Debt {
                key,
                owed: 0,
                carried: 0,
                held: 0,
            });
            debts.len() - 1
        }
    };
    &mut debts[at]
}

/// The figure of the metric of `key` on `cell` for `window`, read as admission reads it
/// ([`figures_with`]): requests, spend, or the count of the unit `key` names. `None`: a spend that
/// cannot be derived.
fn key_figure(
    key: &'static str,
    cell: Option<&BudgetCell>,
    window: u64,
    cost: &crate::cost::CostBasis,
) -> Option<u128> {
    if key == REQUESTS_KEY {
        return figures_with(&Caps::default(), "", &[], cell, window, cost)
            .map(|figures| u128::from(figures.requests));
    }
    if key == SPEND_KEY {
        let caps = Caps {
            spend: Some(0),
            ..Caps::default()
        };
        return figures_with(&caps, "", &[], cell, window, cost).map(|figures| figures.spend);
    }
    figures_with(&Caps::default(), "", &[(key, 0)], cell, window, cost)
        .map(|figures| figures.units.first().copied().unwrap_or(0))
}

/// What `lease` gives the fleet ledger back, per metric, its node's figures read off `cell`: what
/// it owes, what each carried metric holds unspent and, `releasing` (the lease is handed back
/// whole at shutdown), what each judged metric holds unspent too; otherwise each judged metric's
/// unspent grant is what the lease keeps. A metric's unspent grant is its grant less what its node
/// consumed since its base. `None`: a figure cannot be derived, so nothing is given back now.
fn lease_debts(
    lease: &Lease,
    cell: Option<&BudgetCell>,
    cost: &crate::cost::CostBasis,
    releasing: bool,
) -> Option<Debts> {
    // FX-FLEET2: a lease whose cell is lost cannot tell what it holds unspent: it returns nothing
    // (as a blind one) until the cold read re-seeds the cell.
    if lease.lost_cell(cell) {
        return None;
    }
    let mut debts = Debts::new();
    for &(key, amount) in &lease.owed {
        debt_of(&mut debts, key).owed = amount;
    }
    let unspent = |carried: &CarriedMetric| -> Option<u128> {
        let figure = key_figure(carried.key, cell, lease.window, cost)?;
        Some(
            carried
                .granted
                .saturating_sub(figure.saturating_sub(carried.base)),
        )
    };
    for carried in &lease.dropped {
        let amount = unspent(carried)?;
        let debt = debt_of(&mut debts, carried.key);
        debt.carried = debt.carried.saturating_add(amount);
    }
    for carried in &lease.judged() {
        let amount = unspent(carried)?;
        let debt = debt_of(&mut debts, carried.key);
        if releasing {
            debt.carried = debt.carried.saturating_add(amount);
        } else {
            debt.held = amount;
        }
    }
    Some(debts)
}

/// Settle on `lease` (its window's lease now, whatever its generation) the `debts` the ledger took
/// back: what it owed is owed no more, and a carried metric's grant is lowered by what it gave
/// back (a metric restored from the carry since then owes that much less instead).
fn settle_debts(lease: &mut Lease, debts: &[Debt]) {
    for debt in debts {
        owe_less(&mut lease.owed, debt.key, debt.owed);
        if debt.carried == 0 {
            continue;
        }
        match lease
            .dropped
            .iter_mut()
            .find(|carried| carried.key == debt.key)
        {
            Some(carried) => carried.granted = carried.granted.saturating_sub(debt.carried),
            None => owe_less(&mut lease.owed, debt.key, debt.carried),
        }
    }
}

/// The carry key of the requests figure, and of the spend figure. Each starts with `#`, a byte
/// outside the unit grammar `[a-z0-9_.:]{1,64}`, so no unit, whatever it is named, shares it.
const REQUESTS_KEY: &str = "#requests";
const SPEND_KEY: &str = "#spend";

/// A bucket's further named units beyond its first count cap, as (unit name, cap in
/// micro-units): every named cap after the first, then every budget of a unit, one entry per
/// name at the smallest cap naming it.
type Extras = smallvec::SmallVec<[(&'static str, u128); 2]>;

/// The count cap the fleet ledger carries for the bucket as its count figure, as (unit name,
/// cap): the first of the bucket's named count caps. Every further named unit is an entry of
/// [`extras_of`].
fn count_cap(bucket: &crate::cost::ChainBucket<'_>) -> Option<(&'static str, u64)> {
    bucket.unit_caps.first().copied()
}

/// The name of the unit the bucket's count figure counts; empty when it caps no count (the
/// count figure is then never judged).
fn unit_of(bucket: &crate::cost::ChainBucket<'_>) -> &'static str {
    count_cap(bucket).map_or("", |(name, _)| name)
}

/// A whole-unit cap in the ledger's micro-units.
fn cap_micros(cap: u64) -> u128 {
    u128::try_from(whole_count(cap).micros()).unwrap_or(0)
}

/// The bucket's further named units ([`Extras`]). A budget of the first count cap's unit is
/// folded into that cap by [`caps_of`], never listed here.
fn extras_of(bucket: &crate::cost::ChainBucket<'_>) -> Extras {
    let first = unit_of(bucket);
    let mut extras = Extras::new();
    let named = bucket.unit_caps.iter().skip(1).copied();
    let budgets = bucket
        .unit_budgets
        .iter()
        .map(|budget| (budget.unit, budget.cap));
    for (name, cap) in named.chain(budgets) {
        if name == first {
            continue;
        }
        let cap = cap_micros(cap);
        match extras.iter_mut().find(|(have, _)| *have == name) {
            Some((_, have)) => *have = (*have).min(cap),
            None => extras.push((name, cap)),
        }
    }
    extras
}

/// The bucket's hard caps in ledger units; `None` when it caps nothing. The count cap is the
/// smaller of the first named cap and a budget of the same unit.
fn caps_of(bucket: &crate::cost::ChainBucket<'_>) -> Option<Caps> {
    if bucket.requests_cap.is_none()
        && bucket.unit_caps.is_empty()
        && bucket.unit_budgets.is_empty()
        && bucket.budget_cap.is_none()
    {
        return None;
    }
    let count = count_cap(bucket).map(|(name, cap)| {
        let budget = bucket
            .unit_budgets
            .iter()
            .find(|budget| budget.unit == name);
        cap_micros(budget.map_or(cap, |budget| budget.cap.min(cap)))
    });
    Some(Caps {
        requests: bucket.requests_cap,
        tokens_micros: count,
        spend: bucket
            .budget_cap
            .map(|cap| u128::try_from(cap).unwrap_or(0)),
    })
}

/// The first capped metric's word; a count cap's word is its unit's name.
fn first_metric(caps: &Caps, unit: &'static str) -> &'static str {
    if caps.requests.is_some() {
        "requests"
    } else if caps.tokens_micros.is_some() {
        unit
    } else {
        "budget"
    }
}

/// [`first_metric`] over every capped metric in the order [`short_metric`] judges them: a
/// bucket capping only further named units answers with the first one's name.
fn first_metric_with(
    caps: &Caps,
    unit: &'static str,
    extras: &[(&'static str, u128)],
) -> &'static str {
    match extras.first() {
        Some(&(name, _)) if caps.requests.is_none() && caps.tokens_micros.is_none() => name,
        _ => first_metric(caps, unit),
    }
}

/// A unit's count on `cell`.
fn count_on(cell: &BudgetCell, name: &str) -> busbar_contract::count::Count {
    cell.unit_total(name)
}

/// [`figures_with`] for a bucket with no further named unit.
#[cfg(test)]
fn figures(
    caps: &Caps,
    unit: &str,
    cell: Option<&BudgetCell>,
    window: u64,
    cost: &crate::cost::CostBasis,
) -> Option<Figures> {
    figures_with(caps, unit, &[], cell, window, cost)
}

/// The cell's figures for `window`, read the way admission reads them; a cell of an older
/// window is all zeros. The count figure is the
/// cell's count of `unit`, and each further named unit's figure its count of that unit. `None`:
/// the spend of a budget-capped bucket cannot be derived.
fn figures_with(
    caps: &Caps,
    unit: &str,
    extras: &[(&'static str, u128)],
    cell: Option<&BudgetCell>,
    window: u64,
    cost: &crate::cost::CostBasis,
) -> Option<Figures> {
    let Some(cell) = cell.filter(|cell| cell.window_start >= window) else {
        return Some(Figures {
            units: UnitFigures::from_elem(0, extras.len()),
            ..Figures::default()
        });
    };
    let requests = cell.requests;
    // The count figure is the cell's count of the bucket's first named count cap's unit; a bucket
    // with no named count cap has no such unit and its figure is zero. A ledger record opened
    // then holds no entry for it, so the ledger raises the figure to the floor a claim reads once
    // a count cap appears (`FleetCapStore::claim_named`): the window's count is never forgotten.
    let count = match caps.tokens_micros {
        None => busbar_contract::count::Count::ZERO,
        Some(_) => count_on(cell, unit),
    };
    let spend = cell_spend(caps, Some(cell), window, cost, Money::minor_i64)?;
    let mut units = UnitFigures::new();
    for &(name, _) in extras {
        units.push(u128::try_from(count_on(cell, name).micros()).unwrap_or(0));
    }
    Some(Figures {
        requests,
        tokens_micros: u128::try_from(count.micros()).unwrap_or(0),
        spend: u128::try_from(spend).unwrap_or(0),
        units,
    })
}

/// THE ONE SPEND RULE of a lease's figures (designer rule 4): the cell's spend for `window` read
/// by `read` (whole cents, [`Money::minor_i64`], for [`figures_with`]; exact micros,
/// [`Money::micros_i64`], for the cold read's spend carry in [`Lease::settle`]),
/// a cell of an older window spending nothing; 0 when the bucket
/// caps no budget. `None`: the spend cannot be derived.
fn cell_spend(
    caps: &Caps,
    cell: Option<&BudgetCell>,
    window: u64,
    cost: &crate::cost::CostBasis,
    read: fn(Money) -> Result<i64, MoneyError>,
) -> Option<i64> {
    if caps.spend.is_none() {
        return Some(0);
    }
    let Some(cell) = cell.filter(|cell| cell.window_start >= window) else {
        return Some(0);
    };
    cell.spend(cost, true).and_then(read).ok()
}

/// Whether the merge `before` -> `after` LOWERS any figure of a lease of `window`, compared per
/// segment of the cell with no cost basis (SW-FLEET BLOCKER 1 (b)): the requests, the fee base
/// (each dated era and the undated rest) and each unit on each lane per era. A merge that lowers
/// none raises no price-weighted sum below what it was either, so dropping it unmoved only reads
/// this node's consumption higher. An `after` older than
/// the window, counts as lowering (never dropped). `before` absent or older than the window reads
/// as nothing.
fn lowers(before: Option<&BudgetCell>, after: &BudgetCell, window: u64) -> bool {
    let Some(before) = before.filter(|cell| cell.window_start >= window) else {
        return false;
    };
    if after.window_start < window {
        return true;
    }
    if after.requests < before.requests || after.billable_requests < before.billable_requests {
        return true;
    }
    let dated = |cell: &BudgetCell, cohort: BudgetEra| {
        cell.fee_eras
            .dated()
            .iter()
            .find(|(era, _)| *era == cohort)
            .map_or(0, |&(_, n)| n)
    };
    let undated = |cell: &BudgetCell| {
        let dated_sum: u128 = cell
            .fee_eras
            .dated()
            .iter()
            .map(|&(_, n)| u128::from(n))
            .sum();
        i128::from(cell.billable_requests) - i128::try_from(dated_sum).unwrap_or(i128::MAX)
    };
    if undated(after) < undated(before)
        || before
            .fee_eras
            .dated()
            .iter()
            .any(|&(cohort, n)| dated(after, cohort) < n)
    {
        return true;
    }
    before.lanes.iter().any(|row| {
        let now = after
            .lanes
            .iter()
            .find(|other| other.lane == row.lane && other.cohort() == row.cohort());
        row.cur.iter().any(|(unit, count)| {
            let held = now
                .and_then(|other| other.cur.get(unit))
                .map_or(0, |count| count.micros());
            held < count.micros()
        })
    })
}

/// `figure` moved by `by` (either sign), saturating at both ends.
fn shifted(figure: u128, by: i128) -> u128 {
    if by >= 0 {
        figure.saturating_add(by.unsigned_abs())
    } else {
        figure.saturating_sub(by.unsigned_abs())
    }
}

/// R10-LEASE: per figure `ceil(figure / nodes)` (`nodes` at least 1): a node's share of `room`.
fn share_of(room: &Figures, nodes: usize) -> Figures {
    let nodes = u128::try_from(nodes.max(1)).unwrap_or(u128::MAX);
    let part = |figure: u128| figure.div_ceil(nodes);
    Figures {
        requests: u64::try_from(part(u128::from(room.requests))).unwrap_or(u64::MAX),
        tokens_micros: part(room.tokens_micros),
        spend: part(room.spend),
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "tick only (first_share in renew_fleet_grants, a restarted lease's first claim): one figure per unit cap the bucket's config names"
            )
        )]
        units: room.units.iter().map(|&figure| part(figure)).collect(),
    }
}

/// R10-LEASE: `given` (laid out as a lease under `caps`, `unit` and `extras` holds figures) as the
/// debts the one floored return takes back ([`GovState::give_back`]), each metric with what the
/// lease still holds unspent of it (`held`, which the return's floor keeps counted).
fn figure_debts(
    caps: &Caps,
    unit: &'static str,
    extras: &[(&'static str, u128)],
    given: &Figures,
    held: &Figures,
) -> Debts {
    let mut debts = Debts::new();
    let mut put = |key: &'static str, give: u128, keep: u128| {
        if give != 0 {
            debts.push(Debt {
                key,
                owed: 0,
                carried: give,
                held: keep,
            });
        }
    };
    if caps.requests.is_some() {
        put(
            REQUESTS_KEY,
            u128::from(given.requests),
            u128::from(held.requests),
        );
    }
    if caps.tokens_micros.is_some() {
        put(unit, given.tokens_micros, held.tokens_micros);
    }
    for (at, &(name, _)) in extras.iter().enumerate() {
        let figure = |figures: &Figures| figures.units.get(at).copied().unwrap_or(0);
        put(name, figure(given), figure(held));
    }
    if caps.spend.is_some() {
        put(SPEND_KEY, given.spend, held.spend);
    }
    debts
}

/// What a lease must hold for one more admission after `used`: one more request; each count
/// under its cap (`used < granted`); spend with room for the fee and, as on one node, not
/// already at the cap. Only capped metrics are meaningful.
fn demand(caps: &Caps, extras: &[(&'static str, u128)], used: &Figures, fee: i64) -> Figures {
    let fee = u128::try_from(fee).unwrap_or(0).max(1);
    let mut units = UnitFigures::new();
    for at in 0..extras.len() {
        units.push(used.units.get(at).copied().unwrap_or(0).saturating_add(1));
    }
    mask(
        caps,
        extras,
        &Figures {
            requests: used.requests.saturating_add(1),
            tokens_micros: used.tokens_micros.saturating_add(1),
            spend: used.spend.saturating_add(fee),
            units,
        },
    )
}

/// The first capped metric whose `need` exceeds `granted`, in the order requests, the count
/// cap, each further named unit, the budget; a count cap answers with its unit's name.
fn short_metric(
    caps: &Caps,
    unit: &'static str,
    extras: &[(&'static str, u128)],
    need: &Figures,
    granted: &Figures,
) -> Option<&'static str> {
    if caps.requests.is_some() && need.requests > granted.requests {
        return Some("requests");
    }
    if caps.tokens_micros.is_some() && need.tokens_micros > granted.tokens_micros {
        return Some(unit);
    }
    for (at, &(name, _)) in extras.iter().enumerate() {
        let figure = |figures: &Figures| figures.units.get(at).copied().unwrap_or(0);
        if figure(need) > figure(granted) {
            return Some(name);
        }
    }
    if caps.spend.is_some() && need.spend > granted.spend {
        return Some("budget");
    }
    None
}

/// Whether the capped metric `metric` (a word [`short_metric`] answers) has `need` past
/// `granted`.
fn is_short(
    caps: &Caps,
    unit: &'static str,
    extras: &[(&'static str, u128)],
    need: &Figures,
    granted: &Figures,
    metric: &str,
) -> bool {
    if metric == "requests" && caps.requests.is_some() {
        return need.requests > granted.requests;
    }
    if metric == unit && caps.tokens_micros.is_some() {
        return need.tokens_micros > granted.tokens_micros;
    }
    if let Some(at) = extras.iter().position(|&(name, _)| name == metric) {
        let figure = |figures: &Figures| figures.units.get(at).copied().unwrap_or(0);
        return figure(need) > figure(granted);
    }
    metric == "budget" && caps.spend.is_some() && need.spend > granted.spend
}

/// Zero every metric the bucket does not cap; one figure per further named unit.
fn mask(caps: &Caps, extras: &[(&'static str, u128)], figures: &Figures) -> Figures {
    let mut units = UnitFigures::new();
    for at in 0..extras.len() {
        units.push(figures.units.get(at).copied().unwrap_or(0));
    }
    Figures {
        requests: if caps.requests.is_some() {
            figures.requests
        } else {
            0
        },
        tokens_micros: if caps.tokens_micros.is_some() {
            figures.tokens_micros
        } else {
            0
        },
        spend: if caps.spend.is_some() {
            figures.spend
        } else {
            0
        },
        units,
    }
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/fleet_cap_unit_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/fleet_cap_named_units_cases.rs"]
mod named_units_cases;

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/fleet_cap_renewal_retry_cases.rs"]
mod renewal_retry_cases;

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/fleet_cap_cold_merge_cases.rs"]
mod cold_merge_cases;

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/fleet_cap_merge_bound_cases.rs"]
mod merge_bound_cases;

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/fleet_cap_cold_read_cases.rs"]
mod cold_read_cases;

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/fleet_cap_lease_open_cases.rs"]
mod lease_open_cases;

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/fleet_cap_fee_renewal_cases.rs"]
mod fee_renewal_cases;

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/fleet_cap_lease_share_cases.rs"]
mod lease_share_cases;

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/fleet_cap_blind_rebase_cases.rs"]
mod blind_rebase_cases;
