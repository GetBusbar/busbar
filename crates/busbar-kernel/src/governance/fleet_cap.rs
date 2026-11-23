// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! FLEET-EXACT HARD CAPS (BUDGET-FLEET-CAP). On a store several nodes share, a node's own cells
//! hold only what it charged since its last hydration, so the per-node cap check alone lets N
//! nodes admit up to ~N times a cap between flushes. Here each node spends only CREDIT the fleet
//! ledger ([`crate::persistence::fleet_caps`]) granted it: per capped (bucket, window) a lease
//! remembers the cell's figures when it opened (`base`) and the credit granted since
//! (`granted`), and admission additionally requires `consumption + this charge <= granted`,
//! where `consumption = figures(cell) - base`. The ledger grants only while the fleet's total
//! stays within the cap, so the fleet's admissions stay within the cap however they interleave.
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

use super::{budget_window, whole_count, BudgetCell, GovState};
use crate::persistence::fleet_caps::{Ask, Caps, Claimed, Figures, FleetCapStore};
use busbar_kernel_ledger::cost::{Money, MICROS_PER_CENT};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// One node's credit on one capped bucket's current window.
#[derive(Debug, Clone)]
struct Lease {
    window: u64,
    caps: Caps,
    /// The name of the unit whose count the lease's count figure holds ([`unit_of`]).
    unit: &'static str,
    /// The bucket cell's figures when the lease opened: consumption is measured from here.
    base: Figures,
    granted: Figures,
    /// The fleet answered that it has no room for this node's need in this window.
    exhausted: bool,
    /// The fleet's ungranted budget credit (the cap's minor units) as the ledger answered this
    /// node's last claim; `None` until a claim is answered. Other nodes' claims only lower it.
    room_spend: Option<u128>,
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
    /// One preparation through admission at a time: credit seen by a preparation must still
    /// cover that request when its synchronous admission runs.
    claiming: Arc<tokio::sync::Mutex<()>>,
}

impl FleetCaps {
    pub(crate) fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    fn leases(&self) -> std::sync::MutexGuard<'_, HashMap<String, Lease>> {
        self.leases.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// THE ADMISSION CHECK, under the bucket's shard lock: `Ok` when this node's lease covers
    /// the bucket's consumption plus one more admission charging `fee`. A bucket with no cap
    /// passes; with fleet caps off everything passes.
    pub(crate) fn check(
        &self,
        bucket: &crate::cost::ChainBucket<'_>,
        cell: Option<&BudgetCell>,
        window: u64,
        cost: &crate::cost::CostBasis,
        fee: i64,
    ) -> Result<(), Short> {
        if !self.enabled() {
            return Ok(());
        }
        let Some(caps) = caps_of(bucket) else {
            return Ok(());
        };
        let unit = unit_of(bucket);
        let first = Short {
            metric: first_metric(&caps, unit),
            exhausted: false,
        };
        let Some(current) = figures(&caps, unit, cell, window, cost) else {
            return Err(first);
        };
        let leases = self.leases();
        let Some(lease) = leases
            .get(bucket.bucket_id)
            .filter(|lease| lease.serves(window, caps, unit))
        else {
            return Err(first);
        };
        let need = demand(&caps, current.less(lease.base), fee);
        match short_metric(&caps, unit, need, lease.granted) {
            None => Ok(()),
            Some(metric) => Err(Short {
                metric,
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
        let Some(current) = figures(&caps, unit, cell, window, cost) else {
            return true;
        };
        let leases = self.leases();
        let Some(lease) = leases
            .get(bucket.bucket_id)
            .filter(|lease| lease.serves(window, caps, unit))
        else {
            return false;
        };
        lease.exhausted && current.less(lease.base).spend >= lease.granted.spend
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
        let Some(current) = figures(&caps, unit, cell, window, cost) else {
            return Some(0);
        };
        let leases = self.leases();
        let lease = leases
            .get(bucket.bucket_id)
            .filter(|lease| lease.serves(window, caps, unit))?;
        let left = lease
            .granted
            .spend
            .saturating_sub(current.less(lease.base).spend)
            .saturating_add(lease.room_spend?);
        Some(i64::try_from(left).map_or(i64::MAX, |cents| cents.saturating_mul(MICROS_PER_CENT)))
    }
}

impl GovState {
    /// Turn fleet-exact hard caps on: the composition root does this when its store is shared
    /// by several nodes (any store that is not `Durability::Ephemeral`).
    pub fn enable_fleet_caps(&self) {
        self.fleet.enabled.store(true, Ordering::Release);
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

    /// Whether this book enforces caps across the fleet.
    #[must_use]
    pub fn fleet_caps_enabled(&self) -> bool {
        self.fleet.enabled()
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
    pub(crate) async fn prepare_fleet_admission(
        &self,
        cost: &crate::cost::CostBasis,
        key: &busbar_contract::records::VirtualKey,
        plane: &str,
        now: u64,
    ) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        if !self.fleet.enabled() {
            return None;
        }
        // The unit's member set may be qualified by its plane or not: cover the larger of the two fees.
        let fee = cost.request_fee_on(plane).max(cost.request_fee_on(""));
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
            let bucket_id = bucket.bucket_id;
            let window = budget_window(bucket.window, now);
            let current = {
                let cells = self.budget.read(bucket_id);
                figures(&caps, unit, cells.get(bucket_id), window, cost)
            };
            // A spend that cannot be derived is refused at admission; there is nothing to claim.
            let Some(current) = current else {
                continue;
            };
            let (base, granted) = {
                let mut leases = self.fleet.leases();
                // A lease is looked up by the borrowed id; only a bucket's first lease keys the
                // map with its own copy of the id (the map outlives the cost scheme it came from).
                let (base, granted, exhausted) = match leases.get_mut(bucket_id) {
                    Some(lease) => {
                        if !lease.serves(window, caps, unit) {
                            // A new window, or a changed cap: credit restarts from here. What
                            // the old lease left unspent stays counted against the fleet.
                            *lease = Lease::open(window, caps, unit, current);
                        }
                        (lease.base, lease.granted, lease.exhausted)
                    }
                    None => {
                        let lease = Lease::open(window, caps, unit, current);
                        let opened = (lease.base, lease.granted, lease.exhausted);
                        leases.insert(bucket_id.to_owned(), lease);
                        opened
                    }
                };
                if exhausted {
                    continue;
                }
                (base, granted)
            };
            let used = mask(&caps, current.less(base));
            let need_total = demand(&caps, used, fee);
            if short_metric(&caps, unit, need_total, granted).is_none() {
                continue;
            }
            let need = mask(&caps, need_total.less(granted));
            let ask = Ask {
                need,
                want: need.plus(used),
            };
            // Only an absent record reads its floor; a node already holding credit has one.
            let floor = if granted == Figures::default() {
                match self.stored_cell_async(bucket_id, window).await {
                    Ok(stored) => figures(&caps, unit, Some(&stored), window, cost)
                        .unwrap_or(current)
                        .max(base),
                    Err(error) => {
                        tracing::warn!(bucket = %bucket_id, %error, "fleet cap: the store's spend for this window could not be read; no credit claimed");
                        continue;
                    }
                }
            } else {
                base
            };
            let claimed = ledger
                .claim_with_room(bucket_id, window, caps, ask, floor)
                .await;
            let mut leases = self.fleet.leases();
            let Some(lease) = leases
                .get_mut(bucket_id)
                .filter(|lease| lease.serves(window, caps, unit))
            else {
                continue;
            };
            match claimed {
                Ok((Claimed::Granted(more), room)) => {
                    lease.granted = lease.granted.plus(more);
                    lease.exhausted = false;
                    lease.room_spend = Some(room.spend);
                }
                Ok((Claimed::Exhausted(_), room)) => {
                    lease.exhausted = true;
                    lease.room_spend = Some(room.spend);
                }
                Err(error) => {
                    tracing::warn!(bucket = %bucket_id, %error, "fleet cap: no credit claimed; admissions on this bucket are refused until a claim succeeds");
                }
            }
        }
        Some(claiming)
    }

    /// Return every lease's unspent credit to the fleet ledger (graceful shutdown), so the other
    /// nodes can spend it. A failed return leaves it counted: the fleet admits less, never more.
    pub async fn release_fleet_caps(&self, cost: &crate::cost::CostBasis) {
        if !self.fleet.enabled() {
            return;
        }
        // The leases are taken out whole: each is handed back once, with no copy of the map.
        let leases = std::mem::take(&mut *self.fleet.leases());
        let ledger = FleetCapStore::new(self.core.clone());
        for (bucket_id, lease) in leases {
            let current = {
                let cells = self.budget.read(&bucket_id);
                figures(
                    &lease.caps,
                    lease.unit,
                    cells.get(bucket_id.as_str()),
                    lease.window,
                    cost,
                )
            };
            let Some(current) = current else {
                continue;
            };
            let unused = lease.granted.less(current.less(lease.base));
            if let Err(error) = ledger.release(&bucket_id, lease.window, unused).await {
                tracing::warn!(bucket = %bucket_id, %error, "fleet cap: unspent credit not returned; it stays counted until the window rolls");
            }
        }
    }
}

impl Lease {
    fn open(window: u64, caps: Caps, unit: &'static str, base: Figures) -> Self {
        Self {
            window,
            caps,
            unit,
            base,
            granted: Figures::default(),
            exhausted: false,
            room_spend: None,
        }
    }

    /// Whether this lease is the credit for `window` under exactly these caps on exactly this
    /// unit: anything else restarts the lease.
    fn serves(&self, window: u64, caps: Caps, unit: &str) -> bool {
        self.window == window && self.caps == caps && self.unit == unit
    }
}

/// The count cap the fleet ledger carries for the bucket, as (unit name, cap): the first of the
/// bucket's named count caps. The ledger record holds one count figure; every configuration
/// names at most one count cap per bucket today.
fn count_cap(bucket: &crate::cost::ChainBucket<'_>) -> Option<(&'static str, u64)> {
    bucket.unit_caps.first().copied()
}

/// The name of the unit the bucket's count figure counts; empty when it caps no count (the
/// count figure is then never judged).
fn unit_of(bucket: &crate::cost::ChainBucket<'_>) -> &'static str {
    count_cap(bucket).map_or("", |(name, _)| name)
}

/// The bucket's hard caps in ledger units; `None` when it caps nothing.
fn caps_of(bucket: &crate::cost::ChainBucket<'_>) -> Option<Caps> {
    if bucket.requests_cap.is_none() && bucket.unit_caps.is_empty() && bucket.budget_cap.is_none() {
        return None;
    }
    Some(Caps {
        requests: bucket.requests_cap,
        tokens_micros: count_cap(bucket)
            .map(|(_, cap)| u128::try_from(whole_count(cap).micros()).unwrap_or(0)),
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

/// The cell's figures for `window`, read the way admission reads them (a pending correction
/// counts at its larger branch); a cell of an older window is all zeros. The count figure is the
/// cell's count of `unit`. `None`: the spend of a budget-capped bucket cannot be derived.
fn figures(
    caps: &Caps,
    unit: &str,
    cell: Option<&BudgetCell>,
    window: u64,
    cost: &crate::cost::CostBasis,
) -> Option<Figures> {
    let Some(cell) = cell.filter(|cell| cell.window_start >= window) else {
        return Some(Figures::default());
    };
    let accepted = cell.correction.as_ref().map(|branch| &branch.accepted);
    let requests = accepted.map_or(cell.requests, |a| cell.requests.max(a.requests));
    // A bucket with no named count cap keeps the figure it always held (the bridged total), so
    // a record opened before a count cap appears already holds the window's ledgered count.
    let count = match caps.tokens_micros {
        None => {
            let own = cell.total_tokens();
            accepted.map_or(own, |a| own.max(a.total_tokens()))
        }
        Some(_) => {
            let own = cell.unit_total(unit);
            accepted.map_or(own, |a| own.max(a.unit_total(unit)))
        }
    };
    let spend = match caps.spend {
        None => 0,
        Some(_) => {
            let own = cell.spend(cost, true).and_then(Money::minor_i64).ok()?;
            match accepted {
                Some(a) => own.max(a.spend(cost, true).and_then(Money::minor_i64).ok()?),
                None => own,
            }
        }
    };
    Some(Figures {
        requests,
        tokens_micros: u128::try_from(count.micros()).unwrap_or(0),
        spend: u128::try_from(spend).unwrap_or(0),
    })
}

/// What a lease must hold for one more admission after `used`: one more request; the count
/// under the cap (`used < granted`); spend with room for the fee and, as on one node, not
/// already at the cap. Only capped metrics are meaningful.
fn demand(caps: &Caps, used: Figures, fee: i64) -> Figures {
    let fee = u128::try_from(fee).unwrap_or(0).max(1);
    mask(
        caps,
        Figures {
            requests: used.requests.saturating_add(1),
            tokens_micros: used.tokens_micros.saturating_add(1),
            spend: used.spend.saturating_add(fee),
        },
    )
}

/// The first capped metric whose `need` exceeds `granted`; a count cap answers with its unit's
/// name.
fn short_metric(
    caps: &Caps,
    unit: &'static str,
    need: Figures,
    granted: Figures,
) -> Option<&'static str> {
    if caps.requests.is_some() && need.requests > granted.requests {
        Some("requests")
    } else if caps.tokens_micros.is_some() && need.tokens_micros > granted.tokens_micros {
        Some(unit)
    } else if caps.spend.is_some() && need.spend > granted.spend {
        Some("budget")
    } else {
        None
    }
}

/// Zero every metric the bucket does not cap.
fn mask(caps: &Caps, figures: Figures) -> Figures {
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
    }
}

#[cfg(test)]
#[path = "tests/fleet_cap_unit_tests.rs"]
mod tests;
