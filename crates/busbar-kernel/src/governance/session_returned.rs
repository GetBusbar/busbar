// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 B2b, A HELD SESSION'S NEGATIVE REMAINDER, ported onto the switch's cold path (designer
//! 1A-switch ruling: the cold path owns the behaviour dev's dark seam track had; dev's production
//! code at 7e043a975f `GovState::record_session_returned`, ungated).
//!
//! A held session publishes each accepted running report to the cells and the metering rows as it
//! comes (`PlaneMoney::publish_running`). Its end bills the SIGNED remainder over what was
//! published (`SessionCursor::remainder`): the positive classes post as any settlement posts, the
//! NEGATIVE classes are returned here, to exactly where the running reports published them, so the
//! session's tails sum to its end bill on every budget-chain cell and metering row (designer
//! M10-SESSION-END-BELOW-PUBLISHED option 1; the doctor's ruling allows a signed accrual HERE and
//! never for an ordinary unit).

use std::collections::BTreeMap;

use busbar_contract::count::{Count, CountError};
use busbar_contract::records::VirtualKey;
use busbar_kernel_ledger::cost::{split_plane_lane, RawRateEra};

use super::exact_debt::ExactUsageDelta;
use super::{budget_window, cohort_lane, metering_bucket, BudgetEra, GovState, MeterKeyRef};
use crate::diagnostics::{diag_debug, ACCRUAL_GROUP_MISSING};

impl GovState {
    /// `returned` (every class negative) is what a held session's end bills BELOW what its
    /// running reports already published, taken back from exactly where they published it: the
    /// same chain, member set and lane as [`Self::record_counts_served_on`], the admission's
    /// cohort, the arrival window (`now` is the session's arrival, so a window that rolled since
    /// keeps the return under its own window), and the same metering row. It only returns what the
    /// same session published there, so the committed sum cannot go below zero. In memory a cell
    /// NEVER goes below zero: a return the cell no longer holds (a correction took it, the cell was
    /// released) is clamped, counted (`batch::build::session_clamped_total`) and logged, and the
    /// tail carries only what was returned. A rolled window's return is parked under that window,
    /// as a refund into a rolled window is.
    pub(crate) fn record_session_returned(
        &self,
        cost: &crate::cost::CostBasis,
        key: &VirtualKey,
        chain: Option<&crate::cost::ChainPlan>,
        member_set: &str,
        lane: &str,
        provider: Option<&str>,
        returned: &BTreeMap<String, Count>,
        now: u64,
        era: RawRateEra,
    ) -> Result<(), CountError> {
        if returned.values().any(|n| !n.is_negative()) {
            return Err(CountError::Malformed);
        }
        if returned.is_empty() {
            return Ok(());
        }
        // The cells and the metering row given back are ONE tail (the open unit end's).
        let _tail = super::batch::seam::grouped();
        let (set_plane, set) = split_plane_lane(member_set);
        // Chains are a handful of buckets deep (as `record_counts_then` walks them).
        let mut targets: smallvec::SmallVec<[(&str, u64); 8]> = smallvec::SmallVec::new();
        match cost.chain_carried(key, chain) {
            Ok(chain) => targets.extend(
                chain
                    .iter()
                    .filter(|b| b.applies_to(set_plane, set))
                    .map(|b| (b.bucket_id, budget_window(b.window, now))),
            ),
            Err(missing) => {
                diag_debug!(ACCRUAL_GROUP_MISSING, key = %key.id, group = missing,
                    "group missing at a session's return; returned to the key bucket only");
                targets.push((key.id.as_str(), 0));
            }
        }
        let cohort = BudgetEra::at(era, now);
        for (bucket, window) in &targets {
            self.return_session_bucket(bucket, *window, lane, cohort, returned)?;
        }
        self.meter_session_returned(key, lane, provider, returned, era, now)
    }

    /// One bucket of [`Self::record_session_returned`], under its shard lock.
    fn return_session_bucket(
        &self,
        bucket_id: &str,
        window: u64,
        lane: &str,
        cohort: BudgetEra,
        returned: &BTreeMap<String, Count>,
    ) -> Result<(), CountError> {
        let mut map = self.budget.write(bucket_id);
        // Micro-units actually given back per class (negative), for the tail.
        let mut applied: BTreeMap<&str, i128> = BTreeMap::new();
        let mut clamped = 0usize;
        match map.get_mut(bucket_id) {
            Some(cell) if cell.window_start == window => {
                let row = cell
                    .lanes
                    .iter()
                    .find(|m| &*m.lane == lane && m.cohort() == cohort);
                for (class, n) in returned {
                    let want = n.micros().checked_neg().ok_or(CountError::Overflow)?;
                    let held = row
                        .and_then(|m| m.cur.get(class.as_str()))
                        .map_or(0, |held| held.micros().max(0));
                    let take = want.min(held);
                    if take < want {
                        clamped += 1;
                    }
                    if take > 0 {
                        applied.insert(class.as_str(), -take);
                    }
                }
                if !applied.is_empty() {
                    cell.mutate(|cell| {
                        let Some(row) = (cell.lanes.iter_mut())
                            .find(|m| &*m.lane == lane && m.cohort() == cohort)
                        else {
                            return;
                        };
                        for (class, change) in &applied {
                            let emptied = match row.cur.get_mut(*class) {
                                Some(slot) => {
                                    // Never below zero, on the correction branch's copy too.
                                    let take =
                                        change.checked_neg().unwrap_or(0).min(slot.micros().max(0));
                                    if let Ok(left) = slot.checked_sub(Count::from_micros(take)) {
                                        *slot = left;
                                    }
                                    slot.is_zero()
                                }
                                None => false,
                            };
                            // The counters are sparse: a zero unit is absent.
                            if emptied {
                                row.cur.remove(*class);
                            }
                        }
                        cell.mark_dirty();
                    });
                }
            }
            Some(cell) if cell.window_start > window => {
                // The window rolled since the session published: what it published there moved
                // under that window, so the return parks under it (as a positive accrual into a
                // rolled window parks, `accrue_lanes_targets`).
                let mut plain = ExactUsageDelta::default();
                let mut dated = (cohort != BudgetEra::from(0)).then(ExactUsageDelta::default);
                let dated_lane = dated.is_some().then(|| cohort_lane(cohort, lane));
                for (class, n) in returned {
                    plain.checked_unit(lane, class, n.micros())?;
                    if let (Some(dated), Some(name)) = (dated.as_mut(), dated_lane.as_deref()) {
                        dated.checked_unit(name, class, n.micros())?;
                    }
                    applied.insert(class.as_str(), n.micros());
                }
                cell.park(window, plain);
                if let Some(dated) = dated {
                    cell.park_eras(window, dated);
                }
                cell.mutate(|cell| cell.mark_dirty());
            }
            // Released, or still on an older window than the arrival: nothing the session
            // published is held here.
            _ => clamped = returned.len(),
        }
        drop(map);
        if clamped > 0 {
            for _ in 0..clamped {
                super::batch::build::count_session_clamped();
            }
            tracing::warn!(
                bucket = bucket_id,
                window,
                classes = clamped,
                reason = super::batch::build::SESSION_CLAMP_REASON,
                "a held session's negative remainder was clamped at zero: the cell no longer held what it published"
            );
        }
        if !applied.is_empty() {
            super::batch::seam::add(|tail| {
                super::batch::build::session_returned(
                    tail, bucket_id, window, lane, cohort, &applied,
                )
            });
        }
        Ok(())
    }

    /// The metering row of [`Self::record_session_returned`]: the identity `meter_classes` files
    /// the session's classes under, given the negative classes. The TAIL carries the whole signed
    /// remainder (the node's committed rows hold the published part it returns). The pending
    /// accumulator is a memory mirror only on the switch (`release_tailed_metering` lets it go
    /// once its tails committed), so it nets only what it still holds and never goes below zero;
    /// what it no longer holds is no money lost and is not counted as a clamp.
    fn meter_session_returned(
        &self,
        key: &VirtualKey,
        lane: &str,
        provider: Option<&str>,
        returned: &BTreeMap<String, Count>,
        era: RawRateEra,
        now: u64,
    ) -> Result<(), CountError> {
        let (plane, subject) = split_plane_lane(lane);
        let (metered_lane, provider) =
            super::state::metering_columns(lane, plane, subject, provider);
        let identity = super::batch::build::meter_identity(MeterKeyRef {
            key_id: &key.id,
            bucket: metering_bucket(now),
            lane: metered_lane,
            provider,
            priced_from_ms: era.effective_from,
            key_group_at_use: key.group.as_deref().unwrap_or(""),
            version: era.entry_id,
        });
        {
            let mut map = self
                .pending_metering
                .shard_for(&key.id)
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let mut emptied = false;
            if let Some(row) = map.get_mut(&identity) {
                // A priced row is never a session's class row (`try_merge_units` refuses one).
                if row.pricing.is_none() {
                    for (class, n) in returned {
                        let want = Count::ZERO.checked_sub(*n)?;
                        let Some(held) = row.usage_units.get(class.as_str()).copied() else {
                            continue;
                        };
                        let take = want.min(held.max(Count::ZERO));
                        let left = held.checked_sub(take)?;
                        if left.is_zero() {
                            row.usage_units.remove(class.as_str());
                        } else {
                            row.usage_units.insert(class.clone(), left);
                        }
                    }
                    emptied = row.is_zero();
                }
            }
            if emptied {
                map.remove(&identity);
            }
        }
        let delta = super::batch::MeterDelta {
            pricing: None,
            requests: 0,
            usage_units: returned.clone(),
        };
        super::batch::seam::add(|tail| tail.add_session_meter(identity, delta));
        Ok(())
    }
}
