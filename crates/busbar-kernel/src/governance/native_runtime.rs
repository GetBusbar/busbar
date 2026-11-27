// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Async ledger reads. Live admission cells remain in memory; cold views read only
//! through the core-owned ledger facade.
use super::*;

impl GovState {
    /// One UTC day's metering rows, read through THE ONE reader
    /// ([`crate::governance::batch::metering_totals`]): the frozen shared rows plus every node's
    /// rows, in `list_metering`'s shape and order (exactly `list_metering` on a shared-only store).
    pub async fn metering_for_async(&self, bucket: u64) -> RecordStoreResult<Vec<MeteringRow>> {
        crate::governance::batch::metering_totals(self.core_store()?, bucket).await
    }

    pub async fn usage_for_async(
        &self,
        cost: &crate::cost::CostBasis,
        id: &str,
        now: u64,
    ) -> RecordStoreResult<Option<DerivedUsage>> {
        if self.core_store()?.identity().get_key(id).await?.is_none() {
            return Ok(None);
        }
        self.derived_bucket_usage_async(cost, id, super::super::WINDOW_TOTAL, true, now)
            .await
            .map(Some)
    }

    pub async fn viewed_bucket_usage_async(
        &self,
        cost: &crate::cost::CostBasis,
        bucket_id: &str,
        budget_period: &str,
        include_request_fee: bool,
        now: u64,
    ) -> RecordStoreResult<DerivedUsage> {
        let window = budget_window(budget_period, now);
        let cell = self.bucket_cell_async(bucket_id, window).await?;
        let observed = self.observation_total_async(bucket_id, window).await?;
        // The view's one reading, after the last read it views.
        let now_ms = crate::store::now_ms();
        self.viewed_usage(
            cost,
            bucket_id,
            budget_period,
            include_request_fee,
            &cell,
            &observed,
            now_ms,
        )
    }

    pub async fn bucket_lane_tokens_async(
        &self,
        bucket_id: &str,
        budget_period: &str,
        now: u64,
    ) -> RecordStoreResult<Vec<(String, std::collections::BTreeMap<String, Count>)>> {
        let window = budget_window(budget_period, now);
        let cell = self.bucket_cell_async(bucket_id, window).await?;
        let observed = self.observation_total_async(bucket_id, window).await?;
        lanes(&cell, &observed)
    }

    /// Observation totals for many (bucket, window) pairs: one store open, one
    /// accounting-marker read, budgets read in batches of the store scan limit.
    pub(crate) async fn observation_totals_async(
        &self,
        buckets: &[(&str, u64)],
    ) -> RecordStoreResult<Vec<crate::persistence::observations::BudgetTotal>> {
        crate::off_path::governance::runtime::native_runtime_observation_totals(
            self, &self.core, buckets,
        )
        .await
    }
}

/// One key's scrape view: its viewed usage and per-member lane totals, both
/// folded from the same cell and observation total.
pub struct KeyScrape {
    pub usage: DerivedUsage,
    pub lanes: Vec<(String, std::collections::BTreeMap<String, Count>)>,
}

/// Per-member lane totals of one bucket: the cell's member counts plus the
/// observed lanes. Shared by the per-key view and the scrape so they agree.
pub(crate) fn lanes(
    cell: &BudgetCell,
    observed: &crate::persistence::observations::BudgetTotal,
) -> RecordStoreResult<Vec<(String, std::collections::BTreeMap<String, Count>)>> {
    crate::off_path::governance::runtime::native_runtime_lanes(
        cell.lanes.iter().map(|m| (&*m.lane, &m.cur)),
        observed,
    )
}

/// The bucket's count of every sum in the one list ([`units::each_unit_name`] filtered by
/// [`units::is_sum`]), in the list's order: the cell's rows ([`BudgetCell::unit_total`]) plus each
/// observed lane ([`units::total_of`]). No name is held here: every one comes from the list.
/// `Err`: an observed lane takes a sum out of the count range.
///
/// [`units::each_unit_name`]: crate::governance::units::each_unit_name
/// [`units::is_sum`]: crate::governance::units::is_sum
/// [`units::total_of`]: crate::governance::units::total_of
pub(crate) fn sum_counts(
    cell: &BudgetCell,
    observed: &crate::persistence::observations::BudgetTotal,
) -> RecordStoreResult<UnitCounts> {
    use crate::governance::units;
    let mut counts = UnitCounts::new();
    let mut overflow = false;
    units::each_unit_name(|name| {
        if !units::is_sum(name) {
            return;
        }
        let total = cell.checked_unit_total(name).and_then(|settled| {
            observed
                .units
                .iter()
                .try_fold(settled, |total, (lane, classes)| {
                    let lane_total = units::total_of(
                        name,
                        lane,
                        classes.iter().map(|(class, n)| (class.as_str(), *n)),
                    )?;
                    total.checked_add(lane_total)
                })
        });
        match total {
            Ok(total) => counts.push((name, total)),
            Err(_) => overflow = true,
        }
    });
    if overflow {
        return Err(RecordStoreError("observation unit count overflow".into()));
    }
    Ok(counts)
}

impl GovState {
    pub async fn derived_bucket_usage_async(
        &self,
        cost: &crate::cost::CostBasis,
        bucket_id: &str,
        budget_period: &str,
        include_request_fee: bool,
        now: u64,
    ) -> RecordStoreResult<DerivedUsage> {
        self.derived_bucket_usage_priced_async(
            cost,
            bucket_id,
            budget_period,
            include_request_fee,
            now,
        )
        .await?
        .map_err(|error| money_refusal(bucket_id, &error))
    }

    pub async fn derived_bucket_usage_priced_async(
        &self,
        cost: &crate::cost::CostBasis,
        bucket_id: &str,
        budget_period: &str,
        include_request_fee: bool,
        now: u64,
    ) -> RecordStoreResult<Result<DerivedUsage, MoneyError>> {
        let window = budget_window(budget_period, now);
        let cell = self.bucket_cell_async(bucket_id, window).await?;
        let observed = self.observation_total_async(bucket_id, window).await?;
        self.price_observed_cell(cost, include_request_fee, &cell, &observed)
    }

    pub(super) async fn observation_total_async(
        &self,
        bucket: &str,
        window: u64,
    ) -> RecordStoreResult<crate::persistence::observations::BudgetTotal> {
        use crate::persistence::observations::{BudgetTotal, ObservationStore};
        if !ObservationStore::supports(&self.core) {
            return Ok(BudgetTotal::default());
        }
        let store = ObservationStore::open(self.core.clone()).map_err(|e| store_error(&e))?;
        if !store.has_accounting().await.map_err(|e| store_error(&e))? {
            return Ok(BudgetTotal::default());
        }
        let id = crate::plane_driver::observation_budget_id(bucket, window);
        let _claim = self.observation_claims.claim_async(id.clone()).await;
        let total = store.budget(&id).await.map_err(|e| store_error(&e))?;
        self.cache_observation_total(bucket, window, total.clone());
        Ok(total)
    }

    pub(crate) fn price_observed_cell(
        &self,
        cost: &crate::cost::CostBasis,
        include_request_fee: bool,
        cell: &BudgetCell,
        observed: &crate::persistence::observations::BudgetTotal,
    ) -> RecordStoreResult<Result<DerivedUsage, MoneyError>> {
        if observed.spent_nanos == 0 && observed.units.is_empty() {
            return self.price_cell(cost, include_request_fee, cell);
        }
        let units = sum_counts(cell, observed)?;
        let spend = cell
            .spend(cost, include_request_fee)
            .and_then(|ordinary| ordinary.checked_add(Money::of_nanos(observed.spent_nanos)?));
        // Reservations constrain admission but are not fabricated finalized usage.
        Ok(spend
            .and_then(Money::minor_i64)
            .map(|spend_cents| DerivedUsage {
                spend_cents,
                requests: cell.requests,
                units,
            }))
    }

    /// This node's live cell of the bucket-window, if it holds one: its FIGURES only, never its
    /// instance (designer 1A review c-a). A copy sharing the cell's live-admissions handle, held
    /// across a read's later await (`stored_cells_async`), would keep a reclaimed cell's instance
    /// alive, so a fleet lease measuring it could not see it lost (`Lease::lost_cell`) and would
    /// adopt a cell made again in that gap, reading this node's consumption low.
    fn live_cell(&self, bucket_id: &str, window: u64) -> Option<BudgetCell> {
        let cells = self.budget.read(bucket_id);
        cells
            .get(bucket_id)
            .filter(|cell| cell.window_start == window)
            .map(super::fleet_cap::figures_only)
    }

    pub(crate) async fn bucket_cell_async(
        &self,
        bucket_id: &str,
        window: u64,
    ) -> RecordStoreResult<BudgetCell> {
        match self.live_cell(bucket_id, window) {
            Some(cell) => Ok(cell),
            None => self.stored_cell_async(bucket_id, window).await,
        }
    }

    /// Many (bucket, window) cells, each exactly as [`Self::bucket_cell_async`] reads it: the live
    /// cell when this node holds one, else the stored cell, the stored ones read in one
    /// observation per bucket; a window's buckets are read in `scan_items`-sized chunks
    /// (`stored_cells_async`). Off the request path: the /metrics scrape.
    pub(crate) async fn bucket_cells_async(
        &self,
        buckets: &[(&str, u64)],
    ) -> RecordStoreResult<Vec<BudgetCell>> {
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "off the request path (the /metrics scrape): one cell per configured bucket the scrape names, grouped per window"
            )
        )]
        let mut cells: Vec<Option<BudgetCell>> = buckets
            .iter()
            .map(|(bucket_id, window)| self.live_cell(bucket_id, *window))
            .collect();
        // Per window, each stored bucket once, with every position that names it.
        let mut stored: std::collections::BTreeMap<
            u64,
            std::collections::BTreeMap<&str, Vec<usize>>,
        > = std::collections::BTreeMap::new();
        for (at, (bucket_id, window)) in buckets.iter().enumerate() {
            if cells[at].is_none() {
                let slots = stored.entry(*window).or_default();
                slots.entry(*bucket_id).or_default().push(at);
            }
        }
        for (window, slots) in stored {
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "off the request path (the /metrics scrape): one cell per configured bucket the scrape names, grouped per window"
                )
            )]
            let ids: Vec<&str> = slots.keys().copied().collect();
            let read = self.stored_cells_async(&ids, window).await?;
            for (positions, cell) in slots.into_values().zip(read) {
                for at in positions {
                    cells[at] = Some(cell.clone());
                }
            }
        }
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "off the request path (the /metrics scrape): one cell per configured bucket the scrape names, grouped per window"
            )
        )]
        cells
            .into_iter()
            .map(|cell| {
                cell.ok_or_else(|| RecordStoreError::fixed("a scraped bucket's cell was not read"))
            })
            .collect()
    }

    pub(in crate::governance) async fn stored_cell_async(
        &self,
        bucket_id: &str,
        window: u64,
    ) -> RecordStoreResult<BudgetCell> {
        self.stored_cells_async(&[bucket_id], window)
            .await?
            .pop()
            .ok_or_else(|| RecordStoreError::fixed("a stored bucket's cell was not read"))
    }

    /// Distinct buckets' stored cells of one window, in `bucket_ids` order.
    async fn stored_cells_async(
        &self,
        bucket_ids: &[&str],
        window: u64,
    ) -> RecordStoreResult<Vec<BudgetCell>> {
        // THE ONE reader: frozen shared base + every node's rows + every correction row, in the
        // shapes `get_usage_pair` returns (`LedgerCell::reading`, the shaping `bucket_totals`
        // reads through). Its observation total is not taken here: every caller adds
        // `observation_total_async` (or the scrape's batched `observation_totals_async`) itself,
        // as it did beside the shared read. A segment below zero reads as 0 (its deficit is the
        // cold tick's to repair, `ColdTick::deficits`).
        let core = self.core_store_handle()?;
        let read = crate::off_path::governance::correction_rows::read_ledger_cells(
            &core, bucket_ids, window,
        )
        .await?;
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "bounded by the configured buckets asked (one, on a live-cell miss; or the /metrics scrape's configured bucket list): one owned cell each, after the store read"
            )
        )]
        bucket_ids
            .iter()
            .zip(read)
            .map(|(bucket_id, cell)| {
                let reading = cell.reading()?;
                durable_cell(bucket_id, reading.plain, reading.dated, window)
            })
            .collect()
    }
}

/// A failed observation read, rendered once on the error path.
fn store_error(error: &dyn std::fmt::Display) -> RecordStoreError {
    crate::cold::governance::runtime::native_runtime_store_error(error)
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
#[path = "tests/admin_usage_cold_tests.rs"]
mod admin_usage_cold_tests;
