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

    pub(crate) async fn bucket_cell_async(
        &self,
        bucket_id: &str,
        window: u64,
    ) -> RecordStoreResult<BudgetCell> {
        let live = {
            let cells = self.budget.read(bucket_id);
            if cells
                .get(bucket_id)
                .is_some_and(|cell| cell.correction.is_some())
            {
                return Err(RecordStoreError(
                    "usage correction outcome unresolved".into(),
                ));
            }
            cells
                .get(bucket_id)
                .filter(|cell| cell.window_start == window)
                .cloned()
        };
        match live {
            Some(cell) => Ok(cell),
            None => self.stored_cell_async(bucket_id, window).await,
        }
    }

    pub(in crate::governance) async fn stored_cell_async(
        &self,
        bucket_id: &str,
        window: u64,
    ) -> RecordStoreResult<BudgetCell> {
        // THE ONE reader: frozen shared base + every node's rows + every correction row, in the
        // shapes `get_usage_pair` returns. Its observation total is not taken here: every caller
        // adds `observation_total_async` itself, as it did beside the shared read. A segment
        // below zero reads as 0 (its deficit is the cold tick's to repair, `ColdTick::deficits`).
        let totals =
            crate::governance::batch::bucket_totals(&self.core_store_handle()?, bucket_id, window)
                .await?;
        durable_cell(bucket_id, totals.plain, totals.dated, window)
    }
}

/// A failed observation read, rendered once on the error path.
fn store_error(error: &dyn std::fmt::Display) -> RecordStoreError {
    crate::cold::governance::runtime::native_runtime_store_error(error)
}

#[cfg(test)]
#[path = "tests/admin_usage_cold_tests.rs"]
mod admin_usage_cold_tests;
