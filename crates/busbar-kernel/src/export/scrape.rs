// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::state::App;

/// Why the admin `/metrics` read produced no families.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrapeRefusal {
    /// The operator set `telemetry.enabled: false`: 503, reason `telemetry_disabled`.
    TelemetryDisabled,
    /// The recorder is not installed yet.
    NotReady,
    /// A scrape-time refresh failed, for this reason.
    Failed(&'static str),
}

async fn collect(
    app: Option<&App>,
) -> Result<Vec<busbar_contract::export_calls::Family>, ScrapeRefusal> {
    prepare(app).await?;
    crate::snapshot::snapshot().ok_or(ScrapeRefusal::NotReady)
}

async fn prepare(app: Option<&App>) -> Result<(), ScrapeRefusal> {
    if crate::snapshot::explicitly_off() {
        return Err(ScrapeRefusal::TelemetryDisabled);
    }
    let installed = crate::snapshot::recorder_installed();
    if let Some(app) = app.filter(|_| installed) {
        if let Err(error) = crate::snapshot::refresh_scrape_gauges(app).await {
            return Err(ScrapeRefusal::Failed(error));
        }
    }
    if installed {
        metrics::gauge!(crate::snapshot::BUILD_INFO, "version" => busbar_contract::release::RELEASE)
            .set(1.0);
    }
    Ok(())
}

/// Source availability and output-capacity failure keep their distinct refusal meanings.
#[derive(Debug)]
pub enum BudgetedScrapeRefusal {
    Source(ScrapeRefusal),
    Output(crate::limits::output::OutputError),
}

pub async fn app_families_budgeted(
    app: &App,
    request: &crate::limits::process_admission::RequestLease,
) -> Result<
    crate::limits::output::Captured<Vec<busbar_contract::export_calls::Family>>,
    BudgetedScrapeRefusal,
> {
    // Refresh/drain maintenance is explicitly excluded; owned output projection is not.
    prepare(Some(app))
        .await
        .map_err(BudgetedScrapeRefusal::Source)?;
    crate::snapshot::snapshot_budgeted(request)
        .map_err(BudgetedScrapeRefusal::Output)?
        .ok_or(BudgetedScrapeRefusal::Source(ScrapeRefusal::NotReady))
}

pub fn hook_families_budgeted(
    app: &App,
    request: &crate::limits::process_admission::RequestLease,
) -> Result<
    crate::limits::output::Captured<Vec<busbar_contract::export_calls::Family>>,
    crate::limits::output::OutputError,
> {
    crate::recorder::capture_hook_families(crate::recorder::process(), request, |instance| {
        app.hook_registry.contains_key(instance)
    })
}

/// The whole-registry families for the admin `/metrics` (the same read the scrape sink's
/// `/metrics` route renders), or why there are none.
pub async fn app_families(
    app: &App,
) -> Result<Vec<busbar_contract::export_calls::Family>, ScrapeRefusal> {
    collect(Some(app)).await
}

/// The hook-reported families for the admin `/metrics/hooks` and an exporter's hooks scope: what the
/// generation's native hooks reported through their declared METRIC records (D_METRIC), from the
/// process recorder's hooks scope. Only the hooks this generation configures are served, so a hook a
/// reload removed is gone from the next read.
#[must_use]
pub fn hook_families(app: &App) -> Vec<busbar_contract::export_calls::Family> {
    crate::recorder::export_families(
        crate::recorder::process(),
        crate::recorder::Scope::Hooks,
        |instance| app.hook_registry.contains_key(instance),
    )
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/scrape_tests.rs"]
pub(crate) mod tests;
