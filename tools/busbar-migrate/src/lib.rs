// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Standalone 1.5.5 -> 1.6.0 config migrator and authenticated rollback library.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

mod edit;
pub mod import_r0;
pub mod sealer;
pub mod stamp;
pub mod upgrade;

use std::path::Path;

use busbar_config::errors::Refusal;

/// Upgrades an unstamped 1.5.5 `config.yaml` on disk in place, sealing its rollback copy
/// under `BUSBAR_MIGRATION_RECOVERY_KEY_FILE`. Returns the migration report lines and whether
/// a write occurred.
///
/// # Errors
/// Returns a coded [`Refusal`] when the file cannot be read, parsed, sealed, or replaced.
pub fn migrate_file(
    config_path: &Path,
    config_only: bool,
) -> Result<(stamp::Wrote, Vec<String>), Refusal> {
    let raw = std::fs::read_to_string(config_path)
        .map_err(|e| stamp::io_refusal(config_path, "cannot read", &e))?;
    let (text, _) = busbar_config::load::interpolate(&raw)?;
    let mut doc = busbar_config::load::document(&text)?;
    let read = stamp::read_set(config_path, &raw, &doc);
    let mut report = Vec::new();
    if !upgrade::stamped(&doc) {
        report = upgrade::plan(&mut doc, Some(config_path), config_only)?;
    }
    let wrote = stamp::write_back(config_path, config_only, &read, sealer::Sealer::load)?;
    Ok((wrote, report))
}

/// In-memory planned 1.5.5 -> 1.6.0 migration: `(upgraded_json, unset_vars, report, read_set)`.
pub type PlannedMigration = (String, Vec<String>, Vec<String>, String);

/// Plans an in-memory 1.5.5 -> 1.6.0 upgrade for `config_path` without writing anything to disk.
/// Returns `Ok(None)` when `config_path` is already stamped (`config_version:` present).
///
/// # Errors
/// Returns a coded [`Refusal`] when the file cannot be read/parsed, `--providers` is combined
/// with an unstamped 1.5.5 document, or the upgrade plan refuses the document.
pub fn plan_file(
    config_path: &Path,
    providers: Option<&str>,
    config_only: bool,
) -> Result<Option<PlannedMigration>, Refusal> {
    let raw = std::fs::read_to_string(config_path).map_err(|e| {
        Refusal::new(
            9007,
            format!(
                "cannot read config file '{}': {e} (set BUSBAR_CONFIG)",
                config_path.display()
            ),
        )
    })?;
    let (text, unset) = busbar_config::load::interpolate(&raw)?;
    let mut doc = busbar_config::load::document(&text)?;
    if upgrade::stamped(&doc) {
        return Ok(None);
    }
    if providers.is_some() {
        return Err(Refusal::new(
            9007,
            format!(
                "1.5.5 had no --providers flag; use {} or run `busbar-migrate {}` first",
                busbar_config::retired::providers_name(),
                config_path.display()
            ),
        ));
    }
    let read = stamp::read_set(config_path, &raw, &doc);
    let mut report = upgrade::plan(&mut doc, Some(config_path), config_only)?;
    if stamp::is_open_relay(&doc) {
        report.push(
            "BUSBAR-8014: auth.chain is absent/empty: 1.5.5 ran this config as an open relay; \
             boot upgrades it to `auth: { chain: [anonymous] }` with a wildcard role binding"
                .to_owned(),
        );
    }
    let catalog = upgrade::sibling_catalog(Some(config_path), &doc);
    stamp::written_moves_with_catalog(&mut doc, catalog.as_ref());
    let mut upgraded_src = String::new();
    busbar_config::load::json(&doc, &mut upgraded_src);
    Ok(Some((upgraded_src, unset, report, read)))
}

/// Runs first-boot atomic write-back for an unstamped `config_path` (or retires any held
/// folded overlay on a stamped config). Returns `Ok(Some((committed_config, committed_catalog, committed_catalog_path)))`
/// when `config_path` was stamped, or `Ok(None)` when no write-back was needed.
///
/// # Errors
/// Returns a coded [`Refusal`] when sealing, validation, or atomic replacement fails.
pub fn write_back_file(
    config_path: &Path,
    config_only: bool,
    read: &str,
) -> Result<Option<(String, String, std::path::PathBuf)>, Refusal> {
    stamp::write_back_committed(config_path, config_only, read, sealer::Sealer::load)
}

/// Restores the authenticated 1.5.5 rollback copy `<config>.1.5.5` over `config_path`.
///
/// # Errors
/// Returns a coded [`Refusal`] when authentication or replacement fails.
pub fn restore_file(config_path: &Path) -> Result<(), Refusal> {
    stamp::restore_original(config_path, sealer::Sealer::load)
}

/// Opens the store configured in `config_path` via the standard `Store` plugin ABI (`busbar-host`),
/// drains `busbar.import.r0` into 1.6.0 engine records, and deletes `R0_SUMMARY` in the final
/// commit to trigger the store plugin's freeze step.
///
/// Returns `Ok(None)` when the store is ephemeral (`memory`) or `busbar.import.r0` is empty.
///
/// # Errors
/// Returns a coded [`Refusal`] when the config is unstamped, the store plugin cannot be opened,
/// or the R0 record import refuses.
pub fn migrate_store(config_path: &Path) -> Result<Option<import_r0::Report>, Refusal> {
    import_r0::host::migrate_store(config_path)
}
