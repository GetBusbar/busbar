// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Standalone 1.5.5 -> 1.6.0 config migrator and authenticated rollback library.

#![forbid(unsafe_code)]

mod edit;
pub mod sealer;
pub mod stamp;
pub mod upgrade;

use std::path::Path;

use busbar_errors::Refusal;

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

/// Restores the authenticated 1.5.5 rollback copy `<config>.1.5.5` over `config_path`.
///
/// # Errors
/// Returns a coded [`Refusal`] when authentication or replacement fails.
pub fn restore_file(config_path: &Path) -> Result<(), Refusal> {
    stamp::restore_original(config_path, sealer::Sealer::load)
}
