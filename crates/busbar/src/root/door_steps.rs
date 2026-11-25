// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

// The off-path half (the configuration projection, the kernel sections, the root's rules).
pub(crate) use crate::root::off_path::door_steps::*;

/// The composition root's rules that read only the resolved config and the images it was read under:
/// no I/O, no loaded plugin state. Boot/apply (`Rules::check`), admin validate and `--validate` all run
/// exactly this, so they agree.
pub(crate) fn offline_root_rules(cfg: &busbar_kernel::config::RootCfg) -> Result<(), Vec<String>> {
    kernel_sections(cfg).map_err(crate::root::cold::one_error)?;
    if let Some(url) = cfg.public_url.as_deref() {
        busbar_core_admin::config::validate_public_url(url, &cfg.blocked_metadata_hosts)?;
    }
    // PLUGIN-FAULT-POLICY N3 point 3: each `plugins.breakers.<instance>` block names an instance the
    // walk's one enumerator opens, a dropped-in transport alike.
    crate::root::min3_boot::plugin_breaker_refusals(cfg)?;
    Ok(())
}

#[cfg(test)]
#[path = "tests/door_steps.rs"]
pub(crate) mod tests;
