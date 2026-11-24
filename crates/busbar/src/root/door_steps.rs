// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

// The off-path half (the configuration projection, the kernel sections, the root's rules).
pub(crate) use crate::root::off_path::door_steps::*;

/// The composition root's rules that read only the resolved config: no I/O, no loaded plugin
/// state. Boot/apply (`Rules::check`) and `--validate` both run exactly this, so they agree.
pub(crate) fn offline_root_rules(cfg: &busbar_kernel::config::RootCfg) -> Result<(), Vec<String>> {
    kernel_sections(cfg).map_err(crate::root::cold::one_error)?;
    if let Some(url) = cfg.public_url.as_deref() {
        busbar_core_admin::config::validate_public_url(url, &cfg.blocked_metadata_hosts)?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/door_steps.rs"]
pub(crate) mod tests;
