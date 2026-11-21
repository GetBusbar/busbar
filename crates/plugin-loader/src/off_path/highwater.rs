// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Off-path code of `crate::highwater`: raising the trusted-publisher anti-downgrade floor, once
//! per plugin registry load (`boot`'s [`HighWaterMarks::record_registry`]), never per request.

use crate::highwater::HighWaterMarks;
use crate::registry::PluginRegistry;
use crate::sign::{valid_name, valid_semver, version_at_least};

impl HighWaterMarks {
    pub fn raise(&mut self, name: &str, version: &str) -> bool {
        if !valid_name(name) || !valid_semver(version) {
            return false;
        }
        match self.marks.get(name) {
            Some(current) if version_at_least(current, version) => false,
            _ => {
                self.marks.insert(name.to_owned(), version.to_owned());
                true
            }
        }
    }

    /// Raise the mark of every TRUSTED load, Busbar's and configured publishers' alike. An
    /// `allow_untrusted` load proves no version, so it never moves a mark.
    pub fn record_registry(&mut self, registry: &PluginRegistry) -> bool {
        let mut moved = false;
        for p in registry.loadable() {
            if matches!(p.verdict, crate::sign::Verdict::Trusted { .. }) {
                moved |= self.raise(&p.manifest.name, &p.manifest.version);
            }
        }
        moved
    }
}
