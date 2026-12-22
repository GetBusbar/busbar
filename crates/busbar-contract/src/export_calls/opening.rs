// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Admission of configuration fields owned by the export kind.

use crate::plugin_settings::{Resolution, ResolvedSettings, Settings};
use serde::{Deserialize, Deserializer};

/// An export opening's opaque owner settings and normalized kind-owned delivery bound.
/// The original object is retained unchanged for document roundtrip and plugin delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportOpening {
    settings: Settings,
    max_inflight: u32,
}

/// Prepared exporter input: sealed owner settings plus already admitted kind metadata.
#[derive(Debug, Clone)]
pub struct PreparedExport {
    settings: ResolvedSettings,
    max_inflight: u32,
}
impl PreparedExport {
    /// Opaque settings for the final ABI encoding.
    pub fn settings(&self) -> &ResolvedSettings {
        &self.settings
    }
    /// The host delivery bound admitted before resolving owner settings.
    pub fn max_inflight(&self) -> u32 {
        self.max_inflight
    }
}

impl ExportOpening {
    /// Borrow the exact written settings under concrete kernel authority.
    pub fn authoring<'a>(
        &'a self,
        seal: &'a crate::caps::KernelSeal,
    ) -> crate::plugin_settings::Authoring<'a> {
        self.settings.authoring(seal)
    }

    /// Admit the export kind's common host field. Owner-specific settings stay opaque.
    pub fn new(settings: Settings) -> Self {
        let max_inflight = settings
            .0
             .0
            .get(super::INFLIGHT_KEY)
            .and_then(serde_json::Value::as_u64)
            .map_or(super::DEFAULT_INFLIGHT, |value| {
                u32::try_from(value).unwrap_or(u32::MAX).max(1)
            });
        Self {
            settings,
            max_inflight,
        }
    }

    /// The host delivery bound, preserving the export kind's established normalization.
    pub fn max_inflight(&self) -> u32 {
        self.max_inflight
    }

    /// The original owner settings, still opaque.
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Pair resolved settings with the original kind admission.
    pub fn with_settings(&self, settings: ResolvedSettings) -> PreparedExport {
        PreparedExport {
            settings,
            max_inflight: self.max_inflight,
        }
    }

    /// Prepare written settings for owner validation/opening when no references need resolution.
    pub fn prepare(&self) -> PreparedExport {
        self.with_settings(self.settings.prepare())
    }

    /// Resolve admitted references under the export kind's existing inline-value policy.
    pub fn resolve(
        &self,
        rules: &Resolution<'_>,
        resolver: &dyn crate::secret::SecretResolve,
        scope: &crate::config_time::ConfigScope,
    ) -> Result<ResolvedSettings, String> {
        self.settings
            .resolve_with_literals(rules, resolver, scope, true)
    }
}
impl Default for ExportOpening {
    fn default() -> Self {
        Self::new(Settings::default())
    }
}
impl<'de> Deserialize<'de> for ExportOpening {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Settings::deserialize(deserializer).map(Self::new)
    }
}
