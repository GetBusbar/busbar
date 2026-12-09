// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Off-path code of `crate::rows`: the registry as the kernel's `PluginRows` reads it, asked by
//! config validation, config admission and the admin listing (`busbar_kernel::config_validate`,
//! `admission`, `off_path`), never per request. Its owned rows are spelled in `crate::cold::rows`.

use std::any::Any;
use std::sync::Arc;

use busbar_contract::plugin_rows::{PluginRows, Row, Skipped};

use crate::cold::rows::{
    archive_sha256, loadable_rows, reference_slots, row, secret_slots, skipped, skipped_rows,
};
use crate::PluginRegistry;

impl PluginRows for PluginRegistry {
    fn resolve(&self, name_or_alias: &str) -> Option<Row> {
        PluginRegistry::resolve(self, name_or_alias).map(row)
    }

    fn archive_sha256(&self, name_or_alias: &str) -> Option<String> {
        PluginRegistry::resolve(self, name_or_alias).and_then(archive_sha256)
    }

    fn verification(
        &self,
        name_or_alias: &str,
    ) -> Option<busbar_contract::plugin_rows::Verification> {
        PluginRegistry::resolve(self, name_or_alias).map(|image| image.verification.clone())
    }

    fn fips_status(
        &self,
        name_or_alias: &str,
    ) -> Option<busbar_contract::plugin_rows::FipsClassification> {
        PluginRegistry::resolve(self, name_or_alias).and_then(|image| image.fips.clone())
    }

    fn signature_present(&self, name_or_alias: &str) -> bool {
        PluginRegistry::resolve(self, name_or_alias)
            .is_some_and(|image| !image.manifest.signature.is_empty())
    }

    fn unresolved_reason(&self, name_or_alias: &str) -> Option<Skipped> {
        PluginRegistry::unresolved_reason(self, name_or_alias).map(skipped)
    }

    fn loadable(&self) -> Vec<Row> {
        loadable_rows(self)
    }

    fn linked(&self) -> Vec<Row> {
        Vec::new()
    }

    fn skipped(&self) -> Vec<Skipped> {
        skipped_rows(self)
    }

    fn secret_refusal(&self, name_or_alias: &str) -> String {
        PluginRegistry::secret_refusal(self, name_or_alias)
    }

    fn kind_refusal(&self, kind: &str, purpose: &str, name_or_alias: &str) -> String {
        PluginRegistry::kind_refusal(self, kind, purpose, name_or_alias)
    }

    fn secret_slots(&self, name_or_alias: &str) -> Vec<String> {
        PluginRegistry::resolve(self, name_or_alias)
            .map(secret_slots)
            .unwrap_or_default()
    }

    fn reference_slots(&self, name_or_alias: &str) -> Vec<String> {
        PluginRegistry::resolve(self, name_or_alias)
            .map(reference_slots)
            .unwrap_or_default()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn into_any(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
        self
    }
}
