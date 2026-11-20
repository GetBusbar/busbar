// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::any::Any;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use busbar_contract::plugin_rows::{PluginRows, Row, Skipped};
use busbar_plugin_abi::records::tag;

use crate::cold::rows::{archive_sha256, loadable_rows, row, skipped, skipped_rows};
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
        let Some(image) = PluginRegistry::resolve(self, name_or_alias) else {
            return Vec::new();
        };
        match image.statement() {
            Some(bytes) => busbar_contract::rendering::read(&bytes)
                .map(|stated| stated.secret_refs)
                .unwrap_or_default(),
            None => declared(&image.manifest.sha256, tag::D_SECRET_PATH),
        }
    }

    fn reference_slots(&self, name_or_alias: &str) -> Vec<String> {
        let Some(image) = PluginRegistry::resolve(self, name_or_alias) else {
            return Vec::new();
        };
        match image.statement() {
            Some(bytes) => busbar_contract::rendering::read(&bytes)
                .ok()
                .and_then(|stated| stated.reference_fields().ok())
                .unwrap_or_default(),
            None => declared(&image.manifest.sha256, tag::D_REF_PATH),
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn into_any(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
        self
    }
}

/// The D_SECRET_PATH and D_REF_PATH pointers each admitted native image stated in its describe, by the
/// SHA-256 of its bytes. A native image carries no Statement (its manifest may not: its operational
/// metadata is the signed image's own), so these are the positions its `secret_slots` and
/// `reference_slots` answer: what the image itself declared, for exactly those bytes. An image no
/// admission described declares nothing, and a reference in its settings stays refused.
static DECLARED: Mutex<BTreeMap<[u8; 32], Vec<(u16, String)>>> = Mutex::new(BTreeMap::new());

/// Record the declared positions of the admitted native image of `sha256` from its describe
/// (`ImagesBuilder::admit`, the one describe every admitted image passes through).
pub(crate) fn record_declared(sha256: &[u8; 32], described: &crate::instance::Described) {
    let positions = [tag::D_SECRET_PATH, tag::D_REF_PATH]
        .into_iter()
        .flat_map(|wanted| {
            described
                .paths(wanted)
                .filter_map(settings_path)
                .map(move |path| (wanted, path))
        })
        .collect();
    DECLARED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(*sha256, positions);
}

/// The settings paths the admitted native image whose manifest digest is `sha256_hex` declared under
/// `wanted` (D_SECRET_PATH or D_REF_PATH), in describe order.
pub(crate) fn declared(sha256_hex: &str, wanted: u16) -> Vec<String> {
    let Some(digest) = hex::decode(sha256_hex.to_ascii_lowercase())
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
    else {
        return Vec::new();
    };
    DECLARED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&digest)
        .map(|positions| {
            positions
                .iter()
                .filter(|(t, _)| *t == wanted)
                .map(|(_, path)| path.clone())
                .collect()
        })
        .unwrap_or_default()
}

/// The `.`-joined settings path an RFC 6901 pointer names (`/hosts/*/password` -> `hosts.*.password`),
/// the form a Statement's slots take. `None` for the whole document, an empty token or a token holding
/// a `.`, which no settings path can name: a reference there is not admitted by this answer.
fn settings_path(pointer: &str) -> Option<String> {
    let tokens = crate::upstream_paths::tokens(pointer)?;
    (!tokens.is_empty() && tokens.iter().all(|t| !t.is_empty() && !t.contains('.')))
        .then(|| tokens.join("."))
}

#[must_use]
pub fn registry_of(rows: &dyn PluginRows) -> Option<&PluginRegistry> {
    rows.as_any().downcast_ref::<PluginRegistry>()
}

#[must_use]
pub fn registry_arc(rows: Arc<dyn PluginRows>) -> Option<Arc<PluginRegistry>> {
    rows.into_any().downcast::<PluginRegistry>().ok()
}
