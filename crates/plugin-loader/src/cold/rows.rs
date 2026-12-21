// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Owned registry rows and admitted describe-metadata caches for config validation and admin listing.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use busbar_contract::plugin_rows::{Provenance, Row, Skipped, Trust};
use busbar_plugin_sdk::records::tag;

use crate::registry::{LoadablePlugin, PluginRegistry, SkippedPlugin};
use crate::sign::Verdict;

type DeclaredSlots = BTreeMap<[u8; 32], Vec<(u16, String)>>;

// Admitted native images' D_SECRET_PATH / D_REF_PATH settings paths keyed by image SHA-256.
// Unadmitted images stay absent so references in their settings fail closed.
static DECLARED: Mutex<DeclaredSlots> = Mutex::new(BTreeMap::new());

#[cold]
pub(crate) fn record_declared(sha256: &[u8; 32], described: &crate::instance::Described) {
    let positions: Vec<_> = [tag::D_SECRET_PATH, tag::D_REF_PATH]
        .into_iter()
        .flat_map(|wanted| {
            described
                .paths(wanted)
                .filter_map(settings_path)
                .map(move |path| (wanted, path))
        })
        .collect();
    {
        let mut declared = DECLARED.lock().unwrap_or_else(PoisonError::into_inner);
        if positions.is_empty() {
            declared.remove(sha256);
        } else {
            declared.insert(*sha256, positions);
        }
    }
    let mut schemas = SCHEMAS.lock().unwrap_or_else(PoisonError::into_inner);
    match described.schema.as_deref() {
        Some(schema) => schemas.insert(*sha256, schema.to_owned()),
        None => schemas.remove(sha256),
    };
}

// Admitted native images' D_SCHEMA JSON keyed by image SHA-256; takes precedence over manifest schema.
static SCHEMAS: Mutex<BTreeMap<[u8; 32], String>> = Mutex::new(BTreeMap::new());

#[cold]
pub(crate) fn declared_schema(sha256_hex: &str) -> Option<String> {
    let digest = hex::decode(sha256_hex)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())?;
    SCHEMAS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&digest)
        .cloned()
}

#[cold]
pub(crate) fn declared(sha256_hex: &str, wanted: u16) -> Vec<String> {
    let Some(digest) = hex::decode(sha256_hex)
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

// Converts an RFC 6901 JSON Pointer to a dot-joined settings path; returns `None` for root, empty, or dot-containing tokens.
#[cold]
pub(crate) fn settings_path(pointer: &str) -> Option<String> {
    let tokens = crate::upstream_paths::tokens(pointer)?;
    (!tokens.is_empty() && tokens.iter().all(|t| !t.is_empty() && !t.contains('.')))
        .then(|| tokens.join("."))
}

#[cold]
pub(crate) fn secret_slots(p: &LoadablePlugin) -> Vec<String> {
    match p.door_configuration_statement() {
        Some(stated) => stated.secret_refs.clone(),
        None => declared(&p.manifest.sha256, tag::D_SECRET_PATH),
    }
}

#[cold]
pub(crate) fn reference_slots(p: &LoadablePlugin) -> Vec<String> {
    match p.door_configuration_statement() {
        Some(stated) => stated
            .reference_fields()
            .expect("reference fields validated at admission"),
        None => declared(&p.manifest.sha256, tag::D_REF_PATH),
    }
}

#[cold]
pub(crate) fn row(p: &LoadablePlugin) -> Row {
    let m = &p.manifest;
    Row {
        file: p.file.clone(),
        key: p.key().to_string(),
        name: m.name.clone(),
        alias: m.alias.clone(),
        kind: m.kind.clone(),
        version: m.version.clone(),
        abi_version: m.abi_version,
        trust: match &p.verdict {
            Verdict::Trusted {
                publisher,
                first_party,
            } => Trust::Trusted {
                publisher: publisher.clone(),
                first_party: *first_party,
            },
            Verdict::Allowed { reason, allow } => Trust::Allowed {
                reason: reason.clone(),
                setting: allow.setting(),
            },
        },
        ephemeral: p.ephemeral,
        provenance: Provenance::Directory,
        needs_prompt: m.needs.prompt,
        needs_user: m.needs.user,
        settings_schema: declared_schema(&m.sha256).or_else(|| p.settings_schema.clone()),
    }
}

#[cold]
pub(crate) fn skipped(s: &SkippedPlugin) -> Skipped {
    Skipped {
        file: s.file.clone(),
        name: s.manifest.name.clone(),
        alias: s.manifest.alias.clone(),
        reason: s.reason.clone(),
        code: s.kind.code(),
    }
}

#[cold]
pub(crate) fn archive_sha256(p: &LoadablePlugin) -> Option<String> {
    p.archive_sha256.clone()
}

#[cold]
pub(crate) fn loadable_rows(registry: &PluginRegistry) -> Vec<Row> {
    PluginRegistry::loadable(registry).iter().map(row).collect()
}

#[cold]
pub(crate) fn skipped_rows(registry: &PluginRegistry) -> Vec<Skipped> {
    PluginRegistry::skipped(registry)
        .iter()
        .map(skipped)
        .collect()
}
