// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold code of `crate::rows`: the owned registry rows that config validation and the admin
//! listing read.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use busbar_contract::plugin_rows::{Provenance, Row, Skipped, Trust};
use busbar_plugin_abi::records::tag;

use crate::registry::{LoadablePlugin, PluginRegistry, SkippedPlugin};
use crate::sign::Verdict;

/// Each image's declared slots: its digest, then its `(slot, name)` rows.
type DeclaredSlots = BTreeMap<[u8; 32], Vec<(u16, String)>>;

/// The D_SECRET_PATH and D_REF_PATH positions each admitted native image stated in its describe, as
/// settings paths, by the SHA-256 of its bytes. A native image carries no Statement (its manifest may
/// not: its operational metadata is the signed image's own), so these are what its `secret_slots` and
/// `reference_slots` answer: what the image itself declared, for exactly those bytes. An image no
/// admission described declares nothing, so a reference in its settings stays refused.
static DECLARED: Mutex<DeclaredSlots> = Mutex::new(BTreeMap::new());

/// Record the declared positions of the admitted native image of `sha256` from its describe
/// (`ImagesBuilder::admit`, the one describe every admitted image passes through).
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

/// The settings schema each admitted native image declared in its describe (D_SCHEMA, already held to the
/// authoritative-schema rules at admission), by the SHA-256 of its bytes. This is the instance's live schema
/// (DES-NATIVE-HOOKS-PARITY §B.2(8)): a row answers it before any schema its Statement or manifest states.
static SCHEMAS: Mutex<BTreeMap<[u8; 32], String>> = Mutex::new(BTreeMap::new());

/// The D_SCHEMA the admitted native image whose manifest digest is `sha256_hex` declared; `None` for an image no
/// admission described, or one that declared no schema.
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

/// The settings paths the native image whose manifest digest is `sha256_hex` declared under `wanted`
/// (D_SECRET_PATH or D_REF_PATH) when it was admitted, in describe order; nothing for an image no
/// admission described.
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

/// The `.`-joined settings path an RFC 6901 pointer names (`/hosts/*/password` -> `hosts.*.password`),
/// the form a Statement's slots take. `None` for the whole document, an empty token or a token holding
/// a `.`, which no settings path can name: a reference there is not admitted by this answer.
#[cold]
pub(crate) fn settings_path(pointer: &str) -> Option<String> {
    let tokens = crate::upstream_paths::tokens(pointer)?;
    (!tokens.is_empty() && tokens.iter().all(|t| !t.is_empty() && !t.contains('.')))
        .then(|| tokens.join("."))
}

/// The secret reference positions of the admitted row `p`: its signed Statement's `secret_refs`, or,
/// for a native image (which carries no Statement), the D_SECRET_PATH positions its describe declared.
#[cold]
pub(crate) fn secret_slots(p: &LoadablePlugin) -> Vec<String> {
    match p.door_configuration_statement() {
        Some(stated) => stated.secret_refs.clone(),
        None => declared(&p.manifest.sha256, tag::D_SECRET_PATH),
    }
}

/// The reference-capable, not-secret positions of the admitted row `p`: its signed Statement's
/// reference fields, or, for a native image, the D_REF_PATH positions its describe declared.
#[cold]
pub(crate) fn reference_slots(p: &LoadablePlugin) -> Vec<String> {
    match p.door_configuration_statement() {
        Some(stated) => stated
            .reference_fields()
            .expect("reference fields validated at admission"),
        None => declared(&p.manifest.sha256, tag::D_REF_PATH),
    }
}

/// A registry row: an owned snapshot for config validation and the admin listing.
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
        // Every registry row arrived through the plugins-directory scan (`registry.rs`): the loader states that once,
        // here, and every reader reports this value.
        provenance: Provenance::Directory,
        needs_prompt: m.needs.prompt,
        needs_user: m.needs.user,
        // The admitted describe's D_SCHEMA is the live schema; the stated one serves an image no admission described.
        settings_schema: declared_schema(&m.sha256).or_else(|| p.settings_schema.clone()),
    }
}

/// A skipped row: an owned snapshot for config validation and the admin listing.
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

/// The archive digest, read when config names a plugin.
#[cold]
pub(crate) fn archive_sha256(p: &LoadablePlugin) -> Option<String> {
    p.archive_sha256.clone()
}

/// The registry's loadable rows, listed for config validation and the admin listing.
#[cold]
pub(crate) fn loadable_rows(registry: &PluginRegistry) -> Vec<Row> {
    PluginRegistry::loadable(registry).iter().map(row).collect()
}

/// The registry's skipped rows, listed for config validation and the admin listing.
#[cold]
pub(crate) fn skipped_rows(registry: &PluginRegistry) -> Vec<Skipped> {
    PluginRegistry::skipped(registry)
        .iter()
        .map(skipped)
        .collect()
}
