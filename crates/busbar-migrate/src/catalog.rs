// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! 1k, the providers catalog (MIGRATE-ON-BOOT §A3 1k, 5a2). The source is exactly 1.5.5's (tag
//! v1.5.5 `main.rs:1587-1596, 1638-1656`): `BUSBAR_PROVIDERS` (non-empty; relative to the working
//! directory) > the document's `providers_file` (its resolved value; relative to config.yaml's
//! directory) > `providers.yaml` beside config.yaml. 1.5.5 refused to boot without it, so a missing
//! or unreadable source refuses with 1.5.5's text. It is read as a template, like config.yaml.
//!
//! The pass removes every entry key 1.5.5's `ProviderDef` ignored and 1.6.0 refuses (the keys the
//! boot's facts list are kept), one report line each. Unchanged, no file is planned and 1.6.0 reads
//! the file 1.5.5 read (a `BUSBAR_PROVIDERS` selection is captured as an absolute `providers_file`,
//! so the launcher can remove the override). Changed, the default target is
//! `<config dir>/providers.busbar-1.6.yaml`, its bytes the patch writer's over the source, and the
//! document names it relative to its directory. A source already at the default target instead
//! gets a separate `providers.busbar-1.6.migrated.yaml` destination. The 1.5.5
//! catalog stays byte-identical, so `config.yaml.1.5.5` still names a file 1.5.5 reads (rollback).

use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use busbar_contract::yaml::{MappingExt, Pairs, Value, ValueExt};

use crate::migrate_1_6::remove_kept;
use crate::patch::{rewrite, schema_insert};
use crate::templates::{computed, is_template, Template};
use crate::{files, Facts, Refusal};

/// The planned catalog's file name, beside config.yaml.
pub(crate) const FILE: &str = "providers.busbar-1.6.yaml";
/// The most catalog bytes the upgrade reads.
const MAX_CATALOG_BYTES: u64 = 64 * 1024 * 1024;

/// A new catalog, planned in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Planned {
    /// Destination beside the config, distinct from the legacy source.
    pub(crate) path: PathBuf,
    /// The catalog 1.5.5 read; the new file takes its mode and owner.
    pub(crate) source: PathBuf,
    /// The new file's bytes (a template, as written).
    pub(crate) text: String,
}

/// Which input selected the catalog.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Selected {
    Env,
    File,
    Default,
}

/// Carry an omitted deployment library as empty when the upgraded legacy plane is open. The
/// catalog contains endpoint facts only; naming a member never grants it a deployment credential.
/// An authored library (including null or malformed input) is left for the strict reader to judge.
pub(crate) fn carry_empty_library(
    root: &mut Pairs,
    moves: &crate::Moves,
    report: &mut Vec<String>,
) {
    let Some(legacy) = &moves.legacy else {
        return;
    };
    if root.contains_key("providers")
        || !root
            .get_key(legacy.term.as_str())
            .is_some_and(|block| !block.is_null())
    {
        return;
    }
    schema_insert(root, "providers", Value::Map(Pairs::new()));
    report.push(
        "providers: {} written: the omitted 1.5.5 deployment library was empty; catalog endpoints \
         grant no credentials, and unresolved registrations are still refused"
            .to_owned(),
    );
}

/// The catalog source 1.5.5 selected, and which input selected it.
fn source(dir: &Path, resolved: &Value, facts: &Facts) -> (PathBuf, Selected) {
    let from_env = (facts.env)(facts.providers_env).filter(|value| !value.is_empty());
    match (
        &from_env,
        resolved.get("providers_file").and_then(Value::as_str),
    ) {
        (Some(path), _) => (facts.cwd.join(path), Selected::Env),
        (None, Some(file)) => (dir.join(file), Selected::File),
        (None, None) => (dir.join("providers.yaml"), Selected::Default),
    }
}

/// The resolved catalog 1.5.5 read (the same source as [`plan`]), for the passes that read its
/// entries (the jwt-bearer binding, LEGACY-KEYFILE-MARKER r2 §7).
///
/// # Errors
/// The source's read or template refusal, as [`plan`] gives it; CONFIG when the recovery key is inside its directory.
pub(crate) fn resolved(config: &Path, resolved: &Value, facts: &Facts) -> Result<Value, Refusal> {
    let dir = match config.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let (source, _) = source(&dir, resolved, facts);
    let shown = source.display().to_string();
    let raw = read(&source, facts.providers_env)?;
    // Credentials are lifted from this file and sealed: it is a protected file of its own.
    if let Some(key) = &facts.recovery_key_file {
        files::check_recovery_key(&source, key)?;
    }
    Ok(Template::read(&raw, facts.env, &shown)?.resolved().clone())
}

/// 1k over the document `root` (R) with its resolved twin.
pub(crate) fn plan(
    config: &Path,
    root: &mut Pairs,
    resolved: &Value,
    facts: &Facts,
    report: &mut Vec<String>,
) -> Result<Option<Planned>, Refusal> {
    let dir = match config.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let (source, selected) = source(&dir, resolved, facts);
    let shown = source.display().to_string();
    let raw = read(&source, facts.providers_env)?;
    let template = Template::read(&raw, facts.env, &shown)?;
    let mut after = template.tree().clone();
    let changes = strip(&mut after, &facts.catalog_keys, &shown)?;
    if changes.is_empty() {
        if selected == Selected::Env {
            let absolute = source.to_str().ok_or_else(|| {
                Refusal::Config(format!(
                    "{providers_env} names a catalog whose path is not UTF-8 ({shown}); set \
                     `providers_file:` in config.yaml by hand, then boot again",
                    providers_env = facts.providers_env
                ))
            })?;
            name_catalog(root, absolute)?;
            report.push(format!(
                "providers_file: set to {absolute}, the catalog {providers_env} selected (1.6.0 \
                 still reads {providers_env} unless --providers is set; remove it from the launcher to use providers_file)",
                providers_env = facts.providers_env
            ));
        }
        return Ok(None);
    }
    let text = rewrite(&raw, template.tree(), &after, &shown)?;
    template.parity(&text, &after, facts.env, &shown)?;
    // A legacy deployment may already use the normal output filename. Preserve that source
    // for rollback, including when the selection reaches it through a path alias.
    let target = dir.join(FILE);
    let same_path = source == target
        || fs::canonicalize(&target)
            .is_ok_and(|target| fs::canonicalize(&source).is_ok_and(|source| source == target));
    let filename = if same_path {
        "providers.busbar-1.6.migrated.yaml"
    } else {
        FILE
    };
    name_catalog(root, filename)?;
    report.extend(changes);
    report.push(format!(
        "providers_file: set to {filename}, the catalog above with those keys removed, written beside \
         config.yaml; {shown} is kept as it is for a rollback to 1.5.5"
    ));
    if selected == Selected::Env {
        report.push(format!(
            "remove {} from the launcher so the next boot reads providers_file: {filename}",
            facts.providers_env
        ));
    }
    Ok(Some(Planned {
        path: dir.join(filename),
        source,
        text,
    }))
}

/// Point the document's `providers_file` at `file`: in place when present (unless it is a template
/// slot: 1t), else at the schema's position.
fn name_catalog(root: &mut Pairs, file: &str) -> Result<(), Refusal> {
    match root.get_key_mut("providers_file") {
        Some(slot) if is_template(slot) => Err(computed("providers_file")),
        Some(slot) => {
            *slot = Value::from(file);
            Ok(())
        }
        None => {
            schema_insert(root, "providers_file", Value::from(file));
            Ok(())
        }
    }
}

/// Remove, from every catalog entry, each key the 1.6.0 catalog does not read (1.5.5's
/// `ProviderDef` ignored it). One line per removed key.
fn strip(catalog: &mut Value, keys: &[String], shown: &str) -> Result<Vec<String>, Refusal> {
    let Value::Map(entries) = catalog else {
        return Ok(Vec::new());
    };
    if keys.is_empty() && !entries.is_empty() {
        return Err(Refusal::Config(format!(
            "{shown}: the 1.6.0 catalog grammar's keys could not be read, so the upgrade cannot \
             judge this catalog; nothing was written"
        )));
    }
    let mut changes = Vec::new();
    for (name, entry) in entries.iter_mut() {
        let (Some(name), Value::Map(entry)) = (name.as_str(), entry) else {
            continue;
        };
        let stray: Vec<String> = entry
            .keys()
            .filter_map(|key| {
                let known = key
                    .as_str()
                    .is_some_and(|key| keys.iter().any(|k| k == key));
                (!known).then(|| {
                    key.as_str()
                        .map_or_else(|| format!("{key:?}"), str::to_owned)
                })
            })
            .collect();
        for key in stray {
            if remove_kept(entry, &key).is_none() {
                return Err(Refusal::Config(format!(
                    "{shown}: {name} holds a key that is not a string; write it as text, then boot \
                     again"
                )));
            }
            if key == "allow_metadata_hosts" {
                // The retired cloud-metadata carve-out (BUSBAR-3136): removed with a warning that
                // names the path and never a value (#293).
                let code = busbar_kernel::diagnostics::MIGRATE_METADATA_CARVE_OUT_REMOVED.banner();
                changes.push(format!(
                    "{code}: {shown}: removed the retired cloud-metadata carve-out key {}.allow_metadata_hosts; \
                     1.6.0 refuses cloud metadata for every outbound connection and no configuration \
                     admits it",
                    crate::migrate_1_6::escape_control(name)
                ));
                continue;
            }
            changes.push(format!(
                "{shown}: {name}.{key}: removed (1.5.5 ignored this catalog key; removing it \
                 preserves the legacy behavior)"
            ));
        }
    }
    Ok(changes)
}

/// The catalog's bytes, bounded, as UTF-8; 1.5.5's refusal when it cannot be read.
fn read(source: &Path, providers_env: &str) -> Result<String, Refusal> {
    let refused = |error: &dyn std::fmt::Display| {
        Refusal::Config(format!(
            "cannot read providers file '{}': {error} (set `providers_file:` in config.yaml, or \
             {providers_env})",
            source.display()
        ))
    };
    let file = fs::File::open(source).map_err(|error| refused(&error))?;
    let mut bytes = Vec::new();
    file.take(MAX_CATALOG_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| refused(&error))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CATALOG_BYTES {
        return Err(refused(&format!("larger than {MAX_CATALOG_BYTES} bytes")));
    }
    String::from_utf8(bytes).map_err(|_| refused(&"not UTF-8 text"))
}

/// 5a2: write the planned catalog beside config.yaml with the source catalog's mode and owner,
/// then rename it into place. A file already there with the same bytes (an interrupted upgrade's)
/// is kept; one with other bytes is refused, nothing written.
pub(crate) fn write(planned: &Planned, config: &Path) -> Result<(), Refusal> {
    let dir = planned
        .path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let sync = || {
        files::sync_directory(dir)
            .map_err(|e| Refusal::Config(format!("cannot fsync {}: {e}", dir.display())))
    };
    if check_destination(planned)? {
        return sync();
    }
    let stem = files::sibling(config, ".catalog");
    let fresh = files::create_like_at(&planned.source, &stem, planned.text.as_bytes())?;
    // Publish without replacing a destination created after preflight.
    let result = match fs::hard_link(&fresh, &planned.path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => match check_destination(planned) {
            Ok(true) => Ok(()),
            Ok(false) => Err(Refusal::LiveWriter(format!(
                "the catalog destination {} changed during publication",
                planned.path.display()
            ))),
            Err(e) => Err(e),
        },
        Err(e) => Err(Refusal::Config(format!(
            "cannot install {}: {e}",
            planned.path.display()
        ))),
    };
    let removed = fs::remove_file(&fresh);
    result?;
    removed.map_err(|e| Refusal::Config(format!("cannot remove {}: {e}", fresh.display())))?;
    sync()
}

/// Read-only preflight, repeated at write: true means an identical destination exists.
pub(crate) fn check_destination(planned: &Planned) -> Result<bool, Refusal> {
    match fs::read(&planned.path) {
        Ok(bytes) if bytes == planned.text.as_bytes() => return Ok(true),
        Ok(_) => {
            return Err(Refusal::Config(format!(
                "{} is present and holds other bytes than the catalog this upgrade plans; move it \
                 away, then boot again; nothing was written",
                planned.path.display()
            )))
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => {
            return Err(Refusal::Config(format!(
                "cannot read {}: {error}; nothing was written",
                planned.path.display()
            )))
        }
    }
    Ok(false)
}

#[cfg(test)]
#[path = "tests/catalog_tests.rs"]
mod tests;
