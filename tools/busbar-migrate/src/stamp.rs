// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The first boot's write-back of a 1.5.5 document (rc1's MIGRATE-ON-BOOT step 5, re-implemented compactly; rc1's
//! busbar-migrate is the reference for its words, its names and its write order). An unstamped config.yaml is
//! upgraded as the in-memory plan reads it ([`crate::upgrade::plan`]), plus the moves only a written document needs
//! (the LLM plane's `pools:` adopting root `models:`, the explicit open chain of a 1.5.5 open relay), patched
//! keeping every line the upgrade does not move ([`crate::edit::patch`]) and stamped `config_version: 1`.
//!
//! Write order (rc1's, so a crash at any point converges on the next boot): the stamped text to
//! `<config>.busbar-new.<pid>` (`O_EXCL`, config.yaml's mode, fsynced); the original kept as
//! `<config>.1.5.5`, sealed under the external recovery key (`\0busbar-config-rollback-v1\0` and rc1's at-rest
//! envelope, which rc1's `restore_original` opens); then the rename over config.yaml and the directory's fsync.
//! Writers serialise on `<config>.busbar-lock` (rc1's 5L), under which a dead holder's leftovers are removed and the
//! document is read again; a kept original is accepted only when it is this config.yaml's.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write as _};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use busbar_config::errors::Refusal;
use busbar_config::stamp::{create_like, replace, sibling, sync_parent};
pub use busbar_config::stamp::{directory, fatal, io_refusal};
use busbar_plugin_sdk::yaml::{self, prelude::*};

use crate::upgrade::{cache_billing, CacheBilling};

/// The format this busbar stamps (`busbar_contract::upgrade::CONFIG_FORMAT`).
const FORMAT: u64 = 1;
/// The variable naming the external 32-byte recovery key the original is sealed under.
pub const RECOVERY_KEY_ENV: &str = "BUSBAR_MIGRATION_RECOVERY_KEY_FILE";
/// The largest config.yaml read (rc1's `MAX_CONFIG_BYTES`).
const MAX_CONFIG_BYTES: u64 = 16 * 1024 * 1024;
/// The largest 1.5.5 overlay archived (rc1's `MAX_OVERLAY_BYTES`).
const MAX_OVERLAY_BYTES: u64 = 64 * 1024 * 1024;

/// One of rc1's rollback archives: its marker, its sealed context kind and its size bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Archive {
    pub marker: &'static [u8],
    pub kind: &'static str,
    pub key_id: &'static str,
    pub limit: u64,
}

/// The kept config.yaml (`<config>.1.5.5`, public id empty, as rc1 froze it).
pub const CONFIG: Archive = Archive {
    marker: b"\0busbar-config-rollback-v1\0",
    kind: "original-config-v1",
    key_id: "rollback",
    limit: (MAX_CONFIG_BYTES + 16) * 4 / 3 + 256,
};
/// The kept 1.5.5 overlay (`<overlay>.1.5.5`, its public id its own path).
pub const OVERLAY: Archive = Archive {
    marker: b"\0busbar-overlay-rollback-v1\0",
    kind: "original-overlay-v1",
    key_id: "rollback",
    limit: (MAX_OVERLAY_BYTES + 16) * 4 / 3 + 256,
};
/// The overlay's index beside config.yaml (`<config>.1.5.5.overlay-index`, its public id its own path).
pub const INDEX: Archive = Archive {
    marker: b"\0busbar-overlay-index-v1\0",
    kind: "overlay-index-v1",
    key_id: "rollback",
    limit: (64 * 1024 + 16) * 4 / 3 + 256,
};
/// A credential lifted from 1.5.5 config (`busbar-lift-v1:v1:aead:...`, mode 0600).
pub const LIFTED: Archive = Archive {
    marker: b"busbar-lift-v1:",
    kind: "lifted-credential-v1",
    key_id: "lifted-slot",
    limit: 16 * 1024 * 1024,
};

/// The kept originals' sealing under the external recovery key (busbar-engine's `atrest`, rc1's at-rest
/// envelope): config reads and writes files and holds no key.
pub trait Seal {
    /// The kept bytes of `plain` as `archive` at `public_id`.
    ///
    /// # Errors
    /// The seal failed.
    fn seal(&self, archive: &Archive, public_id: &str, plain: &[u8]) -> Result<Vec<u8>, Refusal>;
    /// Whether the kept `sealed` copy opens to `plain` as `archive` at `public_id`.
    fn holds(&self, archive: &Archive, public_id: &str, sealed: &[u8], plain: &[u8]) -> bool;
    /// Opens a sealed rollback archive and returns its authenticated plaintext bytes.
    ///
    /// # Errors
    /// Refuses missing/wrong marker, wrong key, or tampered ciphertext.
    fn open(&self, archive: &Archive, public_id: &str, sealed: &[u8]) -> Result<Vec<u8>, Refusal>;
    /// SHA-256 of `bytes`, lower-case hex (the overlay index's digests).
    fn digest(&self, bytes: &[u8]) -> String;
}

/// The temporaries only a dead holder leaves beside config.yaml (rc1's `LEFTOVERS`): a new file is written only under
/// the lock, so no live process owns one while this one holds it.
const LEFTOVERS: [&str; 3] = [".busbar-new.", ".1.5.5.busbar-new.", ".catalog.busbar-new."];
/// rc1's lock retry and bound.
const RETRY: std::time::Duration = std::time::Duration::from_millis(250);
const BOUND: std::time::Duration = std::time::Duration::from_secs(120);

/// rc1's 5L: `<target>.busbar-lock` (0600, never removed, never read), held exclusively; two busbars upgrading one
/// target serialise here. Dropping it releases the lock.
fn acquire_lock(target: &Path) -> Result<File, Refusal> {
    let path = sibling(target, ".busbar-lock");
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    options.mode(0o600);
    let file = options.open(&path).map_err(|error| {
        fatal(format!(
            "CONFIG: cannot open the upgrade lock {}: {error}; nothing was written",
            path.display()
        ))
    })?;
    let started = std::time::Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => break,
            Err(fs::TryLockError::WouldBlock) if started.elapsed() < BOUND => {
                std::thread::sleep(RETRY);
            }
            Err(fs::TryLockError::WouldBlock) => {
                return Err(fatal(format!(
                    "CONFIG: another busbar is upgrading this config directory ({}); if none is, stop every busbar \
                     and boot again; nothing was written",
                    path.display()
                )))
            }
            Err(fs::TryLockError::Error(error)) => {
                return Err(fatal(format!(
                    "CONFIG: cannot lock {} ({error}); the one-time upgrade needs a filesystem with file locks for \
                     config.yaml's directory; nothing was written",
                    path.display()
                )))
            }
        }
    }
    Ok(file)
}

fn lock(config: &Path) -> Result<File, Refusal> {
    let file = acquire_lock(config)?;
    sweep_for(
        config,
        &config.file_name().unwrap_or_default().to_string_lossy(),
    );
    Ok(file)
}

/// Exclusive lock coordinating publication of a shared generated provider catalog (`providers.busbar-1.6.yaml`).
fn lock_catalog(cat_path: &Path) -> Result<File, Refusal> {
    let file = acquire_lock(cat_path)?;
    sweep_for(
        cat_path,
        &cat_path.file_name().unwrap_or_default().to_string_lossy(),
    );
    Ok(file)
}

/// Removes a dead holder's temporaries for `prefix` (each leftover name ending in a pid).
fn sweep_for(target: &Path, prefix: &str) {
    let Ok(entries) = fs::read_dir(directory(target)) else {
        return;
    };
    for entry in entries.flatten() {
        let file = entry.file_name();
        let leftover = file.to_str().is_some_and(|file| {
            file.strip_prefix(prefix).is_some_and(|rest| {
                LEFTOVERS.iter().any(|tail| {
                    rest.strip_prefix(tail).is_some_and(|pid| {
                        pid.starts_with(|c: char| matches!(c, '1'..='9'))
                            && pid.parse::<u32>().is_ok()
                    })
                })
            })
        });
        if leftover {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Converts 1.5.5 root `rate_card` lane entries (`<class>_utok`) into 1.6 `units: { input, output, ... }`
/// shape, preserving lanes that already declare `units` and applying 1.5.5 protocol-specific
/// billing rules:
/// - `anthropic` / `bedrock`: omitted or `0` `cache_write` stays `0`; explicit `cache_write`
///   propagates to `cache_write_30m` and `cache_write_12h`.
/// - `openai` / `responses`: `cache_write`, `cache_write_30m`, and `cache_write_12h` take the
///   lane's `input` rate (1.5.5 billed cache writes inside input and never applied `cache_write_utok`).
/// - `cohere`: `cache_read` takes the lane's `input` rate (1.5.5 read no cached count).
/// - unknown / other: omitted `cache_write` falls back to `input`, and TTL partitions inherit
///   the effective `cache_write` rate.
fn convert_legacy_rate_card(card: Value, protocols: &[(String, String)]) -> Value {
    let Value::Map(entries) = card else {
        return card;
    };
    let mut out = Pairs::new();
    for (lane, val) in entries {
        let proto = lane.as_str().and_then(|name| {
            protocols
                .iter()
                .find(|(l, _)| l == name)
                .map(|(_, p)| p.as_str())
        });
        let converted = match val {
            Value::Map(fields) if !fields.contains_key("units") => {
                let mut units = Pairs::new();
                let mut rest = Pairs::new();
                for (k, v) in fields {
                    if let Some(base) = k
                        .as_str()
                        .and_then(|s| s.strip_suffix("_utok"))
                        .filter(|base| !base.is_empty())
                    {
                        units.insert_key(Value::Text(base.to_owned()), v);
                    } else {
                        rest.push((k, v));
                    }
                }
                if !units.is_empty() {
                    match cache_billing(proto) {
                        CacheBilling::AsStated => {
                            let eff_cw = if let Some(cw) = units.get_key("cache_write").cloned() {
                                cw
                            } else {
                                let zero = Value::Integer(0u64.into());
                                units.insert_key(Value::Text("cache_write".into()), zero.clone());
                                zero
                            };
                            for ttl in ["cache_write_30m", "cache_write_12h"] {
                                if !units.contains_key(ttl) {
                                    units.insert_key(Value::Text(ttl.into()), eff_cw.clone());
                                }
                            }
                        }
                        CacheBilling::WritesInInput => {
                            let eff_cw = units
                                .get_key("input")
                                .cloned()
                                .unwrap_or_else(|| Value::Integer(0u64.into()));
                            units.insert_key(Value::Text("cache_write".into()), eff_cw.clone());
                            for ttl in ["cache_write_30m", "cache_write_12h"] {
                                if !units.contains_key(ttl) {
                                    units.insert_key(Value::Text(ttl.into()), eff_cw.clone());
                                }
                            }
                        }
                        CacheBilling::ReadsInInput => {
                            if let Some(input) = units.get_key("input").cloned() {
                                units.insert_key(Value::Text("cache_read".into()), input.clone());
                                if !units.contains_key("cache_write") {
                                    units.insert_key(Value::Text("cache_write".into()), input);
                                }
                            }
                            let eff_cw = units
                                .get_key("cache_write")
                                .or_else(|| units.get_key("input"))
                                .cloned();
                            if let Some(cw) = eff_cw {
                                for ttl in ["cache_write_30m", "cache_write_12h"] {
                                    if !units.contains_key(ttl) {
                                        units.insert_key(Value::Text(ttl.into()), cw.clone());
                                    }
                                }
                            }
                        }
                        CacheBilling::WritesDefaultToInput => {
                            if let Some(input) = units.get_key("input").cloned() {
                                if !units.contains_key("cache_write") {
                                    units.insert_key(Value::Text("cache_write".into()), input);
                                }
                            }
                            let eff_cw = units
                                .get_key("cache_write")
                                .or_else(|| units.get_key("input"))
                                .cloned();
                            if let Some(cw) = eff_cw {
                                for ttl in ["cache_write_30m", "cache_write_12h"] {
                                    if !units.contains_key(ttl) {
                                        units.insert_key(Value::Text(ttl.into()), cw.clone());
                                    }
                                }
                            }
                        }
                    }
                    rest.insert_key(Value::Text("units".into()), Value::Map(units));
                }
                Value::Map(rest)
            }
            other => other,
        };
        out.push((lane, converted));
    }
    Value::Map(out)
}

/// Whether `doc` is a 1.5.5 open relay (`auth` absent/null or `auth.chain` absent/null/empty).
pub(crate) fn is_open_relay(doc: &Value) -> bool {
    match doc.get("auth") {
        None | Some(Value::Null) => true,
        Some(Value::Map(auth)) => match auth.get_key("chain") {
            None | Some(Value::Null) => true,
            Some(Value::Array(members)) => members.is_empty(),
            Some(_) => false,
        },
        Some(_) => false,
    }
}

/// Puts `value` under `key` where `map` states none (absent or null).
fn fill(map: &mut Pairs, key: &str, value: Value) {
    if map.get_key(key).is_none_or(Value::is_null) {
        map.insert_key(Value::Text(key.to_owned()), value);
    }
}

/// The moves only a written document needs. The LLM plane's section: the root `models:` (if any) move into
/// `pools.models`, `per_request_fee` into `pools.fees.per_request`, and `rate_card` into `pools.rate_card`.
/// [`crate::upgrade::plan`] has refused a document where one of these homes is taken.
#[cfg(test)]
pub(crate) fn written_moves(doc: &mut Value) {
    written_moves_with_catalog(doc, None);
}

pub(crate) fn written_moves_with_catalog(doc: &mut Value, catalog: Option<&Value>) {
    let open = is_open_relay(doc);
    let rate_card_protocols: Vec<(String, String)> = doc
        .get("rate_card")
        .and_then(Value::as_mapping)
        .map(|card| {
            card.iter()
                .filter_map(|(lane, _)| {
                    let lane = lane.as_str()?;
                    let proto = crate::upgrade::lane_protocol(doc, catalog, lane)?;
                    Some((lane.to_owned(), proto.to_owned()))
                })
                .collect()
        })
        .unwrap_or_default();
    let Some(root) = doc.as_mapping_mut() else {
        return;
    };
    fill(root, "pools", Value::Map(Pairs::new()));
    if let Some(models) = root.remove_key("models") {
        if let Some(Value::Map(pools)) = root.get_key_mut("pools") {
            fill(pools, "models", models);
        }
    }
    // Move 1.5.5 root `per_request_fee` into `pools.fees.per_request` and root `rate_card` into `pools.rate_card`.
    if let Some(fee) = root.remove_key("per_request_fee") {
        if let Some(Value::Map(pools)) = root.get_key_mut("pools") {
            fill(pools, "fees", Value::Map(Pairs::new()));
            if let Some(Value::Map(fees)) = pools.get_key_mut("fees") {
                fill(fees, "per_request", fee);
            }
        }
    }
    if let Some(card) = root.remove_key("rate_card") {
        if let Some(Value::Map(pools)) = root.get_key_mut("pools") {
            fill(
                pools,
                "rate_card",
                convert_legacy_rate_card(card, &rate_card_protocols),
            );
        }
    }
    if root.get_key("store").is_none_or(Value::is_null) {
        let mut store = Pairs::new();
        store.insert_key(Value::Text("module".into()), Value::Text("memory".into()));
        root.insert_key(Value::Text("store".into()), Value::Map(store));
    }
    if !open {
        return;
    }
    let passthrough = root
        .get_key("pools")
        .and_then(Value::as_mapping)
        .is_some_and(|pools| {
            let default = pools
                .get_key("upstream_credentials")
                .and_then(Value::as_str);
            pools.iter().any(|(_, pool)| {
                pool.get("members").is_some()
                    && pool
                        .get("upstream_credentials")
                        .filter(|mode| !mode.is_null())
                        .map_or(default, Value::as_str)
                        == Some("passthrough")
            })
        });
    let every = || Value::Array(vec![Value::Text("*".into())]);
    let mut grant = Pairs::new();
    grant.insert_key(Value::Text("allowed_pools".into()), every());
    if passthrough {
        grant.insert_key(Value::Text("allow_caller_credential".into()), every());
    }
    let anonymous = Value::Array(vec![Value::Text("anonymous".into())]);
    if !matches!(root.get_key("auth"), Some(Value::Map(_))) {
        root.insert_key(Value::Text("auth".into()), Value::Map(Pairs::new()));
    }
    let Some(Value::Map(auth)) = root.get_key_mut("auth") else {
        return;
    };
    auth.insert_key(Value::Text("chain".into()), anonymous);
    // The binding goes into the role bindings the block states (rc1: an existing `"*"` role is kept as written).
    let Value::Map(bindings) =
        auth.entry_or_insert_with("role_bindings", || Value::Map(Pairs::new()))
    else {
        return;
    };
    let Value::Map(table) = bindings.entry_or_insert_with("anonymous", || Value::Map(Pairs::new()))
    else {
        return;
    };
    if !table.contains_key("*") {
        table.insert_key(Value::Text("*".into()), Value::Map(grant));
    }
}

/// config.yaml's text and document when it is unstamped (`None`: stamped, or not a document this write reads).
fn unstamped(config: &Path) -> Result<Option<(String, Value)>, Refusal> {
    let file = File::open(config).map_err(|error| io_refusal(config, "cannot read", &error))?;
    let Some(raw) = bounded(file, MAX_CONFIG_BYTES, config)? else {
        return Err(fatal(format!(
            "CONFIG: {} is larger than {MAX_CONFIG_BYTES} bytes",
            config.display()
        )));
    };
    let Ok(text) = String::from_utf8(raw) else {
        return Err(fatal(format!(
            "CONFIG: {} is not UTF-8 text",
            config.display()
        )));
    };
    let Ok(doc) = yaml::from_str::<Value>(&text) else {
        return Ok(None);
    };
    if !doc.is_map() || crate::upgrade::stamped(&doc) {
        return Ok(None);
    }
    Ok(Some((text, doc)))
}

/// The root listeners' plaintext acceptances and the export instances' `uninstalled` acceptances the resolved
/// document's plan wrote, written into `new` where it states none.
fn carry_acceptances(resolved: &Value, new: &mut Value) {
    let Some(root) = new.as_mapping_mut() else {
        return;
    };
    for key in [
        "listen_insecure_transport",
        "admin_listen_insecure_transport",
    ] {
        let stated = root.get_key(key).is_some();
        if let (Some(accepted), false) = (resolved.get(key), stated) {
            root.insert_key(Value::Text(key.to_owned()), accepted.clone());
        }
    }
    if let Some(Value::Map(providers)) = root.get_key_mut("providers") {
        for (name, entry) in providers.iter_mut() {
            let (Some(name), Value::Map(fields)) = (name.as_str(), entry) else {
                continue;
            };
            for key in ["insecure_transport", "allow_private"] {
                let carried = resolved
                    .get("providers")
                    .and_then(|p| p.get(name))
                    .and_then(|p| p.get(key));
                if let (Some(val), false) = (carried, fields.contains_key(key)) {
                    fields.insert_key(Value::Text(key.into()), val.clone());
                }
            }
        }
    }
    let Some(Value::Map(instances)) = root.get_key_mut("export") else {
        return;
    };
    for (name, entry) in instances.iter_mut() {
        let (Some(name), Value::Map(fields)) = (name.as_str(), entry) else {
            continue;
        };
        let carried = resolved
            .get("export")
            .and_then(|e| e.get(name))
            .and_then(|e| e.get("uninstalled"));
        if let (Some(accepted), false) = (carried, fields.contains_key("uninstalled")) {
            fields.insert_key(Value::Text("uninstalled".into()), accepted.clone());
        }
    }
}

fn read_set_with_cat(
    config: &Path,
    raw: &str,
    doc: &Value,
    cat_path: &Path,
    cat_text: Option<&str>,
) -> String {
    let mut read = raw.to_owned();
    if !crate::upgrade::stamped(doc) {
        if let Some(overlay) = crate::upgrade::folded(doc, config) {
            read.push('\0');
            let source = crate::upgrade::source(&overlay);
            read.push_str(&fs::read_to_string(source).unwrap_or_default());
        }
        read.push('\0');
        read.push_str(&cat_path.to_string_lossy());
        read.push('\0');
        if let Some(text) = cat_text {
            read.push_str(text);
        }
    }
    read
}

/// What boot read, as [`write_back`] compares it under the lock (rc1's plan digest, kept as the bytes): config.yaml's
/// text, the 1.5.5 overlay the plan of an unstamped `doc` folds, and the resolved provider catalog path + bytes (`H38`).
pub fn read_set(config: &Path, raw: &str, doc: &Value) -> String {
    let env_cat = busbar_config::retired::providers_path();
    let named = doc.get("providers_file").and_then(Value::as_str);
    let cat_path = resolve_catalog_path(config, env_cat.as_deref(), named);
    let cat_text = fs::read_to_string(&cat_path).ok();
    read_set_with_cat(config, raw, doc, &cat_path, cat_text.as_deref())
}

fn invalid(path: &Path) -> Refusal {
    io_refusal(
        path,
        "cannot authenticate the rollback copy",
        &ErrorKind::InvalidData.into(),
    )
}

/// A kept archive as rc1's `rollback::read` reads it: absent, or a regular file (never a link) within `archive`'s
/// bound, its handle the file its path names.
fn read_archive(archive: &Archive, path: &Path) -> Result<Option<Vec<u8>>, Refusal> {
    let named = match fs::symlink_metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        named => named.map_err(|error| io_refusal(path, "cannot inspect", &error))?,
    };
    if !named.is_file() {
        return Err(invalid(path));
    }
    let file = File::open(path).map_err(|error| io_refusal(path, "cannot open", &error))?;
    let opened = file
        .metadata()
        .map_err(|error| io_refusal(path, "cannot inspect", &error))?;
    if !opened.is_file() || opened.len() > archive.limit {
        return Err(invalid(path));
    }
    #[cfg(unix)]
    if (opened.dev(), opened.ino()) != (named.dev(), named.ino()) {
        return Err(invalid(path));
    }
    bounded(file, archive.limit, path)?
        .map(Some)
        .ok_or_else(|| invalid(path))
}

/// At most `limit` bytes of `file` (at `path`); `None` when it holds more.
fn bounded(file: File, limit: u64, path: &Path) -> Result<Option<Vec<u8>>, Refusal> {
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| io_refusal(path, "cannot read", &error))?;
    Ok((u64::try_from(bytes.len()).unwrap_or(u64::MAX) <= limit).then_some(bytes))
}

/// rc1's public id of an overlay archive: its directory, resolved, joined with its file name.
fn locator(path: &Path) -> Result<String, Refusal> {
    let dir = directory(path).canonicalize().map_err(|_| invalid(path))?;
    let name = path.file_name().ok_or_else(|| invalid(path))?;
    dir.join(name)
        .into_os_string()
        .into_string()
        .map_err(|_| invalid(path))
}

/// The public id `archive` is sealed under at `path` (rc1: the config's is empty).
fn public_id(archive: &Archive, path: &Path) -> Result<String, Refusal> {
    if *archive == CONFIG {
        Ok(String::new())
    } else {
        locator(path)
    }
}

/// rc1's precondition: the archive at `path` is absent, or a plain or sealed copy of exactly `original`.
fn absent_or_equal(
    sealer: &impl Seal,
    archive: &Archive,
    path: &Path,
    original: &[u8],
) -> Result<(), Refusal> {
    match read_archive(archive, path)? {
        None => Ok(()),
        Some(kept) if kept == original => Ok(()),
        Some(kept) if sealer.holds(archive, &public_id(archive, path)?, &kept, original) => Ok(()),
        Some(_) => Err(fatal(format!(
            "CONFIG: {} exists and is not this config.yaml's original; move it away, then boot again",
            path.display()
        ))),
    }
}

/// rc1's `keep`: `original` sealed as `archive`, published at `path` by a hard link (an existing plain copy of it is
/// replaced; a sealed one that opens to it is kept), then read back and opened to confirm, the directory fsynced.
fn keep(
    sealer: &impl Seal,
    archive: &Archive,
    like: &Path,
    path: &Path,
    original: &[u8],
) -> Result<(), Refusal> {
    let id = public_id(archive, path)?;
    let copy = create_like(like, path, &sealer.seal(archive, &id, original)?)?;
    let published = match fs::hard_link(&copy, path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            match read_archive(archive, path)? {
                Some(kept) if sealer.holds(archive, &id, &kept, original) => Ok(()),
                Some(kept) if kept == original => replace(&copy, path),
                _ => Err(invalid(path)),
            }
        }
        Err(error) => Err(io_refusal(path, "cannot keep the backup", &error)),
    };
    let _ = fs::remove_file(&copy);
    published?;
    match read_archive(archive, path)? {
        Some(kept) if sealer.holds(archive, &id, &kept, original) => {}
        _ => return Err(invalid(path)),
    }
    sync_parent(path)
}

/// rc1's refusal when a 1.5.5 wrote the overlay during its retirement.
fn guard_live(overlay: &Path) -> Refusal {
    fatal(format!(
        "LIVE_WRITER: the 1.5.5 overlay {} was written while the upgrade folded it: a 1.5.5 instance is still running. \
         Stop every 1.5.5 instance and boot again; what it wrote is kept, and config.yaml was not stamped",
        overlay.display()
    ))
}

/// `<overlay><suffix>` beside the overlay.
fn held(overlay: &Path) -> PathBuf {
    sibling(overlay, crate::upgrade::FOLDING_SUFFIX)
}

/// The folded 1.5.5 overlay, retired as rc1's 5c retires it: its bytes kept sealed beside it (`<overlay>.1.5.5`) and
/// indexed beside config.yaml (`<config>.1.5.5.overlay-index`: config.yaml's digest, `present`, the overlay's digest
/// and its path); then the file moved aside (`<overlay>.busbar-folding`) and rc1's folded marker directory put at its
/// path, which a still-running 1.5.5 cannot write. The held file is removed once config.yaml is stamped
/// ([`retire_held`]).
fn guard(
    sealer: &impl Seal,
    config: &Path,
    original: &[u8],
    overlay: &Path,
    bytes: &[u8],
) -> Result<(), Refusal> {
    keep(
        sealer,
        &OVERLAY,
        &crate::upgrade::source(overlay),
        &sibling(overlay, ".1.5.5"),
        bytes,
    )?;
    let path = overlay.to_str().ok_or_else(|| invalid(overlay))?;
    let index = format!(
        "{}\npresent\n{}\n{path}",
        sealer.digest(original),
        sealer.digest(bytes)
    );
    keep(
        sealer,
        &INDEX,
        config,
        &sibling(config, ".1.5.5.overlay-index"),
        index.as_bytes(),
    )?;
    if crate::upgrade::marker(overlay) {
        return Ok(());
    }
    let building = sibling(overlay, &format!(".busbar-p.{}.0", std::process::id()));
    let _ = fs::remove_file(building.join(crate::upgrade::MARKER));
    let _ = fs::remove_dir(&building);
    let made = (|| -> std::io::Result<()> {
        fs::create_dir(&building)?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o644);
        let mut marker = options.open(building.join(crate::upgrade::MARKER))?;
        marker.write_all(crate::upgrade::MARKER_TEXT.as_bytes())?;
        marker.sync_all()?;
        #[cfg(unix)]
        File::open(&building)?.sync_all()?;
        Ok(())
    })();
    let unbuild = || {
        let _ = fs::remove_file(building.join(crate::upgrade::MARKER));
        let _ = fs::remove_dir(&building);
    };
    if let Err(error) = made {
        unbuild();
        return Err(io_refusal(&building, "cannot write", &error));
    }
    let folding = held(overlay);
    // A crash between the two renames below left the overlay held and its path empty: it is moved already.
    if crate::upgrade::source(overlay) != folding {
        if let Err(error) = fs::rename(overlay, &folding) {
            unbuild();
            return Err(if error.kind() == ErrorKind::NotFound {
                guard_live(overlay)
            } else {
                io_refusal(overlay, "cannot move the 1.5.5 overlay", &error)
            });
        }
    }
    // A refused retirement leaves the overlay where 1.5.5 reads it (never over a file a 1.5.5 wrote meanwhile).
    let put_back = || {
        if fs::hard_link(&folding, overlay).is_ok() {
            let _ = fs::remove_file(&folding);
        }
        unbuild();
    };
    // A 1.5.5 rewrote the overlay between the read and the move: put its file back.
    if fs::read(&folding).ok().as_deref() != Some(bytes) {
        put_back();
        return Err(guard_live(overlay));
    }
    if let Err(error) = fs::rename(&building, overlay) {
        put_back();
        return Err(match error.kind() {
            ErrorKind::NotADirectory
            | ErrorKind::IsADirectory
            | ErrorKind::AlreadyExists
            | ErrorKind::DirectoryNotEmpty => guard_live(overlay),
            _ => io_refusal(overlay, "cannot put the folded marker at", &error),
        });
    }
    sync_parent(overlay)
}

/// rc1's settle: the held overlay is removed only once its sealed archive authenticates to its bytes.
fn retire_held(sealer: &impl Seal, overlay: &Path) -> Result<(), Refusal> {
    let folding = held(overlay);
    if !folding.is_file() {
        return Ok(());
    }
    let bytes = fs::read(&folding).map_err(|error| io_refusal(&folding, "cannot read", &error))?;
    let archive = sibling(overlay, ".1.5.5");
    match read_archive(&OVERLAY, &archive)? {
        Some(kept) if sealer.holds(&OVERLAY, &locator(&archive)?, &kept, &bytes) => {}
        _ => return Err(guard_live(overlay)),
    }
    fs::remove_file(&folding).map_err(|error| io_refusal(&folding, "cannot remove", &error))?;
    sync_parent(overlay)
}

/// The overlay a stamped document's held file is still beside (a crash after the stamp, before its retirement).
fn held_overlay(config: &Path) -> Option<PathBuf> {
    let text = fs::read_to_string(config).ok()?;
    let (text, _) = busbar_config::load::interpolate(&text).ok()?;
    let doc = busbar_config::load::document(&text).ok()?;
    let overlay = crate::upgrade::selected(&doc, config)?;
    (crate::upgrade::marker(&overlay) && held(&overlay).is_file()).then_some(overlay)
}

/// How [`write_back`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wrote {
    /// config.yaml is stamped already: nothing written.
    Nothing,
    /// config.yaml was rewritten stamped, its original kept sealed.
    Stamped,
}

fn resolve_catalog_path(config: &Path, env_override: Option<&str>, named: Option<&str>) -> PathBuf {
    let dir = directory(config);
    if let Some(raw) = env_override {
        let p = PathBuf::from(raw);
        if !p.is_absolute() && !p.exists() {
            let beside = dir.join(&p);
            if beside.exists() {
                return beside;
            }
        }
        return p;
    }
    match named {
        Some(raw) => {
            let p = Path::new(raw);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                dir.join(p)
            }
        }
        None => dir.join("providers.yaml"),
    }
}

/// Strips ignored 1.5.5 catalog keys (`notes`) from the providers catalog file when present,
/// staging the cleaned catalog for atomic publication to `providers.busbar-1.6.yaml` beside
/// `config.yaml` and updating `providers_file:` so the original catalog stays intact for rollback.
fn sanitize_providers_file(
    doc: &mut Value,
    source: &Path,
    raw_opt: Option<&str>,
    config: &Path,
) -> Result<Option<(PathBuf, PathBuf, String)>, Refusal> {
    let dir = directory(config);
    let env_override = busbar_config::retired::providers_path();
    let Some(raw) = raw_opt else {
        return Ok(None);
    };
    let Ok(mut catalog) = busbar_plugin_sdk::yaml::from_str::<Value>(raw) else {
        return Ok(None);
    };
    if !busbar_config::load::strip_legacy_catalog_notes(&mut catalog) {
        return Ok(None);
    }
    if env_override.is_some() {
        return Err(fatal(format!(
            "CATALOG: BUSBAR_PROVIDERS points to {} containing removed 1.5.5 `notes:` keys; \
             remove `notes:` from that catalog or unset BUSBAR_PROVIDERS before migrating",
            source.display()
        )));
    }
    let out_name = "providers.busbar-1.6.yaml";
    let out_path = dir.join(out_name);
    let rendered = busbar_plugin_sdk::yaml::to_string(&catalog)
        .map_err(|e| fatal(format!("CATALOG: cannot serialize cleaned catalog: {e}")))?;
    if let Some(root) = doc.as_mapping_mut() {
        root.insert_key(
            Value::Text("providers_file".into()),
            Value::Text(out_name.into()),
        );
    }
    Ok(Some((source.to_path_buf(), out_path, rendered)))
}

/// Converts 1.5.5 `jwt-bearer` provider credentials whose `api_key: { env: VAR }` resolves to a
/// filename (rather than inline JSON) into `{ file: <verbatim path> }`, enforcing the A-M2 leak
/// guard (existing regular file, no control characters) before anything is written to disk.
fn convert_legacy_key_files(
    doc: &mut Value,
    resolved: &Value,
    config: &Path,
) -> Result<(), Refusal> {
    let catalog = crate::upgrade::sibling_catalog(Some(config), resolved);
    let Some(Value::Map(providers)) = doc
        .as_mapping_mut()
        .and_then(|root| root.get_key_mut("providers"))
    else {
        return Ok(());
    };
    for (name, entry) in providers.iter_mut() {
        let (Some(name), Value::Map(fields)) = (name.as_str(), entry) else {
            continue;
        };
        let style = fields.get_key("auth").and_then(Value::as_str).or_else(|| {
            catalog
                .as_ref()
                .and_then(|c| c.get(name))
                .and_then(|p| p.get("auth"))
                .and_then(Value::as_str)
        });
        if style != Some("jwt-bearer") {
            continue;
        }
        let Some(var) = fields
            .get_key("api_key")
            .and_then(|k| k.get("env"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        let Ok(val) = std::env::var(var) else {
            continue;
        };
        if val.trim_start().starts_with('{') {
            continue;
        }
        let regular = !val.is_empty()
            && !val.chars().any(char::is_control)
            && fs::metadata(&val).is_ok_and(|meta| meta.is_file());
        if !regular {
            return Err(fatal(format!(
                "CONFIG: `auth.{name}-outbound`: `/credential` was not converted to an existing key file"
            )));
        }
        let file_ref = vec![(Value::Text("file".into()), Value::Text(val))];
        fields.insert_key(Value::Text("api_key".into()), Value::Map(file_ref));
    }
    Ok(())
}

/// The backup path and write-back entry point.
/// Boot step 0's write-back: an unstamped config.yaml is rewritten stamped, its original kept sealed beside it and a
/// folded 1.5.5 overlay retired as rc1 retires it. `read` is what boot settled:
/// config.yaml (and the overlay it folded) must still hold those bytes under the lock.
///
/// # Errors
/// A config.yaml this boot cannot rewrite as rc1 rewrites it: unreadable, changed since boot read it (LIVE_WRITER), no
/// recovery key, a kept original that is not this one's, a shape the patch writer cannot keep, a 1.5.5 still writing
/// its overlay, or a failed write (config.yaml is then as it was).
#[cold]
#[inline(never)]
pub fn write_back<S: Seal>(
    config: &Path,
    config_only: bool,
    read: &str,
    open: impl FnOnce(&Path, &Path) -> Result<S, Refusal>,
) -> Result<Wrote, Refusal> {
    write_back_committed(config, config_only, read, open).map(|r| {
        if r.is_some() {
            Wrote::Stamped
        } else {
            Wrote::Nothing
        }
    })
}

/// Like [`write_back`], returning `Ok(Some((committed_config, committed_catalog, committed_catalog_path)))` when stamped (`H37`/`H38`).
#[cold]
#[inline(never)]
pub fn write_back_committed<S: Seal>(
    config: &Path,
    config_only: bool,
    read: &str,
    open: impl FnOnce(&Path, &Path) -> Result<S, Refusal>,
) -> Result<Option<(String, String, PathBuf)>, Refusal> {
    let key = || {
        std::env::var_os(RECOVERY_KEY_ENV).ok_or_else(|| {
            fatal(format!(
                "CONFIG: set {RECOVERY_KEY_ENV} to an external 32-byte recovery key before upgrading"
            ))
        })
    };
    // A stamped document adds nothing to the operator's directory (no lock file), unless a crash left its folded
    // overlay held beside it; an unstamped one is re-read under the lock, where a peer may have stamped it meanwhile.
    if unstamped(config)?.is_none() {
        let Some(overlay) = held_overlay(config) else {
            return Ok(None);
        };
        let _held = lock(config)?;
        let sealer = open(config, Path::new(&key()?))?;
        retire_held(&sealer, &overlay)?;
        return Ok(None);
    }
    let _held = lock(config)?;
    let Some((text, old)) = unstamped(config)? else {
        return Ok(None);
    };
    let (interpolated, _) = busbar_config::load::interpolate(&text)?;
    let mut resolved = busbar_config::load::document(&interpolated)?;
    let env_cat = busbar_config::retired::providers_path();
    let named_cat = resolved.get("providers_file").and_then(Value::as_str);
    let explicit_cat = env_cat.is_some() || named_cat.is_some();
    let snap_cat_path = resolve_catalog_path(config, env_cat.as_deref(), named_cat);
    let snap_cat_raw = match fs::read_to_string(&snap_cat_path) {
        Ok(t) => Some(t),
        Err(e) if e.kind() == ErrorKind::NotFound && !explicit_cat => None,
        Err(e) => {
            return Err(fatal(format!(
                "VERIFY: cannot read provider catalog {}: {e}; nothing was written",
                snap_cat_path.display()
            )))
        }
    };
    if read_set_with_cat(
        config,
        &text,
        &resolved,
        &snap_cat_path,
        snap_cat_raw.as_deref(),
    ) != read
    {
        return Err(fatal(format!(
            "LIVE_WRITER: {} or the 1.5.5 overlay/catalog changed between the plan and the write: stop every 1.5.5 instance \
             and every other writer of these files, then boot again; nothing was written",
            config.display()
        )));
    }
    let overlay = crate::upgrade::folded(&resolved, config).map(|overlay| {
        let bytes = fs::read(crate::upgrade::source(&overlay)).unwrap_or_default();
        (overlay, bytes)
    });
    let mut new = old.clone();
    crate::upgrade::plan(&mut new, Some(config), config_only)?;
    // The acceptances are judged on the resolved document, as boot reads it and rc1 judges them: a templated
    // address or module word is decided by what it resolves to, and the written text keeps the template.
    crate::upgrade::plan(&mut resolved, Some(config), config_only)?;
    carry_acceptances(&resolved, &mut new);
    let catalog = crate::upgrade::sibling_catalog(Some(config), &resolved);
    written_moves_with_catalog(&mut new, catalog.as_ref());
    convert_legacy_key_files(&mut new, &resolved, config)?;
    let staged_catalog =
        sanitize_providers_file(&mut new, &snap_cat_path, snap_cat_raw.as_deref(), config)?;
    let (check_cat_text, check_cat_path) = match &staged_catalog {
        Some((_, p, t)) => (t.clone(), p.clone()),
        None => (snap_cat_raw.unwrap_or_default(), snap_cat_path),
    };
    let preview = crate::edit::patch(&text, &old, &new, Some(FORMAT))
        .map_err(|why| fatal(format!("VERIFY: {why}; nothing was written")))?;
    // Verify structural parseability before touching disk; offline migration intentionally allows
    // unset runtime env vars and semantic refusals that `busbar --validate` / boot will judge.
    busbar_config::load::read_with(&preview, &check_cat_text, check_cat_path.clone()).map_err(
        |r| {
            fatal(format!(
                "VERIFY: migrated config fails to parse: {r}; nothing was written"
            ))
        },
    )?;
    let sealer = open(config, Path::new(&key()?))?;
    let backup = crate::upgrade::backup_path(config);
    absent_or_equal(&sealer, &CONFIG, &backup, text.as_bytes())?;
    if let Some((overlay, bytes)) = &overlay {
        absent_or_equal(&sealer, &OVERLAY, &sibling(overlay, ".1.5.5"), bytes)?;
    }
    let _cat_lock = match &staged_catalog {
        Some((_, cat_path, cat_text)) => {
            let guard = lock_catalog(cat_path)?;
            match fs::read(cat_path) {
                Ok(existing) if existing != cat_text.as_bytes() => {
                    return Err(fatal(format!(
                        "CATALOG: {} already exists with different content; nothing was written",
                        cat_path.display()
                    )));
                }
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(io_refusal(cat_path, "cannot read", &e)),
            }
            Some(guard)
        }
        None => None,
    };
    seal_lifted_credentials(&mut new, config, &sealer)?;
    let stamped = crate::edit::patch(&text, &old, &new, Some(FORMAT))
        .map_err(|why| fatal(format!("VERIFY: {why}; nothing was written")))?;
    busbar_config::load::read_with(&stamped, &check_cat_text, check_cat_path.clone()).map_err(
        |r| {
            fatal(format!(
                "VERIFY: migrated config fails to parse: {r}; nothing was written"
            ))
        },
    )?;
    let fresh = create_like(config, config, stamped.as_bytes())?;
    let kept =
        keep(&sealer, &CONFIG, config, &backup, text.as_bytes()).and_then(|()| match &overlay {
            Some((path, bytes)) => guard(&sealer, config, text.as_bytes(), path, bytes),
            None => Ok(()),
        });
    if let Err(refusal) = kept {
        let _ = fs::remove_file(&fresh);
        return Err(refusal);
    }
    if let Some((src_path, cat_path, cat_text)) = &staged_catalog {
        let need_write = match fs::read(cat_path) {
            Ok(existing) if existing == cat_text.as_bytes() => false,
            Ok(_) => {
                let _ = fs::remove_file(&fresh);
                return Err(fatal(format!(
                    "CATALOG: {} already exists with different content; nothing was written",
                    cat_path.display()
                )));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => true,
            Err(e) => {
                let _ = fs::remove_file(&fresh);
                return Err(io_refusal(cat_path, "cannot read", &e));
            }
        };
        if need_write {
            let fresh_cat = match create_like(src_path, cat_path, cat_text.as_bytes()) {
                Ok(p) => p,
                Err(refusal) => {
                    let _ = fs::remove_file(&fresh);
                    return Err(refusal);
                }
            };
            if let Err(refusal) = replace(&fresh_cat, cat_path) {
                let _ = fs::remove_file(&fresh_cat);
                let _ = fs::remove_file(&fresh);
                return Err(refusal);
            }
        }
    }
    replace(&fresh, config)?;
    if let Some((path, _)) = &overlay {
        retire_held(&sealer, path)?;
    }
    Ok(Some((stamped, check_cat_text, check_cat_path)))
}

/// Seals any plaintext password lifted by `upgrade::provider_userinfo` into a `0o600` `.busbar-sealed` file beside
/// `config.yaml` and rewrites `identity-providers.<id>.settings.credential` to `{ file: <path> }`. A credential that
/// names a `${VAR}` holds no secret and stays as written: sealed, its reference would be presented as the password.
fn seal_lifted_credentials(
    doc: &mut Value,
    config: &Path,
    sealer: &impl Seal,
) -> Result<(), Refusal> {
    let Some(Value::Map(idps)) = doc
        .as_mapping_mut()
        .and_then(|root| root.get_key_mut("identity-providers"))
    else {
        return Ok(());
    };
    let dir = directory(config);
    let cfg_name = config
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("config");
    for (id, entry) in idps.iter_mut() {
        let (Some(id), Some(settings)) = (
            id.as_str(),
            entry
                .as_mapping_mut()
                .and_then(|m| m.get_key_mut("settings"))
                .and_then(Value::as_mapping_mut),
        ) else {
            continue;
        };
        let Some(password) = settings
            .get_key("credential")
            .and_then(Value::as_str)
            .filter(|text| !text.contains("${"))
            .map(str::to_owned)
        else {
            continue;
        };
        let candidate = dir.join(format!(
            "{}.{cfg_name}-{}.{id}-password.busbar-sealed",
            cfg_name.len(),
            id.len()
        ));
        let path_str = locator(&candidate)?;
        let path = PathBuf::from(&path_str);
        absent_or_equal(sealer, &LIFTED, &path, password.as_bytes())?;
        let sealed = sealer.seal(&LIFTED, &path_str, password.as_bytes())?;
        let refuse = |e: &std::io::Error| io_refusal(&path, "cannot write lifted secret", e);
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(refuse(&ErrorKind::AlreadyExists.into()));
        }
        let fresh = sibling(&path, &format!(".busbar-new.{}", std::process::id()));
        let _ = fs::remove_file(&fresh);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts.open(&fresh).map_err(|e| refuse(&e))?;
        #[cfg(unix)]
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        if let Err(e) = file.write_all(&sealed).and_then(|()| file.sync_all()) {
            let _ = fs::remove_file(&fresh);
            return Err(refuse(&e));
        }
        replace(&fresh, &path)?;
        let file_ref = Value::Map(vec![(Value::Text("file".into()), Value::Text(path_str))]);
        settings.insert_key(Value::Text("credential".into()), file_ref);
    }
    Ok(())
}

/// Restores the authenticated 1.5.5 rollback copy `<config>.1.5.5` (and any archived overlay)
/// over `config` under the migration lock using the external recovery key named by [`RECOVERY_KEY_ENV`].
///
/// # Errors
/// Refuses missing/unreadable key, missing/symlinked/malformed/tampered backup, or non-1.5.5 payload.
pub fn restore_original<S: Seal>(
    config: &Path,
    load: fn(&Path, &Path) -> Result<S, Refusal>,
) -> Result<(), Refusal> {
    let _held = lock(config)?;
    let key_path = std::env::var_os(RECOVERY_KEY_ENV)
        .map(PathBuf::from)
        .ok_or_else(|| {
            fatal(format!(
                "CONFIG: set {RECOVERY_KEY_ENV} to an external 32-byte recovery key before restoring"
            ))
        })?;
    let sealer = load(config, &key_path)?;
    let backup = crate::upgrade::backup_path(config);
    let sealed = read_archive(&CONFIG, &backup)?.ok_or_else(|| {
        io_refusal(
            &backup,
            "cannot find rollback copy",
            &ErrorKind::NotFound.into(),
        )
    })?;
    let cfg_id = public_id(&CONFIG, &backup)?;
    let plain = sealer.open(&CONFIG, &cfg_id, &sealed)?;
    let text = std::str::from_utf8(&plain)
        .map_err(|_| fatal("CONFIG: rollback copy is not valid UTF-8".into()))?;
    let parsed: Value = yaml::from_str(text)
        .map_err(|_| fatal("CONFIG: rollback copy is not valid YAML".into()))?;
    let version = match parsed.get("config_version") {
        None | Some(Value::Null) => 0u64,
        Some(v) => v
            .as_u64()
            .ok_or_else(|| fatal("CONFIG: rollback copy has invalid config_version".into()))?,
    };
    if !matches!(parsed, Value::Map(_) | Value::Null) || version != 0 {
        return Err(fatal(
            "CONFIG: rollback copy is not a 1.5.5 configuration".into(),
        ));
    }
    let expected_cfg_digest = sealer.digest(&plain);
    // Verify and stage any archived 1.5.5 overlay BEFORE mutating disk state (`guard` writes a 4-line
    // record: `<cfg_digest>\n<present|absent>\n<overlay_digest>\n<overlay_path>`).
    let index_path = sibling(config, ".1.5.5.overlay-index");
    let mut staged_overlay: Option<(PathBuf, PathBuf)> = None;
    if let Some(index_sealed) = read_archive(&INDEX, &index_path)? {
        let index_id = public_id(&INDEX, &index_path)?;
        let index_plain = sealer.open(&INDEX, &index_id, &index_sealed)?;
        let index_text = std::str::from_utf8(&index_plain)
            .map_err(|_| fatal("CONFIG: overlay rollback index is not valid UTF-8".into()))?;
        let mut lines = index_text.lines();
        let cfg_digest = lines
            .next()
            .ok_or_else(|| fatal("CONFIG: overlay rollback index is truncated".into()))?;
        let status = lines
            .next()
            .ok_or_else(|| fatal("CONFIG: overlay rollback index missing status".into()))?;
        let ov_digest = lines
            .next()
            .ok_or_else(|| fatal("CONFIG: overlay rollback index missing overlay digest".into()))?;
        let ov_str = lines
            .next()
            .ok_or_else(|| fatal("CONFIG: overlay rollback index missing overlay path".into()))?;
        if cfg_digest != expected_cfg_digest {
            return Err(fatal(
                "CONFIG: overlay rollback index does not match rollback config digest".into(),
            ));
        }
        if status == "present" {
            let ov_path = PathBuf::from(ov_str);
            let ov_backup = crate::upgrade::backup_path(&ov_path);
            let ov_sealed = read_archive(&OVERLAY, &ov_backup)?.ok_or_else(|| {
                io_refusal(
                    &ov_backup,
                    "cannot find overlay rollback copy",
                    &ErrorKind::NotFound.into(),
                )
            })?;
            let ov_id = public_id(&OVERLAY, &ov_backup)?;
            let ov_plain = sealer.open(&OVERLAY, &ov_id, &ov_sealed)?;
            if sealer.digest(&ov_plain) != ov_digest {
                return Err(fatal(
                    "CONFIG: overlay rollback copy digest does not match index".into(),
                ));
            }
            let ov_fresh = create_like(&ov_backup, &ov_path, &ov_plain)?;
            staged_overlay = Some((ov_fresh, ov_path));
        } else if status != "absent" {
            return Err(fatal(
                "CONFIG: overlay rollback index has unrecognized status".into(),
            ));
        }
    }
    // Stage config.yaml replacement and commit config first; only then commit overlay and retire marker/held.
    let committed = (|| -> Result<(), Refusal> {
        let fresh = create_like(&backup, config, &plain)?;
        replace(&fresh, config)?;
        let Some((ov_fresh, ov_path)) = &staged_overlay else {
            return Ok(());
        };
        let moved_marker = if crate::upgrade::marker(ov_path) {
            let aside = sibling(ov_path, &format!(".busbar-restore.{}", std::process::id()));
            let _ = fs::remove_dir_all(&aside);
            fs::rename(ov_path, &aside)
                .map_err(|e| io_refusal(ov_path, "cannot move overlay marker aside", &e))?;
            Some(aside)
        } else {
            None
        };
        if let Err(err) = replace(ov_fresh, ov_path) {
            if let Some(aside) = moved_marker {
                let _ = fs::rename(&aside, ov_path);
            }
            return Err(err);
        }
        if let Some(aside) = moved_marker {
            let _ = fs::remove_dir_all(&aside);
        }
        let _ = fs::remove_file(held(ov_path));
        Ok(())
    })();
    // The staged overlay holds the opened plaintext: a refused restore leaves none behind.
    if let (Err(_), Some((ov_fresh, _))) = (&committed, &staged_overlay) {
        let _ = fs::remove_file(ov_fresh);
    }
    committed
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;

    #[test]
    fn seal_lifted_credentials_refuses_existing_symlink() {
        struct FakeSeal;
        impl Seal for FakeSeal {
            fn seal(&self, _: &Archive, _: &str, plain: &[u8]) -> Result<Vec<u8>, Refusal> {
                Ok(plain.to_vec())
            }
            fn holds(&self, _: &Archive, _: &str, _: &[u8], _: &[u8]) -> bool {
                true
            }
            fn open(&self, _: &Archive, _: &str, sealed: &[u8]) -> Result<Vec<u8>, Refusal> {
                Ok(sealed.to_vec())
            }
            fn digest(&self, _: &[u8]) -> String {
                String::new()
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "busbar-stamp-lifted-symlink-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let cfg = dir.join("config.yaml");
        let victim = dir.join("victim.txt");
        let link = dir.join("11.config.yaml-4.ldap-password.busbar-sealed");
        fs::write(&cfg, "config_version: 1\n").expect("write cfg");
        fs::write(&victim, "untouched").expect("write victim");
        std::os::unix::fs::symlink(&victim, &link).expect("create symlink");
        let mut doc: Value = yaml::from_str(
            "identity-providers:\n  ldap:\n    settings:\n      credential: super-secret\n",
        )
        .expect("parse yaml");
        let res = seal_lifted_credentials(&mut doc, &cfg, &FakeSeal);
        let after = fs::read_to_string(&victim).expect("read victim");
        let _ = fs::remove_dir_all(&dir);
        assert!(res.is_err(), "symlink destination must be refused");
        assert_eq!(after, "untouched");
    }

    #[test]
    fn seal_lifted_credentials_isolates_configs_and_refuses_different_existing() {
        struct ExactSeal;
        impl Seal for ExactSeal {
            fn seal(&self, _: &Archive, _: &str, plain: &[u8]) -> Result<Vec<u8>, Refusal> {
                Ok(plain.to_vec())
            }
            fn holds(&self, _: &Archive, _: &str, kept: &[u8], plain: &[u8]) -> bool {
                kept == plain
            }
            fn open(&self, _: &Archive, _: &str, sealed: &[u8]) -> Result<Vec<u8>, Refusal> {
                Ok(sealed.to_vec())
            }
            fn digest(&self, _: &[u8]) -> String {
                String::new()
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "busbar-stamp-lifted-isolate-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let cfg_a = dir.join("a.yaml");
        let cfg_b = dir.join("b.yaml");
        fs::write(&cfg_a, "config_version: 1\n").expect("write a");
        fs::write(&cfg_b, "config_version: 1\n").expect("write b");

        let mut doc_a: Value = yaml::from_str(
            "identity-providers:\n  ldap:\n    settings:\n      credential: secret-a\n",
        )
        .expect("parse a");
        let mut doc_b: Value = yaml::from_str(
            "identity-providers:\n  ldap:\n    settings:\n      credential: secret-b\n",
        )
        .expect("parse b");
        seal_lifted_credentials(&mut doc_a, &cfg_a, &ExactSeal).expect("lift a");
        seal_lifted_credentials(&mut doc_b, &cfg_b, &ExactSeal).expect("lift b");
        assert_eq!(
            fs::read(dir.join("6.a.yaml-4.ldap-password.busbar-sealed")).expect("read a"),
            b"secret-a"
        );
        assert_eq!(
            fs::read(dir.join("6.b.yaml-4.ldap-password.busbar-sealed")).expect("read b"),
            b"secret-b"
        );

        let mut doc_a_diff: Value = yaml::from_str(
            "identity-providers:\n  ldap:\n    settings:\n      credential: other-secret\n",
        )
        .expect("parse diff");
        assert!(
            seal_lifted_credentials(&mut doc_a_diff, &cfg_a, &ExactSeal).is_err(),
            "must refuse overwriting existing lifted secret with different content"
        );
        assert_eq!(
            fs::read(dir.join("6.a.yaml-4.ldap-password.busbar-sealed")).expect("still a"),
            b"secret-a"
        );

        // Hyphenated config basenames and provider IDs must never collide.
        let cfg_ab = dir.join("a-b");
        let cfg_a_only = dir.join("a");
        fs::write(&cfg_ab, "config_version: 1\n").expect("write a-b");
        fs::write(&cfg_a_only, "config_version: 1\n").expect("write a");
        let mut doc_1: Value =
            yaml::from_str("identity-providers:\n  c:\n    settings:\n      credential: pw-1\n")
                .expect("parse 1");
        let mut doc_2: Value =
            yaml::from_str("identity-providers:\n  b-c:\n    settings:\n      credential: pw-2\n")
                .expect("parse 2");
        seal_lifted_credentials(&mut doc_1, &cfg_ab, &ExactSeal).expect("lift a-b + c");
        seal_lifted_credentials(&mut doc_2, &cfg_a_only, &ExactSeal).expect("lift a + b-c");
        assert_eq!(
            fs::read(dir.join("3.a-b-1.c-password.busbar-sealed")).expect("read 1"),
            b"pw-1"
        );
        assert_eq!(
            fs::read(dir.join("1.a-3.b-c-password.busbar-sealed")).expect("read 2"),
            b"pw-2"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn relative_busbar_providers_env_resolves_beside_config() {
        let _env_guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        struct PassSeal;
        impl Seal for PassSeal {
            fn seal(&self, _: &Archive, _: &str, plain: &[u8]) -> Result<Vec<u8>, Refusal> {
                Ok(plain.to_vec())
            }
            fn holds(&self, _: &Archive, _: &str, sealed: &[u8], plain: &[u8]) -> bool {
                sealed == plain
            }
            fn open(&self, _: &Archive, _: &str, sealed: &[u8]) -> Result<Vec<u8>, Refusal> {
                Ok(sealed.to_vec())
            }
            fn digest(&self, _: &[u8]) -> String {
                String::from("deadbeef")
            }
        }
        let dir =
            std::env::temp_dir().join(format!("busbar-stamp-providers-env-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let cfg = dir.join("config.yaml");
        let cat = dir.join("fleet-providers.yaml");
        let key = dir.join("recovery.key");
        let raw = "listen: 127.0.0.1:0\nproviders:\n  acme:\n    api_key: { env: ACME_KEY }\nmodels:\n  m:\n    provider: acme\n";
        fs::write(&cfg, raw).expect("write cfg");
        fs::write(
            &cat,
            "providers:\n  acme:\n    protocol: openai\n    base_url: https://api.acme.example/v1\n",
        )
        .expect("write cat");
        fs::write(&key, [7u8; 32]).expect("write key");

        let prior_prov = std::env::var_os("BUSBAR_PROVIDERS");
        let prior_key = std::env::var_os(RECOVERY_KEY_ENV);
        std::env::set_var("BUSBAR_PROVIDERS", "fleet-providers.yaml");
        std::env::set_var(RECOVERY_KEY_ENV, &key);
        let doc = busbar_config::load::document(raw).expect("doc");
        let rs = read_set(&cfg, raw, &doc);
        let res = write_back(&cfg, false, &rs, |_, _| Ok(PassSeal));
        match prior_prov {
            Some(v) => std::env::set_var("BUSBAR_PROVIDERS", v),
            None => std::env::remove_var("BUSBAR_PROVIDERS"),
        }
        match prior_key {
            Some(v) => std::env::set_var(RECOVERY_KEY_ENV, v),
            None => std::env::remove_var(RECOVERY_KEY_ENV),
        }
        let _ = fs::remove_dir_all(&dir);
        assert!(
            matches!(res, Ok(Wrote::Stamped)),
            "relative BUSBAR_PROVIDERS beside config.yaml must resolve cleanly: {res:?}"
        );
    }

    #[test]
    fn shared_catalog_publication_is_coordinated_by_catalog_lock() {
        let _env_guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        struct PassSeal;
        impl Seal for PassSeal {
            fn seal(&self, _: &Archive, _: &str, plain: &[u8]) -> Result<Vec<u8>, Refusal> {
                Ok(plain.to_vec())
            }
            fn holds(&self, _: &Archive, _: &str, sealed: &[u8], plain: &[u8]) -> bool {
                sealed == plain
            }
            fn open(&self, _: &Archive, _: &str, sealed: &[u8]) -> Result<Vec<u8>, Refusal> {
                Ok(sealed.to_vec())
            }
            fn digest(&self, _: &[u8]) -> String {
                String::from("deadbeef")
            }
        }
        let dir =
            std::env::temp_dir().join(format!("busbar-stamp-cat-lock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let cfg_a = dir.join("a.yaml");
        let cfg_b = dir.join("b.yaml");
        let cat_a = dir.join("prov-a.yaml");
        let cat_b = dir.join("prov-b.yaml");
        let key = dir.join("recovery.key");
        let raw_a = "listen: 127.0.0.1:0\nproviders_file: prov-a.yaml\nproviders:\n  acme:\n    api_key: { env: ACME_KEY }\nmodels:\n  m:\n    provider: acme\n";
        let raw_b = "listen: 127.0.0.1:0\nproviders_file: prov-b.yaml\nproviders:\n  beta:\n    api_key: { env: BETA_KEY }\nmodels:\n  m:\n    provider: beta\n";
        fs::write(&cfg_a, raw_a).expect("write a");
        fs::write(&cfg_b, raw_b).expect("write b");
        fs::write(
            &cat_a,
            "acme:\n  protocol: openai\n  base_url: https://a.example/v1\n  notes: legacy-a\n",
        )
        .expect("write cat a");
        fs::write(
            &cat_b,
            "beta:\n  protocol: openai\n  base_url: https://b.example/v1\n  notes: legacy-b\n",
        )
        .expect("write cat b");
        fs::write(&key, [7u8; 32]).expect("write key");

        let prior_key = std::env::var_os(RECOVERY_KEY_ENV);
        std::env::set_var(RECOVERY_KEY_ENV, &key);
        let doc_a = busbar_config::load::document(raw_a).expect("doc a");
        let rs_a = read_set(&cfg_a, raw_a, &doc_a);
        let doc_b = busbar_config::load::document(raw_b).expect("doc b");
        let rs_b = read_set(&cfg_b, raw_b, &doc_b);

        let (cfg_a2, cfg_b2) = (cfg_a.clone(), cfg_b.clone());
        let h_a =
            std::thread::spawn(move || write_back(&cfg_a2, false, &rs_a, |_, _| Ok(PassSeal)));
        let h_b =
            std::thread::spawn(move || write_back(&cfg_b2, false, &rs_b, |_, _| Ok(PassSeal)));
        let res_a = h_a.join().expect("join a");
        let res_b = h_b.join().expect("join b");

        match prior_key {
            Some(v) => std::env::set_var(RECOVERY_KEY_ENV, v),
            None => std::env::remove_var(RECOVERY_KEY_ENV),
        }
        // Exactly one migration must succeed and the conflicting second migration must fail with CATALOG conflict,
        // without overwriting the first migration's published providers.busbar-1.6.yaml!
        let (ok_count, err_count) = (
            usize::from(matches!(res_a, Ok(Wrote::Stamped)))
                + usize::from(matches!(res_b, Ok(Wrote::Stamped))),
            usize::from(res_a.is_err()) + usize::from(res_b.is_err()),
        );
        let shared = fs::read_to_string(dir.join("providers.busbar-1.6.yaml")).unwrap_or_default();
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(
            ok_count, 1,
            "exactly one conflicting migration must win: a={res_a:?}, b={res_b:?}"
        );
        assert_eq!(
            err_count, 1,
            "conflicting second migration must fail closed: a={res_a:?}, b={res_b:?}"
        );
        assert!(
            (matches!(res_a, Ok(Wrote::Stamped)) && shared.contains("https://a.example/v1"))
                || (matches!(res_b, Ok(Wrote::Stamped)) && shared.contains("https://b.example/v1")),
            "published shared catalog must match the winning migration: {shared}"
        );
    }

    #[test]
    fn fix1_null_sections_take_the_moved_values() {
        let mut empty: Value = yaml::from_str(
            "pools:\nmodels: {m: {provider: p}}\nper_request_fee: 5\nrate_card: {m: {input_utok: 2}}\n",
        )
        .expect("parse");
        written_moves(&mut empty);
        let pools = empty.get("pools").expect("pools");
        assert!(
            pools.get("models").and_then(|m| m.get("m")).is_some(),
            "{pools:?}"
        );
        let fee = pools.get("fees").and_then(|f| f.get("per_request"));
        assert_eq!(fee.and_then(Value::as_u64), Some(5), "{pools:?}");
        assert!(
            pools.get("rate_card").and_then(|c| c.get("m")).is_some(),
            "{pools:?}"
        );
        let mut fees: Value =
            yaml::from_str("pools: {fees: null}\nper_request_fee: 5\n").expect("parse");
        written_moves(&mut fees);
        let fee = fees
            .get("pools")
            .and_then(|p| p.get("fees"))
            .and_then(|f| f.get("per_request"));
        assert_eq!(fee.and_then(Value::as_u64), Some(5), "{fees:?}");
    }

    /// Keeps every archive as its plain bytes.
    struct Fix1Seal;
    impl Seal for Fix1Seal {
        fn seal(&self, _: &Archive, _: &str, plain: &[u8]) -> Result<Vec<u8>, Refusal> {
            Ok(plain.to_vec())
        }
        fn holds(&self, _: &Archive, _: &str, sealed: &[u8], plain: &[u8]) -> bool {
            sealed == plain
        }
        fn open(&self, _: &Archive, _: &str, sealed: &[u8]) -> Result<Vec<u8>, Refusal> {
            Ok(sealed.to_vec())
        }
        fn digest(&self, _: &[u8]) -> String {
            String::from("d")
        }
    }

    /// `run` in a fresh directory, with the recovery key's variable set.
    fn fix1_keyed<T>(tag: &str, run: impl FnOnce(&Path) -> T) -> T {
        let _env_guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("busbar-stamp-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let prior = std::env::var_os(RECOVERY_KEY_ENV);
        std::env::set_var(RECOVERY_KEY_ENV, dir.join("recovery.key"));
        let out = run(&dir);
        match prior {
            Some(v) => std::env::set_var(RECOVERY_KEY_ENV, v),
            None => std::env::remove_var(RECOVERY_KEY_ENV),
        }
        let _ = fs::remove_dir_all(&dir);
        out
    }

    #[test]
    fn fix1_an_overlay_held_by_a_crash_before_its_marker_is_folded() {
        let (res, config, marked, held_left) = fix1_keyed("held-overlay", |dir| {
            let cfg = dir.join("config.yaml");
            let raw = "listen: 127.0.0.1:0\nproviders:\n  acme:\n    api_key: { env: ACME_KEY }\nmodels:\n  m:\n    provider: acme\n";
            fs::write(&cfg, raw).expect("write cfg");
            let overlay = dir.join("busbar-overlay.json");
            let folding = dir.join("busbar-overlay.json.busbar-folding");
            fs::write(
                &folding,
                "{\"root\": {\"limits\": {\"max_inbound_concurrent\": 77}}}",
            )
            .expect("write the held overlay");
            let doc = busbar_config::load::document(raw).expect("doc");
            let read = read_set(&cfg, raw, &doc);
            let res = write_back(&cfg, false, &read, |_, _| Ok(Fix1Seal));
            (
                res,
                fs::read_to_string(&cfg).unwrap_or_default(),
                crate::upgrade::marker(&overlay),
                folding.exists(),
            )
        });
        assert!(matches!(res, Ok(Wrote::Stamped)), "{res:?}");
        assert!(config.contains("max_inbound_concurrent: 77"), "{config}");
        assert!(marked, "the folded marker is at the overlay's path");
        assert!(!held_left, "the held overlay is retired");
    }

    #[test]
    fn fix1_a_refused_restore_leaves_no_staged_overlay() {
        let (res, left) = fix1_keyed("restore-staged", |dir| {
            let cfg = dir.join("config.yaml");
            let state = dir.join("state");
            fs::create_dir_all(&state).expect("state dir");
            let overlay = state.join("ov.json");
            fs::write(&cfg, "config_version: 1\n").expect("write cfg");
            fs::write(dir.join("config.yaml.1.5.5"), "listen: 127.0.0.1:0\n").expect("backup");
            fs::write(state.join("ov.json.1.5.5"), "{}").expect("overlay backup");
            fs::write(
                dir.join("config.yaml.1.5.5.overlay-index"),
                format!("d\npresent\nd\n{}", overlay.display()),
            )
            .expect("index");
            // A directory where config.yaml's replacement is staged: that write is refused.
            fs::create_dir_all(dir.join(format!("config.yaml.busbar-new.{}", std::process::id())))
                .expect("obstacle");
            let res = restore_original(&cfg, |_, _| Ok(Fix1Seal));
            let left = fs::read_dir(&state).expect("state").flatten();
            let left: Vec<PathBuf> = left
                .map(|entry| entry.path())
                .filter(|path| path.to_string_lossy().contains(".busbar-new."))
                .collect();
            (res, left)
        });
        assert!(res.is_err(), "the staged config.yaml cannot be written");
        assert!(left.is_empty(), "the opened overlay is left at {left:?}");
    }

    #[test]
    fn fix1_a_templated_credential_is_not_sealed() {
        let (doc, names) = fix1_keyed("templated", |dir| {
            let cfg = dir.join("config.yaml");
            let mut doc: Value = yaml::from_str(
                "identity-providers:\n  ldap:\n    settings: {credential: \"${LDAP_PW}\"}\n  plain:\n    settings: {credential: literal}\n",
            )
            .expect("parse");
            seal_lifted_credentials(&mut doc, &cfg, &Fix1Seal).expect("sealed");
            let names: Vec<String> = fs::read_dir(dir)
                .expect("dir")
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect();
            (doc, names)
        });
        let credential = |id: &str| {
            doc.get("identity-providers")
                .and_then(|i| i.get(id))
                .and_then(|p| p.get("settings"))
                .and_then(|s| s.get("credential"))
        };
        assert_eq!(
            credential("ldap").and_then(Value::as_str),
            Some("${LDAP_PW}")
        );
        assert!(credential("plain").and_then(|c| c.get("file")).is_some());
        assert!(!names.iter().any(|n| n.contains("ldap")), "{names:?}");
    }
}
