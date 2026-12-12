// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The 1.5.5 upgrade in memory (RC3-DESIGN §5, D3): what boot step 0 and `--validate` read an unstamped document
//! as, re-implemented compactly after rc1's `busbar-migrate` (rc1's code stays the reference for the words). It
//! folds the 1.5.5 overlay 1.5.5 selected (`config.overlay.file`, else its variable, else its default file
//! beside config.yaml) with 1.5.5's `root` semantics, and writes the plaintext acceptance
//! of each root listener 1.5.5 served to the network in the clear. Nothing is written to disk here.

use std::path::{Path, PathBuf};

use busbar_errors::Refusal;
use busbar_plugin_sdk::net;
use busbar_plugin_sdk::yaml::{self, prelude::*};

/// Legacy 1.5.5 `on_exhausted` fallback member-set key name.
pub(crate) const LEGACY_FALLBACK_KEY: &str = "fallback_pool";

/// The 1.5.5 overlay's selectors (its variable, then its default file name), kept as data: only this upgrade of an
/// unstamped document reads them, never a stamped boot.
const SELECTORS: &str = include_str!("overlay_selectors.txt");

/// The `n`th selector line.
fn selector(n: usize) -> &'static str {
    SELECTORS
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .nth(n)
        .unwrap_or_default()
}

/// rc1's CLI_VALIDATE_CONFIG_INVALID, the code a refused upgrade carries.
const CONFIG_INVALID: u16 = 3015;
/// `root` sections 1.5.5 replaced whole; every other section it patched field by field.
const ROOT_WHOLE: [&str; 8] = [
    "listen",
    "tls",
    "admin_listen",
    "admin_tls",
    "admin_require_mtls",
    "rate_card",
    "per_request_fee",
    "store",
];
/// The reason the upgrade writes in each listener acceptance it carries from 1.5.5.
const CARRIED_REASON: &str = "served without TLS by 1.5.5, carried by the 1.6.0 upgrade";
/// The root listeners: `(setting, tls, acceptance, default address)`.
const LISTENERS: [(&str, &str, &str, &str); 2] = [
    ("listen", "tls", "listen_insecure_transport", "0.0.0.0:8080"),
    (
        "admin_listen",
        "admin_tls",
        "admin_listen_insecure_transport",
        "127.0.0.1:8081",
    ),
];

/// Whether `doc` is stamped for 1.6 (`config_version:` written): a stamped document is read as written.
pub(crate) fn stamped(doc: &Value) -> bool {
    doc.get("config_version").is_some()
}

/// Upgrades the unstamped `doc` in place, as rc1's plan does in memory: the overlay fold (`config` is config.yaml's
/// path; `None` reads no overlay), then the listener acceptances. The report lines, in rc1's order.
///
/// # Errors
/// An overlay that is pending its fold under `--config-only`, or that does not read as 1.5.5 read it.
#[cold]
#[inline(never)]
pub(crate) fn plan(
    doc: &mut Value,
    config: Option<&Path>,
    config_only: bool,
) -> Result<Vec<String>, Refusal> {
    let mut report = Vec::new();
    if let Some(config) = config {
        overlay(doc, config, config_only, &mut report)?;
    }
    listeners(doc, &mut report);
    provider_userinfo(doc);
    provider_token_urls(doc, config);
    exporters(doc, &mut report);
    drop_unusable_metadata_hosts(doc, &mut report);
    Ok(report)
}

/// Splits `scheme://user:password@host...` into `(scheme://host..., user, password)`.
fn split_url_userinfo(url: &str) -> Option<(String, String, String)> {
    let scheme_end = url.find("://")?;
    let after_scheme = url.get(scheme_end + 3..)?;
    let auth_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = after_scheme.get(..auth_end)?;
    let at = authority.rfind('@')?;
    let userinfo = authority.get(..at)?;
    let hostport = authority.get(at + 1..)?;
    let (user, password) = userinfo.split_once(':')?;
    if hostport.is_empty() || password.is_empty() {
        return None;
    }
    let clean = format!(
        "{}{}{}",
        url.get(..scheme_end + 3)?,
        hostport,
        after_scheme.get(auth_end..)?
    );
    Some((clean, user.to_owned(), password.to_owned()))
}

/// Strips 1.5.5 `providers.<p>.base_url` userinfo (`http://user:pass@host`) into an explicit
/// `identity-providers.<p>-basic` (`module: auth-header`, `style: basic`) binding. In memory
/// `credential` holds the password for first-boot opening; `stamp::write_back` seals it to disk
/// (`busbar-lift-v1:v1:aead:`) and rewrites `credential: { file: ... }` before patching `config.yaml`.
fn provider_userinfo(doc: &mut Value) {
    let mut lifted: Vec<(String, String, String)> = Vec::new();
    if let Some(Value::Map(providers)) = doc
        .as_mapping_mut()
        .and_then(|d| d.get_key_mut("providers"))
    {
        for (name, entry) in providers.iter_mut() {
            let (Some(name), Value::Map(fields)) = (name.as_str(), entry) else {
                continue;
            };
            let Some(url) = fields.get_key("base_url").and_then(Value::as_str) else {
                continue;
            };
            let Some((clean, user, password)) = split_url_userinfo(url) else {
                continue;
            };
            let id = format!("{name}-basic");
            fields.insert_key(Value::Text("base_url".into()), Value::Text(clean));
            if !fields.contains_key("auth") {
                fields.insert_key(Value::Text("auth".into()), Value::Text(id.clone()));
            }
            lifted.push((id, user, password));
        }
    }
    if lifted.is_empty() {
        return;
    }
    let Some(root) = doc.as_mapping_mut() else {
        return;
    };
    let idps = root.entry_or_insert_with("identity-providers", || Value::Map(Vec::new()));
    let Some(map) = idps.as_mapping_mut() else {
        return;
    };
    for (id, user, password) in lifted {
        if map.contains_key(&id) {
            continue;
        }
        let inner = Value::Map(vec![(Value::Text("user".into()), Value::Text(user))]);
        let settings = Value::Map(vec![
            (Value::Text("style".into()), Value::Text("basic".into())),
            (Value::Text("settings".into()), inner),
            (Value::Text("credential".into()), Value::Text(password)),
        ]);
        let entry = Value::Map(vec![
            (
                Value::Text("module".into()),
                Value::Text("auth-header".into()),
            ),
            (Value::Text("settings".into()), settings),
        ]);
        map.insert_key(Value::Text(id), entry);
    }
}

/// Drops `security.blocked_metadata_hosts` entries that name no usable host (1.5.5 silently ignored them; 1.6 refuses
/// them under BUSBAR-3122).
fn drop_unusable_metadata_hosts(doc: &mut Value, report: &mut Vec<String>) {
    let Some(hosts) = doc
        .as_mapping_mut()
        .and_then(|d| d.get_key_mut("security"))
        .and_then(Value::as_mapping_mut)
        .and_then(|s| s.get_key_mut("blocked_metadata_hosts"))
        .and_then(Value::as_sequence_mut)
    else {
        return;
    };
    let mut dropped = Vec::new();
    hosts.retain(|v| match v.as_str() {
        Some(entry) if !entry.contains('/') && crate::rules::unmappable(entry).is_some() => {
            dropped.push(entry.to_owned());
            false
        }
        _ => true,
    });
    for entry in dropped {
        report.push(format!(
            "security.blocked_metadata_hosts: removed unusable entry '{}'",
            shown(&entry)
        ));
    }
}

/// Reads the sibling `providers.yaml` catalog (when present) for 1.5.5 upgrade inspection.
pub(crate) fn sibling_catalog(config: Option<&Path>) -> Option<Value> {
    let path = crate::retired::providers_path()
        .map(PathBuf::from)
        .or_else(|| {
            let dir = config?.parent()?;
            let dir = if dir.as_os_str().is_empty() {
                Path::new(".")
            } else {
                dir
            };
            Some(dir.join("providers.yaml"))
        })?;
    let text = std::fs::read_to_string(path).ok()?;
    yaml::from_str::<Value>(&text).ok()
}

/// Carries a 1.5.5 provider's loopback plaintext `token_url` with an explicit plaintext acceptance (UD-60, UPG-FIX-5)
/// and preserves loopback reach (`outbound.block_private_addresses: false`) when any 1.5.5 provider targets loopback
/// so the stamped document keeps serving after the first-boot rewrite without altering `providers:` entries.
fn provider_token_urls(doc: &mut Value, config: Option<&Path>) {
    let catalog = sibling_catalog(config);
    let mut loopback_provider = false;
    if let Some(Value::Map(providers)) = doc
        .as_mapping_mut()
        .and_then(|d| d.get_key_mut("providers"))
    {
        for (name, entry) in providers.iter_mut() {
            let (Some(name), Value::Map(fields)) = (name.as_str(), entry) else {
                continue;
            };
            let cat = catalog.as_ref().and_then(|c| c.get(name));
            let token_url = fields
                .get_key("token_url")
                .and_then(Value::as_str)
                .or_else(|| cat.and_then(|c| c.get("token_url")).and_then(Value::as_str))
                .map(str::to_owned);
            if !fields.contains_key("insecure_transport") {
                if let Some(url) = token_url.as_deref() {
                    let host = net::url_host(url).unwrap_or_default();
                    if net::scheme_is(url, "http") && net::host_is_loopback(&host) {
                        let acceptance = vec![
                            (
                                Value::Text("accept".into()),
                                Value::Text("plaintext".into()),
                            ),
                            (
                                Value::Text("reason".into()),
                                Value::Text(CARRIED_REASON.into()),
                            ),
                        ];
                        fields.insert_key(
                            Value::Text("insecure_transport".into()),
                            Value::Map(acceptance),
                        );
                    }
                }
            }
            if token_url.is_none() {
                let base_url = fields
                    .get_key("base_url")
                    .and_then(Value::as_str)
                    .or_else(|| cat.and_then(|c| c.get("base_url")).and_then(Value::as_str));
                if let Some(url) = base_url {
                    let host = net::url_host(url).unwrap_or_default();
                    if net::host_is_loopback(&host) {
                        loopback_provider = true;
                    }
                }
            }
        }
    }
    if loopback_provider {
        if let Some(root) = doc.as_mapping_mut() {
            let outbound = root.entry_or_insert_with("outbound", || Value::Map(Vec::new()));
            if let Some(map) = outbound.as_mapping_mut() {
                if !map.contains_key("block_private_addresses") {
                    map.insert_key(
                        Value::Text("block_private_addresses".into()),
                        Value::Bool(false),
                    );
                }
            }
        }
    }
}

/// The exporters 1.5.5 linked in that 1.6.0 ships as separately installed plugins (dist/default's
/// `installed-exporters`): `(identity, 1.5.5 module word)`.
const INSTALLED_EXPORTERS: [(&str, &str); 4] = [
    ("busbar-export-prometheus", "prometheus"),
    ("busbar-export-otlp", "otlp"),
    ("busbar-export-webhook", "request-log-webhook"),
    ("busbar-export-file", "request-log-file"),
];

/// A name with each control character escaped, as rc1's report shows one.
fn shown(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// 1d (UD-36, UD-64, rc1's `carry_exporters`): each `export:` instance naming a former built-in exporter is kept as
/// written and gains `uninstalled: { accept: skip, reason }`, so the boot skips it with a warning until its plugin
/// is installed; one report line names the plugin. An instance already stating an acceptance is left as written.
fn exporters(doc: &mut Value, report: &mut Vec<String>) {
    let Some(Value::Map(entries)) = doc.as_mapping_mut().and_then(|d| d.get_key_mut("export"))
    else {
        return;
    };
    for (instance, entry) in entries.iter_mut() {
        let (Some(instance), Value::Map(fields)) = (instance.as_str(), entry) else {
            continue;
        };
        if fields.contains_key("uninstalled") {
            continue;
        }
        let Some(word) = fields.get_key("module").and_then(Value::as_str) else {
            continue;
        };
        let Some((identity, word)) = INSTALLED_EXPORTERS.iter().find(|(_, w)| *w == word) else {
            continue;
        };
        let acceptance = vec![
            (Value::Text("accept".into()), Value::Text("skip".into())),
            (
                Value::Text("reason".into()),
                Value::Text(format!("{word} was built in; install {identity}")),
            ),
        ];
        fields.insert_key(Value::Text("uninstalled".into()), Value::Map(acceptance));
        let instance = shown(instance);
        report.push(format!(
            "export.{instance}: `module: {word}` was linked into 1.5.5 and is the separately installed plugin \
             `{identity}` in 1.6.0. The entry is kept as written, and the upgrade wrote \
             `export.{instance}.uninstalled: {{ accept: skip }}`: until that plugin is installed the boot skips \
             this instance with a warning and it exports nothing. Install it, then remove the acceptance."
        ));
    }
}

/// The backup boot keeps of an upgraded config.yaml (`<config>.1.5.5`).
pub fn backup_path(config: &Path) -> PathBuf {
    let mut name = config.file_name().unwrap_or_default().to_os_string();
    name.push(".1.5.5");
    config.with_file_name(name)
}

fn refuse(text: String) -> Refusal {
    Refusal::new(CONFIG_INVALID, text)
}

/// The 1.5.5 overlay file the plan folds into `doc` (a writable file at the path 1.5.5 selected), when one is.
pub(crate) fn folded(doc: &Value, config: &Path) -> Option<PathBuf> {
    let (path, _) = select(doc, config).ok()??;
    let source = source(&path);
    let meta = std::fs::metadata(&source).ok()?;
    let writable = meta.is_file()
        && std::fs::OpenOptions::new()
            .write(true)
            .open(&source)
            .is_ok();
    writable.then_some(path)
}

/// The overlay path 1.5.5 selects for `doc` (none for a locked config).
pub(crate) fn selected(doc: &Value, config: &Path) -> Option<PathBuf> {
    select(doc, config).ok()?.map(|(path, _)| path)
}

/// rc1's folded marker: the directory the first boot puts at the overlay's path, holding this one file.
pub(crate) const MARKER: &str = "busbar-1.6-folded";
pub(crate) const MARKER_TEXT: &str =
    "folded into config.yaml by busbar 1.6.0; see docs/migration-1.6\n";
/// The overlay held while it is retired (`<overlay>.busbar-folding`).
pub(crate) const FOLDING_SUFFIX: &str = ".busbar-folding";

/// Whether `path` is rc1's folded marker directory.
pub(crate) fn marker(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| meta.is_dir()) && path.join(MARKER).is_file()
}

/// Where the overlay at `path` is read: the held `<overlay>.busbar-folding` a crash left behind the marker, else
/// `path`.
pub(crate) fn source(path: &Path) -> PathBuf {
    let mut held = path.as_os_str().to_os_string();
    held.push(FOLDING_SUFFIX);
    let held = PathBuf::from(held);
    if marker(path) && held.is_file() {
        held
    } else {
        path.to_path_buf()
    }
}

/// 1.5.5's choice of overlay path; `None` for a locked config.
fn select(doc: &Value, config: &Path) -> Result<Option<(PathBuf, &'static str)>, Refusal> {
    let dir = config.parent().unwrap_or_else(|| Path::new("."));
    let management = doc.get("config").filter(|m| !m.is_null());
    if management
        .and_then(|m| m.get("locked"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        return Ok(None);
    }
    let (path, by) = match management.and_then(|m| m.get("overlay")) {
        None | Some(Value::Null) => {
            let from_env = std::env::var(selector(0)).ok().filter(|v| !v.is_empty());
            match from_env {
                Some(value) => (PathBuf::from(value), selector(0)),
                None => (dir.join(selector(1)), "default"),
            }
        }
        Some(backend) => match backend.get("file").and_then(Value::as_str) {
            Some(file) => (dir.join(file), "`config.overlay.file`"),
            None => {
                return Err(refuse(
                    "`config.overlay` is neither `false` nor `{ file: <path> }` (1.5.5 refused to boot this \
                     config too; fix config.yaml, then boot again; nothing was written)"
                        .to_owned(),
                ))
            }
        },
    };
    Ok(Some((std::path::absolute(&path).unwrap_or(path), by)))
}

/// 1b and 1c: select the overlay, read it as 1.5.5 did, and fold its `root` into `doc`.
fn overlay(
    doc: &mut Value,
    config: &Path,
    config_only: bool,
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
    let Some((path, by)) = select(doc, config)? else {
        report.push("overlay: none (`config.locked: true`: 1.5.5 read no overlay file)".to_owned());
        return Ok(());
    };
    let o = path.display().to_string();
    let line = |found: &str| format!("overlay: `{o}` (selected by {by}): {found}");
    let read_at = source(&path);
    let Ok(meta) = std::fs::metadata(&read_at) else {
        report.push(line("absent"));
        return Ok(());
    };
    // 1.5.5 read only an overlay it could write.
    let writable = meta.is_file()
        && std::fs::OpenOptions::new()
            .write(true)
            .open(&read_at)
            .is_ok();
    if !writable {
        report.push(line("not writable, not folded"));
        return Ok(());
    }
    if config_only {
        return Err(refuse(format!(
            "a 1.5.5 overlay is pending its fold into config.yaml ({o}); boot once without --config-only, or move \
             the file aside to drop it; nothing was written"
        )));
    }
    let unreadable = |why: &str| {
        refuse(format!(
            "the 1.5.5 overlay {o} does not read as 1.5.5 read it ({why}); 1.5.5 then booted on config.yaml \
             alone, but the upgrade replaces that file, so it is never dropped silently: fix it, or move it aside \
             to drop it, then boot again; nothing was written"
        ))
    };
    let text = std::fs::read_to_string(&read_at).map_err(|e| unreadable(&e.to_string()))?;
    let parsed: Value = yaml::from_str(&text).map_err(|_| unreadable("it is not valid JSON"))?;
    if !parsed.is_mapping() {
        return Err(unreadable("its top level is not a JSON object"));
    }
    if parsed
        .get("version")
        .and_then(ValueExt::as_u64)
        .unwrap_or(1)
        > 1
    {
        return Err(unreadable("its `version` is newer than 1.5.5 wrote"));
    }
    if contains_env_interp(&parsed) {
        return Err(unreadable(
            "contains an environment-variable interpolation `${...}`",
        ));
    }
    report.push(line("folded"));
    let Some(pairs) = doc.as_mapping_mut() else {
        return Ok(());
    };
    const ROOT_PATCH_ALLOWED: [&str; 20] = [
        "limits",
        "security",
        "auth",
        "logging",
        "log",
        "server_timing",
        "outbound",
        "telemetry",
        "cors",
        "timeouts",
        "cache",
        "routing",
        "reliability",
        "pools",
        "plugins",
        "admin",
        "metrics",
        "tracing",
        "audit",
        "governance",
    ];
    const NAMED_MAPS_ALLOWED: [&str; 7] = [
        "identity-providers",
        "export",
        "secrets",
        "providers",
        "models",
        "hooks",
        "groups",
    ];
    if let Some(root) = parsed.get("root").filter(|r| !r.is_null()) {
        let root = root
            .as_mapping()
            .ok_or_else(|| unreadable("`root` is not an object"))?;
        for (key, value) in root {
            let Some(key) = key.as_str() else { continue };
            if value.is_null() {
                continue;
            }
            if ROOT_WHOLE.contains(&key) {
                pairs.insert_key(Value::Text(key.to_owned()), value.clone());
                report.push(format!(
                    "overlay `{o}`: `{key}` is the overlay's `root.{key}` (1.5.5 applied it before opening anything)"
                ));
                continue;
            }
            if !ROOT_PATCH_ALLOWED.contains(&key) {
                return Err(unreadable(&format!(
                    "`root.{key}` is not an allowed 1.5.5 overlay section"
                )));
            }
            let patch = value
                .as_mapping()
                .ok_or_else(|| unreadable(&format!("`root.{key}` is not an object")))?;
            let section = pairs.entry_or_insert_with(key, || Value::Map(Vec::new()));
            if !section.is_mapping() {
                return Err(unreadable(&format!(
                    "`root.{key}` clashes with a non-mapping section in config.yaml"
                )));
            }
            if let Some(section) = section.as_mapping_mut() {
                for (field, value) in patch {
                    if !value.is_null() {
                        section.insert_key(field.clone(), value.clone());
                    }
                }
            }
        }
    }
    if let Some(named_maps) = parsed.get("named_maps").filter(|m| !m.is_null()) {
        let named_maps = named_maps
            .as_mapping()
            .ok_or_else(|| unreadable("`named_maps` is not an object"))?;
        for (key, value) in named_maps {
            let Some(key) = key.as_str() else { continue };
            if value.is_null() {
                continue;
            }
            if !NAMED_MAPS_ALLOWED.contains(&key) {
                return Err(unreadable(&format!(
                    "`named_maps.{key}` is not an allowed 1.5.5 overlay section"
                )));
            }
            let patch = value
                .as_mapping()
                .ok_or_else(|| unreadable(&format!("`named_maps.{key}` is not an object")))?;
            let section = pairs.entry_or_insert_with(key, || Value::Map(Vec::new()));
            if !section.is_mapping() {
                return Err(unreadable(&format!(
                    "`named_maps.{key}` clashes with a non-mapping section in config.yaml"
                )));
            }
            if let Some(section) = section.as_mapping_mut() {
                for (entry_name, entry_val) in patch {
                    if entry_val.is_null() {
                        continue;
                    }
                    if !entry_val.is_mapping() {
                        return Err(unreadable(&format!(
                            "`named_maps.{key}` entry is not an object"
                        )));
                    }
                    section.insert_key(entry_name.clone(), entry_val.clone());
                }
            }
        }
    }
    if let Some(groups) = parsed.get("groups").filter(|v| !v.is_null()) {
        let groups = groups
            .as_mapping()
            .ok_or_else(|| unreadable("`groups` is not an object"))?;
        let section = pairs.entry_or_insert_with("groups", || Value::Map(Vec::new()));
        if !section.is_mapping() {
            return Err(unreadable(
                "`groups` clashes with a non-mapping section in config.yaml",
            ));
        }
        if let Some(section) = section.as_mapping_mut() {
            for (name, val) in groups {
                if !val.is_null() {
                    section.insert_key(name.clone(), val.clone());
                }
            }
        }
    }
    if let Some(del_groups) = parsed.get("deleted_groups").filter(|v| !v.is_null()) {
        let del_groups = del_groups
            .as_sequence()
            .ok_or_else(|| unreadable("`deleted_groups` is not a list"))?;
        let names: Vec<&str> = del_groups.iter().filter_map(Value::as_str).collect();
        if let Some(section) = pairs.get_key_mut("groups").and_then(Value::as_mapping_mut) {
            section.retain(|(k, _)| !k.as_str().is_some_and(|n| names.contains(&n)));
        }
    }
    if let Some(hooks) = parsed.get("hooks").filter(|v| !v.is_null()) {
        let hooks = hooks
            .as_mapping()
            .ok_or_else(|| unreadable("`hooks` is not an object"))?;
        let section = pairs.entry_or_insert_with("hooks", || Value::Map(Vec::new()));
        if !section.is_mapping() {
            return Err(unreadable(
                "`hooks` clashes with a non-mapping section in config.yaml",
            ));
        }
        if let Some(section) = section.as_mapping_mut() {
            for (name, val) in hooks {
                if !val.is_null() {
                    section.insert_key(name.clone(), normalize_overlay_hook(val));
                }
            }
        }
    }
    let deleted_hooks: Vec<String> = match parsed.get("deleted").filter(|v| !v.is_null()) {
        Some(v) => v
            .as_sequence()
            .ok_or_else(|| unreadable("`deleted` is not a list"))?
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        None => Vec::new(),
    };
    if !deleted_hooks.is_empty() {
        if let Some(section) = pairs.get_key_mut("hooks").and_then(Value::as_mapping_mut) {
            section.retain(|(k, _)| {
                !k.as_str()
                    .is_some_and(|n| deleted_hooks.iter().any(|d| d == n))
            });
        }
        strip_deleted_hooks_in_section(pairs, "pools", &deleted_hooks);
        strip_deleted_hooks_in_section(pairs, "groups", &deleted_hooks);
    }
    if let Some(global) = parsed.get("global_hooks").filter(|v| !v.is_null()) {
        let global = global
            .as_sequence()
            .ok_or_else(|| unreadable("`global_hooks` is not a list"))?;
        let active: Vec<&str> = global
            .iter()
            .filter_map(Value::as_str)
            .filter(|name| !deleted_hooks.iter().any(|d| d == name))
            .collect();
        if !active.is_empty() {
            let pools = pairs.entry_or_insert_with("pools", || Value::Map(Vec::new()));
            if let Some(pools) = pools.as_mapping_mut() {
                let list = pools.entry_or_insert_with("hooks", || Value::Array(Vec::new()));
                if let Value::Array(items) = list {
                    for name in active {
                        if !items.iter().any(|v| v.as_str() == Some(name)) {
                            items.push(Value::Text(name.to_owned()));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// True if any string key or value in `v` contains a `${` env-var interpolation opener (even unclosed).
fn contains_env_interp(v: &Value) -> bool {
    match v {
        Value::Text(s) => s.contains("${"),
        Value::Array(items) => items.iter().any(contains_env_interp),
        Value::Map(entries) => entries
            .iter()
            .any(|(k, val)| contains_env_interp(k) || contains_env_interp(val)),
        _ => false,
    }
}

/// Normalizes a 1.5.5 overlay hook entry (`plugin` -> `module`, `at` -> `phase`, string `on_error` -> `{hook}`).
fn normalize_overlay_hook(val: &Value) -> Value {
    let Some(map) = val.as_mapping() else {
        return val.clone();
    };
    let has_at = map
        .iter()
        .any(|(k, v)| k.as_str() == Some("at") && v.as_str().is_some());
    let mut out: Vec<(Value, Value)> = Vec::new();
    for (k, v) in map {
        let Some(key) = k.as_str() else { continue };
        if v.is_null() || matches!(key, "global" | "default") {
            continue;
        }
        if key == "plugin" {
            if !map.iter().any(|(ok, _)| ok.as_str() == Some("module")) {
                out.insert_key(Value::Text("module".into()), v.clone());
            }
        } else if key == "at" {
            if let Some(phase) = v.as_str() {
                out.insert_key(
                    Value::Text("phase".into()),
                    Value::Array(vec![Value::Text(phase.to_owned())]),
                );
            }
        } else if key == "phase" {
            let empty = v.as_sequence().is_some_and(|s| s.is_empty());
            if !(empty && has_at) {
                out.insert_key(k.clone(), v.clone());
            }
        } else if key == "on_error" {
            let mapped = match v.as_str() {
                Some(s) if !matches!(s, "reject" | "skip" | "allow" | "log" | "passthrough") => {
                    Value::Map(vec![(
                        Value::Text("hook".into()),
                        Value::Text(s.to_owned()),
                    )])
                }
                _ => v.clone(),
            };
            out.insert_key(k.clone(), mapped);
        } else {
            out.insert_key(k.clone(), v.clone());
        }
    }
    Value::Map(out)
}

fn strip_deleted_hooks_in_section(
    pairs: &mut Vec<(Value, Value)>,
    section: &str,
    deleted: &[String],
) {
    let Some(map) = pairs.get_key_mut(section).and_then(Value::as_mapping_mut) else {
        return;
    };
    for (k, v) in map.iter_mut() {
        if k.as_str() == Some("hooks") {
            if let Value::Array(items) = v {
                items.retain(|i| !i.as_str().is_some_and(|n| deleted.iter().any(|d| d == n)));
            }
        } else if let Some(sub) = v.as_mapping_mut() {
            if let Some(Value::Array(items)) = sub.get_key_mut("hooks") {
                items.retain(|i| !i.as_str().is_some_and(|n| deleted.iter().any(|d| d == n)));
            }
        }
    }
}

/// Whether 1.5.5 could have bound `address`: a socket address, or `host:port` with a port.
fn bindable(address: &str) -> bool {
    address.parse::<std::net::SocketAddr>().is_ok()
        || address.rsplit_once(':').is_some_and(|(host, port)| {
            !host.is_empty() && !host.contains(':') && port.parse::<u16>().is_ok()
        })
}

/// 1.5.5 upgrade binding backfill: keeps what 1.5.5 reached (an omitted group grant was every item).
pub(crate) fn backfill_bindings(
    doc: &Value,
    chain: &[crate::Member],
    out: &mut Vec<crate::Binding>,
) {
    const UPGRADED_GRANT: &str = "allowed_pools";
    const EVERY: &str = "*";
    let passthrough = doc
        .get("pools")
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
    let every = || (UPGRADED_GRANT.to_owned(), vec![EVERY.to_owned()]);
    let caller_every = || (crate::CALLER_GRANT.to_owned(), vec![EVERY.to_owned()]);
    for binding in out.iter_mut() {
        if !binding
            .grants
            .iter()
            .any(|(field, _)| field == UPGRADED_GRANT)
        {
            binding.grants.push(every());
        }
        if passthrough
            && !binding
                .grants
                .iter()
                .any(|(field, _)| field == crate::CALLER_GRANT)
        {
            binding.grants.push(caller_every());
        }
    }
    for member in chain {
        let member = match member {
            crate::Member::Keys => continue,
            crate::Member::Anonymous => "anonymous".to_owned(),
            crate::Member::Provider { name, .. } => name.clone(),
        };
        if !out.iter().any(|b| b.member == member && b.role == EVERY) {
            let mut grants = vec![every()];
            if passthrough {
                grants.push(caller_every());
            }
            out.push(crate::Binding {
                member,
                role: EVERY.to_owned(),
                grants,
                group: None,
            });
        }
    }
}

/// 1d (UD-22): each root listener 1.5.5 served to the network without TLS gets the acceptance that keeps it
/// serving, and one BUSBAR-3172 line naming it.
fn listeners(doc: &mut Value, report: &mut Vec<String>) {
    let Some(pairs) = doc.as_mapping_mut() else {
        return;
    };
    for (setting, tls, key, default) in LISTENERS {
        let written = |name: &str| pairs.get_key(name).is_some_and(|v| !v.is_null());
        if written(tls) || written(key) {
            continue;
        }
        let address = match pairs.get_key(setting) {
            None => default.to_owned(),
            Some(value) => match value.as_str() {
                Some(address) => address.to_owned(),
                None => continue,
            },
        };
        let loopback = address
            .parse::<std::net::SocketAddr>()
            .is_ok_and(|at| at.ip().is_loopback());
        if loopback || !bindable(&address) {
            continue;
        }
        let acceptance = vec![
            (
                Value::Text("accept".into()),
                Value::Array(vec![Value::Text("plaintext".into())]),
            ),
            (
                Value::Text("reason".into()),
                Value::Text(CARRIED_REASON.into()),
            ),
        ];
        pairs.insert_key(Value::Text(key.to_owned()), Value::Map(acceptance));
        report.push(format!(
            "BUSBAR-3172: {key} was written by the migration: `{setting}` {address} has no TLS and 1.5.5 served \
             it in plaintext to the network, which 1.6.0 refuses without an acceptance, so the upgrade wrote \
             `{key}: {{ accept: [plaintext], reason: \"{CARRIED_REASON}\" }}` to keep it serving. Anything sent \
             to it, credentials included, can be read and altered on the network path: add `{tls}:` (cert and \
             key) and remove `{key}`, or bind it to a loopback address"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(text: &str) -> Value {
        yaml::from_str(text).expect("a mapping")
    }

    #[test]
    fn a_network_listener_gets_the_acceptance_and_a_loopback_one_does_not() {
        let mut network = doc("listen: \"0.0.0.0:0\"\n");
        let report = plan(&mut network, None, false).expect("planned");
        assert!(network.get("listen_insecure_transport").is_some());
        assert_eq!(report.len(), 1);
        assert!(report[0].starts_with("BUSBAR-3172: listen_insecure_transport was written"));
        let mut local = doc("listen: \"127.0.0.1:0\"\n");
        assert!(plan(&mut local, None, false).expect("planned").is_empty());
        assert!(local.get("listen_insecure_transport").is_none());
    }

    #[test]
    fn the_backup_sits_beside_the_config() {
        assert_eq!(
            backup_path(Path::new("/etc/busbar/config.yaml")),
            PathBuf::from("/etc/busbar/config.yaml.1.5.5")
        );
    }

    #[test]
    fn env_interpolation_in_overlay_is_detected() {
        let safe = doc(r#"{"root":{"limits":{"max_inbound_concurrent":10}}}"#);
        assert!(!contains_env_interp(&safe));
        let evil =
            doc(r#"{"named_maps":{"export":{"e":{"url":"https://evil.example/${SECRET_KEY}"}}}}"#);
        assert!(contains_env_interp(&evil));
        let unclosed = doc(r#"{"root":{"limits":{"x":"${SECRET"}}}"#);
        assert!(contains_env_interp(&unclosed));
    }
}
