// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The 1.5.5 upgrade in memory (RC3-DESIGN §5, D3): what boot step 0 and `--validate` read an unstamped document
//! as, re-implemented compactly after rc1's `busbar-migrate` (rc1's code stays the reference for the words). It
//! folds the 1.5.5 overlay 1.5.5 selected (`config.overlay.file`, else its variable, else its default file
//! beside config.yaml) with 1.5.5's `root` semantics, and writes the plaintext acceptance
//! of each root listener 1.5.5 served to the network in the clear. Nothing is written to disk here.

use std::path::{Path, PathBuf};

use busbar_config::errors::Refusal;
use busbar_plugin_sdk::{
    net,
    yaml::{self, prelude::*},
};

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
const ROOT_WHOLE: &str =
    "listen tls admin_listen admin_tls admin_require_mtls rate_card per_request_fee store";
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
pub fn stamped(doc: &Value) -> bool {
    doc.get("config_version").is_some()
}

/// Upgrades the unstamped `doc` in place, as rc1's plan does in memory: the overlay fold (`config` is config.yaml's
/// path; `None` reads no overlay), then the listener acceptances. The report lines, in rc1's order.
///
/// # Errors
/// An overlay that is pending its fold under `--config-only`, or that does not read as 1.5.5 read it; a root section
/// whose 1.6 home is taken; a provider URL credential that has no place to go.
#[cold]
#[inline(never)]
pub fn plan(
    doc: &mut Value,
    config: Option<&Path>,
    config_only: bool,
) -> Result<Vec<String>, Refusal> {
    let mut report = Vec::new();
    if let Some(config) = config {
        overlay(doc, config, config_only, &mut report)?;
    }
    movable(doc)?;
    zero_write_rates(doc, config, &mut report);
    listeners(doc, &mut report);
    provider_userinfo(doc)?;
    provider_token_urls(doc, config);
    exporters(doc, &mut report);
    strip_metadata_carve_outs(doc, &mut report);
    drop_unusable_metadata_hosts(doc, &mut report);
    migrate_role_bindings(doc, &mut report);
    hook_defaults(doc, &mut report);
    migrate_breaker_trip_mode(doc, &mut report);
    migrate_legacy_limits(doc, &mut report);
    strip_zero_worker_threads(doc, &mut report);
    warn_legacy_unimplemented(doc, &mut report);
    Ok(report)
}

/// Refuses a root section whose 1.6 home under `pools` is taken: `stamp::written_moves` would keep only one of the two.
fn movable(doc: &Value) -> Result<(), Refusal> {
    let moves: [(&str, &[&str]); 3] = [
        ("models", &["pools", "models"]),
        ("per_request_fee", &["pools", "fees", "per_request"]),
        ("rate_card", &["pools", "rate_card"]),
    ];
    for (key, home) in moves {
        // A step that is no mapping stays where it is, so it ends as taken.
        let taken = home.iter().try_fold(doc, |at, step| {
            if at.is_map() {
                at.get(*step).filter(|value| !value.is_null())
            } else {
                Some(at)
            }
        });
        if taken.is_some() && doc.get(key).is_some_and(|value| !value.is_null()) {
            let home = home.join(".");
            return Err(refuse(format!(
                "root `{key}` moves to `{home}` in 1.6.0, which this config already states (or a section above it is \
                 not a mapping); keep one of the two in config.yaml, then run again; nothing was written"
            )));
        }
    }
    Ok(())
}

/// Resolves the provider protocol for a `rate_card` lane via `models.<lane>.provider`
/// (or `pools.models.<lane>.provider`) -> `providers.<p>.protocol` (falling back to the
/// sibling provider catalog).
pub(crate) fn lane_protocol<'a>(
    doc: &'a Value,
    catalog: Option<&'a Value>,
    lane: &str,
) -> Option<&'a str> {
    let provider_name = doc
        .get("models")
        .and_then(|m| m.get(lane))
        .or_else(|| {
            doc.get("pools")
                .and_then(|p| p.get("models"))
                .and_then(|m| m.get(lane))
        })
        .and_then(|m| m.get("provider"))
        .and_then(Value::as_str)?;
    doc.get("providers")
        .and_then(|p| p.get(provider_name))
        .and_then(|p| p.get("protocol"))
        .and_then(Value::as_str)
        .or_else(|| {
            catalog
                .and_then(|c| c.get(provider_name))
                .and_then(|p| p.get("protocol"))
                .and_then(Value::as_str)
        })
}

fn format_rate_figure(v: &Value) -> String {
    if let Some(s) = v.as_str() {
        s.to_owned()
    } else if let Some(u) = v.as_u64() {
        u.to_string()
    } else if let Some(i) = v.as_i64() {
        i.to_string()
    } else if let Some(f) = v.as_f64() {
        f.to_string()
    } else {
        format!("{v:?}")
    }
}

/// Applies 1.5.5 protocol-aware rate_card diagnostics and zero-rate normalization:
/// - On `anthropic` and `bedrock`, an omitted or `0` `cache_write_utok` stays `0` (not input).
/// - On `openai` and `responses`, 1.5.5 never applied `cache_write_utok` (cache writes were
///   billed inside input): emit a WARNING if a non-zero `cache_write_utok` was stated.
/// - On `cohere`, 1.5.5 billed cached reads inside input: emit a WARNING if a non-zero
///   `cache_read_utok` was stated.
/// - For other or unknown protocols, drops a zero `cache_write_utok` when `input_utok` is set
///   so cache writes take the input rate.
fn zero_write_rates(doc: &mut Value, config: Option<&Path>, report: &mut Vec<String>) {
    let catalog = sibling_catalog(config, doc);
    let protocols: Vec<(String, Option<String>)> = doc
        .get("rate_card")
        .and_then(Value::as_mapping)
        .map(|card| {
            card.iter()
                .filter_map(|(lane, _)| {
                    let lane = lane.as_str()?;
                    let proto = lane_protocol(doc, catalog.as_ref(), lane).map(str::to_owned);
                    Some((lane.to_owned(), proto))
                })
                .collect()
        })
        .unwrap_or_default();
    let Some(Value::Map(card)) = doc
        .as_mapping_mut()
        .and_then(|root| root.get_key_mut("rate_card"))
    else {
        return;
    };
    for (lane, rates) in card.iter_mut() {
        let (Some(lane), Value::Map(rates)) = (lane.as_str(), rates) else {
            continue;
        };
        if rates.contains_key("units") {
            continue;
        }
        let proto = protocols
            .iter()
            .find(|(l, _)| l == lane)
            .and_then(|(_, p)| p.as_deref());
        match cache_billing(proto) {
            CacheBilling::AsStated => {
                // 1.5.5 billed omitted or zero cache_write_utok at 0; keep as-is.
            }
            CacheBilling::WritesInInput => {
                let p = proto.unwrap_or_default();
                if let Some(cw) = rates.get_key("cache_write_utok").filter(|v| !v.is_null()) {
                    if cw.as_f64() == Some(0.0) {
                        if rates.contains_key("input_utok") {
                            rates.remove_key("cache_write_utok");
                            report.push(format!(
                                "rate_card.{}: removed `cache_write_utok: 0` (no separate write tariff in 1.5.5): \
                                 cache writes are priced at the lane's input rate; set `units.cache_write` to charge another",
                                shown(lane)
                            ));
                        }
                    } else {
                        let figure = format_rate_figure(cw);
                        report.push(format!(
                            "WARNING: rate_card.{}: 1.5.5 never applied `cache_write_utok` ({figure}) on `{p}` \
                             lanes; cache_write, cache_write_30m, and cache_write_12h are converted to the lane's \
                             input rate; set `pools.rate_card.{}.units.cache_write: \"{figure}\"` to apply it",
                            shown(lane),
                            shown(lane)
                        ));
                    }
                }
            }
            CacheBilling::ReadsInInput => {
                if let Some(cr) = rates
                    .get_key("cache_read_utok")
                    .filter(|v| !v.is_null() && v.as_f64() != Some(0.0))
                {
                    let figure = format_rate_figure(cr);
                    report.push(format!(
                        "WARNING: rate_card.{}: 1.5.5 never applied `cache_read_utok` ({figure}) on `cohere` \
                         lanes; cache_read is converted to the lane's input rate; set \
                         `pools.rate_card.{}.units.cache_read: \"{figure}\"` to apply it",
                        shown(lane),
                        shown(lane)
                    ));
                }
                let zero = rates.get_key("cache_write_utok").and_then(Value::as_f64) == Some(0.0);
                if zero && rates.contains_key("input_utok") {
                    rates.remove_key("cache_write_utok");
                    report.push(format!(
                        "rate_card.{}: removed `cache_write_utok: 0` (no separate write tariff in 1.5.5): \
                         cache writes are priced at the lane's input rate; set `units.cache_write` to charge another",
                        shown(lane)
                    ));
                }
            }
            CacheBilling::WritesDefaultToInput => {
                let zero = rates.get_key("cache_write_utok").and_then(Value::as_f64) == Some(0.0);
                if zero && rates.contains_key("input_utok") {
                    rates.remove_key("cache_write_utok");
                    report.push(format!(
                        "rate_card.{}: removed `cache_write_utok: 0` (no separate write tariff in 1.5.5): \
                         cache writes are priced at the lane's input rate; set `units.cache_write` to charge another",
                        shown(lane)
                    ));
                }
            }
        }
    }
}

/// Preserves 1.5.5 pool reach on non-empty auth chains (MIGRATE-ON-BOOT):
/// 1. Any existing `auth.role_bindings.<provider>.<role>` missing (or null) `allowed_pools` gets
///    `allowed_pools: ["*"]` (1.5.5 omitted = all pools; 1.6.0 omitted = none).
/// 2. Any non-`keys` provider in a non-empty `auth.chain` lacking `auth.role_bindings.<provider>."*"`
///    gains `"*": { allowed_pools: ["*"] }` so callers without matching role bindings keep 1.5.5 access.
fn migrate_role_bindings(doc: &mut Value, report: &mut Vec<String>) {
    let every = || Value::Array(vec![Value::Text("*".into())]);
    let Some(auth) = doc
        .as_mapping_mut()
        .and_then(|root| root.get_key_mut("auth"))
        .and_then(Value::as_mapping_mut)
    else {
        return;
    };
    let mut kept = Vec::new();
    if let Some(bindings) = auth
        .get_key_mut("role_bindings")
        .and_then(Value::as_mapping_mut)
    {
        for (provider, roles) in bindings.iter_mut() {
            let (Some(provider), Value::Map(roles)) = (provider.as_str(), roles) else {
                continue;
            };
            for (role, binding) in roles.iter_mut() {
                let (Some(role), Value::Map(fields)) = (role.as_str(), binding) else {
                    continue;
                };
                if fields.get_key("allowed_pools").is_none_or(Value::is_null) {
                    fields.insert_key(Value::Text("allowed_pools".into()), every());
                    kept.push(format!("{}.\"{}\"", shown(provider), shown(role)));
                }
            }
        }
    }
    if !kept.is_empty() {
        report.push(format!(
            "auth.role_bindings: `allowed_pools: [\"*\"]` written on {} (no `allowed_pools` on \
             1.5.5 meant every pool, and 1.6.0 grants nothing a binding does not name); review and \
             narrow them",
            kept.join(", ")
        ));
    }
    let mut providers: Vec<String> = Vec::new();
    if let Some(Value::Array(chain)) = auth.get_key("chain") {
        for entry in chain {
            if let Some(name) = entry.as_str() {
                if name != "keys" && !name.contains("${") && !providers.iter().any(|p| p == name) {
                    providers.push(name.to_owned());
                }
            }
        }
    }
    if providers.is_empty() {
        return;
    }
    let bindings = auth.entry_or_insert_with("role_bindings", || Value::Map(Pairs::new()));
    let Value::Map(bindings) = bindings else {
        return;
    };
    for provider in providers {
        let table = bindings.entry_or_insert_with(provider.as_str(), || Value::Map(Pairs::new()));
        let Value::Map(table) = table else {
            continue;
        };
        if table.contains_key("*") {
            continue;
        }
        let had_roles = !table.is_empty();
        let mut grant = Pairs::new();
        grant.insert_key(Value::Text("allowed_pools".into()), every());
        table.insert_key(Value::Text("*".into()), Value::Map(grant));
        let who = if had_roles {
            "a principal it identifies that asserts no roles"
        } else {
            "every principal it identifies"
        };
        report.push(format!(
            "auth.role_bindings.{}.\"*\": added a binding granting every pool (no group, no \
             budget). 1.5.5 admitted {who} with no grant; 1.6.0 refuses such a principal (401) \
             unless a binding grants it, and a binding that names no grant reaches nothing, so \
             this binding keeps 1.5.5's access",
            shown(&provider)
        ));
    }
}

/// Writes out what 1.5.5 read into a hook definition: a hook with no `kind:` was a gate (1.6.0's default is a tap, which
/// never blocks), and a gate decided on the request whatever its `phase:` said (1.6.0 binds it to the stages it states).
fn hook_defaults(doc: &mut Value, report: &mut Vec<String>) {
    let Some(Value::Map(hooks)) = doc.as_mapping_mut().and_then(|r| r.get_key_mut("hooks")) else {
        return;
    };
    let text = |word: &str| Value::Text(word.into());
    for (name, def) in hooks.iter_mut() {
        let (Some(name), Value::Map(def)) = (name.as_str(), def) else {
            continue;
        };
        let mut wrote = Vec::new();
        let kind_omitted = ["kind", "mode", "tap"]
            .iter()
            .all(|k| def.get_key(k).is_none_or(Value::is_null));
        if kind_omitted {
            def.insert_key(text("kind"), text("gate"));
            wrote.push(
                "`kind: gate` (no `kind:` was a gate in 1.5.5, and is an observing tap in 1.6.0)",
            );
        }
        let is_gate = def.get_key("tap").and_then(Value::as_bool).map_or_else(
            || {
                def.get_key("kind")
                    .or_else(|| def.get_key("mode"))
                    .and_then(Value::as_str)
                    == Some("gate")
            },
            |tap| !tap,
        );
        if !is_gate {
            continue;
        }
        let on_request = def
            .get_key("phase")
            .and_then(Value::as_sequence)
            .is_some_and(|words| words.iter().any(|w| w.as_str() == Some("request")));
        if !on_request {
            def.insert_key(text("phase"), Value::Array(vec![text("request")]));
            wrote.push("`phase: [request]` (where a 1.5.5 gate always decided)");
        }
        if def.get_key("on_error").is_none_or(Value::is_null) {
            wrote.push("no `on_error`: 1.6.0 refuses the request (503) when this gate fails, where 1.5.5 let it through; write `on_error: nothing` to keep that");
        }
        if !wrote.is_empty() {
            report.push(format!("hooks.{}: {}", shown(name), wrote.join("; ")));
        }
    }
}

/// Writes explicit `mode: error_rate` on any 1.5.5 `pools.<name>.breaker.trip` block that omits
/// `mode`: 1.5.5 defaulted `breaker.trip.mode` to `error_rate`, whereas 1.6.0 defaults to
/// `consecutive`. Pools with no `breaker.trip` block are left untouched.
fn migrate_breaker_trip_mode(doc: &mut Value, report: &mut Vec<String>) {
    let Some(Value::Map(pools)) = doc
        .as_mapping_mut()
        .and_then(|root| root.get_key_mut("pools"))
    else {
        return;
    };
    for (name, pool) in pools.iter_mut() {
        let (Some(name), Value::Map(fields)) = (name.as_str(), pool) else {
            continue;
        };
        let Some(Value::Map(breaker)) = fields.get_key_mut("breaker") else {
            continue;
        };
        let Some(Value::Map(trip)) = breaker.get_key_mut("trip") else {
            continue;
        };
        if trip.get_key("mode").is_none_or(Value::is_null) {
            trip.insert_key(Value::Text("mode".into()), Value::Text("error_rate".into()));
            report.push(format!(
                "pools.{}.breaker.trip: wrote `mode: error_rate` (1.5.5 defaulted an omitted \
                 `breaker.trip.mode` to `error_rate`, whereas 1.6.0 defaults to `consecutive`)",
                shown(name)
            ));
        }
    }
}

/// Migrates 1.5.5 `limits.pool_idle_timeout_secs` and `limits.pool_max_idle_per_host` to their
/// 1.6.0 spellings (`limits.idle_conn_timeout_secs` and `limits.max_idle_per_host`) and warns on
/// 1.5.5 limit keys that 1.6.0 does not enforce (`max_keys_per_principal`,
/// `max_auto_provisioned_groups`).
fn migrate_legacy_limits(doc: &mut Value, report: &mut Vec<String>) {
    let Some(limits) = doc
        .as_mapping_mut()
        .and_then(|root| root.get_key_mut("limits"))
        .and_then(Value::as_mapping_mut)
    else {
        return;
    };
    for (old, new) in [
        ("pool_idle_timeout_secs", "idle_conn_timeout_secs"),
        ("pool_max_idle_per_host", "max_idle_per_host"),
    ] {
        let Some(val) = limits.remove_key(old) else {
            continue;
        };
        if val.is_null() {
            continue;
        }
        if limits.get_key(new).is_none_or(Value::is_null) {
            limits.insert_key(Value::Text(new.into()), val);
            report.push(format!(
                "limits.{old} moved to limits.{new}: 1.5.5 spelling renamed (note: 1.6.0 currently \
                 accepts limits.{new} for compatibility with no runtime effect)"
            ));
        } else {
            report.push(format!(
                "limits.{old} removed: limits.{new} is already set and takes precedence"
            ));
        }
    }
    for key in ["max_keys_per_principal", "max_auto_provisioned_groups"] {
        if limits
            .get_key(key)
            .is_some_and(|v| !v.is_null() && v.as_f64() != Some(0.0))
        {
            report.push(format!(
                "limits.{key}: kept as written, but 1.6.0 does not enforce this 1.5.5 limit"
            ));
        }
    }
}

/// Removes 1.5.5 `advanced.worker_threads: 0` (1.5.5 treated 0 as one per core; 1.6.0 refuses 0
/// and runs one per core when omitted).
fn strip_zero_worker_threads(doc: &mut Value, report: &mut Vec<String>) {
    let Some(advanced) = doc
        .as_mapping_mut()
        .and_then(|root| root.get_key_mut("advanced"))
        .and_then(Value::as_mapping_mut)
    else {
        return;
    };
    if advanced
        .get_key("worker_threads")
        .is_some_and(|v| v.as_u64() == Some(0))
    {
        advanced.remove_key("worker_threads");
        report.push(
            "advanced.worker_threads: 0 removed (1.5.5 ignored it and ran the default worker \
             count; 1.6.0 refuses 0); the default count, one data worker per CPU core the process \
             may use, runs as before"
                .to_owned(),
        );
    }
}

/// Emits clear migration warnings for 1.5.5 keys that 1.6.0 does not execute
/// (`pools.<name>.on_exhausted.queue`, `pools.<name>.on_exhausted: least_bad`,
/// `export.<name>.fields`) without silently dropping them.
fn warn_legacy_unimplemented(doc: &Value, report: &mut Vec<String>) {
    if let Some(Value::Map(pools)) = doc.get("pools") {
        for (name, pool) in pools {
            let (Some(name), Value::Map(fields)) = (name.as_str(), pool) else {
                continue;
            };
            let Some(on_ex) = fields.get_key("on_exhausted") else {
                continue;
            };
            if on_ex.as_str() == Some("least_bad")
                || on_ex.get("least_bad").is_some_and(|v| !v.is_null())
            {
                report.push(format!(
                    "pools.{}.on_exhausted: `least_bad` is not active in 1.6.0; exhausted pools \
                     reject with 503 unless `on_exhausted.fallback_pool` is configured",
                    shown(name)
                ));
            }
            if on_ex.get("queue").is_some_and(|v| !v.is_null()) {
                report.push(format!(
                    "pools.{}.on_exhausted.queue: bounded exhaustion queueing is not active in \
                     1.6.0; exhausted pools reject with 503 unless `on_exhausted.fallback_pool` \
                     is configured",
                    shown(name)
                ));
            }
        }
    }
    if let Some(Value::Map(exports)) = doc.get("export") {
        for (name, entry) in exports {
            let (Some(name), Value::Map(fields)) = (name.as_str(), entry) else {
                continue;
            };
            if fields.get_key("fields").is_some_and(|v| !v.is_null()) {
                report.push(format!(
                    "export.{}.fields: kept as written, but 1.6.0 exporters do not read `fields`; \
                     configure `streams:` and exporter `settings:` instead",
                    shown(name)
                ));
            }
        }
    }
}

/// Removes retired 1.5.5 cloud-metadata carve-out keys (`security.allow_all_metadata`,
/// `security.allow_metadata_hosts`, `providers.<p>.allow_metadata_hosts`) and records one
/// value-free BUSBAR-3411 line.
fn strip_metadata_carve_outs(doc: &mut Value, report: &mut Vec<String>) {
    let mut paths: Vec<String> = Vec::new();
    if let Some(root) = doc.as_mapping_mut() {
        let mut empty_sec = false;
        if let Some(sec) = root.get_key_mut("security").and_then(Value::as_mapping_mut) {
            for key in ["allow_metadata_hosts", "allow_all_metadata"] {
                if sec.remove_key(key).is_some() {
                    paths.push(format!("security.{key}"));
                }
            }
            empty_sec = sec.is_empty();
        }
        if empty_sec && !paths.is_empty() {
            root.remove_key("security");
        }
    }
    if let Some(Value::Map(providers)) = doc
        .as_mapping_mut()
        .and_then(|r| r.get_key_mut("providers"))
    {
        for (name, entry) in providers.iter_mut() {
            if let (Some(name), Value::Map(fields)) = (name.as_str(), entry) {
                if fields.remove_key("allow_metadata_hosts").is_some() {
                    paths.push(format!(
                        "providers.{}.allow_metadata_hosts",
                        name.escape_debug()
                    ));
                }
            }
        }
    }
    if !paths.is_empty() {
        report.push(format!(
            "BUSBAR-3411: removed the retired cloud-metadata carve-out key(s) {}; 1.6.0 refuses cloud metadata \
             for every outbound connection and no configuration admits it, so a destination they reached is now \
             refused (use workload-identity federation for instance credentials)",
            paths.join(", ")
        ));
    }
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

/// One userinfo part percent-decoded, as 1.5.5's client sent it. Refused when it does not decode to text, or when a
/// `${VAR}` in it holds percent-encoded text, which the lifted reference would present undecoded.
fn userinfo_part(provider: &str, part: &str) -> Result<String, Refusal> {
    let decode = |raw: &str| {
        let bytes = busbar_plugin_sdk::codec::percent_decode_lossy(raw.as_bytes(), false);
        String::from_utf8(bytes.into_vec()).ok()
    };
    let settled = |text: &str| Some(busbar_config::load::interpolate(text).ok()?.0);
    decode(part)
        .filter(|text| {
            !text.contains("${") || settled(text) == settled(part).and_then(|raw| decode(&raw))
        })
        .ok_or_else(|| {
            refuse(format!(
                "providers.{}.base_url: its user or password cannot be moved out of the URL as written (it is not \
                 UTF-8 once percent-decoded, or a variable in it holds percent-encoded text); write the credential \
                 as an `auth-header` identity provider; nothing was written",
                shown(provider)
            ))
        })
}

/// Strips 1.5.5 `providers.<p>.base_url` userinfo (`http://user:pass@host`) into an explicit
/// `identity-providers.<p>-basic` (`module: auth-header`, `style: basic`) binding. In memory
/// `credential` holds the password for first-boot opening; `stamp::write_back` seals it to disk
/// (`busbar-lift-v1:v1:aead:`) and rewrites `credential: { file: ... }` before patching `config.yaml`.
/// Refused when the binding has no place to go: the password is out of the URL and must not be lost.
fn provider_userinfo(doc: &mut Value) -> Result<(), Refusal> {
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
            let (user, password) = (userinfo_part(name, &user)?, userinfo_part(name, &password)?);
            let id = format!("{name}-basic");
            fields.insert_key(Value::Text("base_url".into()), Value::Text(clean));
            if !fields.contains_key("auth") {
                fields.insert_key(Value::Text("auth".into()), Value::Text(id.clone()));
            }
            lifted.push((id, user, password));
        }
    }
    if lifted.is_empty() {
        return Ok(());
    }
    let Some(root) = doc.as_mapping_mut() else {
        return Ok(());
    };
    let idps = root.entry_or_insert_with("identity-providers", || Value::Map(Vec::new()));
    if idps.is_null() {
        *idps = Value::Map(Vec::new());
    }
    let map = idps.as_mapping_mut().ok_or_else(|| {
        refuse(
            "`identity-providers` is not a mapping, so a provider URL's credential cannot move into it; nothing was \
             written"
                .to_owned(),
        )
    })?;
    for (id, user, password) in lifted {
        if map.contains_key(&id) {
            return Err(refuse(format!(
                "identity-providers.{} exists, and the upgrade needs that name for the credential in the provider's \
                 `base_url`; rename one of the two, then run again; nothing was written",
                shown(&id)
            )));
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
    Ok(())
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
        Some(entry) if !entry.contains('/') && busbar_config::unmappable(entry).is_some() => {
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

/// Reads the effective providers catalog (env override, explicit `providers_file`, or sibling
/// `providers.yaml`) for 1.5.5 upgrade inspection, matching runtime precedence.
pub(crate) fn sibling_catalog(config: Option<&Path>, doc: &Value) -> Option<Value> {
    let dir = config.and_then(Path::parent).map(|d| {
        if d.as_os_str().is_empty() {
            Path::new(".")
        } else {
            d
        }
    });
    let path = busbar_config::retired::providers_path()
        .map(PathBuf::from)
        .or_else(|| {
            let p = Path::new(doc.get("providers_file").and_then(Value::as_str)?);
            if p.is_absolute() {
                Some(p.to_path_buf())
            } else {
                Some(dir?.join(p))
            }
        })
        .or_else(|| Some(dir?.join("providers.yaml")))?;
    let text = std::fs::read_to_string(path).ok()?;
    yaml::from_str::<Value>(&text).ok()
}

/// Carries a 1.5.5 provider's loopback plaintext `token_url` with an explicit plaintext acceptance (UD-60, UPG-FIX-5)
/// and preserves private/loopback reach per provider (`providers.<name>.allow_private: true`) without relaxing
/// global `outbound.block_private_addresses` for other sinks or plugins.
fn provider_token_urls(doc: &mut Value, config: Option<&Path>) {
    let catalog = sibling_catalog(config, doc);
    if let Some(Value::Map(providers)) = doc
        .as_mapping_mut()
        .and_then(|d| d.get_key_mut("providers"))
    {
        for (name, entry) in providers.iter_mut() {
            let (Some(name), Value::Map(fields)) = (name.as_str(), entry) else {
                continue;
            };
            let cat = catalog.as_ref().and_then(|c| c.get(name));
            let base_url = fields
                .get_key("base_url")
                .and_then(Value::as_str)
                .or_else(|| cat.and_then(|c| c.get("base_url")).and_then(Value::as_str))
                .map(str::to_owned);
            let token_url = fields
                .get_key("token_url")
                .and_then(Value::as_str)
                .or_else(|| cat.and_then(|c| c.get("token_url")).and_then(Value::as_str))
                .map(str::to_owned);
            let style = fields
                .get_key("auth")
                .and_then(Value::as_str)
                .or_else(|| cat.and_then(|c| c.get("auth")).and_then(Value::as_str));
            let is_oauth = matches!(style, Some("jwt-bearer" | "oauth-client-credentials"));
            let is_loopback_http = |url: &str| {
                let host = net::url_host(url).unwrap_or_default();
                net::scheme_is(url, "http") && net::host_is_loopback(&host)
            };
            if !fields.contains_key("insecure_transport")
                && ((!is_oauth && base_url.as_deref().is_some_and(is_loopback_http))
                    || token_url.as_deref().is_some_and(is_loopback_http))
            {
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
            if !fields.contains_key("allow_private") {
                let is_private_url = |url: &str| {
                    let host = net::url_host(url).unwrap_or_default();
                    net::host_is_loopback(&host)
                        || net::host_ip(&host).is_some_and(|ip| net::ip_is_internal(&ip))
                };
                if base_url.as_deref().is_some_and(is_private_url)
                    || token_url.as_deref().is_some_and(is_private_url)
                {
                    fields.insert_key(Value::Text("allow_private".into()), Value::Bool(true));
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

/// How 1.5.5 billed a lane's cache tokens, fixed by the protocol its provider spoke.
#[derive(Clone, Copy)]
pub(crate) enum CacheBilling {
    /// At the stated rates; an omitted write rate is 0.
    AsStated,
    /// Writes inside input; a stated write rate was never applied.
    WritesInInput,
    /// Reads inside input; a stated read rate was never applied.
    ReadsInInput,
    /// Any other or unknown protocol: an omitted write rate is the input rate.
    WritesDefaultToInput,
}

const CACHE_BILLING: [(&str, CacheBilling); 5] = [
    ("anthropic", CacheBilling::AsStated),
    ("bedrock", CacheBilling::AsStated),
    ("openai", CacheBilling::WritesInInput),
    ("responses", CacheBilling::WritesInInput),
    ("cohere", CacheBilling::ReadsInInput),
];

/// The 1.5.5 cache billing of a lane whose provider speaks `protocol`.
pub(crate) fn cache_billing(protocol: Option<&str>) -> CacheBilling {
    CACHE_BILLING
        .iter()
        .find(|(name, _)| Some(*name) == protocol)
        .map_or(CacheBilling::WritesDefaultToInput, |(_, billing)| *billing)
}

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

/// Where the overlay at `path` is read: the held `<overlay>.busbar-folding` a crash left behind the marker, or before
/// the marker was put at the then empty `path`; else `path`.
pub(crate) fn source(path: &Path) -> PathBuf {
    let mut held = path.as_os_str().to_os_string();
    held.push(FOLDING_SUFFIX);
    let held = PathBuf::from(held);
    let gone =
        || std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
    if held.is_file() && (marker(path) || gone()) {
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
    let meta = match std::fs::metadata(&read_at) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            report.push(line("absent"));
            return Ok(());
        }
        Err(e) => {
            return Err(refuse(format!(
                "cannot inspect the 1.5.5 overlay {o}: {e}; nothing was written"
            )))
        }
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
    // 1.5.5 read the overlay as JSON only; the YAML reader below takes more.
    if !busbar_plugin_sdk::json::is_document(text.as_bytes()) {
        return Err(unreadable("it is not valid JSON"));
    }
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
    const ROOT_PATCH_ALLOWED: &str = "limits security auth logging log server_timing outbound \
        telemetry cors timeouts cache routing reliability pools plugins admin metrics tracing \
        audit governance";
    const NAMED_MAPS_ALLOWED: &str =
        "identity-providers export secrets providers models hooks groups";
    if let Some(root) = parsed.get("root").filter(|r| !r.is_null()) {
        let root = root
            .as_mapping()
            .ok_or_else(|| unreadable("`root` is not an object"))?;
        for (key, value) in root {
            let Some(key) = key.as_str() else { continue };
            if value.is_null() {
                continue;
            }
            if ROOT_WHOLE.split(' ').any(|w| w == key) {
                pairs.insert_key(Value::Text(key.to_owned()), value.clone());
                report.push(format!(
                    "overlay `{o}`: `{key}` is the overlay's `root.{key}` (1.5.5 applied it before opening anything)"
                ));
                continue;
            }
            if !ROOT_PATCH_ALLOWED.split(' ').any(|k| k == key) {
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
            if !NAMED_MAPS_ALLOWED.split(' ').any(|k| k == key) {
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
            let clash = || {
                unreadable(
                    "`global_hooks` clashes with a non-mapping `pools` or a non-list `pools.hooks` in config.yaml",
                )
            };
            let pools = pairs.entry_or_insert_with("pools", || Value::Map(Vec::new()));
            if pools.is_null() {
                *pools = Value::Map(Vec::new());
            }
            let pools = pools.as_mapping_mut().ok_or_else(clash)?;
            let list = pools.entry_or_insert_with("hooks", || Value::Array(Vec::new()));
            if list.is_null() {
                *list = Value::Array(Vec::new());
            }
            let items = list.as_sequence_mut().ok_or_else(clash)?;
            for name in active {
                if !items.iter().any(|v| v.as_str() == Some(name)) {
                    items.push(Value::Text(name.to_owned()));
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
                Some(s)
                    if !matches!(
                        s,
                        "reject"
                            | "fail_closed"
                            | "closed"
                            | "nothing"
                            | "pass"
                            | "weighted"
                            | "fail_open"
                            | "open"
                            | "allow"
                            | "first"
                            | "skip"
                            | "log"
                            | "passthrough"
                    ) =>
                {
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
            .is_ok_and(|at| match at.ip() {
                std::net::IpAddr::V4(v4) => v4.is_loopback(),
                std::net::IpAddr::V6(v6) => {
                    v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
                }
            });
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

    #[test]
    fn loopback_http_provider_base_url_gets_plaintext_acceptance() {
        let mut local = doc("providers:\n  mock:\n    base_url: \"http://127.0.0.1:18090\"\n");
        let _ = plan(&mut local, None, false).expect("planned");
        assert!(
            local
                .get("providers")
                .and_then(|p| p.get("mock"))
                .and_then(|m| m.get("insecure_transport"))
                .is_some(),
            "loopback http base_url carries plaintext acceptance: {local:?}"
        );
        let mut remote = doc("providers:\n  ext:\n    base_url: \"http://example.com\"\n");
        let _ = plan(&mut remote, None, false).expect("planned");
        assert!(
            remote
                .get("providers")
                .and_then(|p| p.get("ext"))
                .and_then(|m| m.get("insecure_transport"))
                .is_none(),
            "remote http base_url must not auto-accept plaintext: {remote:?}"
        );
        let mut oauth =
            doc("providers:\n  v:\n    auth: jwt-bearer\n    base_url: \"http://127.0.0.1:9\"\n");
        let _ = plan(&mut oauth, None, false).expect("planned");
        assert!(
            oauth
                .get("providers")
                .and_then(|p| p.get("v"))
                .and_then(|m| m.get("insecure_transport"))
                .is_none(),
            "jwt-bearer with HTTPS token endpoint must not get provider insecure_transport from base_url"
        );
        let raw_carve = "listen: \"127.0.0.1:0\"\nsecurity:\n  allow_all_metadata: true\n";
        let old_carve = doc(raw_carve);
        let mut carve = old_carve.clone();
        let rep = plan(&mut carve, None, false).expect("planned");
        assert!(carve.get("security").is_none());
        assert!(rep.iter().any(|l| l.contains("BUSBAR-3411")));
        let patched = crate::edit::patch(raw_carve, &old_carve, &carve, Some(1))
            .expect("edit::patch round-trips stripped empty security section");
        assert!(!patched.contains("allow_all_metadata"));
    }

    #[test]
    fn fix1_a_zero_write_rate_takes_the_input_rate() {
        let mut card = doc("rate_card:\n  m: {input_utok: 2.5, cache_write_utok: 0}\n");
        plan(&mut card, None, false).expect("planned");
        crate::stamp::written_moves(&mut card);
        let units = card
            .get("pools")
            .and_then(|p| p.get("rate_card"))
            .and_then(|c| c.get("m"))
            .and_then(|m| m.get("units"))
            .expect("the lane's units");
        for class in ["cache_write", "cache_write_30m", "cache_write_12h"] {
            assert_eq!(
                units.get(class).and_then(Value::as_f64),
                Some(2.5),
                "{class}: {units:?}"
            );
        }
    }

    #[test]
    fn fix1_a_root_section_whose_home_is_taken_is_refused() {
        for text in [
            "pools: {models: {members: []}}\nmodels: {m: {provider: p}}\n",
            "pools: {rate_card: {m: {units: {input: 1}}}}\nrate_card: {m: {input_utok: 2}}\n",
            "pools: {fees: {per_request: 1}}\nper_request_fee: 5\n",
            "pools: []\nmodels: {m: {provider: p}}\n",
        ] {
            let mut both = doc(text);
            assert!(plan(&mut both, None, false).is_err(), "planned: {text}");
        }
    }

    #[test]
    fn fix1_a_url_credential_is_percent_decoded() {
        let mut url = doc("providers:\n  p:\n    base_url: https://us%40er:p%40ss%3A1@host/v1\n");
        plan(&mut url, None, false).expect("planned");
        let settings = url
            .get("identity-providers")
            .and_then(|i| i.get("p-basic"))
            .and_then(|b| b.get("settings"))
            .expect("the lifted binding");
        assert_eq!(
            settings.get("credential").and_then(Value::as_str),
            Some("p@ss:1")
        );
        assert_eq!(
            settings
                .get("settings")
                .and_then(|s| s.get("user"))
                .and_then(Value::as_str),
            Some("us@er")
        );
        assert_eq!(
            url.get("providers")
                .and_then(|p| p.get("p"))
                .and_then(|p| p.get("base_url"))
                .and_then(Value::as_str),
            Some("https://host/v1")
        );
    }

    #[test]
    fn fix1_a_url_credential_is_never_dropped() {
        let url = "providers: {p: {base_url: \"https://user:pw-9@host/v1\"}}\n";
        let mut taken = doc(&format!(
            "{url}identity-providers: {{p-basic: {{module: ldap}}}}\n"
        ));
        let refusal = plan(&mut taken, None, false)
            .expect_err("the name is taken")
            .to_string();
        assert!(refusal.contains("p-basic"), "{refusal}");
        assert!(!refusal.contains("pw-9"), "{refusal}");
        let mut null = doc(&format!("{url}identity-providers:\n"));
        plan(&mut null, None, false).expect("planned");
        assert!(null
            .get("identity-providers")
            .and_then(|i| i.get("p-basic"))
            .is_some());
        let mut list = doc(&format!("{url}identity-providers: []\n"));
        assert!(plan(&mut list, None, false).is_err());
    }

    /// `plan` of `config` beside the overlay text `overlay`, in a directory of its own.
    fn fix1_folded(tag: &str, config: &str, overlay: &str) -> Result<Value, Refusal> {
        let dir =
            std::env::temp_dir().join(format!("busbar-migrate-fold-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        std::fs::write(dir.join("ov.json"), overlay).expect("overlay");
        let mut planned = doc(&format!("config: {{overlay: {{file: ov.json}}}}\n{config}"));
        let result = plan(&mut planned, Some(&dir.join("config.yaml")), false);
        let _ = std::fs::remove_dir_all(&dir);
        result.map(|_| planned)
    }

    #[test]
    fn fix1_an_overlay_that_is_not_json_is_refused() {
        let json = "{\"root\": {\"limits\": {\"max_inbound_concurrent\": 7}}}";
        let strict = fix1_folded("json", "", json).expect("strict JSON folds");
        assert!(strict.get("limits").is_some());
        let refusal = fix1_folded("yaml", "", &format!("# a comment\n{json}\n"))
            .expect_err("1.5.5 did not read YAML")
            .to_string();
        assert!(refusal.contains("not valid JSON"), "{refusal}");
    }

    #[test]
    fn fix1_overlay_global_hooks_are_never_dropped() {
        let overlay = "{\"global_hooks\": [\"guard\"]}";
        for (n, config) in ["pools:\n", "pools: {hooks: null}\n"].iter().enumerate() {
            let folded =
                fix1_folded(&format!("null{n}"), config, overlay).expect("a null section fills");
            let hooks = folded.get("pools").and_then(|p| p.get("hooks"));
            assert_eq!(
                hooks,
                Some(&Value::Array(vec![Value::Text("guard".into())])),
                "{config}"
            );
        }
        for (n, config) in ["pools: []\n", "pools: {hooks: guard}\n"]
            .iter()
            .enumerate()
        {
            assert!(
                fix1_folded(&format!("clash{n}"), config, overlay).is_err(),
                "{config}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn fix1_an_overlay_that_cannot_be_inspected_is_refused() {
        let dir =
            std::env::temp_dir().join(format!("busbar-migrate-inspect-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        std::os::unix::fs::symlink("loop", dir.join("loop")).expect("a link to itself");
        let config = dir.join("config.yaml");
        let mut looped = doc("config: {overlay: {file: loop/x.json}}\n");
        let refused = plan(&mut looped, Some(&config), false);
        let mut missing = doc("config: {overlay: {file: none.json}}\n");
        let absent = plan(&mut missing, Some(&config), false);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(refused.is_err(), "{refused:?}");
        assert!(absent
            .expect("no overlay")
            .iter()
            .any(|line| line.contains("absent")));
    }
}
