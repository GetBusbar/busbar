// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admin chain's routes (`GET`/`PUT /admin-auth`, rc1's lock-out guard), the configuration routes (`POST
//! /config/apply` and `/config/reload`) and the instance listing (`GET /kinds/{kind}/instances`).
//!
//! An apply or reload publishes the next generation: the configuration it runs as it is; a changed one judged,
//! opened and compiled as boot does (the core's [`crate::Rebuild`]) and its plane servings swapped in whole, or
//! refused with nothing changed.

use busbar_config::frozen_customer_text::{
    LEGACY_ADOPT_ROOT, LEGACY_TERM, LEGACY_UPSTREAM_NAME_KEY, METRIC_LABEL_GROUP,
    METRIC_LABEL_MEMBER, PROVIDER_AUTH_FIELD,
};
use busbar_config::load::{read_literal, read_with, DocExt as _};
use std::sync::Arc;

use busbar_engine::store::{host_get_sync, CoreStore, Scope};
use busbar_engine::{Chain, Link};
use busbar_host::carriers::Request;
use busbar_host::Image;
use busbar_plugin_sdk::ffi::KindCode;
use busbar_plugin_sdk::records::Records;
use busbar_plugin_sdk::yaml::{self, prelude::*};

use crate::{hex, object, quote, rlock, wlock, Admin, Answer, Instance, Live, Who};

type BodyParser = fn(
    &str,
    &str,
    std::path::PathBuf,
) -> Result<busbar_config::Settled, busbar_host::errors::Refusal>;

/// The built-in key verifier's chain name.
const KEYS: &str = "keys";
busbar_engine::impl_one! {
pub(crate) const ROOT_SETTINGS_KEYS: &[&str] = &["security", "limits", "advanced", "health", "routing", "listen", "admin_listen", "tls", "admin_tls", "admin_require_mtls", "store"];
/// The settings each process reads once, at boot, as `(section, key)`.
const BOOT_NESTED: &[(&str, &str)] = &[("limits", "upstream_request_timeout_secs"), ("limits", "idle_conn_timeout_secs"), ("limits", "max_idle_per_host"), ("limits", "max_inbound_concurrent"), ("limits", "request_body_max_bytes"), ("advanced", "worker_threads")];
const RESTART_TOP_KEYS: &[&str] = &["listen", "tls", "admin_listen", "admin_tls", "admin_require_mtls", "store", "outbound"];
}

busbar_engine::impl_one! {
    /// Reads `providers_path` from disk: missing file (`NotFound`) yields empty catalog; any other I/O error fails closed.
    fn read_providers_disk(path: &std::path::Path) -> Result<String, Answer> { match std::fs::read_to_string(path) { Ok(text) => Ok(text), Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()), Err(e) => Err(Answer::refuse(500, "providers_read_failed", format!("cannot read providers catalog `{}`: {e}", path.display()))) } }
    /// Extracts `global_hooks` sequence from a config YAML/JSON document text.
    pub(crate) fn global_hooks_of(source: &str) -> Vec<String> { let Ok(d) = yaml::from_str::<Value>(source) else { return Vec::new(); }; let mut out: Vec<String> = d.map_of("hooks").into_iter().flatten().filter_map(|(k, v)| (v.bool_of("global") == Some(true)).then(|| k.as_str().map(str::to_owned)).flatten()).collect(); if let Some(seq) = d.seq_of("global_hooks") { for name in seq.iter().filter_map(Value::as_str) { if !out.iter().any(|h| h == name) { out.push(name.to_owned()); } } } out }
}

type ConfigOverlay = (String, Option<String>, Option<String>);

/// Decoded persisted config overlay bundle plus the raw Store keys read alongside it (H1, M23).
pub struct LoadedOverlay {
    pub overlay: Option<ConfigOverlay>,
    pub cfg_raw: Option<Vec<u8>>,
    pub gen_raw: Option<Vec<u8>>,
}

/// Marks a `hooks` override holding per-name changes. One without it is an earlier build's whole map.
const HOOKS_DELTA: &str = "__busbar_hooks_delta";
const OVERLAY_MAX_OPS: usize = 4096;
const OVERLAY_MAX_BYTES: usize = 1_048_576;

busbar_engine::impl_one! {
    /// Validates an authored `root_settings` mapping against the root-settings allowlist, associated config agreement, and providers catalog (M23).
    pub(crate) fn validate_root_settings(rs: &Value, associated_cfg: &str, providers: &str) -> Result<String, String> { let map = rs.as_mapping().ok_or_else(|| "root_settings must be a mapping".to_owned())?; for (k, _) in map { let Some(name) = k.as_str() else { return Err("root_settings keys must be strings".to_owned()); }; if !ROOT_SETTINGS_KEYS.contains(&name) { return Err(format!("unsupported root setting `{name}`")); } } if !associated_cfg.trim().is_empty() { let assoc_doc = yaml::from_str::<Value>(associated_cfg).map_err(|e| format!("invalid associated config for root_settings: {e}"))?; let mut merged = assoc_doc.clone(); ensure_map(&mut merged); merge_value(&mut merged, rs); if !yaml::same_tree(&merged, &assoc_doc) { return Err("root_settings contradicts associated config overlay".to_owned()); } let s = read_with(&to_json(&merged), providers, std::path::PathBuf::new()).map_err(|r| format!("incompatible root_settings: {r}"))?; if !s.refusals.is_empty() { return Err(format!("incompatible root_settings: {}", s.refusals.join("; "))); } } Ok(to_json(rs)) }
    fn sorted_keys_val(v: &Value) -> Value { let mut keys: Vec<Value> = v.as_mapping().into_iter().flatten().filter_map(|(k, _)| k.as_str().map(|s| Value::Text(s.to_owned()))).collect(); keys.sort_by(|a, b| a.as_str().cmp(&b.as_str())); Value::Array(keys) }
    fn pick_fields(v: &Value, allowed: &[&str]) -> Value { let mut out = Vec::new(); for &k in allowed { if let Some(val) = v.get(k) { out.push((Value::Text(k.into()), val.clone())); } } Value::Map(out) }
    fn tags_meta(v: Option<&Value>) -> Value { let cnt = v.and_then(Value::as_mapping).map_or(0, Vec::len) as u64; Value::Map(vec![(Value::Text("state".into()), Value::Text(if cnt > 0 { "hidden" } else { "absent" }.into())), (Value::Text("count".into()), Value::Integer(cnt.into()))]) }
    fn project_providers_map(v: &Value) -> Value { let mut pm = Vec::new(); for (pn, pv) in v.as_mapping().into_iter().flatten() { let Some(pns) = pn.as_str() else { continue }; let mut em = Vec::new(); for &f in &["protocol", "protocol_override", "accepts_plaintext", "insecure_transport", "allow_private", "blocked_metadata_hosts"] { em.extend(pv.get(f).map(|fv| (Value::Text(f.into()), fv.clone()))); } em.extend(pv.str_of("auth_style").or_else(|| pv.str_of("auth")).or_else(|| pv.get("auth").and_then(|a| a.str_of("style"))).map(|st| (Value::Text("auth_style".into()), Value::Text(st.to_owned())))); em.extend(pv.get("health").map(|hv| (Value::Text("health".into()), pick_fields(hv, &["mode", "interval_secs", "timeout_secs", "unhealthy_threshold", "healthy_threshold"])))); em.push((Value::Text("base_url_present".into()), Value::Bool(pv.get("base_url").or_else(|| pv.get("url")).is_some_and(|u| !u.is_null())))); em.push((Value::Text("api_key_present".into()), Value::Bool(pv.get("api_key").is_some_and(|a| !a.is_null())))); em.push((Value::Text(format!("{PROVIDER_AUTH_FIELD}_present")), Value::Bool(pv.get(PROVIDER_AUTH_FIELD).is_some_and(|o| !o.is_null()) || pv.get("auth").and_then(|a| a.get(PROVIDER_AUTH_FIELD)).is_some_and(|o| !o.is_null())))); em.extend(pv.get("error_map").map(|erm| (Value::Text("error_map_keys".into()), sorted_keys_val(erm)))); pm.push((Value::Text(pns.to_owned()), Value::Map(em))); } Value::Map(pm) }
    pub(crate) fn project_catalog_public(cat_src: &str) -> Value { let v = if cat_src.trim().is_empty() { Value::Map(Vec::new()) } else { yaml::from_str::<Value>(cat_src).unwrap_or(Value::Map(Vec::new())) }; project_providers_map(&v) }
    fn project_hooks_authored(v: Option<&Value>, path: &str) -> Value { let (st, ents) = match v { None => ("absent", Vec::new()), Some(Value::Null) => ("null", Vec::new()), Some(Value::Array(arr)) => { let items = arr.iter().filter_map(|item| if let Some(s) = item.as_str() { Some(Value::Text(s.to_owned())) } else { item.str_of("strategy").map(|st| Value::Map(vec![(Value::Text("strategy".into()), Value::Text(st.to_owned()))])) }).collect(); ("list", items) } _ => ("absent", Vec::new()) }; Value::Map(vec![(Value::Text("state".into()), Value::Text(st.into())), (Value::Text("path".into()), Value::Text(path.to_owned())), (Value::Text("entries".into()), Value::Array(ents))]) }
    fn project_role_bindings(rb: &Value) -> Value { let str_seq = |v: &Value| v.as_sequence().map(|a| Value::Array(a.iter().filter_map(|x| x.as_str().map(|s| Value::Text(s.to_owned()))).collect())); let proj_grant = |b: &Value| { let mut out = Vec::new(); for (k, v) in b.as_mapping().into_iter().flatten() { let Some(ks) = k.as_str() else { continue }; match ks { "group" => if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) { out.push((k.clone(), Value::Text(s.to_owned()))); } "admin_scope" => if let Some(s) = v.as_str().map(str::trim).filter(|s| matches!(*s, "read-only" | "full")) { out.push((k.clone(), Value::Text(s.to_owned()))); } "allow_caller_credential" => if let Some(b) = v.as_bool() { out.push((k.clone(), Value::Bool(b))); } else if let Some(a) = str_seq(v) { out.push((k.clone(), a)); } "verbs" => if v.as_str().map(str::trim) == Some("*") { out.push((k.clone(), Value::Text("*".into()))); } else if let Some(a) = str_seq(v) { out.push((k.clone(), a)); } LEGACY_TERM => if let Some(a) = str_seq(v) { out.push((k.clone(), a)); } _ if ks.starts_with("allowed_") => if let Some(a) = str_seq(v) { out.push((k.clone(), a)); } _ => {} } } Value::Map(out) }; let mut out = Vec::new(); for (mk, roles) in rb.as_mapping().into_iter().flatten() { if let Some(rm) = roles.as_mapping() { out.push((mk.clone(), Value::Map(rm.iter().map(|(rk, gv)| (rk.clone(), proj_grant(gv))).collect()))); } } Value::Map(out) }
    fn project_member_sets(v: &Value) -> Value { let (mut defs, mut auth_defs) = (Vec::new(), Vec::new()); let esc = |s: &str| s.replace('~', "~0").replace('/', "~1"); let all_hooks = project_hooks_authored(v.get("hooks"), &format!("/{LEGACY_TERM}/hooks")); for (pk, pv) in v.as_mapping().into_iter().flatten() { let Some(pname) = pk.as_str() else { continue }; if matches!(pname, "fees" | "rate_card" | "expected_units" | "hooks" | "routes") { continue; } else if pname == LEGACY_ADOPT_ROOT { let mut mm = Vec::new(); for (mn, mv) in pv.as_mapping().into_iter().flatten() { if mn.as_str().is_some() { mm.push((mn.clone(), pick_fields(mv, &["provider", "upstream_name", LEGACY_UPSTREAM_NAME_KEY, "max_requests", "max_concurrent", "context_max"]))); } } defs.push((pk.clone(), Value::Map(mm))); continue; } let mut pd = Vec::new(); for &f in &["strategy", "fallback", "timeout_secs", "max_hops", "max_concurrent", "hooks"] { if let Some(fv) = pv.get(f) { pd.push((Value::Text(f.into()), fv.clone())); } } pd.extend(pv.get("breaker").map(|fv| (Value::Text("breaker".into()), pick_fields(fv, &["failure_threshold", "cooldown_secs", "half_open_probes", "window_secs", "min_requests", "error_rate_threshold"])))); pd.extend(pv.get("failover").map(|fv| (Value::Text("failover".into()), pick_fields(fv, &["max_attempts", "retry_on", "retry_statuses", "backoff_ms", "max_backoff_ms"])))); pd.extend(pv.get("affinity").map(|fv| (Value::Text("affinity".into()), pick_fields(fv, &["mode", "ttl_secs", "header", "key", "sticky"])))); let p_esc = esc(pname); let mpath = format!("/{LEGACY_TERM}/{p_esc}/members"); let hpath = format!("/{LEGACY_TERM}/{p_esc}/hooks"); let (mstate, entries, pub_members) = match pv.get("members") { None => ("absent", Vec::new(), None), Some(Value::Null) => ("null", Vec::new(), None), Some(Value::Array(arr)) => { let (mut ents, mut pms) = (Vec::with_capacity(arr.len()), Vec::with_capacity(arr.len())); for (idx, item) in arr.iter().enumerate() { let ipath = format!("{mpath}/{idx}"); if let Some(mname) = item.as_str() { let mv = Value::Map(vec![(Value::Text(METRIC_LABEL_MEMBER.into()), Value::Text(mname.to_owned())), (Value::Text("weight".into()), Value::Integer(1u64.into())), (Value::Text("tags".into()), tags_meta(None))]); pms.push(mv.clone()); ents.push(Value::Map(vec![(Value::Text("index".into()), Value::Integer((idx as u64).into())), (Value::Text("path".into()), Value::Text(ipath)), (Value::Text(METRIC_LABEL_MEMBER.into()), Value::Text(mname.to_owned())), (Value::Text("form".into()), Value::Text("bare".into())), (Value::Text("declared_fields".into()), Value::Array(Vec::new())), (Value::Text("values".into()), mv), (Value::Text("tags".into()), tags_meta(None))])); } else if item.is_mapping() { let mut vals = Vec::new(); for &mf in &[METRIC_LABEL_MEMBER, "weight", "timeout_ms", "max_requests", "max_concurrent", "context_max"] { if let Some(mv) = item.get(mf) { vals.push((Value::Text(mf.into()), mv.clone())); } else if mf == "weight" { vals.push((Value::Text("weight".into()), Value::Integer(1u64.into()))); } } let tm = tags_meta(item.get("tags")); vals.push((Value::Text("tags".into()), tm.clone())); let mut decl: Vec<Value> = item.as_mapping().into_iter().flatten().filter_map(|(dk, _)| dk.as_str().map(|s| Value::Text(s.to_owned()))).collect(); decl.sort_by(|a, b| a.as_str().cmp(&b.as_str())); let member_value = item.str_of(METRIC_LABEL_MEMBER).map(|s| Value::Text(s.to_owned())).unwrap_or(Value::Null); pms.push(Value::Map(vals.clone())); ents.push(Value::Map(vec![(Value::Text("index".into()), Value::Integer((idx as u64).into())), (Value::Text("path".into()), Value::Text(ipath)), (Value::Text(METRIC_LABEL_MEMBER.into()), member_value), (Value::Text("form".into()), Value::Text("object".into())), (Value::Text("declared_fields".into()), Value::Array(decl)), (Value::Text("values".into()), Value::Map(vals)), (Value::Text("tags".into()), tm)])); } } ("list", ents, Some(Value::Array(pms))) } _ => ("absent", Vec::new(), None) }; if let Some(pms) = pub_members { pd.push((Value::Text("members".into()), pms)); } defs.push((pk.clone(), Value::Map(pd))); auth_defs.push((pk.clone(), Value::Map(vec![(Value::Text("members".into()), Value::Map(vec![(Value::Text("state".into()), Value::Text(mstate.into())), (Value::Text("path".into()), Value::Text(mpath)), (Value::Text("entries".into()), Value::Array(entries))])), (Value::Text("hooks".into()), project_hooks_authored(pv.get("hooks"), &hpath))]))); } Value::Map(vec![(Value::Text("definitions".into()), Value::Map(defs)), (Value::Text("authored".into()), Value::Map(vec![(Value::Text("state".into()), Value::Text("available".into())), (Value::Text("hooks".into()), all_hooks), (Value::Text("definitions".into()), Value::Map(auth_defs))]))]) }
    /// Projects one plane or opaque-bag section strictly by key names and explicitly safe metadata (`H23`).
    pub(crate) fn project_plane_section(sec: &str, v: &Value) -> Value { if sec == LEGACY_TERM { return project_member_sets(v); } let Some(m) = v.as_mapping() else { return Value::Map(vec![(Value::Text("present".into()), Value::Bool(!v.is_null()))]); }; let mut out = Vec::new(); for (k, val) in m { let Some(ks) = k.as_str() else { continue }; if val.is_mapping() { let mut em = Vec::new(); em.extend(val.str_of("module").map(|md| (Value::Text("module".into()), Value::Text(md.to_owned())))); if let Some(st) = val.get("settings") { em.push((Value::Text("settings_keys".into()), sorted_keys_val(st))); } else { em.push((Value::Text("keys".into()), sorted_keys_val(val))); } out.push((Value::Text(ks.to_owned()), Value::Map(em))); } else { out.push((Value::Text(ks.to_owned()), Value::Map(vec![(Value::Text("present".into()), Value::Bool(!val.is_null()))]))); } } Value::Map(out) }
    /// Explicit allowlist typed public projection of a Busbar configuration document and optional settled runtime (`H23`/`M43`).
    pub(crate) fn project_public_config(doc: &Value, settled: Option<&busbar_config::Settled>) -> Value { let mut out = Vec::new(); for (k, v) in doc.as_mapping().into_iter().flatten() { let Some(ks) = k.as_str() else { continue }; match ks { "config_version" | "listen" | "admin_listen" | "admin_require_mtls" | "global_hooks" => out.push((k.clone(), v.clone())), "log" => { let safe = v.as_str().is_some_and(|s| !s.is_empty() && s.split(',').all(|part| { let part = part.trim(); let level = part.rsplit_once('=').map_or(part, |(_, l)| l).trim(); matches!(level.to_ascii_lowercase().as_str(), "trace" | "debug" | "info" | "warn" | "error" | "off") })); if safe { out.push((k.clone(), v.clone())); } else { out.push((k.clone(), Value::Map(vec![(Value::Text("present".into()), Value::Bool(!v.is_null()))]))); } } "node" => out.push((k.clone(), pick_fields(v, &["id"]))), "limits" => out.push((k.clone(), pick_fields(v, &["upstream_request_timeout_secs", "idle_conn_timeout_secs", "max_idle_per_host", "max_inbound_concurrent", "request_body_max_bytes", "max_header_bytes"]))), "security" => out.push((k.clone(), pick_fields(v, &["blocked_metadata_hosts", "allow_private_egress", "require_tls", "allow_plaintext_loopback"]))), "health" => out.push((k.clone(), pick_fields(v, &["interval_secs", "timeout_secs", "unhealthy_threshold", "healthy_threshold", "mode"]))), "routing" => { let mut rm = match pick_fields(v, &["strategy", "max_hops", "timeout_secs", "retry_on"]) { Value::Map(x) => x, _ => Vec::new() }; rm.extend(v.get("circuit_breaker").map(|cb| (Value::Text("circuit_breaker".into()), pick_fields(cb, &["failure_threshold", "cooldown_secs", "half_open_probes", "window_secs", "min_requests", "error_rate_threshold"])))); out.push((k.clone(), Value::Map(rm))); } "advanced" => out.push((k.clone(), pick_fields(v, &["upstream_h2_prior_knowledge", "upstream_http1_only", "server_timing", "route_headers"]))), "tls" | "admin_tls" => out.push((k.clone(), Value::Map(vec![(Value::Text("present".into()), Value::Bool(!v.is_null())), (Value::Text("keys".into()), sorted_keys_val(v))]))), "store" => { let mut sm = Vec::new(); sm.extend(v.str_of("module").map(|md| (Value::Text("module".into()), Value::Text(md.to_owned())))); sm.push((Value::Text("settings_keys".into()), v.get("settings").map(sorted_keys_val).unwrap_or_else(|| Value::Array(Vec::new())))); out.push((k.clone(), Value::Map(sm))); } "plugins" => { let mut pm = Vec::new(); for &f in &["enabled", "allow_untrusted", "fips_strict", "min_versions"] { pm.extend(v.get(f).map(|fv| (Value::Text(f.into()), fv.clone()))); } pm.push((Value::Text("dir_present".into()), Value::Bool(v.get("dir").is_some_and(|d| !d.is_null())))); pm.push((Value::Text("publishers_count".into()), Value::Integer((v.map_of("publishers").map_or(0, Vec::len) as u64).into()))); out.push((k.clone(), Value::Map(pm))); } "providers_file" => out.push((Value::Text("providers_file_present".into()), Value::Bool(!v.is_null()))), "auth" => { let mut am = Vec::new(); for &f in &["chain", "admin_auth", "require_if_match"] { am.extend(v.get(f).map(|fv| (Value::Text(f.into()), fv.clone()))); } am.extend(v.get("upstream_credentials").map(|uc| (Value::Text("upstream_credentials".into()), if uc.is_mapping() { pick_fields(uc, &["mode", "allow_caller_credential", "fallback"]) } else { uc.clone() }))); am.push((Value::Text("signing_key_present".into()), Value::Bool(v.get("signing_key").is_some_and(|x| !x.is_null())))); am.extend(v.get("role_bindings").map(|rb| (Value::Text("role_bindings".into()), project_role_bindings(rb)))); out.push((k.clone(), Value::Map(am))); } "providers" => out.push((k.clone(), project_providers_map(v))), LEGACY_ADOPT_ROOT => { let mut mm = Vec::new(); for (mn, mv) in v.as_mapping().into_iter().flatten() { if mn.as_str().is_some() { mm.push((mn.clone(), pick_fields(mv, &["provider", "upstream_name", LEGACY_UPSTREAM_NAME_KEY, "max_requests", "max_concurrent", "context_max"]))); } } out.push((k.clone(), Value::Map(mm))); } LEGACY_TERM => out.push((k.clone(), project_member_sets(v))), "hooks" => { let mut hm = Vec::new(); for (hn, hv) in v.as_mapping().into_iter().flatten() { if hn.as_str().is_some() { let mut em = match pick_fields(hv, &["kind", "module", "global", "default", "priority", "on_error", "on_empty", "timeout_ms", "phase", "signals", "groups"]) { Value::Map(x) => x, _ => Vec::new() }; em.push((Value::Text("settings_keys".into()), hv.get("settings").map(sorted_keys_val).unwrap_or_else(|| Value::Array(Vec::new())))); hm.push((hn.clone(), Value::Map(em))); } } out.push((k.clone(), Value::Map(hm))); } "groups" => { let mut gm = Vec::new(); for (gn, gv) in v.as_mapping().into_iter().flatten() { if gn.as_str().is_some() { gm.push((gn.clone(), pick_fields(gv, &["parent", "enabled", "limits", "child_default"]))); } } out.push((k.clone(), Value::Map(gm))); } "config" => out.push((k.clone(), pick_fields(v, &["locked"]))), _ => out.push((k.clone(), project_plane_section(ks, v))), } } if let Some(s) = settled { out.insert_key(Value::Text("listen".into()), Value::Text(s.listen.clone())); out.insert_key(Value::Text("admin_listen".into()), s.admin_listen.as_ref().map_or(Value::Null, |a| Value::Text(a.clone()))); let mv: Vec<(Value, Value)> = s.plugins.min_versions.iter().map(|(k, v)| (Value::Text(k.clone()), Value::Text(v.clone()))).collect(); out.insert_key(Value::Text("plugins".into()), Value::Map(vec![(Value::Text("enabled".into()), Value::Bool(s.plugins.enabled)), (Value::Text("allow_untrusted".into()), Value::Bool(s.plugins.allow_untrusted)), (Value::Text("fips_strict".into()), Value::Bool(s.plugins.fips_strict)), (Value::Text("min_versions".into()), Value::Map(mv)), (Value::Text("dir_present".into()), Value::Bool(!s.plugins.dir.is_empty())), (Value::Text("publishers_count".into()), Value::Integer((s.plugins.publishers.len() as u64).into()))])); out.insert_key(Value::Text("telemetry".into()), Value::Map(vec![(Value::Text("enabled".into()), Value::Bool(s.telemetry_enabled())), (Value::Text("server_timing".into()), Value::Bool(s.server_timing)), (Value::Text("route_headers".into()), Value::Bool(s.route_headers))])); out.insert_key(Value::Text("provider_catalog".into()), Value::Map(vec![(Value::Text("public".into()), project_catalog_public(&s.providers_source.0))])); let mut pm = match out.get_key("providers").cloned() { Some(Value::Map(m)) => m, _ => Vec::new() }; for p in &s.providers { let entry = pm.entry_or_insert_with(&p.name, || Value::Map(Vec::new())); if let Some(em) = ensure_map(entry) { em.insert_key(Value::Text("protocol".into()), Value::Text(p.protocol.clone())); em.insert_key(Value::Text("accepts_plaintext".into()), Value::Bool(p.accepts_plaintext)); em.insert_key(Value::Text("allow_private".into()), Value::Bool(p.private_reach)); em.insert_key(Value::Text("base_url_present".into()), Value::Bool(!p.base_url.is_empty())); if let Some(ref st) = p.style { em.insert_key(Value::Text("auth_style".into()), Value::Text(st.clone())); } let probe_s = p.probe_secs; if let Some(secs) = probe_s { let hv = em.entry_or_insert_with("health", || Value::Map(Vec::new())); if let Some(hm) = ensure_map(hv) { hm.insert_key(Value::Text("mode".into()), Value::Text("active".into())); hm.insert_key(Value::Text("interval_secs".into()), Value::Integer(secs.into())); } } } } out.insert_key(Value::Text("providers".into()), Value::Map(pm)); } Value::Map(out) }
    /// Projects ONLY sections where `desired` differs from `base` (including deletions as `null`) through the allowlist public projector (`M43`).
    pub(crate) fn diff_public_overlay(base: &Value, des: &Value, base_cat: &str, live_cat: &str) -> Value { let (bp, dp) = (project_public_config(base, None), project_public_config(des, None)); let mut out = Vec::new(); for (k, dv) in dp.as_mapping().into_iter().flatten() { let Some(ks) = k.as_str() else { continue }; let raw_same = yaml::same_tree(base.get(ks).unwrap_or(&Value::Null), des.get(ks).unwrap_or(&Value::Null)); let pub_same = yaml::same_tree(bp.get(ks).unwrap_or(&Value::Null), dv); if !raw_same || !pub_same { out.push((k.clone(), dv.clone())); } } for (k, _) in bp.as_mapping().into_iter().flatten() { if let Some(ks) = k.as_str() { if dp.get(ks).is_none() { out.push((k.clone(), Value::Null)); } } } if !same_catalog(base_cat, live_cat) { out.push((Value::Text("provider_catalog".into()), Value::Map(vec![(Value::Text("public".into()), project_catalog_public(live_cat))]))); } Value::Map(out) }
    /// Decodes persisted ordered stages, higher-precedence typed overrides, and base digest from an overlay bundle (`M5`/`M27`/`H35`/`H39`).
    pub(crate) fn decode_overlay_meta(raw: &[u8]) -> (Vec<Value>, Vec<Value>, Value, String) { let Ok(text) = std::str::from_utf8(raw) else { return (Vec::new(), Vec::new(), Value::Map(Vec::new()), String::new()); }; let Ok(doc) = yaml::from_str::<Value>(text) else { return (Vec::new(), Vec::new(), Value::Map(Vec::new()), String::new()); }; if doc.u64_of("__busbar_overlay_bundle") != Some(1) { return (Vec::new(), Vec::new(), Value::Map(Vec::new()), String::new()); } (doc.seq_of("doc_stages").cloned().unwrap_or_default(), doc.seq_of("prov_stages").cloned().unwrap_or_default(), doc.get("typed_overrides").filter(|v| v.is_mapping()).cloned().unwrap_or_else(|| Value::Map(Vec::new())), doc.str_of("base_digest").unwrap_or_default().to_owned()) }
    fn decode_overlay_prov_explicit(raw: &[u8]) -> bool { let Ok(text) = std::str::from_utf8(raw) else { return false; }; let Ok(doc) = yaml::from_str::<Value>(text) else { return false; }; if doc.u64_of("__busbar_overlay_bundle") == Some(1) { doc.bool_of("providers_explicit").unwrap_or_else(|| doc.bool_of("providers_authored") == Some(true) && doc.seq_of("prov_stages").is_none_or(Vec::is_empty)) } else { true } }
    fn is_v1_bundle(raw: &[u8]) -> bool { std::str::from_utf8(raw).ok().and_then(|t| yaml::from_str::<Value>(t).ok()).is_some_and(|d| d.u64_of("__busbar_overlay_bundle") == Some(1)) }
    pub(crate) fn rollback_audit_resource(body: &[u8]) -> String { object(body).and_then(|d| d.get("version")?.as_u64()).map_or_else(|| "/config/rollback".to_owned(), |v| format!("config:v{v}")) }
    fn validate_settings_bag(bag: &Value) -> Result<(), Answer> { let Some(m) = bag.as_mapping() else { return Err(Answer::bad("malformed_body", "`settings` must be a JSON object")); }; if m.len() > 256 { return Err(Answer::bad("invalid_request", format!("settings has too many keys ({}, max 256)", m.len()))); } let bytes = to_json(bag).len(); if bytes > 65536 { return Err(Answer::bad("invalid_request", format!("settings too large ({bytes} bytes, max 65536)"))); } Ok(()) }
    fn hook_grant_sig(name: &str, cfg: &Value) -> (bool, u8, bool) { let d = busbar_config::hook_of(name, cfg); (d.tap, d.grant as u8, matches!(cfg.str_of("user"), Some("ro" | "read_only"))) }
    fn check_immutable_hook_grants(cur: &Value, next: &Value) -> Result<(), Answer> { for (k, ov) in cur.map_of("hooks").into_iter().flatten() { if let Some(name) = k.as_str() { if let Some(nv) = next.map_of("hooks").and_then(|m| m.get_key(name)) { if hook_grant_sig(name, ov) != hook_grant_sig(name, nv) { return Err(Answer::conflict("immutable_grant", format!("hook `{name}` `kind`, `prompt`, and `user` are immutable; delete and re-register to change them"))); } } } } Ok(()) }
    fn check_idp_ceilings(cur: &Value, next: &Value) -> Result<(), Answer> { let scope_of = |e: &Value| if e.str_of("max_admin_scope") == Some("full") { "full" } else { "read-only" }; for (k, nv) in next.map_of("identity-providers").into_iter().flatten() { if let Some(name) = k.as_str() { if scope_of(nv) == "full" { let old_full = cur.map_of("identity-providers").and_then(|m| m.get_key(name)).is_some_and(|ov| scope_of(ov) == "full"); if !old_full { return Err(Answer::refuse(403, "insufficient_scope", format!("identity-provider `{name}` `max_admin_scope` ceiling cannot be raised to `full` via live config API; edit config.yaml and restart"))); } } } } Ok(()) }
    fn trust_parts(v: &Value, at: &str, out: &mut Vec<(String, Value)>) { if let Some(m) = v.as_mapping() { for (k, c) in m { let Some(k) = k.as_str() else { continue }; let p = format!("{at}/{k}"); if matches!(k, "auth" | "url" | "base_url" | "api_key" | "command" | "tls" | "insecure_transport" | "allow_private" | "auth_instances" | "upstream_credentials" | "env" | "file") { out.push((p, c.clone())); } else { trust_parts(c, &p, out); } } } else if let Some(a) = v.as_sequence() { for (i, c) in a.iter().enumerate() { trust_parts(c, &format!("{at}/{i}"), out); } } }
    fn is_protected_policy_change(cur: &Value, next: &Value) -> bool { let same_top = |k: &str| yaml::same_tree(cur.get(k).unwrap_or(&Value::Null), next.get(k).unwrap_or(&Value::Null)); if !same_top("auth") || !same_top("identity-providers") || !same_top("secrets") || !same_top("store") || !same_top("plugins") || !same_top("tls") || !same_top("admin_tls") || !same_top("admin_require_mtls") || !same_top("listen") || !same_top("admin_listen") || !same_top("issuer") || !same_top("config") || !same_top("security") || !same_top("providers") || !same_top("export") || !same_top("outbound") || !same_top("trust") || !same_top("client_address") || !same_top("listen_insecure_transport") || !same_top("admin_listen_insecure_transport") { return true; } let (mut cur_parts, mut next_parts) = (Vec::new(), Vec::new()); trust_parts(cur, "", &mut cur_parts); trust_parts(next, "", &mut next_parts); cur_parts.sort_by(|a, b| a.0.cmp(&b.0)); next_parts.sort_by(|a, b| a.0.cmp(&b.0)); cur_parts.len() != next_parts.len() || cur_parts.iter().zip(&next_parts).any(|((kp, cv), (kn, nv))| kp != kn || !yaml::same_tree(cv, nv)) }
    fn stage_touches_any(stages: &[Value], keys: &[String]) -> bool { stages.iter().any(|st| st.map_of("set").into_iter().flatten().filter_map(|(k, _)| k.as_str()).chain(st.seq_of("remove").into_iter().flatten().filter_map(Value::as_str)).any(|p| keys.iter().any(|rk| { let pfx = format!("/{rk}"); p == pfx || p.strip_prefix(pfx.as_str()).is_some_and(|r| r.starts_with('/')) }))) }
    pub(crate) fn desired_rev_bytes(ds: &str, lp: &str, rs: &str, d_st: &[Value], p_st: &[Value], t_ov: &Value, b_dg: &str) -> Vec<u8> { format!(r#"{{"config":{},"providers":{},"root_settings":{},"doc_stages":{},"prov_stages":{},"typed_overrides":{},"base_digest":{}}}"#, quote(ds), quote(lp), quote(rs), to_json(&Value::Array(d_st.to_vec())), to_json(&Value::Array(p_st.to_vec())), to_json(t_ov), quote(b_dg)).into_bytes() }
    /// Loads a persisted config overlay `(config, providers, root_settings_json)` and raw Store keys `(cfg_raw, gen_raw)`, recovering expired transitions (`H10`/`M43`).
    pub fn load_persisted_config_overlay_raw(store: &Arc<CoreStore>, base_source: &str) -> Result<LoadedOverlay, String> { for _ in 0..8 { if let Some(pend) = host_get_sync(store, "admin-overlay", "overlay", b"transition_pending").map_err(|w| format!("cannot read transition fence from store: {w}"))? { if crate::groups::recover_expired_transition(store, &pend)? { continue; } return Err("store transition pending or incomplete; retry".to_owned()); } break; } let gen_raw = host_get_sync(store, "busbar.config.generation.v1", "generation", b"generation").map_err(|why| format!("cannot read durable config generation from store: {why}"))?; let cfg_raw = host_get_sync(store, "admin-overlay", "overlay", b"config").map_err(|why| format!("cannot read persisted config overlay from store: {why}"))?; if yaml::from_str::<Value>(base_source).ok().and_then(|d| d.get("config")?.get("locked")?.as_bool()) == Some(true) { return Ok(LoadedOverlay { overlay: None, cfg_raw, gen_raw }); } let Some(raw) = cfg_raw else { return Ok(LoadedOverlay { overlay: None, cfg_raw: None, gen_raw }); }; let text = std::str::from_utf8(&raw).map_err(|_| "persisted config overlay in store is not valid UTF-8".to_owned())?; let doc = yaml::from_str::<Value>(text).ok().filter(Value::is_mapping).ok_or_else(|| "persisted config overlay in store is malformed YAML".to_owned())?; if let Some(bv) = doc.u64_of("__busbar_overlay_bundle") { if bv > 1 { return Err(format!("persisted config overlay bundle uses newer schema version {bv}")); } else if bv == 1 { let cfg = doc.str_of("config").ok_or_else(|| "persisted config overlay bundle missing `config`".to_owned())?.to_owned(); let prov = match doc.get("providers") { None | Some(Value::Null) => None, Some(Value::Text(s)) => Some(s.clone()), Some(_) => return Err("persisted config overlay bundle has invalid `providers`".to_owned()) }; let root = match doc.get("root_settings") { None | Some(Value::Null) => None, Some(Value::Text(s)) => { let v = yaml::from_str::<Value>(s).ok().filter(Value::is_mapping).ok_or_else(|| "persisted config overlay bundle has malformed `root_settings` mapping".to_owned())?; Some(validate_root_settings(&v, &cfg, prov.as_deref().unwrap_or(""))?) } Some(_) => return Err("persisted config overlay bundle has invalid `root_settings`".to_owned()) }; return Ok(LoadedOverlay { overlay: Some((cfg, prov, root)), cfg_raw: Some(raw), gen_raw }); } } let legacy_prov = host_get_sync(store, "admin-overlay", "overlay", b"providers").map_err(|w| format!("cannot read legacy providers overlay from store: {w}"))?.map(|b| String::from_utf8(b).map_err(|_| String::from("legacy providers overlay not valid UTF-8"))).transpose()?; Ok(LoadedOverlay { overlay: Some((text.to_owned(), legacy_prov, None)), cfg_raw: Some(raw), gen_raw }) }
    pub fn load_persisted_config_overlay(store: &Arc<CoreStore>, base_source: &str) -> Result<Option<ConfigOverlay>, String> { load_persisted_config_overlay_raw(store, base_source).map(|r| r.overlay) }
}

/// Composes a persisted Store overlay over the current disk `config.yaml` and providers catalog at boot,
/// replaying stored stages when `config.yaml` or any `${VAR}` changed since the overlay was written.
pub fn compose_boot(
    raw: &[u8],
    disk_src: &str,
    disk_cat: &str,
) -> Result<(String, Option<String>), String> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| "persisted config overlay in store is not valid UTF-8".to_owned())?;
    let doc = yaml::from_str::<Value>(text)
        .ok()
        .filter(Value::is_mapping)
        .ok_or_else(|| "persisted config overlay in store is malformed YAML".to_owned())?;
    let disk_doc = yaml::from_str::<Value>(disk_src).unwrap_or(Value::Null);
    let disk_base_dig = hex(&busbar_crypto::sha256(disk_src.as_bytes()));
    if let Some(bv) = doc.u64_of("__busbar_overlay_bundle") {
        if bv > 1 {
            return Err(format!(
                "persisted config overlay bundle uses newer schema version {bv}"
            ));
        }
        if bv == 1 {
            let cfg = doc
                .str_of("config")
                .ok_or_else(|| "persisted config overlay bundle missing `config`".to_owned())?;
            let prov = match doc.get("providers") {
                None | Some(Value::Null) => None,
                Some(Value::Text(s)) => Some(s.clone()),
                Some(_) => {
                    return Err("persisted config overlay bundle has invalid `providers`".to_owned())
                }
            };
            let root_settings = match doc.get("root_settings") {
                None | Some(Value::Null) => Value::Map(Vec::new()),
                Some(Value::Text(s)) => yaml::from_str::<Value>(s)
                    .ok()
                    .filter(Value::is_mapping)
                    .ok_or_else(|| {
                    "persisted config overlay bundle has malformed `root_settings` mapping"
                        .to_owned()
                })?,
                Some(_) => {
                    return Err(
                        "persisted config overlay bundle has invalid `root_settings`".to_owned(),
                    )
                }
            };
            let (doc_stages, prov_stages, typed_ov, base_digest) = decode_overlay_meta(raw);
            if !base_digest.is_empty() && base_digest == disk_base_dig {
                return Ok((cfg.to_owned(), prov));
            }
            let prov_explicit = decode_overlay_prov_explicit(raw);
            let (des, mut eff_cat) = compose_desired(
                &disk_doc,
                disk_cat,
                &doc_stages,
                &prov_stages,
                &typed_ov,
                &root_settings,
                0,
            )
            .map_err(|a| a.body)?;
            if prov_stages.is_empty() && prov_explicit {
                if let Some(dp) = prov {
                    eff_cat = dp;
                }
            }
            let prov_auth = !prov_stages.is_empty() || prov_explicit;
            let out_prov = (prov_auth && !eff_cat.is_empty()).then_some(eff_cat);
            return Ok((to_json(&des), out_prov));
        }
    }
    if yaml::same_tree(&doc, &disk_doc) {
        return Ok((text.to_owned(), None));
    }
    Err("persisted legacy config overlay has no matching base digest; clear `/overlay/config` or boot with `--config-only`".to_owned())
}

busbar_engine::impl_one! {
    pub(crate) fn decode_overlay_config_text(raw: &[u8]) -> Option<String> { let text = std::str::from_utf8(raw).ok()?; if let Ok(doc) = yaml::from_str::<Value>(text) { if doc.u64_of("__busbar_overlay_bundle") == Some(1) { return doc.str_of("config").map(str::to_owned); } } Some(text.to_owned()) }
    fn str_list(v: &Value) -> Option<Vec<String>> { v.as_sequence()?.iter().map(|i| i.as_str().map(str::to_owned)).collect() }
    fn parse_admin_auth_overlay(bytes: &[u8]) -> Option<Vec<String>> { str_list(&yaml::from_str::<Value>(std::str::from_utf8(bytes).ok()?).ok()?).filter(|v| !v.is_empty()) }
    /// The names a stored admin-auth row holds: `None` without a row, a refusal when the row holds no chain.
    fn admin_auth_names(raw: Option<&[u8]>) -> Result<Option<Vec<String>>, Answer> { raw.map(|b| parse_admin_auth_overlay(b).ok_or_else(|| Answer::refuse(503, "store_unavailable", "persisted admin-auth overlay is malformed; DELETE /overlay/root to clear it"))).transpose() }
    fn merge_restart_overrides(candidate: &Value, prev_desired: &Value, live_doc: &Value) -> Value { let mut out = candidate.clone(); if let Some(map) = out.as_mapping_mut() { for &k in RESTART_TOP_KEYS { if !yaml::same_tree(prev_desired.get(k).unwrap_or(&Value::Null), live_doc.get(k).unwrap_or(&Value::Null)) { match prev_desired.get(k) { Some(v) => { map.insert_key(Value::Text(k.into()), v.clone()); } None => map.retain(|(x, _)| x.as_str() != Some(k)) } } } } for &(sec, k) in BOOT_NESTED { let pd = prev_desired.path(sec, k); let ld = live_doc.path(sec, k); if !yaml::same_tree(pd.unwrap_or(&Value::Null), ld.unwrap_or(&Value::Null)) { if let Some(root) = ensure_map(&mut out) { let lim = root.entry_or_insert_with(sec, || Value::Map(Vec::new())); if let Some(lim) = ensure_map(lim) { match pd { Some(v) => { lim.insert_key(Value::Text(k.into()), v.clone()); } None => lim.retain(|(x, _)| x.as_str() != Some(k)) } } } } } out }
    /// Loads a persisted `PUT /admin-auth` overlay from the configured store on boot, failing closed on read, parse, or verifier errors.
    pub(crate) fn load_persisted_admin_auth(node: &busbar_engine::Node, verifiers: &[crate::Verifier]) -> Result<Option<Chain>, String> { let Some(store) = node.store() else { return Ok(None); }; let Some(raw) = host_get_sync(store, "admin-overlay", "overlay", b"admin_auth").map_err(|why| format!("persisted admin-auth overlay load failed ({why})"))? else { return Ok(None); }; let asked = parse_admin_auth_overlay(&raw).ok_or_else(|| "persisted admin-auth overlay is malformed".to_owned())?; let refs: Vec<&str> = asked.iter().map(String::as_str).collect(); build_chain(&refs, verifiers).map(Some).map_err(|n| format!("persisted admin-auth verifier '{n}' is unavailable")) }
    fn build_chain(asked: &[&str], verifiers: &[crate::Verifier]) -> Result<Chain, String> { asked.iter().map(|&name| match name { KEYS => Ok(Link::Keys), _ => verifiers.iter().find(|v| v.name == name).map(|v| Link::Plugin { name: v.name.clone(), auth: Arc::clone(&v.auth), operator: v.operator }).ok_or_else(|| name.to_owned()) }).collect::<Result<Vec<_>, _>>().map(Chain) }
    pub(crate) fn same_catalog(a: &str, b: &str) -> bool { match (yaml::from_str::<Value>(a), yaml::from_str::<Value>(b)) { (Ok(va), Ok(vb)) => yaml::same_tree(&va, &vb), _ => a.trim() == b.trim() } }
    pub(crate) fn to_json(v: &Value) -> String { let mut out = String::new(); busbar_config::load::json(v, &mut out); out }
    /// The chain names of `chain`'s members, in order.
    fn names(chain: &Chain) -> Vec<String> { chain.0.iter().map(|link| match link { Link::Anonymous => "anonymous".to_owned(), Link::Keys => KEYS.to_owned(), Link::Plugin { name, .. } => name.clone() }).collect() }
    pub(crate) fn chain_names(chain: &Chain) -> Vec<String> { names(chain) }
    fn strings(items: &[String]) -> String { format!("[{}]", crate::quoted_join(items)) }
}

pub(crate) fn unknown_field<'a>(doc: &'a Value, allowed: &[&str]) -> Option<&'a str> {
    doc.as_mapping().into_iter().flatten().find_map(|(k, _)| {
        let s = k.as_str().unwrap_or_default();
        (!allowed.contains(&s)).then_some(s)
    })
}

impl Admin {
    pub(crate) async fn apply(&self, request: &Request, expected_gen: Option<u64>) -> Answer {
        let parse: BodyParser = read_with;
        self.apply_with(request, expected_gen, parse).await
    }

    async fn apply_doc(
        &self,
        candidate: &Value,
        clear_admin_auth: bool,
        caller_req: Option<&Request>,
        expected_gen: Option<u64>,
        preserve_restart: bool,
        typed_section: Option<&str>,
        target_scope: (Option<&str>, Option<&str>),
    ) -> Result<(u64, u64), Answer> {
        let parse: BodyParser = read_with;
        self.apply_doc_with(
            candidate,
            clear_admin_auth,
            caller_req,
            expected_gen,
            preserve_restart,
            typed_section,
            target_scope,
            parse,
        )
        .await
    }

    /// `POST /config/validate`. A read-only credential may send it, so `${VAR}` in the candidate stays as written: the
    /// node's environment is never read into an answer.
    pub(crate) fn validate_config(&self, body: &[u8]) -> Answer {
        let parse: BodyParser = read_literal;
        self.validate_with(body, parse)
    }

    /// `GET /admin-auth`: the admin chain in force.
    pub(crate) fn admin_auth(&self) -> Answer {
        let modules = names(&self.chain());
        let is_default = rlock(&self.verifiers)
            .iter()
            .find(|v| v.operator)
            .is_some_and(|op| modules.len() == 2 && modules[0] == op.name && modules[1] == KEYS);
        let (configured, mods) = (!modules.is_empty(), strings(&modules));
        let body =
            format!(r#"{{"configured":{configured},"modules":{mods},"default":{is_default}}}"#);
        Answer::new(200, body)
    }

    busbar_engine::impl_one! {
        /// Whether a change installs another provider catalog than the one in force: it decides where each provider's credential is sent.
        fn changes_catalog(&self, next: Option<&str>) -> bool { let blank = |c: &str| yaml::from_str::<Value>(c).is_ok_and(|v| v.is_null() || v.as_mapping().is_some_and(Vec::is_empty)); let live = rlock(&self.live_providers); let boot = rlock(&self.boot_providers); let held = if live.trim().is_empty() { boot.as_str() } else { live.as_str() }; next.is_some_and(|next| !same_catalog(next, held) && !(blank(next) && blank(held))) }
        fn recheck_caller(&self, chain: &Chain, request: &Request, live: &Live, signer: Option<&Option<busbar_engine::tokens::Signer>>) -> Option<Who> { let peer = request.peer.map(|p| p.to_string()).unwrap_or_default(); let cert = request.tls_peer_cert.as_deref().unwrap_or(&[]); let (records, keys) = (Records::new(&request.head), self.node.keys()); let outcome = chain.authenticate_for_recheck(records, &[], &peer, cert, keys, signer); Who::of_with(outcome, keys, live, self.node.holds_arc().as_deref()) }
        fn allows_full_caller(&self, chain: &Chain, request: &Request, live: &Live, signer: Option<&Option<busbar_engine::tokens::Signer>>, require_whole: bool) -> bool { self.recheck_caller(chain, request, live, signer).is_some_and(|who| who.scope == "full" && (!require_whole || who.verbs.is_none())) }
        fn operator_changed(&self, cur: &Value, next: &Value) -> Option<String> { rlock(&self.verifiers).iter().filter(|v| v.operator).find(|v| !yaml::same_tree(cur.path("identity-providers", &v.name).unwrap_or(&Value::Null), next.path("identity-providers", &v.name).unwrap_or(&Value::Null))).map(|v| v.name.clone()) }
        fn check_candidate_auth(&self, docs: (&Value, &Value), cand: (&busbar_config::Settled, &Live, Option<&Option<busbar_engine::tokens::Signer>>), catalog: Option<&str>, caller_req: Option<&Request>, overlay_names: Option<&[String]>) -> Result<(), Answer> { let ((cur_doc, next_doc), (next_settled, next_live, signer)) = (docs, cand); if next_settled.locked() != self.locked { return Err(invalid("config.locked cannot be changed via live overlay; edit config.yaml and restart".into())); } check_immutable_hook_grants(cur_doc, next_doc)?; check_idp_ceilings(cur_doc, next_doc)?; let next_aa = next_doc.get("auth").and_then(|a| a.get("admin_auth")); if next_aa.and_then(Value::as_sequence).is_some_and(Vec::is_empty) { return Err(Answer::conflict("state_conflict", "an empty auth.admin_auth chain is refused in every case")); } else if let Some(asked) = overlay_names { let next_idps: Vec<&str> = next_doc.map_of("identity-providers").into_iter().flatten().filter_map(|(k, _)| k.as_str()).collect(); let vers = rlock(&self.verifiers); for name in asked { if name != KEYS && !next_idps.contains(&name.as_str()) && !vers.iter().any(|v| v.operator && v.name == *name) { return Err(Answer::conflict("state_conflict", format!("persisted admin_auth overlay names `{name}`, which is not present in the new config; clear /overlay/root or include `{name}`"))); } } } let protected = is_protected_policy_change(cur_doc, next_doc) || self.changes_catalog(catalog); if let Some(req) = caller_req { let cur_chain = self.chain(); let Some(who) = self.recheck_caller(&cur_chain, req, next_live, signer) else { return Err(Answer::conflict("lockout_self", "the new auth policy, signing_key, or identity-provider ceiling would not grant THIS caller full scope — refusing to lock you out")); }; if who.scope != "full" { return Err(Answer::conflict("lockout_self", "the new auth policy, signing_key, or identity-provider ceiling would not grant THIS caller full scope — refusing to lock you out")); } else if protected && who.verbs.is_some() { return Err(Answer::refuse(403, "insufficient_scope", "protected auth or policy change requires unrestricted full scope")); } let no_ov_aa = overlay_names.is_none(); if no_ov_aa { let cur_aa = cur_doc.get("auth").and_then(|a| a.get("admin_auth")); if !yaml::same_tree(cur_aa.unwrap_or(&Value::Null), next_aa.unwrap_or(&Value::Null)) { if let Some(seq) = next_aa.and_then(Value::as_sequence) { let caller_mod = if who.kind == "key" { KEYS } else { who.id.as_str() }; if !seq.iter().any(|x| x.as_str() == Some(caller_mod)) { return Err(Answer::conflict("lockout_self", "the new auth.admin_auth chain would not include THIS caller's authenticator — refusing to lock you out")); } } } } } Ok(()) }
    /// `PUT /admin-auth`: `{"admin_auth": [names]}` replaces the admin chain. An empty chain, a name no admitted
    /// auth plugin answers (and not `keys`), and a chain that would not grant the caller full scope are refused.
    pub(crate) async fn put_admin_auth( &self, request: &Request, expected_gen: Option<u64>, ) -> Answer { let bad = |why: &str| Answer::refuse(400, "malformed_body", format!("invalid body: {why}")); let Some(doc) = object(&request.body) else { return bad("expected a JSON object"); }; if let Some(k) = unknown_field(&doc, &["admin_auth"]) { return bad(&format!("unknown field `{k}`, expected `admin_auth`")); } let Some(val) = doc.get("admin_auth") else { return bad("missing field `admin_auth`"); }; if !val.is_sequence() { return bad("invalid type for `admin_auth`: expected a sequence"); }
        let Some(asked) = str_list(val) else { return bad("invalid type for `admin_auth`: expected a string"); }; if asked.is_empty() { return Answer::conflict("state_conflict", "an empty admin_auth chain identifies no one: 1.6.0 has no open admin posture, so it would lock every caller out of the admin API. Name at least one admin provider; nothing was changed"); } let asked_refs: Vec<&str> = asked.iter().map(String::as_str).collect(); let candidate = match build_chain(&asked_refs, &rlock(&self.verifiers)) { Ok(chain) => chain,
            Err(name) => return Answer::bad("unknown_module", format!("admin_auth names '{name}', which no admitted `kind: auth` plugin answers to")), }; if !self.allows_full_caller(&candidate, request, &self.live(), None, true) { return Answer::conflict("lockout_self", "the new admin_auth chain would not grant THIS caller full scope — refusing to lock you out. Authenticate with a credential the new chain accepts (at full scope) and retry, or change the chain in config.yaml and restart"); } let mods = strings(&asked);
        if self.node.store().is_none() { return Answer::refuse(503, "store_unavailable", "cannot persist admin_auth overlay: no store is configured"); }
        // H9 + RH5: commit overlay and generation increment atomically with expected_gen before swapping live chain.
        let (gen, _) = match self.groups.publish_with_overlay(None, None, true, &[], &[], &[(b"admin_auth", Some(mods.as_bytes()))], expected_gen, None).await { Ok(v) => v, Err(e) => return e }; *wlock(&self.chain) = Arc::new(candidate); let ver = self.publish_meta(gen, None, None); Answer::new(200, format!(r#"{{"configured":true,"modules":{mods},"applied":true,"config_version":{ver},"note":"stored in the config overlay: kept across every config change, reload and restart; DELETE /api/v1/admin/overlay/root returns to config.yaml's auth.admin_auth"}}"#)).tagged_ver(self.etag_of(gen), ver) }
    async fn apply_with(&self, request: &Request, expected_gen: Option<u64>, parse: BodyParser) -> Answer { let bad = |w: &str| Answer::bad("malformed_body", format!("malformed config body: {w}")); let Some(doc) = object(&request.body) else { return bad("expected a JSON object"); }; if let Some(k) = unknown_field(&doc, &["config", "providers"]) { return bad(&format!("unknown field `{k}`, expected `config` or `providers`")); } let Some(config) = doc.get("config") else { return bad("missing field `config`"); }; let providers = doc.get("providers");
        if !config.is_mapping() || providers.is_some_and(|p| !p.is_mapping()) { return bad("`config` and `providers` are JSON objects"); }
        if config.u64_of("config_version") != Some(1) { return invalid("config.yaml: missing required `config_version: 1`".into()); }
        if config.at_bool("config", "locked") == Some(true) { return invalid("config.locked: true cannot be set via live overlay; edit config.yaml and restart".into()); } let (live_snap, running, prov_path) = (self.live(), self.live_doc(), rlock(&self.providers_path).clone()); let disk = match read_providers_disk(&prov_path) { Ok(d) => d, Err(e) => return e }; let live_cat = rlock(&self.live_providers).clone(); let providers_text = providers.map(to_json); let target_cat = providers_text.as_deref().unwrap_or(&disk); let same_cat = same_catalog(target_cat, &live_cat);
        let (dur_cfg, dur_root, _dur_prov, dur_cfg_raw, dur_gen_raw) = match self.durable_overlay_state(&live_snap.source.0) { Ok(v) => v, Err(e) => return e }; let eff_root = dur_root.unwrap_or_else(|| live_snap.root_settings()); let has_authored = eff_root.as_mapping().is_some_and(|m| !m.is_empty()); let prev_desired = dur_cfg.unwrap_or_else(|| yaml::from_str::<Value>(&rlock(&self.desired_source)).unwrap_or_else(|_| running.clone())); let (live_cand, desired_text, keep_rta) = if !live_snap.reload_to_apply.is_empty() || has_authored || !yaml::same_tree(&prev_desired, &running) {
            let mut merged_desired = merge_restart_overrides(config, &prev_desired, &running); if has_authored { merge_value(&mut merged_desired, &eff_root); } let (lc, rta) = Self::split_settings_candidate(&merged_desired, &running); (lc, to_json(&merged_desired), rta) } else { (config.clone(), to_json(config), Vec::new()) }; let applied_text = to_json(&live_cand); let same = yaml::same_tree(&live_cand, &running) && same_cat; let remerging = self.config_only && !self.overlay_remerged.load(std::sync::atomic::Ordering::Acquire); let desired_doc_v = yaml::from_str::<Value>(&desired_text).unwrap_or_else(|_| config.clone());
        let des_settled = match parse(&desired_text, target_cat, prov_path.clone()) { Ok(s) => s, Err(r) => return invalid(r.to_string()) }; if let Some(err) = settled_err(&des_settled) { return err; } let des_signer = match self.signer_for(&des_settled) { Ok(s) => s, Err(e) => return invalid(e) }; let des_live = Live::from_settled(&des_settled, 0, 0); let auth_raw = match self.node.store() { Some(s) => match read_overlay_key(s, b"admin_auth").await { Ok(v) => v, Err(e) => return e }, None => None }; let ov_names = match admin_auth_names(auth_raw.as_deref()) { Ok(v) => v, Err(e) => return e };
        if let Some(op_name) = self.operator_changed(&running, &desired_doc_v) { self.node.ledger().admin_async("auth.operator.refused", &format!("operator:{op_name}#api"), "rejected", "admin").await; return Answer::refuse(403, "insufficient_scope", format!("operator credential `{op_name}` cannot be modified via the admin API; edit config.yaml and restart")); }
        if let Err(e) = self.check_candidate_auth((&running, &desired_doc_v), (&des_settled, &des_live, Some(&des_signer)), Some(target_cat), Some(request), ov_names.as_deref()) { return e; } let rta_json = strings(&keep_rta); let (gen, version) = if same { let remerge_chain = match ov_names.as_ref().filter(|_| remerging) { Some(asked) => { let refs: Vec<&str> = asked.iter().map(String::as_str).collect(); let ch = match build_chain(&refs, &rlock(&self.verifiers)) { Ok(c) => Arc::new(c), Err(n) => return Answer::conflict("state_conflict", format!("persisted admin_auth overlay names `{n}`, which is not present in the new config")) };
                    if !self.allows_full_caller(&ch, request, &live_snap, None, true) { return Answer::conflict("lockout_self", "persisted admin_auth overlay would not grant THIS caller full scope"); } Some(ch) } None => None, }; let mut guards: Vec<(&[u8], Option<&[u8]>)> = Vec::new(); if self.node.store().is_some() { guards.push((b"config", dur_cfg_raw.as_deref())); if remerging { guards.push((b"admin_auth", auth_raw.as_deref())); } } let servings = self.node.servings(); let sets: Vec<&str> = servings.iter().flat_map(|s| s.snapshot.set_names()).collect();
            let (g, rebased) = match self.groups.publish_with_overlay(Some(&applied_text), None, !remerging, &sets, &guards, &[], expected_gen, remerging.then_some(dur_gen_raw.as_deref())).await { Ok(v) => v, Err(e) => return e }; if let Some(ch) = remerge_chain { *wlock(&self.chain) = ch; } self.groups.install_rebased(rebased, g); (g, self.publish_meta(g, Some(keep_rta), None)) } else { let catalog = providers_text.unwrap_or(disk); let settled = match parse(&applied_text, &catalog, prov_path) { Ok(s) => s, Err(r) => return invalid(r.to_string()) };
            match Box::pin(self.next_with(settled, (false, !remerging), None, Some(catalog), Some(request), expected_gen, (None, keep_rta, None), (Some(dur_cfg_raw.as_deref()), remerging.then_some(dur_gen_raw.as_deref()), None))).await { Ok(v) => v, Err(refused) => return refused } }; self.overlay_remerged.store(true, std::sync::atomic::Ordering::Release); let note = "live until the next reload/restart returns to disk truth; persist by updating config.yaml"; Answer::new(200, format!(r#"{{"applied":true,"persisted":false,"config_version":{version},"reload_to_apply":{rta_json},"note":{}}}"#, quote(note))).tagged_ver(self.etag_of(gen), version)
    }
    async fn load_disk_with_catalog_raw(&self, path: &std::path::Path, providers: Option<&str>, expected_gen: Option<u64>) -> Result<Result<(busbar_config::Settled, String), busbar_host::errors::Refusal>, Answer> { static DISK_IO_LIMIT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4); const DISK_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10); let gen_before = self.groups.generation(); if expected_gen.is_some_and(|want| want != gen_before) { return Err(Answer::refuse(409, "stale_if_match", "configuration generation changed before this write")); } let _permit = tokio::time::timeout(DISK_IO_TIMEOUT, DISK_IO_LIMIT.acquire()).await.map_err(|_| Answer::refuse(503, "reload_busy", "too many concurrent config disk reads; retry"))?.map_err(|_| Answer::refuse(503, "reload_busy", "config disk reader unavailable"))?; let (path, providers) = (path.to_path_buf(), providers.map(str::to_owned)); let loaded = tokio::time::timeout(DISK_IO_TIMEOUT, tokio::task::spawn_blocking(move || busbar_config::load::load_as_with_catalog(&path, providers.as_deref()))).await.map_err(|_| Answer::refuse(503, "config_read_timeout", "reading config from disk timed out"))?.map_err(|e| Answer::refuse(500, "config_read_failed", format!("config disk reader task failed: {e}")))?; let gen_after = self.groups.generation(); if gen_after != gen_before || expected_gen.is_some_and(|want| want != gen_after) { return Err(Answer::refuse(409, "stale_if_match", "configuration generation changed while reading config from disk")); } Ok(loaded) }
    async fn load_disk_with_catalog(&self, path: &std::path::Path, providers: Option<&str>, expected_gen: Option<u64>) -> Result<(busbar_config::Settled, String), Answer> { self.load_disk_with_catalog_raw(path, providers, expected_gen).await?.map_err(|r| invalid(r.to_string())) }

    #[cfg(test)]
    pub(crate) async fn reload(&self, expected_gen: Option<u64>) -> Answer { self.reload_for(None, expected_gen).await } pub(crate) async fn reload_for(&self, caller_req: Option<&Request>, expected_gen: Option<u64>) -> Answer { let Some((path, providers)) = &self.files else { return Answer::refuse(400, "no_disk_base", "this busbar was started without config files (ephemeral mode); there is nothing to reload"); }; let (disk_settled, disk_cat) = match self.load_disk_with_catalog(path, providers.as_deref(), expected_gen).await { Ok(v) => v, Err(e) => return e };
        if let Some(err) = settled_err(&disk_settled) { return err; } let (live_snap, live_doc) = (self.live(), self.live_doc()); let (disk_src_base, disk_cat_base) = (disk_settled.source.0.clone(), disk_cat.clone()); let disk_base_dig = hex(&busbar_crypto::sha256(disk_src_base.as_bytes())); let (dur_cfg, dur_root, dur_prov, dur_cfg_raw, dur_gen_raw) = match self.durable_overlay_state(&disk_settled.source.0) { Ok(v) => v, Err(e) => return e }; let remerging = self.config_only && !self.overlay_remerged.load(std::sync::atomic::Ordering::Acquire);
        let (eff_ds, eff_ps, eff_tov, eff_bdig, dur_prov_explicit, eff_root) = if self.locked || self.node.store().is_none() || dur_cfg_raw.is_none() { (Vec::new(), Vec::new(), Value::Map(Vec::new()), String::new(), false, Value::Map(Vec::new())) } else { let (ds, ps, tov, bdig) = dur_cfg_raw.as_deref().map(decode_overlay_meta).unwrap_or_else(|| (Vec::new(), Vec::new(), Value::Map(Vec::new()), String::new())); let pe = dur_cfg_raw.as_deref().is_some_and(decode_overlay_prov_explicit); (ds, ps, tov, bdig, pe, dur_root.unwrap_or_else(|| Value::Map(Vec::new()))) };
        let (has_authored, has_tov, persist) = (eff_root.as_mapping().is_some_and(|m| !m.is_empty()), eff_tov.as_mapping().is_some_and(|m| !m.is_empty()), !self.locked && self.node.store().is_some()); let has_staged = !eff_ds.is_empty() || !eff_ps.is_empty() || has_tov; let is_v1 = dur_cfg_raw.as_deref().is_some_and(is_v1_bundle); let has_legacy = !self.locked && dur_cfg.is_some() && !is_v1 && !has_staged && !has_authored;
        if has_legacy && (eff_bdig.is_empty() || eff_bdig != disk_base_dig) { return Answer::conflict("legacy_overlay_ambiguous", "persisted legacy config overlay has no matching base digest; clear `/overlay/config` or apply explicitly before reloading"); } let prov_auth = !eff_ps.is_empty() || dur_prov_explicit; let (read, overlay, desired_opt, next_rta, next_rs, eff_cat) = if has_authored || has_staged || has_legacy || (dur_prov_explicit && dur_prov.is_some()) { let disk_doc = yaml::from_str::<Value>(&disk_settled.source.0).unwrap_or(Value::Null);
            let (mut desired_doc, mut eff_cat) = match compose_desired(&disk_doc, &disk_cat_base, &eff_ds, &eff_ps, &eff_tov, &eff_root, live_snap.version) { Ok(v) => v, Err(e) => return e }; if eff_ps.is_empty() && dur_prov_explicit { if let Some(dp) = dur_prov { eff_cat = dp; } }
            if has_legacy { if let Some(ref dc) = dur_cfg { desired_doc.clone_from(dc); if has_authored { merge_value(&mut desired_doc, &eff_root); } } } let (live_cand, rta) = Self::split_settings_candidate(&desired_doc, &live_doc); let (desired_text, live_text) = (to_json(&desired_doc), to_json(&live_cand)); let settled = match read_with(&live_text, &eff_cat, disk_settled.providers_path.clone()) { Ok(s) => s, Err(r) => return invalid(r.to_string()) }; let rs_opt = has_authored.then(|| to_json(&eff_root));
            let ov = persist.then_some(OverlayOp::Save { config: desired_text.clone(), providers: (prov_auth && !eff_cat.is_empty()).then_some(eff_cat.clone()), providers_authored: prov_auth, providers_explicit: dur_prov_explicit, root_settings: rs_opt.map(Into::into), doc_stages: eff_ds, prov_stages: eff_ps, typed_overrides: eff_tov, base_digest: disk_base_dig }); (settled, ov, Some(desired_text), rta, eff_root, eff_cat) } else { let clear_empty = persist && dur_cfg_raw.is_some(); (disk_settled, clear_empty.then_some(OverlayOp::Clear), Some(disk_src_base.clone()), Vec::new(), Value::Map(Vec::new()), disk_cat) };
        let skip = !remerging && self.rebuild.is_none() && overlay.is_none() && read.unset.is_empty() && read.refusals.is_empty() && read.source == live_snap.source && read.providers == live_snap.providers && same_catalog(&eff_cat, &rlock(&self.live_providers)); let (gen, version) = if skip { let g = match self.groups.try_publish_checked(expected_gen) { Ok(v) => v, Err(e) => return e }; wlock(&self.providers_path).clone_from(&read.providers_path); *wlock(&self.desired_source) = desired_opt.unwrap_or_else(|| read.source.0.clone()); (*wlock(&self.boot_source), *wlock(&self.boot_providers)) = (disk_src_base, disk_cat_base);
            (g, self.publish_meta(g, Some(next_rta), Some(next_rs))) } else { match Box::pin(self.next_with(read, (false, false), overlay, Some(eff_cat), caller_req, expected_gen, (desired_opt, next_rta, Some(next_rs)), (Some(dur_cfg_raw.as_deref()), Some(dur_gen_raw.as_deref()), Some((disk_src_base, disk_cat_base))))).await { Ok(v) => v, Err(refused) => return refused } }; self.overlay_remerged.store(true, std::sync::atomic::Ordering::Release); Answer::new(200, format!(r#"{{"reloaded":true,"config_version":{version}}}"#)).tagged_ver(self.etag_of(gen), version) }
    async fn next_with(&self, settled: busbar_config::Settled, (clear_admin_auth, require_local_digest): (bool, bool), overlay: Option<OverlayOp>, next_providers: Option<String>, caller_req: Option<&Request>, expected_gen: Option<u64>, (desired_source_override, reload_to_apply, next_root_settings): NextDesired, (exp_cfg_raw, exp_gen_raw, next_boot): NextBootGuards<'_>) -> Result<(u64, u64), Answer> { if let Some(err) = settled_err(&settled) { return Err(err); } let cur_live = self.live();
        let (next_doc, cur_doc) = (yaml::from_str::<Value>(&settled.source.0).unwrap_or(Value::Null), yaml::from_str::<Value>(&cur_live.source.0).unwrap_or(Value::Null)); if let Some(reason) = restart_required_reason(&cur_live, &settled, &next_doc) { return Err(Answer::conflict("restart_required", reason)); } let signer = self.signer_for(&settled).map_err(invalid)?; self.node.keys().opened_by(signer.as_ref()).map_err(invalid)?; let mut next_live = Live::from_settled(&settled, 0, 0); next_live.reload_to_apply = reload_to_apply;
        if let Some(rs) = next_root_settings { next_live.root_settings_json = to_json(&rs).into(); } else { next_live.root_settings_json.clone_from(&cur_live.root_settings_json); } let admin_auth_raw = match self.node.store() { Some(store) => read_overlay_key(store, b"admin_auth").await?, None => None }; let overlay_names = if clear_admin_auth { None } else { admin_auth_names(admin_auth_raw.as_deref())? }; self.check_candidate_auth((&cur_doc, &next_doc), (&settled, &next_live, Some(&signer)), next_providers.as_deref(), caller_req, overlay_names.as_deref())?;
        let protected = is_protected_policy_change(&cur_doc, &next_doc) || self.changes_catalog(next_providers.as_deref()); let Some(rebuild) = &self.rebuild else { return Err(changed()); }; let candidate_blocked = crate::blocked_hosts(&settled.source.0).ok_or_else(|| invalid("config.yaml: invalid document while parsing security.blocked_metadata_hosts".into()))?; let (servings, chain, admin_chain) = busbar_host::needs::with_candidate_blocked_hosts(candidate_blocked.clone(), || (rebuild.0)(&settled)).map_err(|refusals| invalid(listed(&refusals)))?; let next_admin_chain = Arc::new(admin_chain); let next_verifiers = crate::chain_verifiers(&next_admin_chain);
        let effective_chain = match overlay_names { Some(ref asked) => { let refs: Vec<&str> = asked.iter().map(String::as_str).collect(); Arc::new(build_chain(&refs, &next_verifiers).map_err(|name| Answer::conflict("state_conflict", format!("persisted admin_auth overlay names `{name}`, which is not present in the new config; clear /overlay/root or include `{name}`")))?) } None => Arc::clone(&next_admin_chain), }; if caller_req.is_some_and(|req| !self.allows_full_caller(&effective_chain, req, &next_live, Some(&signer), protected)) {
            return Err(Answer::conflict("lockout_self", "the new auth.admin_auth chain or signing_key would not grant THIS caller full scope — refusing to lock you out")); }; if let Some(why) = crate::issuer::restart_reason(self.issuer.as_deref(), &settled, &servings) { return Err(Answer::conflict("restart_required", why)); } let staged = Box::pin(self.node.stage_trust(&servings)).await.map_err(invalid)?; let encoded = match &overlay { Some(OverlayOp::Save { config, providers, providers_authored, providers_explicit, root_settings, doc_stages, prov_stages, typed_overrides, base_digest }) => Some(prepare_overlay_bundle(config, providers.as_deref(), (*providers_authored, *providers_explicit), root_settings.as_deref(), doc_stages, prov_stages, typed_overrides, base_digest)?), _ => None, };
        let mut entries: Vec<(&[u8], Option<&[u8]>)> = Vec::new(); let mut guards: Vec<(&[u8], Option<&[u8]>)> = Vec::new(); if self.node.store().is_some() { if overlay.is_some() { entries.push((b"config", encoded.as_deref())); entries.push((b"providers", None)); }
            if clear_admin_auth { entries.push((b"admin_auth", None)); } guards.push((b"admin_auth", admin_auth_raw.as_deref())); if let Some(ec) = exp_cfg_raw { guards.push((b"config", ec)); } } let sets: Vec<&str> = servings.iter().flat_map(|s| s.snapshot.set_names()).collect(); let eff_cat = next_providers.as_deref().map(str::to_owned).unwrap_or_else(|| rlock(&self.live_providers).clone()); let rs_json = if next_live.root_settings_json.is_empty() { "{}" } else { next_live.root_settings_json.as_str() }; let durable_dig = desired_source_override.as_deref().map(|ds| (ds, eff_cat.as_str(), rs_json));
        let (gen, rebased) = self.groups.publish_with_overlay(Some(&settled.source.0), durable_dig, require_local_digest, &sets, &guards, &entries, expected_gen, exp_gen_raw).await?; busbar_host::needs::set_blocked_metadata_hosts(candidate_blocked); self.node.publish(servings, &staged); self.node.rechain(chain); self.node.ledger().set_cursor_keys(signer.as_ref().map(|s| s.cursor_keys())); self.node.keys().resign(signer); self.node.rebind(&settled.bindings()); self.node.remint(settled.minting()); self.node.recap(settled.max_inbound()); self.node.retime(settled.server_timing);
        self.node.reheader(settled.route_headers); self.node.remeter(&settled); self.sync_hooks_cache(&settled.source.0); if let Some(ds) = desired_source_override { *wlock(&self.desired_source) = ds; } match overlay { Some(OverlayOp::Save { doc_stages, prov_stages, typed_overrides, base_digest, .. }) => { *wlock(&self.doc_stages) = doc_stages; *wlock(&self.prov_stages) = prov_stages; *wlock(&self.typed_overrides) = typed_overrides; *wlock(&self.overlay_base_digest) = base_digest; *wlock(&self.persisted_overlay_raw) = encoded; }
            Some(OverlayOp::Clear) => { wlock(&self.doc_stages).clear(); wlock(&self.prov_stages).clear(); *wlock(&self.typed_overrides) = Value::Map(Vec::new()); wlock(&self.overlay_base_digest).clear(); *wlock(&self.persisted_overlay_raw) = None; } None => {} } wlock(&self.providers_path).clone_from(&settled.providers_path); if let Some(cat) = next_providers { *wlock(&self.live_providers) = cat; } *wlock(&self.verifiers) = next_verifiers; *wlock(&self.boot_chain) = Arc::clone(&next_admin_chain); *wlock(&self.chain) = if clear_admin_auth { next_admin_chain } else { effective_chain };
        if let Some((bs, bp)) = next_boot { *wlock(&self.boot_source) = bs; *wlock(&self.boot_providers) = bp; } self.groups.install_rebased(rebased, gen); self.adopt_caps(&settled); let ver = self.publish_live(next_live, gen); if let Some(after) = &self.aside.published { (after.0)(&settled); } Ok((gen, ver)) }
    /// Re-syncs the cached hooks view from the live config document.
    fn sync_hooks_cache(&self, live_src: &str) { let parsed_live = yaml::from_str::<Value>(live_src).unwrap_or(Value::Null); let (_, hooks) = overlay_caches(&parsed_live, &[]); *wlock(&self.hooks_store) = hooks; }
    /// Compiles and applies a mutated live config `Value` through `self.next_with`, deriving durable state from `desired_source` (excluding temporary `/config/apply` edits) and clearing empty overlays (`H35`/`H39`/`H44`/`M5`/`M53`).
    async fn apply_doc_with(&self, candidate: &Value, clear_admin_auth: bool, caller_req: Option<&Request>, expected_gen: Option<u64>, preserve_restart: bool, typed_section: Option<&str>, (attach_target, hook_name): (Option<&str>, Option<&str>), parse: BodyParser) -> Result<(u64, u64), Answer> { let (live_snap, live_doc) = (self.live(), self.live_doc()); let boot_src = rlock(&self.boot_source).clone(); let boot_doc = yaml::from_str::<Value>(&boot_src).unwrap_or(Value::Null); let prev_desired = yaml::from_str::<Value>(&rlock(&self.desired_source)).unwrap_or_else(|_| live_doc.clone()); let mut desired_doc = prev_desired.clone(); ensure_map(&mut desired_doc);
        let cur_ds = rlock(&self.doc_stages).clone(); let cur_tov = rlock(&self.typed_overrides).clone(); let (mut next_ds, mut next_tov) = (cur_ds.clone(), cur_tov.clone()); ensure_map(&mut next_tov); if let Some(target) = attach_target { let segs: Vec<String> = target_segs(target).map(str::to_owned).chain(std::iter::once("hooks".to_owned())).collect(); let ptr = format!("/{}", segs.iter().map(|s| s.replace('~', "~0").replace('/', "~1")).collect::<Vec<_>>().join("/")); strip_stage_paths(&mut next_ds, std::slice::from_ref(&ptr)); let cv = lookup_json_ptr(candidate, &segs); let bv = lookup_json_ptr(&boot_doc, &segs);
            let _ = apply_json_pointer(&mut desired_doc, &segs, cv.cloned(), true); if !yaml::same_tree(cv.unwrap_or(&Value::Null), bv.unwrap_or(&Value::Null)) { if let Some(val) = cv { next_ds.push(Value::Map(vec![(Value::Text("set".into()), Value::Map(vec![(Value::Text(ptr), val.clone())]))])); } } } else if let Some(hname) = hook_name { match candidate.map_of("hooks").and_then(|m| m.get_key(hname)) { Some(v) => set_hook_in_doc(&mut desired_doc, hname, v.clone()), None => { if let Some(hm) = hooks_map_mut(&mut desired_doc) { hm.retain(|(k, _)| k.as_str() != Some(hname)); if hm.is_empty() && boot_doc.get("hooks").is_none() { if let Some(dm) = desired_doc.as_mapping_mut() { dm.retain(|(k, _)| k.as_str() != Some("hooks")); } } } } }
            let (dv, bv) = (desired_doc.get("hooks"), boot_doc.get("hooks")); if let Some(m) = next_tov.as_mapping_mut() { strip_stage_section(&mut next_ds, "hooks"); override_hooks(m, bv, dv); } } else if let Some(sec) = typed_section { let secs: &[&str] = if sec == "hooks" { &["hooks", "global_hooks"] } else { &[sec] }; for &s in secs { let cv = candidate.get(s); let bv = boot_doc.get(s); if let Some(dm) = desired_doc.as_mapping_mut() { match cv { Some(v) => { dm.insert_key(Value::Text(s.into()), v.clone()); }
                        None => dm.retain(|(k, _)| k.as_str() != Some(s)), } }
                if let Some(m) = next_tov.as_mapping_mut() { strip_stage_section(&mut next_ds, s); if s == "hooks" { override_hooks(m, bv, cv); } else if yaml::same_tree(cv.unwrap_or(&Value::Null), bv.unwrap_or(&Value::Null)) { m.retain(|(k, _)| k.as_str() != Some(s)); } else { m.insert_key(Value::Text(s.into()), cv.cloned().unwrap_or(Value::Null)); } } } } else { desired_doc = candidate.clone(); } let (keep_rta_base, keep_rs) = if preserve_restart { (live_snap.reload_to_apply.clone(), live_snap.root_settings()) } else { (Vec::new(), Value::Map(Vec::new())) }; let has_authored = keep_rs.as_mapping().is_some_and(|m| !m.is_empty());
        if preserve_restart && has_authored { merge_value(&mut desired_doc, &keep_rs); } let live_same = yaml::same_tree(candidate, &live_doc); let dur_same = yaml::same_tree(&desired_doc, &prev_desired) && next_ds == cur_ds && yaml::same_tree(&next_tov, &cur_tov); if live_same && dur_same { if !clear_admin_auth { let gen = self.groups.verify_gen_noop(expected_gen).await?; return Ok((gen, live_snap.version)); } let entries: &[(&[u8], Option<&[u8]>)] = if self.node.store().is_some() { &[(b"admin_auth", None)] } else { &[] }; let (gen, _) = self.groups.publish_with_overlay(None, None, true, &[], &[], entries, expected_gen, None).await?;
            *wlock(&self.chain) = Arc::clone(&rlock(&self.boot_chain)); let (rta, rs) = if preserve_restart { (None, None) } else { (Some(Vec::new()), Some(Value::Map(Vec::new()))) }; return Ok((gen, self.publish_meta(gen, rta, rs))); } let (prov_path, live_cat, boot_prov) = (rlock(&self.providers_path).clone(), rlock(&self.live_providers).clone(), rlock(&self.boot_providers).clone()); let boot_cat_src = if !boot_prov.is_empty() { boot_prov.clone() } else { read_providers_disk(&prov_path)? }; let disk = if live_cat.is_empty() { boot_cat_src.clone() } else { live_cat }; let (live_text, desired_text) = (to_json(candidate), to_json(&desired_doc)); let keep_rta = if preserve_restart { Self::split_settings_candidate(&desired_doc, candidate).1 } else { keep_rta_base };
        let persist = self.node.store().is_some() && !self.locked; let base_digest = { let cur = rlock(&self.overlay_base_digest).clone(); if cur.is_empty() { hex(&busbar_crypto::sha256(boot_src.as_bytes())) } else { cur } }; let cur_ps = rlock(&self.prov_stages).clone(); let (_, _, dur_prov, dur_cfg_raw, _) = self.durable_overlay_state(&boot_src)?; let persisted_raw = rlock(&self.persisted_overlay_raw).clone(); let prov_explicit = dur_cfg_raw.as_deref().or(persisted_raw.as_deref()).is_some_and(decode_overlay_prov_explicit); let prov_auth = !cur_ps.is_empty() || prov_explicit;
        let durable_disk = if let Some(dp) = dur_prov.filter(|s| !s.trim().is_empty()) { dp } else if !cur_ps.is_empty() { let mut pdoc = if boot_cat_src.trim().is_empty() { Value::Map(Vec::new()) } else { yaml::from_str::<Value>(&boot_cat_src).unwrap_or(Value::Map(Vec::new())) }; ensure_map(&mut pdoc); for st in &cur_ps { apply_pointer_patch(&mut pdoc, st, true, None, None, &[], (false, false), live_snap.version)?; } to_json(&pdoc) } else if !boot_cat_src.is_empty() || self.node.store().is_some() { boot_cat_src.clone() } else { disk.clone() };
        let rs_opt = has_authored.then(|| to_json(&keep_rs)); if let Some(ref rs) = rs_opt { if let Ok(rv) = yaml::from_str::<Value>(rs) { validate_root_settings(&rv, &desired_text, &durable_disk).map_err(invalid)?; } }
        let clear_identity = !boot_src.is_empty();
        let overlay_empty = next_ds.is_empty() && cur_ps.is_empty() && next_tov.as_mapping().is_none_or(Vec::is_empty) && !has_authored && !prov_auth;
        let durable_src = if overlay_empty && clear_identity { boot_src.clone() } else { desired_text.clone() };
        let durable_cat = if overlay_empty && clear_identity && !boot_prov.is_empty() { boot_prov } else { durable_disk.clone() };
        if live_same && !clear_admin_auth { let desired_settled = parse(&desired_text, &durable_disk, prov_path.clone()).map_err(|r| invalid(r.to_string()))?; if let Some(err) = settled_err(&desired_settled) { return Err(err); } let des_signer = self.signer_for(&desired_settled).map_err(invalid)?; let des_live = Live::from_settled(&desired_settled, 0, 0); let auth_raw = match self.node.store() { Some(s) => read_overlay_key(s, b"admin_auth").await?, None => None };
            let ov_names = admin_auth_names(auth_raw.as_deref())?; self.check_candidate_auth((&prev_desired, &desired_doc), (&desired_settled, &des_live, Some(&des_signer)), None, caller_req, ov_names.as_deref())?; let enc = if persist && !overlay_empty { Some(prepare_overlay_bundle(&desired_text, (prov_auth && !durable_disk.is_empty()).then_some(durable_disk.as_str()), (prov_auth, prov_explicit), rs_opt.as_deref(), &next_ds, &cur_ps, &next_tov, &base_digest)?) } else { None };
            let entries: &[(&[u8], Option<&[u8]>)] = if persist { match enc.as_deref() { Some(b) => &[(b"config", Some(b)), (b"providers", None)], None => &[(b"config", None), (b"providers", None)] } } else { &[] }; let servings = self.node.servings(); let sets: Vec<&str> = servings.iter().flat_map(|s| s.snapshot.set_names()).collect(); let (gen, rebased) = self.groups.publish_with_overlay(Some(&live_text), Some((&durable_src, &durable_cat, rs_opt.as_deref().unwrap_or("{}"))), true, &sets, &[], entries, expected_gen, None).await?; self.groups.install_rebased(rebased, gen); *wlock(&self.desired_source) = durable_src;
            *wlock(&self.doc_stages) = next_ds; *wlock(&self.typed_overrides) = next_tov; *wlock(&self.overlay_base_digest) = if overlay_empty { String::new() } else { base_digest }; if persist { *wlock(&self.persisted_overlay_raw) = enc; } return Ok((gen, self.publish_meta(gen, Some(keep_rta), Some(keep_rs)))); }
        let overlay = persist.then(|| if overlay_empty { OverlayOp::Clear } else { OverlayOp::Save { config: desired_text.clone(), providers: (prov_auth && !durable_disk.is_empty()).then_some(durable_disk), providers_authored: prov_auth, providers_explicit: prov_explicit, root_settings: rs_opt.map(Into::into), doc_stages: next_ds, prov_stages: cur_ps, typed_overrides: next_tov, base_digest } }); let settled = parse(&live_text, &disk, prov_path).map_err(|r| invalid(r.to_string()))?; Box::pin(self.next_with(settled, (clear_admin_auth, true), overlay, None, caller_req, expected_gen, (Some(durable_src), keep_rta, Some(keep_rs)), (persist.then_some(dur_cfg_raw.as_deref()), None, None))).await }
    /// Restores a recorded version's hook surface through the unified composition routine, stripping lower hook stages while preserving unrelated durable edits (`H39`/`H36`/`M5`/`M53`).
    pub(crate) async fn restore_hooks( &self, hooks: &[(String, Value)], global_hooks: &[String], caller_req: Option<&Request>, expected_gen: Option<u64>, ) -> Result<(u64, u64), Answer> { let (base_text, disk_cat, prov_path) = match &self.files { Some((path, prov_override)) => { let (disk_settled, cat) = self.load_disk_with_catalog(path, prov_override.as_deref(), expected_gen).await?; if let Some(err) = settled_err(&disk_settled) { return Err(err); } (disk_settled.source.0, cat, disk_settled.providers_path) } None => { let bs = rlock(&self.boot_source).clone();
                let base = if bs.is_empty() { self.live().source.0.clone() } else { bs }; let pp = rlock(&self.providers_path).clone(); (base, read_providers_disk(&pp)?, pp) } }; let (live_snap, live_doc) = (self.live(), self.live_doc()); let base_doc = yaml::from_str::<Value>(&base_text).map_err(|e| invalid(format!("config.yaml: {e}")))?; let (mut doc_stages, prov_stages) = (rlock(&self.doc_stages).clone(), rlock(&self.prov_stages).clone()); strip_stage_section(&mut doc_stages, "hooks"); strip_stage_section(&mut doc_stages, "global_hooks"); let mut next_tov = rlock(&self.typed_overrides).clone(); ensure_map(&mut next_tov);
        if let Some(tm) = next_tov.as_mapping_mut() { let hv = if hooks.is_empty() { Value::Null } else { Value::Map(hooks.iter().map(|(k, v)| (Value::Text(k.clone()), v.clone())).collect()) }; override_hooks(tm, base_doc.get("hooks"), Some(&hv)); let gv = if global_hooks.is_empty() { Value::Null } else { Value::Array(global_hooks.iter().map(|g| Value::Text(g.clone())).collect()) };
            if yaml::same_tree(&gv, base_doc.get("global_hooks").unwrap_or(&Value::Null)) { tm.retain(|(k, _)| k.as_str() != Some("global_hooks")); } else { tm.insert_key(Value::Text("global_hooks".into()), gv); } } let authored = live_snap.root_settings(); let (desired_doc, mut eff_cat) = compose_desired(&base_doc, &disk_cat, &doc_stages, &prov_stages, &next_tov, &authored, live_snap.version)?; let (_, _, dur_prov, dur_cfg_raw, _) = self.durable_overlay_state(&base_text)?; let prov_explicit = dur_cfg_raw.as_deref().or(rlock(&self.persisted_overlay_raw).as_deref()).is_some_and(decode_overlay_prov_explicit); if let Some(dp) = dur_prov.filter(|_| prov_stages.is_empty() && prov_explicit) { eff_cat = dp; } let (live_cand, rta) = Self::split_settings_candidate(&desired_doc, &live_doc); let (desired_text, live_text) = (to_json(&desired_doc), to_json(&live_cand)); let settled = read_with(&live_text, &eff_cat, prov_path).map_err(|r| invalid(r.to_string()))?;
        if let Some(err) = settled_err(&settled) { return Err(err); } let has_authored = authored.as_mapping().is_some_and(|m| !m.is_empty()); let rs_opt = has_authored.then(|| to_json(&authored)); let persist = self.node.store().is_some() && !self.locked; let live_cat = rlock(&self.live_providers).clone(); let base_digest = hex(&busbar_crypto::sha256(base_text.as_bytes())); let prov_auth = !prov_stages.is_empty() || prov_explicit;
        let overlay_empty = doc_stages.is_empty() && prov_stages.is_empty() && next_tov.as_mapping().is_none_or(Vec::is_empty) && !has_authored && !prov_auth;
        let (durable_src, durable_cat) = if overlay_empty { (base_text.clone(), disk_cat.clone()) } else { (desired_text.clone(), eff_cat.clone()) };
        if self.rebuild.is_none() && yaml::same_tree(&live_cand, &live_doc) && same_catalog(&eff_cat, &live_cat) { let signer = self.signer_for(&settled).map_err(invalid)?; let next_live = Live::from_settled(&settled, 0, 0); let auth_raw = match self.node.store() { Some(s) => read_overlay_key(s, b"admin_auth").await?, None => None }; let ov_names = admin_auth_names(auth_raw.as_deref())?;
            self.check_candidate_auth((&live_doc, &desired_doc), (&settled, &next_live, Some(&signer)), Some(&eff_cat), caller_req, ov_names.as_deref())?; let enc = if persist && !overlay_empty { Some(prepare_overlay_bundle(&desired_text, (prov_auth && !eff_cat.is_empty()).then_some(eff_cat.as_str()), (prov_auth, prov_explicit), rs_opt.as_deref(), &doc_stages, &prov_stages, &next_tov, &base_digest)?) } else { None }; let entries: &[(&[u8], Option<&[u8]>)] = if persist { match enc.as_deref() { Some(b) => &[(b"config", Some(b)), (b"providers", None)], None => &[(b"config", None), (b"providers", None)] } } else { &[] }; let servings = self.node.servings();
            let sets: Vec<&str> = servings.iter().flat_map(|s| s.snapshot.set_names()).collect(); let (gen, rebased) = self.groups.publish_with_overlay(Some(&live_text), Some((&durable_src, &durable_cat, rs_opt.as_deref().unwrap_or("{}"))), true, &sets, &[], entries, expected_gen, None).await?; self.groups.install_rebased(rebased, gen); self.sync_hooks_cache(&live_text); wlock(&self.providers_path).clone_from(&settled.providers_path); *wlock(&self.desired_source) = durable_src; *wlock(&self.doc_stages) = doc_stages; *wlock(&self.typed_overrides) = next_tov;
            *wlock(&self.overlay_base_digest) = if overlay_empty { String::new() } else { base_digest }; if persist { *wlock(&self.persisted_overlay_raw) = enc; } let ver = self.publish_meta(gen, Some(rta), Some(authored)); return Ok((gen, ver)); } let overlay = persist.then(|| if overlay_empty { OverlayOp::Clear } else { OverlayOp::Save { config: desired_text.clone(), providers: (prov_auth && !eff_cat.is_empty()).then_some(eff_cat.clone()), providers_authored: prov_auth, providers_explicit: prov_explicit, root_settings: rs_opt.map(Into::into), doc_stages, prov_stages, typed_overrides: next_tov, base_digest } });
        Box::pin(self.next_with(settled, (false, true), overlay, Some(eff_cat), caller_req, expected_gen, (Some(durable_src), rta, Some(authored)), (None, None, None))).await }
    }
}

busbar_engine::impl_one! {
    fn invalid(why: String) -> Answer { Answer::refuse(400, "invalid_config", why) }
    /// Whether a dry-run finding quotes an unread `${VAR}`: its value is only known on the node, so it is no finding.
    fn quotes_reference(why: &str) -> bool { why.split("${").skip(1).any(|rest| rest.split_once('}').is_some_and(|(name, _)| !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))) }
    fn malformed_body() -> Answer { Answer::refuse(400, "malformed_body", "expected a JSON object") }
    pub(crate) fn overlay_caches(doc: &Value, keys: &[&str]) -> (Value, Vec<(String, Value)>) { let settings = keys.iter().filter_map(|&k| doc.get(k).map(|v| (Value::Text(k.into()), v.clone()))).collect(); let hooks = doc.map_of("hooks").into_iter().flatten().filter_map(|(k, v)| k.as_str().map(|n| (n.to_owned(), v.clone()))).collect(); (Value::Map(settings), hooks) }
}

busbar_engine::impl_one! {
    fn split_hook_route(route: &str) -> Option<(&str, Option<&str>)> { let rest = route.strip_prefix("/hooks/").filter(|s| !s.is_empty())?; Some(rest.split_once('/').map_or((rest, None), |(n, s)| (n, Some(s)))) }
    fn missing_hook(name: &str) -> Answer { Answer::refuse(404, "not_found", format!("hook `{name}` not found")) }
    fn listed(refusals: &[String]) -> String { format!("config errors:\n  - {}", refusals.join("\n  - ")) }
}

/// A configuration other than the one this node runs: refused, nothing changed.
fn changed() -> Answer {
    Answer::conflict(
        "state_conflict",
        "this engine opens its configuration at boot: a changed configuration takes effect at the next restart \
         (write it to config.yaml and restart); nothing was changed",
    )
}

/// The opened instances of the linked `images`: each transport image, and the store `source`'s `store:` section
/// names.
pub(crate) fn instances(images: &[Image], source: &str) -> Vec<Instance> {
    let mut out: Vec<Instance> = images
        .iter()
        .filter(|image| image.kind == KindCode::Transport)
        .map(|image| Instance {
            kind: "transport",
            id: image.name.clone(),
            plugin: image.name.clone(),
            version: image.version.clone(),
        })
        .collect();
    let doc = yaml::from_str::<Value>(source).unwrap_or(Value::Null);
    if let Some(store) = doc.get("store").filter(|store| store.is_mapping()) {
        let module = store.str_of("module").unwrap_or("memory");
        let image = images
            .iter()
            .find(|image| image.kind == KindCode::Store && image.answers_to(module));
        out.push(Instance {
            kind: "store",
            id: "store".to_owned(),
            plugin: image.map_or_else(|| module.to_owned(), |image| image.name.clone()),
            version: image.map(|image| image.version.clone()).unwrap_or_default(),
        });
    }
    out.sort_by(|a, b| (a.kind, &a.id).cmp(&(b.kind, &b.id)));
    out
}

// `GET /kinds/{kind}/instances`, `GET /kinds/core/instances/routing[/views/<term>]` and
// `GET /kinds/core/instances/process` (its `state.crypto`, CRYPTO-SEAM §2.4).
busbar_engine::impl_one! {
    fn routing_config_json(servings: &[busbar_engine::Serving]) -> String { let (mut members, mut provs, mut sets) = (std::collections::BTreeMap::new(), std::collections::BTreeSet::new(), std::collections::BTreeMap::<String, Vec<String>>::new()); for s in servings { for m in &s.snapshot.members { provs.insert(m.provider.clone()); members.insert(m.name.clone(), m.provider.clone()); } for set in &s.snapshot.sets { let ms = sets.entry(set.name.clone()).or_default(); for &mi in &set.members { if let Some(m) = s.snapshot.members.get(mi) { ms.push(m.name.clone()); } } } } let mj: Vec<String> = members.iter().map(|(m, p)| format!(r#"{}:{{"provider":{}}}"#, quote(m), quote(p))).collect(); let pj: Vec<String> = provs.iter().map(|p| format!("{}:{{}}", quote(p))).collect(); let plj: Vec<String> = sets.iter().map(|(k, ms)| format!(r#"{}:{{"members":[{}]}}"#, quote(k), crate::quoted_join(ms))).collect(); format!(r#"{{"{LEGACY_ADOPT_ROOT}":{{{}}},"providers":{{{}}},"{LEGACY_TERM}":{{{}}}}}"#, mj.join(","), pj.join(","), plj.join(",")) }
    fn routing_view_answer(servings: &[busbar_engine::Serving], node_avail: Option<u64>, query: &str, rv: &str) -> Answer { let (mut limit, mut cursor, mut filters, mut from_ms, mut to_ms, mut step_s) = (None, None, Vec::new(), None, None, None); let bad = |m: &str| Answer::bad("invalid_query_value", m); for part in query.split('&').filter(|p| !p.is_empty()) { let Some((k, v)) = part.split_once('=') else { return bad("malformed query parameter"); }; match k { "from_ms" if from_ms.is_none() => { let Ok(n) = v.parse::<u64>() else { return bad("invalid `from_ms`"); }; from_ms = Some(n); } "to_ms" if to_ms.is_none() => { let Ok(n) = v.parse::<u64>() else { return bad("invalid `to_ms`"); }; to_ms = Some(n); } "step_s" if step_s.is_none() => { let Ok(n) = v.parse::<u64>() else { return bad("invalid `step_s`"); }; step_s = Some(n); } "limit" if limit.is_none() => { if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) { return bad("invalid `limit`"); } limit = Some(v.parse::<usize>().unwrap_or(1000).clamp(1, 1000)); } "cursor" if cursor.is_none() => cursor = Some(v), "filter" => { let dec = String::from_utf8_lossy(&busbar_plugin_sdk::codec::percent_decode_lossy(v.as_bytes(), true)).into_owned(); let Some((fk, fv)) = dec.split_once(':') else { return bad("`filter` must be `<field>:<value>`"); }; if !matches!(fk, METRIC_LABEL_GROUP | METRIC_LABEL_MEMBER | "provider") { return bad(&format!("unknown filter field `{fk}`")); } filters.push((fk.to_owned(), fv.to_owned())); } _ => return bad(&format!("unknown or duplicate query parameter `{k}`")), } } if let (Some(a), Some(b)) = (from_ms, to_ms) { if a > b { return bad("`from_ms` must not exceed `to_ms`"); } } filters.sort(); let fhash = hex(&busbar_crypto::sha256(format!("{filters:?}|{from_ms:?}|{to_ms:?}|{step_s:?}").as_bytes())[..8]); let prefix = format!("k1.routing-view.{rv}.{fhash}.."); let after = if let Some(cur) = cursor { let cbad = || Answer::bad("malformed_cursor", "invalid pagination cursor"); let Some((head, raw)) = cur.split_once("..").filter(|(h, _)| h.starts_with("k1.")) else { return cbad(); }; let Some(bytes) = busbar_plugin_sdk::codec::hex_decode(raw.as_bytes()) else { return cbad(); }; let Ok(tok) = std::str::from_utf8(bytes.as_slice()) else { return cbad(); }; if format!("{head}..") != prefix { return Answer::bad("cursor_mismatch", "cursor does not match this view or filter set"); } Some(tok.to_owned()) } else { None }; let scoped: Vec<&busbar_engine::Serving> = { let m: Vec<_> = servings.iter().filter(|s| s.snapshot.term == rv).collect(); if m.is_empty() { servings.iter().collect() } else { m } }; let mut all = Vec::new(); for s in scoped { for set in &s.snapshot.sets { for (idx, &mi) in set.members.iter().enumerate() { if let Some(m) = s.snapshot.members.get(mi) { let pcap = set.capacities.get(idx).and_then(|cs| cs.iter().find(|(k, _)| k == "max_concurrent").map(|(_, v)| *v)); let key = format!("{}\0{}\0{}\0{}\0{mi:08}", s.snapshot.term, set.name, m.name, m.provider); all.push((key, set.name.as_str(), m.name.as_str(), m.provider.as_str(), s.lane_status(mi, pcap, node_avail))); } } } } all.sort_by(|a, b| a.0.cmp(&b.0)); all.retain(|(_, pl, md, pr, _)| filters.iter().all(|(fk, fv)| match fk.as_str() { METRIC_LABEL_GROUP => pl == fv, METRIC_LABEL_MEMBER => md == fv, "provider" => pr == fv, _ => false })); let lim = limit.unwrap_or(200); let mut page: Vec<_> = all.into_iter().filter(|(k, ..)| after.as_deref().is_none_or(|a| k.as_str() > a)).take(lim.saturating_add(1)).collect(); let more = page.len() > lim; if more { page.truncate(lim); } let next = more.then(|| page.last().map(|(k, ..)| format!("{prefix}{}", hex(k.as_bytes())))).flatten(); let rows: Vec<String> = page.iter().map(|(_, pl, md, pr, st)| { let av = st.available_concurrency.map_or_else(|| "null".to_owned(), |a| a.to_string()); let lat = st.latency_us.map_or_else(|| "null".to_owned(), |u| format!("{}.{:03}", u / 1000, u % 1000)); let lt = st.last_trip_ms.map_or_else(|| "null".to_owned(), |t| t.to_string()); format!("[{},{},{},{},{},{av},{},{lat},{},{},{},{},{lt}]", quote(pl), quote(md), quote(pr), st.usable, st.cooldown_s, st.inflight, st.ok, st.err, st.dead, st.trips) }).collect(); let dimensions = [METRIC_LABEL_GROUP, METRIC_LABEL_MEMBER, "provider"].map(|name| format!(r#"{{"name":{},"type":"string","role":"dimension"}}"#, quote(name))).join(","); let metrics = r#"{"name":"usable","type":"boolean","role":"metric"},{"name":"cooldown_remaining_seconds","type":"integer","role":"metric"},{"name":"available_concurrency","type":"integer","role":"metric"},{"name":"inflight","type":"integer","role":"metric"},{"name":"latency_ms","type":"number","role":"metric"},{"name":"ok","type":"integer","role":"metric"},{"name":"err","type":"integer","role":"metric"},{"name":"dead","type":"boolean","role":"metric"},{"name":"trip_count","type":"integer","role":"metric"},{"name":"last_trip_at","type":"time","role":"metric"}"#; Answer::new(200, format!(r#"{{"fields":[{dimensions},{metrics}],"rows":[{}],"next_cursor":{},"as_of":{}}}"#, rows.join(","), crate::opt_quote(next.as_deref()), crate::now_ms())) }
    fn instance_rev_for(kind: &str, id: &str, plugin: &str, version: &str, des: &Value, hook_j: Option<&str>) -> String { let target: Vec<String> = match kind { "hook" => vec!["hooks".into(), id.into()], "store" => vec!["store".into()], "transport" => vec!["transports".into(), id.into()], "auth" => vec!["identity-providers".into(), id.into()], "secret" => vec!["secrets".into(), id.into()], "export" => vec!["export".into(), id.into()], _ => vec![kind.into(), id.into()] }; let authored_j = lookup_json_ptr(des, &target).map(to_json).unwrap_or_default(); let raw = match hook_j { Some(hj) => format!("hook\n{hj}\n{authored_j}"), None => format!("{kind}\n{id}\n{plugin}\n{version}\n{authored_j}") }; hex(&busbar_crypto::sha256(raw.as_bytes()))[..32].to_owned() }
    fn core_rev(id: &str) -> String { hex(&busbar_crypto::sha256(format!("core\ncore\n{id}").as_bytes()))[..32].to_owned() }
    /// `Describe` of a core instance; `facts`: whether the store persists, the configuration generation, whether the configuration is locked.
    fn core_describe(id: &str, servings: &[busbar_engine::Serving], view: &str, started_at_ms: u64, (persists, generation, locked): (bool, u64, bool)) -> Answer { let ok = format!(r#"{{"status":"ok","since":{},"reason":null}}"#, started_at_ms / 1000); let (config, state, schema, views) = match id { "routing" => (routing_config_json(servings), ok, "null", format!(r#"[{{"name":{},"kind":"snapshot","windowed":false,"step_options":[]}}]"#, quote(view))), "process" => ("{}".to_owned(), crate::process_state(), crate::PROCESS_SCHEMA, "[]".to_owned()), "durability" => ("{}".to_owned(), format!(r#"{{"store":{{"persistence":{persists}}}}}"#), "null", "[]".to_owned()), _ => ("{}".to_owned(), format!(r#"{{"generation":"{generation}","standing":{{"attached":{},"snapshot_generation":"{generation}"}},"reverify":{{"ttl_ms":0,"recovery_backoff_ms":0}}}}"#, !servings.is_empty()), "null", "[]".to_owned()) }; crate::planes::describe(&crate::planes::Described { kind: "core", id, plugin: None, config: &config, state: &state, state_schema: schema, runtime: "null", views: &views, rev: &core_rev(id), locked }, "") }
    pub(crate) fn kinds(instances: &[Instance], servings: &[busbar_engine::Serving], node_avail: Option<u64>, desired_doc: &Value, started_at_ms: u64, method: &str, route: &str, query: &str) -> Option<Answer> { if !matches!(method, "GET" | "HEAD") { return None; } let rv = busbar_engine::snapshot::LEGACY_TERM; if route.strip_prefix("/kinds/core/instances/routing/views/") == Some(rv) { return Some(routing_view_answer(servings, node_avail, query, rv)); } let kind = route.strip_prefix("/kinds/")?.strip_suffix("/instances")?; if kind == "core" { let prefix = "k1.instances.core.."; let (limit, cursor) = match crate::parse_page_query(query, prefix, 200, &[]) { Ok(v) => v, Err(e) => return Some(e) }; let page: Vec<&str> = crate::planes::CORE.into_iter().filter(|&id| cursor.as_deref().is_none_or(|a| id > a)).take(limit.saturating_add(1)).collect(); return Some(crate::finish_keyset_page(page, limit, prefix, |id| (*id).to_owned(), |id| { let (qid, etag) = (quote(id), quote(&format!("\"{}\"", core_rev(id)))); format!(r#"{{"id":{qid},"name":{qid},"plugin":null,"state":{{"status":"ok","since":{},"reason":null}},"labels":{{}},"etag":{etag}}}"#, started_at_ms / 1000) })); } else if !matches!(kind, "transport" | "store") { return Some(Answer::unknown(format!("kind `{kind}` not found"))); } let prefix = format!("k1.instances.{kind}.."); let (limit, cursor) = match crate::parse_page_query(query, &prefix, 200, &[]) { Ok(v) => v, Err(e) => return Some(e) }; let page: Vec<&Instance> = instances.iter().filter(|i| i.kind == kind && cursor.as_deref().is_none_or(|a| i.id.as_str() > a)).take(limit.saturating_add(1)).collect(); Some(crate::finish_keyset_page(page, limit, &prefix, |inst| inst.id.clone(), |inst| { let rev = instance_rev_for(kind, &inst.id, &inst.plugin, &inst.version, desired_doc, None); let ver = if inst.version.is_empty() { "null".to_owned() } else { quote(&inst.version) }; let (id, etag) = (quote(&inst.id), quote(&format!("\"{rev}\""))); format!(r#"{{"id":{id},"name":{id},"plugin":{{"name":{},"version":{ver},"publisher":null,"key_fingerprint":null}},"state":{{"status":"ok","since":{},"reason":null}},"labels":{{}},"etag":{etag}}}"#, quote(&inst.plugin), started_at_ms / 1000) })) }
}

/// rc1's `NO_WRITABLE_OVERLAY_MSG` refusal for `config.locked: true`.
pub(crate) fn locked_refusal() -> Answer {
    Answer::bad(
        "config_locked",
        "config mutation refused: this busbar has no writable Store-backed config overlay (the config is locked, or it names no `store:`); edit config.yaml and reload",
    )
}

/// Deep-merges mapping `patch` into `target`.
fn merge_value(target: &mut Value, patch: &Value) {
    let (Some(dst), Some(src)) = (target.as_mapping_mut(), patch.as_mapping()) else {
        *target = patch.clone();
        return;
    };
    for (k, v) in src {
        if let Some(name) = k.as_str() {
            match dst.get_key_mut(name) {
                Some(ex) if ex.is_mapping() && v.is_mapping() => merge_value(ex, v),
                Some(ex) => *ex = v.clone(),
                None => {
                    dst.insert_key(k.clone(), v.clone());
                }
            }
        }
    }
}

/// `POST /chain-break`'s refusal: this engine's audit chain is append-only.
pub(crate) const NO_BREAK: &str = "this engine's audit chain is append-only: no operator break is \
    recorded or served; nothing was changed";

type DurableOverlay = (
    Option<Value>,
    Option<Value>,
    Option<String>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);
type NextDesired = (Option<String>, Vec<String>, Option<Value>);
type NextBootGuards<'a> = (
    Option<Option<&'a [u8]>>,
    Option<Option<&'a [u8]>>,
    Option<(String, String)>,
);

fn lookup_json_ptr<'a>(doc: &'a Value, segs: &[String]) -> Option<&'a Value> {
    let mut cur = doc;
    for seg in segs {
        cur = match cur {
            Value::Map(m) => m
                .iter()
                .find(|(k, _)| k.as_str() == Some(seg.as_str()))
                .map(|(_, v)| v)?,
            Value::Array(arr) => arr.get(parse_array_idx(seg)?)?,
            _ => return None,
        };
    }
    Some(cur)
}

busbar_engine::impl_one! {
    fn parse_array_idx(seg: &str) -> Option<usize> { if seg == "0" { Some(0) } else if seg.as_bytes().first().is_some_and(|b| (b'1'..=b'9').contains(b)) && seg.bytes().all(|b| b.is_ascii_digit()) { seg.parse().ok() } else { None } }
    fn parse_json_ptr(ptr: &str) -> Result<Vec<String>, Answer> { let bad = |m: &str| Answer::bad("invalid_request", m); let Some(rest) = ptr.strip_prefix('/') else { return Err(bad("JSON pointer must start with `/`")); }; let mut segs = Vec::new(); for raw in rest.split('/') { if raw.is_empty() { return Err(bad("invalid JSON pointer")); } let mut out = String::with_capacity(raw.len()); let mut chars = raw.chars(); while let Some(c) = chars.next() { if c == '~' { match chars.next() { Some('0') => out.push('~'), Some('1') => out.push('/'), _ => return Err(bad("invalid escape in JSON pointer")), } } else { out.push(c); } } segs.push(out); } if segs.is_empty() || segs.len() > 128 { return Err(bad("JSON pointer depth out of bounds")); } Ok(segs) }
    fn ptr_overlaps(a: &str, b: &str) -> bool { a == b || a.strip_prefix(b).is_some_and(|r| r.starts_with('/')) || b.strip_prefix(a).is_some_and(|r| r.starts_with('/')) }
    fn stage_ops_count(stages: &[Value]) -> usize { stages.iter().map(|s| s.map_of("set").map_or(0, Vec::len) + s.seq_of("remove").map_or(0, Vec::len)).sum() }
    fn strip_stage_paths(stages: &mut Vec<Value>, ptrs: &[String]) -> bool { let hits = |p: &str| ptrs.iter().any(|x| p == x); let mut changed = false; for st in stages.iter_mut() { if let Some(m) = st.as_mapping_mut() { if let Some(sm) = m.get_key_mut("set").and_then(Value::as_mapping_mut) { let n = sm.len(); sm.retain(|(k, _)| !k.as_str().is_some_and(hits)); changed |= sm.len() != n; } let rm_opt = m.get_key_mut("remove").and_then(Value::as_sequence_mut); if let Some(rm) = rm_opt { let n = rm.len(); rm.retain(|v| !v.as_str().is_some_and(hits)); changed |= rm.len() != n; } } } stages.retain(|s| s.map_of("set").is_some_and(|m| !m.is_empty()) || s.seq_of("remove").is_some_and(|a| !a.is_empty())); changed }
    fn strip_stage_section(stages: &mut Vec<Value>, sec: &str) { let pfx = format!("/{sec}"); let hits = |p: &str| p == pfx || p.strip_prefix(pfx.as_str()).is_some_and(|r| r.starts_with('/')); for st in stages.iter_mut() { if let Some(m) = st.as_mapping_mut() { if let Some(sm) = m.get_key_mut("set").and_then(Value::as_mapping_mut) { sm.retain(|(k, _)| !k.as_str().is_some_and(hits)); } let rm_opt = m.get_key_mut("remove").and_then(Value::as_sequence_mut); if let Some(rm) = rm_opt { rm.retain(|v| !v.as_str().is_some_and(hits)); } } } stages.retain(|s| s.map_of("set").is_some_and(|m| !m.is_empty()) || s.seq_of("remove").is_some_and(|a| !a.is_empty())); }
    /// Applies a [`HOOKS_DELTA`] override over the document's own `hooks:`: the hooks removed, then those set, by name.
    fn apply_hooks_delta(doc: &mut Vec<(Value, Value)>, delta: &Value) { let gone: Vec<&str> = delta.seq_of("remove").into_iter().flatten().filter_map(Value::as_str).collect(); if let Some(hooks) = ensure_map(doc.entry_or_insert_with("hooks", || Value::Map(Vec::new()))) { hooks.retain(|(k, _)| !k.as_str().is_some_and(|name| gone.contains(&name))); for (k, v) in delta.map_of("set").into_iter().flatten() { hooks.insert_key(k.clone(), v.clone()); } } doc.retain(|(k, v)| k.as_str() != Some("hooks") || !v.as_mapping().is_some_and(Vec::is_empty)); }
    /// Keeps in `overrides` only what `desired` changes in the base file's hooks, so later edits to the file still take effect.
    fn override_hooks(overrides: &mut Vec<(Value, Value)>, base: Option<&Value>, desired: Option<&Value>) { let pairs = |v: Option<&Value>| v.and_then(Value::as_mapping).cloned().unwrap_or_default(); let (had, want) = (pairs(base), pairs(desired)); let set: Vec<(Value, Value)> = want.iter().filter(|(k, v)| !k.as_str().and_then(|n| had.get_key(n)).is_some_and(|b| yaml::same_tree(b, v))).cloned().collect(); let gone: Vec<Value> = had.iter().filter(|(k, _)| k.as_str().is_some_and(|n| want.get_key(n).is_none())).map(|(k, _)| k.clone()).collect(); overrides.retain(|(k, _)| k.as_str() != Some("hooks")); if !set.is_empty() || !gone.is_empty() { overrides.insert_key(Value::Text("hooks".into()), Value::Map(vec![(Value::Text(HOOKS_DELTA.into()), Value::Integer(1u64.into())), (Value::Text("set".into()), Value::Map(set)), (Value::Text("remove".into()), Value::Array(gone))])); } }
    fn apply_typed_overrides(doc: &mut Value, typed_ov: &Value) { if let (Some(dst), Some(tm)) = (ensure_map(doc), typed_ov.as_mapping()) { for (k, v) in tm { if let Some(ks) = k.as_str() { if v.u64_of(HOOKS_DELTA) == Some(1) { apply_hooks_delta(dst, v); } else if v.is_null() { dst.retain(|(x, _)| x.as_str() != Some(ks)); } else { dst.insert_key(k.clone(), v.clone()); } } } } }
    fn compose_desired(base_doc: &Value, base_cat: &str, doc_stages: &[Value], prov_stages: &[Value], typed_ov: &Value, root_settings: &Value, ver: u64) -> Result<(Value, String), Answer> { let mut des = base_doc.clone(); ensure_map(&mut des); for st in doc_stages { apply_pointer_patch(&mut des, st, false, None, None, &[], (false, false), ver)?; } apply_typed_overrides(&mut des, typed_ov); if root_settings.as_mapping().is_some_and(|m| !m.is_empty()) { merge_value(&mut des, root_settings); } let eff_cat = if prov_stages.is_empty() { base_cat.to_owned() } else { let mut pdoc = if base_cat.trim().is_empty() { Value::Map(Vec::new()) } else { yaml::from_str::<Value>(base_cat).unwrap_or(Value::Map(Vec::new())) }; ensure_map(&mut pdoc); for st in prov_stages { apply_pointer_patch(&mut pdoc, st, true, None, None, &[], (false, false), ver)?; } to_json(&pdoc) }; Ok((des, eff_cat)) }
    fn validate_ptr_snapshot(doc: &Value, segs: &[String], is_set: bool, allow_restricted: bool) -> Result<(), Answer> { let bad = |m: &str| Answer::bad("invalid_request", m); if !allow_restricted && (segs[0] == "config_version" || (segs[0] == "config" && segs.get(1).map(String::as_str) == Some("locked")) || (segs[0] == "auth" && segs.get(1).map(String::as_str) == Some("admin_auth"))) { return Err(bad("this pointer cannot be edited via document_patch")); } let mut cur = Some(doc); for seg in &segs[..segs.len() - 1] { cur = match cur { None => if is_set { None } else { return Ok(()); }, Some(Value::Map(m)) => m.iter().find(|(k, _)| k.as_str() == Some(seg.as_str())).map(|(_, v)| v), Some(Value::Array(arr)) => { if seg == "-" { return Err(bad("cannot traverse through `-`")); } let idx = parse_array_idx(seg).ok_or_else(|| bad("invalid array index"))?; Some(arr.get(idx).ok_or_else(|| bad("array index out of range"))?) } Some(_) => return Err(bad("cannot traverse through non-container value")), }; } let leaf = segs.last().map(String::as_str).unwrap_or(""); match cur { None | Some(Value::Map(_)) => Ok(()), Some(Value::Array(arr)) => if is_set && leaf == "-" { Ok(()) } else { let idx = parse_array_idx(leaf).ok_or_else(|| bad("invalid array index"))?; if idx >= arr.len() { Err(bad("array index out of range")) } else { Ok(()) } }, Some(_) => Err(bad("cannot modify non-container target")), } }
    fn apply_json_pointer(doc: &mut Value, segs: &[String], val: Option<Value>, allow_restricted: bool) -> Result<(), Answer> { let bad = |m: &str| Answer::bad("invalid_request", m); if !allow_restricted && (segs[0] == "config_version" || (segs[0] == "config" && segs.get(1).map(String::as_str) == Some("locked")) || (segs[0] == "auth" && segs.get(1).map(String::as_str) == Some("admin_auth"))) { return Err(bad("this pointer cannot be edited via document_patch")); } let mut cur = doc; for seg in &segs[..segs.len() - 1] { cur = match cur { Value::Map(m) => m.entry_or_insert_with(seg, || Value::Map(Vec::new())), Value::Array(arr) => { if seg == "-" { return Err(bad("cannot traverse through `-`")); } let idx = parse_array_idx(seg).ok_or_else(|| bad("invalid array index"))?; arr.get_mut(idx).ok_or_else(|| bad("array index out of range"))? } _ => return Err(bad("cannot traverse through non-container value")), }; } let leaf = segs.last().map(String::as_str).unwrap_or(""); match cur { Value::Map(m) => match val { Some(v) => { m.insert_key(Value::Text(leaf.to_owned()), v); } None => m.retain(|(k, _)| k.as_str() != Some(leaf)), }, Value::Array(arr) => match val { Some(v) if leaf == "-" => arr.push(v), Some(v) => { let idx = parse_array_idx(leaf).ok_or_else(|| bad("invalid array index"))?; if idx >= arr.len() { return Err(bad("array index out of range")); } arr[idx] = v; } None => { let idx = parse_array_idx(leaf).ok_or_else(|| bad("invalid array index"))?; if idx >= arr.len() { return Err(bad("array index out of range")); } arr.remove(idx); } }, _ => return Err(bad("cannot modify non-container target")), } Ok(()) }
    fn apply_pointer_patch(doc: &mut Value, dp: &Value, allow_restricted: bool, shadowed: Option<&Value>, typed_ov: Option<&Value>, prior_stages: &[Value], extra_ov: (bool, bool), ver: u64) -> Result<bool, Answer> { if let Some(u) = unknown_field(dp, &["set", "remove"]) { return Err(Answer::bad("malformed_body", format!("unknown field `{u}` in patch"))); } else if stage_ops_count(std::slice::from_ref(dp)) > OVERLAY_MAX_OPS { return Err(Answer::bad("invalid_request", "patch exceeds 4096 operations limit")); } let (mut sets, mut rems, mut all_ptrs) = (Vec::new(), Vec::new(), Vec::<String>::new()); let check_shadow = |ptr: &str, segs: &[String]| -> Result<(), Answer> { let top = segs.first().map(String::as_str); if shadowed.is_some_and(|r| r.as_mapping().is_some_and(|m| m.iter().any(|(k, _)| k.as_str() == top))) { return Err(Answer::conflict("shadowed_by_overlay", format!("path `{ptr}` is shadowed by desired root setting `{}` (config_version {ver}); update via root settings or reset /overlay/root first", segs[0]))); } else if typed_ov.is_some_and(|t| t.as_mapping().is_some_and(|m| m.iter().any(|(k, _)| k.as_str() == top))) { return Err(Answer::conflict("shadowed_by_overlay", format!("path `{ptr}` is shadowed by higher-precedence typed overlay `{}` (config_version {ver})", segs[0]))); } else if !allow_restricted && extra_ov.0 && top == Some("groups") { return Err(Answer::conflict("shadowed_by_overlay", format!("path `{ptr}` is shadowed by durable groups overlay (config_version {ver}); update via /groups or reset /overlay/groups first"))); } else if !allow_restricted && extra_ov.1 && top == Some("plugins") && (segs.len() == 1 || segs.get(1).map(String::as_str) == Some("min_versions")) { return Err(Answer::conflict("shadowed_by_overlay", format!("path `{ptr}` is shadowed by durable plugin version pins (config_version {ver}); reset /overlay/plugin_versions first"))); } for st in prior_stages { for p in st.map_of("set").into_iter().flatten().filter_map(|(k, _)| k.as_str()).chain(st.seq_of("remove").into_iter().flatten().filter_map(Value::as_str)) { if ptr.strip_prefix(p).is_some_and(|r| r.starts_with('/')) { return Err(Answer::conflict("shadowed_by_overlay", format!("path `{ptr}` is under prior parent edit `{p}` (config_version {ver}); reset `{p}` first"))); } } } Ok(()) }; if let Some(sm) = dp.get("set") { let Some(sm) = sm.as_mapping() else { return Err(Answer::bad("malformed_body", "`set` must be an object")); }; for (k, v) in sm { let Some(ptr) = k.as_str() else { return Err(Answer::bad("malformed_body", "invalid pointer key")); }; let segs = parse_json_ptr(ptr)?; check_shadow(ptr, &segs)?; if all_ptrs.iter().any(|p| ptr_overlaps(p, ptr)) { return Err(Answer::bad("invalid_request", format!("overlapping pointer `{ptr}` in patch"))); } validate_ptr_snapshot(doc, &segs, true, allow_restricted)?; all_ptrs.push(ptr.to_owned()); sets.push((segs, v.clone())); } } let rem_v = dp.get("remove"); if let Some(rs) = rem_v { let Some(rs) = rs.as_sequence() else { return Err(Answer::bad("malformed_body", "`remove` must be an array")); }; for item in rs { let Some(ptr) = item.as_str() else { return Err(Answer::bad("malformed_body", "invalid pointer in remove")); }; let segs = parse_json_ptr(ptr)?; check_shadow(ptr, &segs)?; if all_ptrs.iter().any(|p| ptr_overlaps(p, ptr)) { return Err(Answer::bad("invalid_request", format!("overlapping or duplicate pointer `{ptr}` in patch"))); } validate_ptr_snapshot(doc, &segs, false, allow_restricted)?; all_ptrs.push(ptr.to_owned()); rems.push(segs); } } for (segs, v) in sets { apply_json_pointer(doc, &segs, Some(v), allow_restricted)?; } rems.sort_by(|a, b| { for (sa, sb) in a.iter().zip(b.iter()) { let ord = match (parse_array_idx(sa), parse_array_idx(sb)) { (Some(ia), Some(ib)) => ib.cmp(&ia), (Some(_), None) => std::cmp::Ordering::Less, (None, Some(_)) => std::cmp::Ordering::Greater, (None, None) => sa.cmp(sb) }; if ord != std::cmp::Ordering::Equal { return ord; } } b.len().cmp(&a.len()) }); for segs in rems { apply_json_pointer(doc, &segs, None, allow_restricted)?; } Ok(!all_ptrs.is_empty()) }
    fn reset_pointer_paths(doc: &mut Value, base: &Value, stages: &mut Vec<Value>, paths: &Value, allow_restricted: bool, shadowed: Option<&Value>, typed_ov: Option<&Value>, extra_ov: (bool, bool), ver: u64) -> Result<bool, Answer> { let Some(seq) = paths.as_sequence() else { return Err(Answer::bad("malformed_body", "reset paths must be an array")); }; let mut ptrs = Vec::with_capacity(seq.len()); for item in seq { let Some(ptr) = item.as_str() else { return Err(Answer::bad("malformed_body", "invalid reset pointer")); }; let segs = parse_json_ptr(ptr)?; let top = segs.first().map(String::as_str); if shadowed.is_some_and(|r| r.as_mapping().is_some_and(|m| m.iter().any(|(k, _)| k.as_str() == top))) { return Err(Answer::conflict("shadowed_by_overlay", format!("path `{ptr}` is shadowed by desired root setting `{}` (config_version {ver})", segs[0]))); } else if typed_ov.is_some_and(|t| t.as_mapping().is_some_and(|m| m.iter().any(|(k, _)| k.as_str() == top))) { return Err(Answer::conflict("shadowed_by_overlay", format!("path `{ptr}` is shadowed by higher-precedence typed overlay `{}` (config_version {ver})", segs[0]))); } else if !allow_restricted && extra_ov.0 && top == Some("groups") { return Err(Answer::conflict("shadowed_by_overlay", format!("path `{ptr}` is shadowed by durable groups overlay (config_version {ver})"))); } else if !allow_restricted && extra_ov.1 && top == Some("plugins") && (segs.len() == 1 || segs.get(1).map(String::as_str) == Some("min_versions")) { return Err(Answer::conflict("shadowed_by_overlay", format!("path `{ptr}` is shadowed by durable plugin version pins (config_version {ver})"))); } ptrs.push(ptr.to_owned()); } if ptrs.is_empty() || stages.is_empty() || !strip_stage_paths(stages, &ptrs) { return Ok(false); } let mut replayed = base.clone(); ensure_map(&mut replayed); for st in stages.iter() { apply_pointer_patch(&mut replayed, st, allow_restricted, None, None, &[], (false, false), ver)?; } if let Some(tov) = typed_ov { apply_typed_overrides(&mut replayed, tov); } let root_ov = shadowed; if let Some(root) = root_ov { merge_value(&mut replayed, root); } *doc = replayed; Ok(true) }
}

impl Admin {
    busbar_engine::impl_one! {
        fn configured_named_instances(des: &Value, sec: &str, fall_type: bool) -> Vec<(String, String)> { let mut out: Vec<(String, String)> = des.map_of(sec).into_iter().flatten().filter_map(|(k, v)| { let id = k.as_str()?; if !v.is_mapping() { return None; } let pl = v.str_of("module").map(str::trim).filter(|s| !s.is_empty()).or_else(|| fall_type.then(|| v.str_of("type")).flatten()).unwrap_or(id); Some((id.to_owned(), pl.to_owned())) }).collect(); out.sort_by(|a, b| a.0.cmp(&b.0)); out }
        pub(crate) fn configured_kind_counts(&self) -> (usize, usize, usize, usize) { let des = yaml::from_str::<Value>(&rlock(&self.desired_source)).unwrap_or(Value::Null); (Self::configured_named_instances(&des, "identity-providers", true).len(), rlock(&self.hooks_store).len(), Self::configured_named_instances(&des, "export", false).len(), Self::configured_named_instances(&des, "secrets", false).len()) }
        /// `Describe` of a configured instance the listings of its kind return, its settings as key names only.
        fn describe_instance(&self, des: &Value, kind: &str, id: &str) -> Option<Answer> { let (rev, settings) = self.instance_binding(kind, id)?; let segs = parse_json_ptr(settings.strip_suffix("/settings").unwrap_or(&settings)).ok()?; let config = lookup_json_ptr(&project_public_config(des, None), &segs).map_or_else(|| "{}".to_owned(), to_json); let opened = self.instances.iter().find(|i| i.kind == kind && i.id == id); let (plugin, version) = match opened { Some(i) => (i.plugin.clone(), i.version.clone()), None => { let stated = lookup_json_ptr(des, &segs); let module = stated.and_then(|v| v.str_of("module").or_else(|| v.str_of("type").filter(|_| kind == "auth"))).unwrap_or(id).trim().to_owned(); let version = self.plugin_ver(kind, &module); (module, version) } }; let state = format!(r#"{{"status":"ok","since":{},"reason":null}}"#, self.started_at_ms / 1000); Some(crate::planes::describe(&crate::planes::Described { kind, id, plugin: Some((plugin.as_str(), version.as_str())), config: &config, state: &state, state_schema: "null", runtime: "null", views: "[]", rev: &rev, locked: self.locked }, "")) }
        fn plugin_ver(&self, kind: &str, module: &str) -> String { self.loaded_plugins.iter().find(|p| p.kind == kind && p.name == module).map(|p| p.version.clone()).unwrap_or_default() }
        pub(crate) fn route_kinds(&self, method: &str, route: &str, query: &str) -> Option<Answer> { if !matches!(method, "GET" | "HEAD") || !route.starts_with("/kinds/") { return None; } let servings = self.node.servings(); if let Some(id) = route.strip_prefix("/kinds/core/instances/").filter(|id| crate::planes::CORE.contains(id)) { let persists = self.node.store().is_some_and(|s| s.store().info().durability != busbar_host::store::Durability::Ephemeral); return Some(core_describe(id, &servings, busbar_engine::snapshot::LEGACY_TERM, self.started_at_ms, (persists, self.live().generation, self.locked))); } let des = yaml::from_str::<Value>(&rlock(&self.desired_source)).unwrap_or(Value::Null); if let Some(answer) = crate::planes::instances(&self.planes, &servings, (&des, self.locked, self.started_at_ms / 1000), method, route, query) { return Some(answer); } else if let Some((kind, id)) = route.strip_prefix("/kinds/").and_then(|r| r.split_once("/instances/")).filter(|(_, id)| !id.is_empty() && !id.contains('/')) { return Some(self.describe_instance(&des, kind, id).unwrap_or_else(|| Answer::unknown(format!("instance `{kind}/{id}` not found")))); } let live_doc = self.live_doc(); if let Some(kind) = route.strip_prefix("/kinds/").and_then(|r| r.strip_suffix("/instances")) { if matches!(kind, "auth" | "hook" | "export" | "secret") { let prefix = format!("k1.instances.{kind}.."); let (limit, cursor) = match crate::parse_page_query(query, &prefix, 200, &[]) { Ok(v) => v, Err(e) => return Some(e) }; let mut rows: Vec<(String, String, String, String)> = match kind { "auth" => Self::configured_named_instances(&des, "identity-providers", true).into_iter().map(|(id, pl)| { let ver = self.plugin_ver("auth", &pl); let rev = instance_rev_for("auth", &id, &pl, &ver, &des, None); (id, pl, ver, rev) }).collect(), "hook" => { let hs = rlock(&self.hooks_store).clone(); hs.iter().map(|(n, c)| { let pl = c.str_of("module").unwrap_or(n).to_owned(); let ver = self.plugin_ver("hook", &pl); (n.clone(), pl, ver, instance_rev_for("hook", n, "", "", &des, Some(&hook_item_json_in(n, c, &live_doc)))) }).collect() } "export" => Self::configured_named_instances(&des, "export", false).into_iter().map(|(id, pl)| { let ver = self.plugin_ver("export", &pl); let rev = instance_rev_for("export", &id, &pl, &ver, &des, None); (id, pl, ver, rev) }).collect(), _ => Self::configured_named_instances(&des, "secrets", false).into_iter().map(|(id, pl)| { let ver = self.plugin_ver("secret", &pl); let rev = instance_rev_for("secret", &id, &pl, &ver, &des, None); (id, pl, ver, rev) }).collect() }; rows.sort_by(|a, b| a.0.cmp(&b.0)); let page: Vec<_> = rows.into_iter().filter(|(id, ..)| cursor.as_deref().is_none_or(|a| id.as_str() > a)).take(limit.saturating_add(1)).collect(); return Some(crate::finish_keyset_page(page, limit, &prefix, |(id, ..)| id.clone(), |(id, pl, ver, rev)| { let (qid, qpl, etag) = (quote(id), quote(pl), quote(&format!("\"{rev}\""))); let vj = if ver.is_empty() { "null".to_owned() } else { quote(ver) }; format!(r#"{{"id":{qid},"name":{qid},"plugin":{{"name":{qpl},"version":{vj},"publisher":null,"key_fingerprint":null}},"state":{{"status":"ok","since":{},"reason":null}},"labels":{{}},"etag":{etag}}}"#, self.started_at_ms / 1000) })); } } kinds(&self.instances, &servings, self.node.inbound_available(), &des, self.started_at_ms, method, route, query) }
        fn instance_binding(&self, kind: &str, id: &str) -> Option<(String, String)> { let esc = |s: &str| s.replace('~', "~0").replace('/', "~1"); let (des, live_doc) = (yaml::from_str::<Value>(&rlock(&self.desired_source)).unwrap_or(Value::Null), self.live_doc()); let servings = self.node.servings(); if let Some(p) = self.planes.iter().find(|p| p.kind == kind && busbar_engine::audit::instance_of(&p.term) == id && servings.iter().any(|s| s.snapshot.term == p.term)) { return Some((crate::planes::instance_rev(p, &des), format!("/{}", esc(&p.term)))); } else if let Some(inst) = self.instances.iter().find(|i| i.kind == kind && i.id == id) { let base = if kind == "store" { "/store/settings".to_owned() } else { format!("/transports/{}/settings", esc(&inst.id)) }; return Some((instance_rev_for(kind, &inst.id, &inst.plugin, &inst.version, &des, None), base)); } else if kind == "hook" { let hs = rlock(&self.hooks_store).clone(); return hs.iter().find(|(n, _)| n == id).map(|(n, c)| (instance_rev_for("hook", n, "", "", &des, Some(&hook_item_json_in(n, c, &live_doc))), format!("/hooks/{}/settings", esc(n)))); } else if kind == "auth" { return Self::configured_named_instances(&des, "identity-providers", true).into_iter().find(|(aid, _)| aid == id).map(|(aid, pl)| { let ver = self.plugin_ver("auth", &pl); (instance_rev_for("auth", &aid, &pl, &ver, &des, None), format!("/identity-providers/{}/settings", esc(&aid))) }); } else if kind == "export" { return Self::configured_named_instances(&des, "export", false).into_iter().find(|(eid, _)| eid == id).map(|(eid, pl)| { let ver = self.plugin_ver("export", &pl); (instance_rev_for("export", &eid, &pl, &ver, &des, None), format!("/export/{}/settings", esc(&eid))) }); } else if kind == "secret" { return Self::configured_named_instances(&des, "secrets", false).into_iter().find(|(sid, _)| sid == id).map(|(sid, pl)| { let ver = self.plugin_ver("secret", &pl); (instance_rev_for("secret", &sid, &pl, &ver, &des, None), format!("/secrets/{}/settings", esc(&sid))) }); } None }
        fn durable_overlay_state(&self, base_src: &str) -> Result<DurableOverlay, Answer> { let Some(store) = self.node.store() else { return Ok((None, None, None, None, None)); }; let loaded = load_persisted_config_overlay_raw(store, base_src).map_err(|w| store_err("cannot read persisted config overlay", w))?; let Some((cfg, prov, rs)) = loaded.overlay else { return Ok((None, None, None, loaded.cfg_raw, loaded.gen_raw)); }; let cfg_v = yaml::from_str::<Value>(&cfg).ok(); let rs_v = rs.as_deref().and_then(|s| yaml::from_str::<Value>(s).ok()).filter(Value::is_mapping); Ok((cfg_v, rs_v, prov, loaded.cfg_raw, loaded.gen_raw)) }
        fn settings_view_fields(snap: &Live) -> (String, &'static str, String) { let rev = quote(&snap.desired_revision); let cfg = format!(r#"{{"config_version":{},"config_generation":{},"config_digest":{},"values":{{{}}}}}"#, snap.version, snap.generation, quote(&snap.digest), snap.configured); (rev, snap.desired_status, cfg) }
        pub(crate) fn get_settings(&self) -> Answer { let snap = self.live(); let (snap_rev, snap_status, cfg) = Self::settings_view_fields(&snap); let (rev, status, s) = if !self.locked { if let Some(store) = self.node.store() { match load_persisted_config_overlay_raw(store, &rlock(&self.boot_source)) { Ok(loaded) => match loaded.cfg_raw { Some(raw) => { let rs_j = loaded.overlay.and_then(|(_, _, rs)| rs).and_then(|t| yaml::from_str::<Value>(&t).ok()).map(|v| to_json(&project_public_config(&v, None))).unwrap_or_else(|| "{}".to_owned()); (quote(&format!("sha256:{}", hex(&busbar_crypto::sha256(&raw)))), "loaded", rs_j) } None => (quote(&format!("sha256:{}", hex(&busbar_crypto::sha256(b"")))), "absent", "{}".to_owned()) }, Err(why) => ("null".to_owned(), if why.contains("newer schema version") { "newer_version" } else { "unreadable" }, "{}".to_owned()) } } else { (snap_rev, snap_status, to_json(&project_public_config(&snap.root_settings(), None))) } } else { (snap_rev, snap_status, to_json(&project_public_config(&snap.root_settings(), None))) }; let rta = strings(&snap.reload_to_apply); Answer::new(200, format!(r#"{{"applied":false,"config_version":{},"settings":{s},"settings_source":"desired_root_overlay","desired_revision":{rev},"desired_status":"{status}","reload_to_apply":{rta},"configuration":{cfg}}}"#, snap.version)).tagged(self.etag_of(snap.generation)) }
        pub(crate) fn config_tree(&self, query: &str) -> Answer { let view = crate::query_param(query, "view").unwrap_or("effective"); let layer = crate::query_param(query, "layer").unwrap_or("merged"); let section = crate::query_param(query, "section").filter(|s| !s.is_empty()); if !matches!(view, "effective" | "declared") || !matches!(layer, "merged" | "base" | "overlay") || (view == "effective" && layer != "merged") { return Answer::bad("invalid_query_value", "invalid `view`/`layer` combination for /config/tree"); } let snap = self.live(); let tree_val = if view == "effective" { snap.effective_public.clone() } else { match layer { "base" => snap.base_public.clone(), "overlay" => snap.overlay_public.clone(), _ => Value::Map(vec![(Value::Text("base".into()), snap.base_public.clone()), (Value::Text("overlay".into()), snap.overlay_public.clone())]) } }; let projected = if let Some(sec) = section { let segs: Vec<String> = sec.split('.').map(str::to_owned).collect(); let Some(sub) = lookup_json_ptr(&tree_val, &segs) else { return Answer::unknown(format!("section `{sec}` not found")); }; sub.clone() } else { tree_val }; let body_j = to_json(&projected); let dig = hex(&busbar_crypto::sha256(body_j.as_bytes())); Answer::new(200, format!(r#"{{"view":{},"layer":{},"config_version":{},"config_generation":{},"digest":{},"sections":{body_j}}}"#, quote(view), quote(layer), snap.version, snap.generation, quote(&dig))).tagged(self.etag_of(snap.generation)) }
        fn split_settings_candidate(desired_doc: &Value, live_doc: &Value) -> (Value, Vec<String>) { let mut restart_fields = Vec::new(); let mut live_cand = desired_doc.clone(); if let Some(map) = live_cand.as_mapping_mut() { for &k in RESTART_TOP_KEYS { if !yaml::same_tree(desired_doc.get(k).unwrap_or(&Value::Null), live_doc.get(k).unwrap_or(&Value::Null)) { restart_fields.push(k.to_owned()); match live_doc.get(k) { Some(v) => { map.insert_key(Value::Text(k.into()), v.clone()); } None => map.retain(|(x, _)| x.as_str() != Some(k)) } } } } for &(sec, k) in BOOT_NESTED { let want = desired_doc.path(sec, k); let cur = live_doc.path(sec, k); if !yaml::same_tree(want.unwrap_or(&Value::Null), cur.unwrap_or(&Value::Null)) { restart_fields.push(format!("{sec}.{k}")); if let Some(v) = cur { if let Some(root) = ensure_map(&mut live_cand) { if let Some(lim) = ensure_map(root.entry_or_insert_with(sec, || Value::Map(Vec::new()))) { lim.insert_key(Value::Text(k.into()), v.clone()); } } } else if let Some(lim) = live_cand.as_mapping_mut().and_then(|m| m.iter_mut().find(|(x, _)| x.as_str() == Some(sec)).and_then(|(_, v)| v.as_mapping_mut())) { lim.retain(|(x, _)| x.as_str() != Some(k)); } } } (live_cand, restart_fields) }
        fn patch_restart_fields(patch: &Value, live_doc: &Value) -> Vec<String> { let mut out = Vec::new(); for &k in RESTART_TOP_KEYS { if let Some(v) = patch.get(k) { if !yaml::same_tree(v, live_doc.get(k).unwrap_or(&Value::Null)) { out.push(k.to_owned()); } } } for &(sec, k) in BOOT_NESTED { if let Some(v) = patch.path(sec, k) { let cur = live_doc.path(sec, k).unwrap_or(&Value::Null); if !yaml::same_tree(v, cur) { out.push(format!("{sec}.{k}")); } } } out }
    }

    /// `POST /commit-upgrade` (`CommitUpgradeReq`): commits the fleet to the release this node runs as one audit row,
    /// whose chain position answers it; any other `version` is refused. Honors `Idempotency-Key`.
    pub(crate) async fn commit_upgrade(&self, who: &Who, request: &Request) -> Answer {
        let (ledger, actor) = (self.node.ledger(), who.principal.as_str());
        let act = "commit_upgrade";
        let decide = async {
            let doc = object(&request.body).unwrap_or(Value::Null);
            let Some(v) = doc.str_of("version").filter(|v| *v == self.release) else {
                let why = format!("this node runs {}: `version` must name it", self.release);
                return (Answer::conflict("state_conflict", why), false);
            };
            let (seq, at_ms, hash) = match ledger
                .try_admin_receipt_async(act, v, "applied", actor)
                .await
            {
                Ok(receipt) => receipt,
                Err(why) => return (Answer::refuse(503, "unavailable", why), false),
            };
            let (at, v, hash) = (at_ms / 1000, quote(v), quote(&hash));
            let body =
                format!(r#"{{"committed":{v},"committed_at":{at},"seq":{seq},"hash":{hash}}}"#);
            (Answer::new(200, body), true)
        };
        let by = crate::trust::By::of(&self.node, actor, request);
        crate::trust::replayable(&by, "commit_upgrade", request, decide, |_, _, _| {}).await
    }
    busbar_engine::impl_one! { pub(crate) async fn put_settings(&self, request: &Request, expected_gen: Option<u64>) -> Answer { let Some(mut patch) = object(&request.body) else { return malformed_body(); }; let has_dp = patch.get("document_patch").is_some() || patch.get("providers_patch").is_some() || patch.get("reset_document_paths").is_some() || patch.get("reset_providers_paths").is_some(); let has_ie = patch.get("instance_edit").is_some();
        let has_root = patch.as_mapping().is_some_and(|m| m.iter().any(|(k, _)| k.as_str().is_some_and(|s| !matches!(s, "document_patch" | "providers_patch" | "reset_document_paths" | "reset_providers_paths" | "instance_edit" | "persist")))); if usize::from(has_dp) + usize::from(has_ie) + usize::from(has_root) > 1 { return Answer::bad("malformed_body", "`document_patch`/`providers_patch`, `instance_edit`, and root settings are mutually exclusive"); } let live_snap = self.live(); let live_doc = yaml::from_str::<Value>(&live_snap.source.0).unwrap_or(Value::Null);
        let (_, _, dur_prov, dur_cfg_raw, _) = match self.durable_overlay_state(&live_snap.source.0) { Ok(v) => v, Err(e) => return e }; let mut desired_doc = yaml::from_str::<Value>(&rlock(&self.desired_source)).unwrap_or_else(|_| live_doc.clone()); ensure_map(&mut desired_doc); let prev_admin_auth = desired_doc.get("auth").and_then(|a| a.get("admin_auth")).cloned(); let prev_locked = desired_doc.get("config").and_then(|c| c.get("locked")).cloned(); let prov_path = rlock(&self.providers_path).clone(); let live_cat = rlock(&self.live_providers).clone();
        let boot_prov = rlock(&self.boot_providers).clone(); let boot_cat_src = if !boot_prov.is_empty() { boot_prov.clone() } else { match read_providers_disk(&prov_path) { Ok(d) => d, Err(e) => return e } };
        let mut disk = if live_cat.is_empty() { boot_cat_src.clone() } else { live_cat }; let mut next_authored = live_snap.root_settings(); ensure_map(&mut next_authored); let mut next_doc_stages = rlock(&self.doc_stages).clone(); let mut next_prov_stages = rlock(&self.prov_stages).clone(); let cur_typed_ov = rlock(&self.typed_overrides).clone(); let base_dig = { let cur = rlock(&self.overlay_base_digest).clone(); if cur.is_empty() { hex(&busbar_crypto::sha256(rlock(&self.boot_source).as_bytes())) } else { cur } }; let (is_doc_mode, mut catalog_edited) = (has_dp || has_ie, false);
        let mut durable_disk = if let Some(dp) = dur_prov.filter(|s| !s.trim().is_empty()) { dp } else if !next_prov_stages.is_empty() { let mut pdoc = if boot_cat_src.trim().is_empty() { Value::Map(Vec::new()) } else { yaml::from_str::<Value>(&boot_cat_src).unwrap_or(Value::Map(Vec::new())) }; ensure_map(&mut pdoc); for st in &next_prov_stages { if let Err(e) = apply_pointer_patch(&mut pdoc, st, true, None, None, &[], (false, false), live_snap.version) { return e; } } to_json(&pdoc) } else { boot_cat_src.clone() };
        let cur_prov_explicit = dur_cfg_raw.as_deref().is_some_and(decode_overlay_prov_explicit); let extra_ov = if is_doc_mode { match self.groups.has_overlay_sections().await { Ok(v) => v, Err(e) => return e } } else { (false, false) };
        let req_restart_fields = if has_dp { if patch.bool_of("persist") == Some(false) { return Answer::bad("invalid_request", "`document_patch` is always durable and refuses `persist: false`"); }
            if self.node.store().is_none() || self.locked { return locked_refusal(); } let mut any_edit = false; if let Some(rp) = patch.get("reset_document_paths") { let base_doc = yaml::from_str::<Value>(&rlock(&self.boot_source)).unwrap_or(Value::Null); match reset_pointer_paths(&mut desired_doc, &base_doc, &mut next_doc_stages, rp, false, Some(&next_authored), Some(&cur_typed_ov), extra_ov, live_snap.version) { Ok(e) => any_edit |= e, Err(e) => return e } }
            if let Some(dp) = patch.get("document_patch") { if !dp.is_mapping() { return Answer::bad("malformed_body", "`document_patch` must be a JSON object"); } match apply_pointer_patch(&mut desired_doc, dp, false, Some(&next_authored), Some(&cur_typed_ov), &next_doc_stages, extra_ov, live_snap.version) { Ok(e) => { if e { next_doc_stages.push(dp.clone()); if stage_ops_count(&next_doc_stages) > OVERLAY_MAX_OPS { return Answer::bad("invalid_request", "cumulative document overlay exceeds 4096 operations limit"); } } any_edit |= e; } Err(e) => return e } }
            if patch.get("providers_patch").is_some() || patch.get("reset_providers_paths").is_some() { let mut prov_doc = if durable_disk.trim().is_empty() { Value::Map(Vec::new()) } else { yaml::from_str::<Value>(&durable_disk).unwrap_or(Value::Map(Vec::new())) }; ensure_map(&mut prov_doc);
                if let Some(rpp) = patch.get("reset_providers_paths") { let base_prov = yaml::from_str::<Value>(&boot_cat_src).unwrap_or(Value::Map(Vec::new())); match reset_pointer_paths(&mut prov_doc, &base_prov, &mut next_prov_stages, rpp, true, None, None, (false, false), live_snap.version) { Ok(e) => { catalog_edited |= e; any_edit |= e; } Err(e) => return e } }
                if let Some(pp) = patch.get("providers_patch") { if !pp.is_mapping() { return Answer::bad("malformed_body", "`providers_patch` must be a JSON object"); } match apply_pointer_patch(&mut prov_doc, pp, true, None, None, &next_prov_stages, (false, false), live_snap.version) { Ok(e) => { if e { next_prov_stages.push(pp.clone()); if stage_ops_count(&next_prov_stages) > OVERLAY_MAX_OPS { return Answer::bad("invalid_request", "cumulative providers overlay exceeds 4096 operations limit"); } } catalog_edited |= e; any_edit |= e; } Err(e) => return e } }
                if catalog_edited { durable_disk = to_json(&prov_doc); disk.clone_from(&durable_disk); } }
            if !any_edit { let g = match self.groups.verify_gen_noop(expected_gen).await { Ok(g) => g, Err(e) => return e }; let (rev, status, cfg) = Self::settings_view_fields(&live_snap); let rta = strings(&live_snap.reload_to_apply); return Answer::new(200, format!(r#"{{"applied":false,"persisted":false,"config_version":{},"desired_revision":{rev},"desired_status":"{status}","reload_to_apply":{rta},"configuration":{cfg}}}"#, live_snap.version)).tagged(self.etag_of(g)); }
            if let Err(e) = self.check_source_binding(expected_gen).await { return e; } Self::split_settings_candidate(&desired_doc, &live_doc).1 } else if has_ie { if patch.bool_of("persist") == Some(false) { return Answer::bad("invalid_request", "`instance_edit` is always durable and refuses `persist: false`"); }
            if self.node.store().is_none() || self.locked { return locked_refusal(); } let head = Records::new(&request.head); let Some(im) = crate::header(head, "if-match").map(str::trim) else { return Answer::refuse(428, "precondition_required", "`instance_edit` requires a strong `If-Match` ETag"); }; if im == "*" || im.starts_with("W/") || !(im.len() >= 2 && im.starts_with('"') && im.ends_with('"')) { return Answer::bad("malformed_if_match", "`instance_edit` requires a strong quoted `If-Match` ETag"); }
            if crate::raw_header(head, "idempotency-key").is_none() { return Answer::bad("invalid_request", "`instance_edit` requires an `Idempotency-Key` header"); } let Some(ie) = patch.get("instance_edit").filter(|v| v.is_mapping()) else { return Answer::bad("malformed_body", "`instance_edit` must be a JSON object"); }; if let Some(u) = unknown_field(ie, &["kind", "id", "target_revision", "edit"]) { return Answer::bad("malformed_body", format!("unknown field `{u}` in `instance_edit`")); }
            let (Some(kind), Some(id), Some(tr), Some(ed)) = (ie.str_of("kind"), ie.str_of("id"), ie.str_of("target_revision"), ie.get("edit").filter(|v| v.is_mapping())) else { return Answer::bad("malformed_body", "`instance_edit` requires `kind`, `id`, `target_revision`, and `edit`"); }; if let Some(u) = unknown_field(ed, &["set", "remove"]) { return Answer::bad("malformed_body", format!("unknown field `{u}` in `instance_edit.edit`")); } let Some((inst_rev, target_base)) = self.instance_binding(kind, id) else { return Answer::unknown(format!("{kind} instance `{id}` not found")); };
            if tr.trim_matches('"') != inst_rev { return Answer::conflict("version_conflict", "instance `target_revision` does not match current instance revision"); }
            let esc = |s: &str| s.replace('~', "~0").replace('/', "~1"); let (mut set_stage, mut rem_stage) = (Vec::new(), Vec::new()); if let Some(sv) = ed.get("set") { let Some(sm) = sv.as_mapping() else { return Answer::bad("malformed_body", "`instance_edit.edit.set` must be an object"); }; for (k, v) in sm { let Some(key) = k.as_str() else { return Answer::bad("malformed_body", "invalid key in `instance_edit.edit.set`"); }; set_stage.push((Value::Text(format!("{target_base}/{}", esc(key))), v.clone())); } }
            if let Some(rv) = ed.get("remove") { let Some(rs) = rv.as_sequence() else { return Answer::bad("malformed_body", "`instance_edit.edit.remove` must be an array of strings"); }; for item in rs { let Some(key) = item.as_str() else { return Answer::bad("malformed_body", "`instance_edit.edit.remove` entries must be strings"); }; rem_stage.push(Value::Text(format!("{target_base}/{}", esc(key)))); } } let ie_patch = Value::Map(vec![(Value::Text("set".into()), Value::Map(set_stage)), (Value::Text("remove".into()), Value::Array(rem_stage))]);
            match apply_pointer_patch(&mut desired_doc, &ie_patch, false, Some(&next_authored), Some(&cur_typed_ov), &next_doc_stages, extra_ov, live_snap.version) { Ok(true) => { next_doc_stages.push(ie_patch); if stage_ops_count(&next_doc_stages) > OVERLAY_MAX_OPS { return Answer::bad("invalid_request", "cumulative document overlay exceeds 4096 operations limit"); } else if let Err(e) = self.check_source_binding(expected_gen).await { return e; } } Ok(false) => { let g = match self.groups.verify_gen_noop(expected_gen).await { Ok(g) => g, Err(e) => return e }; let (rev, status, cfg) = Self::settings_view_fields(&live_snap);
                    let rta = strings(&live_snap.reload_to_apply); return Answer::new(200, format!(r#"{{"applied":false,"persisted":false,"config_version":{},"desired_revision":{rev},"desired_status":"{status}","reload_to_apply":{rta},"configuration":{cfg}}}"#, live_snap.version)).tagged(self.etag_of(g)); } Err(e) => return e, } Self::split_settings_candidate(&desired_doc, &live_doc).1 } else { if let Some(p) = patch.get("persist") { if !p.is_bool() && !p.is_null() { return Answer::bad("malformed_body", "`persist` must be a boolean"); } }
            if let Some(map) = patch.as_mapping_mut() { map.retain(|(k, v)| k.as_str() != Some("persist") && !v.is_null()); for (k, _) in map.iter() { let name = k.as_str().unwrap_or(""); if !ROOT_SETTINGS_KEYS.contains(&name) { return Answer::bad("invalid_request", format!("`{name}` is not a root setting")); } } }; if patch.path("advanced", "worker_threads").is_some() { return Answer::bad("invalid_request", "`advanced.worker_threads` is not a root setting: a running engine keeps its worker count; edit it with `document_patch` and restart"); } merge_value(&mut desired_doc, &patch); merge_value(&mut next_authored, &patch); Self::patch_restart_fields(&patch, &live_doc) }; let persist = self.node.store().is_some() && !self.locked;
        if !yaml::same_tree(prev_admin_auth.as_ref().unwrap_or(&Value::Null), desired_doc.get("auth").and_then(|a| a.get("admin_auth")).unwrap_or(&Value::Null)) { return Answer::bad("invalid_request", "`auth.admin_auth` cannot be changed via `/config/settings`; use `PUT /admin-auth`"); }
        if !yaml::same_tree(prev_locked.as_ref().unwrap_or(&Value::Null), desired_doc.get("config").and_then(|c| c.get("locked")).unwrap_or(&Value::Null)) { return Answer::bad("invalid_request", "`config.locked` cannot be changed via `/config/settings`; edit config.yaml and restart"); }
        if (persist || desired_doc.get("config_version").is_some()) && desired_doc.u64_of("config_version") != Some(1) { return invalid("config.yaml: missing required `config_version: 1`".into()); } let desired_text = to_json(&desired_doc); if next_authored.as_mapping().is_some_and(|m| !m.is_empty()) { if let Err(why) = validate_root_settings(&next_authored, &desired_text, &durable_disk) { return invalid(why); } } let desired_settled = match read_with(&desired_text, &durable_disk, prov_path.clone()) { Ok(s) => s, Err(r) => return invalid(r.to_string()) }; if let Some(err) = settled_err(&desired_settled) { return err; }
        let des_signer = match self.signer_for(&desired_settled) { Ok(s) => s, Err(e) => return invalid(e) }; let des_live = Live::from_settled(&desired_settled, 0, 0); let auth_raw = match self.node.store() { Some(s) => match read_overlay_key(s, b"admin_auth").await { Ok(v) => v, Err(e) => return e }, None => None }; let ov_names = match admin_auth_names(auth_raw.as_deref()) { Ok(v) => v, Err(e) => return e }; if let Some(op_name) = self.operator_changed(&live_doc, &desired_doc) { self.node.ledger().admin_async("auth.operator.refused", &format!("operator:{op_name}#api"), "rejected", "admin").await; return Answer::refuse(403, "insufficient_scope", format!("operator credential `{op_name}` cannot be modified via the admin API; edit config.yaml and restart")); }; if let Err(e) = self.check_candidate_auth((&live_doc, &desired_doc), (&desired_settled, &des_live, Some(&des_signer)), catalog_edited.then_some(durable_disk.as_str()), Some(request), ov_names.as_deref()) { return e; }
        let (live_candidate, all_restart_fields) = Self::split_settings_candidate(&desired_doc, &live_doc); if !req_restart_fields.is_empty() && !persist { return if self.locked { Answer::conflict("config_locked", "cannot persist restart-scoped settings while config is locked") } else { Answer::conflict("restart_required", format!("changing {} requires a configured store or restart", req_restart_fields.join(", "))) }; } let authored_json = to_json(&next_authored); let public_authored_json = to_json(&project_public_config(&next_authored, None));
        let rs_opt = next_authored.as_mapping().is_some_and(|m| !m.is_empty()).then(|| authored_json.clone()); let prov_auth = !next_prov_stages.is_empty() || cur_prov_explicit; let overlay_empty = next_doc_stages.is_empty() && next_prov_stages.is_empty() && cur_typed_ov.as_mapping().is_none_or(Vec::is_empty) && rs_opt.is_none() && !prov_auth;
        let boot_src = rlock(&self.boot_source).clone();
        let durable_src = if overlay_empty && !boot_src.is_empty() { boot_src } else { desired_text.clone() };
        let durable_cat = if overlay_empty && !boot_prov.is_empty() { boot_prov } else { durable_disk.clone() };
        let (gen, version) = if yaml::same_tree(&live_candidate, &live_doc) && !catalog_edited {
            let enc = if persist && !overlay_empty { match prepare_overlay_bundle(&desired_text, (prov_auth && !durable_disk.is_empty()).then_some(durable_disk.as_str()), (prov_auth, cur_prov_explicit), rs_opt.as_deref(), &next_doc_stages, &next_prov_stages, &cur_typed_ov, &base_dig) { Ok(b) => Some(b), Err(e) => return e } } else { None }; let entries: &[(&[u8], Option<&[u8]>)] = if persist { match enc.as_deref() { Some(b) => &[(b"config", Some(b)), (b"providers", None)], None => &[(b"config", None), (b"providers", None)] } } else { &[] };
            let guards: &[(&[u8], Option<&[u8]>)] = if self.node.store().is_some() { &[(b"config", dur_cfg_raw.as_deref())] } else { &[] }; let servings = self.node.servings(); let sets: Vec<&str> = servings.iter().flat_map(|s| s.snapshot.set_names()).collect(); let (g, rebased) = match self.groups.publish_with_overlay(Some(&live_snap.source.0), Some((&durable_src, &durable_cat, rs_opt.as_deref().unwrap_or("{}"))), true, &sets, guards, entries, expected_gen, None).await { Ok(v) => v, Err(e) => return e }; self.groups.install_rebased(rebased, g); *wlock(&self.desired_source) = durable_src; *wlock(&self.doc_stages) = next_doc_stages;
            *wlock(&self.prov_stages) = next_prov_stages; *wlock(&self.overlay_base_digest) = if overlay_empty { String::new() } else { base_dig }; if persist { *wlock(&self.persisted_overlay_raw) = enc; } let v = self.publish_meta(g, Some(all_restart_fields), Some(next_authored)); (g, v) } else { let settled = match read_with(&to_json(&live_candidate), &disk, prov_path) { Ok(s) => s, Err(r) => return invalid(r.to_string()) }; let next_prov = catalog_edited.then(|| disk.clone());
            let overlay = persist.then(|| if overlay_empty { OverlayOp::Clear } else { OverlayOp::Save { config: desired_text.clone(), providers: (prov_auth && !durable_disk.is_empty()).then_some(durable_disk), providers_authored: prov_auth, providers_explicit: cur_prov_explicit, root_settings: rs_opt.map(Into::into), doc_stages: next_doc_stages, prov_stages: next_prov_stages, typed_overrides: cur_typed_ov, base_digest: base_dig } });
            match Box::pin(self.next_with(settled, (false, true), overlay, next_prov, Some(request), expected_gen, (Some(durable_src), all_restart_fields, Some(next_authored)), (Some(dur_cfg_raw.as_deref()), None, None))).await { Ok(v) => v, Err(refused) => return refused } }; let after_snap = self.live(); let (rev, status, cfg) = Self::settings_view_fields(&after_snap); let rta = strings(&after_snap.reload_to_apply); let body = if is_doc_mode { format!(r#"{{"applied":true,"persisted":{persist},"config_version":{version},"desired_revision":{rev},"desired_status":"{status}","reload_to_apply":{rta},"configuration":{cfg}}}"#) } else {
            format!(r#"{{"applied":true,"persisted":{persist},"config_version":{version},"settings":{public_authored_json},"desired_revision":{rev},"desired_status":"{status}","reload_to_apply":{rta},"configuration":{cfg}}}"#) }; Answer::new(200, body).tagged_ver(self.etag_of(gen), version) }
        fn validate_with(&self, body: &[u8], parse: BodyParser) -> Answer { let Some(doc) = object(body) else { return malformed_body(); }; let Some(config) = doc.get("config").filter(|v| v.is_mapping()) else { return Answer::bad("malformed_body", "missing field `config`"); }; let pp = rlock(&self.providers_path).clone(); let catalog = match doc.get("providers") { Some(p) if p.is_mapping() => to_json(p), Some(_) => return Answer::bad("malformed_body", "`providers` must be a JSON object"), None => match read_providers_disk(&pp) { Ok(d) => d, Err(e) => return e } }; let mut errors = Vec::new(); if config.u64_of("config_version") != Some(1) { errors.push("config.yaml: missing required `config_version: 1`".to_owned()); } match parse(&to_json(config), &catalog, pp) { Ok(s) => { if let Some(ref val) = self.validator { errors.extend((val.0)(&s)); } else { errors.extend(s.refusals.clone()); errors.extend(s.unset.iter().map(|u| format!("config.yaml: unset environment variable: {u}"))); errors.extend(crate::issuer::judge(&s)); if let Err(why) = self.signer_for(&s) { errors.push(why); } let cand_sets: Vec<&str> = config.map_of(LEGACY_TERM).into_iter().flatten().filter_map(|(k, v)| k.as_str().filter(|n| !matches!(*n, "fees" | "rate_card" | "hooks" | "routes") && v.is_mapping())).collect(); errors.extend(s.judge_group_sets(&cand_sets)); errors.extend(crate::judge(&s)); } } Err(r) => errors.push(r.to_string()) } errors.retain(|why| !quotes_reference(why)); let ok = errors.is_empty(); Answer::new(200, format!(r#"{{"ok":{ok},"errors":[{}]}}"#, crate::quoted_join(&errors))) }
        fn live_doc(&self) -> Value { yaml::from_str::<Value>(&self.live().source.0).unwrap_or(Value::Null) } fn is_base_file_hook(&self, name: &str) -> bool { let disk = self.files.as_ref().and_then(|(p, _)| std::fs::read_to_string(p).ok()).and_then(|t| yaml::from_str::<Value>(&t).ok()).filter(Value::is_mapping); let doc = disk.or_else(|| yaml::from_str::<Value>(&rlock(&self.boot_source)).ok()); doc.is_some_and(|d| d.map_of("hooks").is_some_and(|m| m.get_key(name).is_some())) }
        fn cleared_answer(&self, section: &str, changed: bool, gen: u64, ver: u64) -> Answer { let q = quote(section); Answer::new(200, format!(r#"{{"cleared":{changed},"changed":{changed},"reset":{q},"config_version":{ver}}}"#)).tagged(self.etag_of(gen)) } fn base_defined_hook(name: &str) -> Answer { Answer::conflict("base_defined", format!("hook `{name}` is defined in the base config file")) }
        async fn check_source_binding(&self, expected_gen: Option<u64>) -> Result<(), Answer> { if let Some((path, prov_override)) = &self.files { let (cur_disk, cur_prov) = self.load_disk_with_catalog_raw(path, prov_override.as_deref(), expected_gen).await?.map_err(|r| Answer::conflict("stale_source", format!("operator config.yaml unreadable: {r}")))?; if cur_disk.source.0 != *rlock(&self.boot_source) || !same_catalog(&cur_prov, &rlock(&self.boot_providers)) { return Err(Answer::conflict("stale_source", "operator config.yaml or providers.yaml changed on disk since this generation was installed; reload before editing")); } } Ok(()) }
        async fn resolve_overlay_base(&self, expected_gen: Option<u64>) -> Result<(String, Option<String>, std::path::PathBuf), Answer> { match &self.files { Some((path, prov_override)) => { let (ds, cat) = self.load_disk_with_catalog(path, prov_override.as_deref(), expected_gen).await?; if let Some(err) = settled_err(&ds) { return Err(err); } Ok((ds.source.0, Some(cat), ds.providers_path)) } None => Ok((rlock(&self.boot_source).clone(), None, rlock(&self.providers_path).clone())) } }
    /// Applies a hook write's candidate `doc`: `status` with the hook's `HookView` (no body on a `204`), or the refusal.
    async fn apply_hook_change(&self, status: u16, name: &str, doc: &Value, request: &Request, expected_gen: Option<u64>, attach_target: Option<&str>) -> Answer { let (gen, ver) = match Box::pin(self.apply_doc(doc, false, Some(request), expected_gen, true, Some("hooks"), (attach_target, attach_target.is_none().then_some(name)))).await { Ok(v) => v, Err(refused) => { let Some((_, text)) = refused.refusal.as_deref().filter(|_| refused.status == 400) else { return refused; }; let (reason, own) = (refused.refusal.as_deref().map_or("", |(r, _)| *r), text.contains(&format!("hooks.{name}: "))); return if own { Answer::refuse_details(400, "hook_no_ack", format!("hook `{name}` was refused at its own open"), format!(r#"{{"text":{},"plugin_diag":null,"condition":null}}"#, quote(text))) } else { Answer::refuse_details(400, "config_candidate_refused", text.clone(), format!(r#"{{"cause":{},"detail":{}}}"#, quote(reason), quote(text))) }; } }; let (store, live_doc) = (rlock(&self.hooks_store), self.live_doc());
        let body = store.iter().find(|(n, _)| n == name && status != 204).map(|(n, c)| hook_item_json_in(n, c, &live_doc)).unwrap_or_default(); Answer::new(status, body).tagged_ver(self.etag_of(gen), ver) }
    /// `POST /hooks`: registers one runtime hook `{ name, config }` and applies it live.
    pub(crate) async fn post_hook(&self, request: &Request, expected_gen: Option<u64>) -> Answer { let body = request.body.as_slice(); let Some(doc) = object(body) else { return malformed_body(); }; let Some(name) = doc.str_of("name").filter(|s| !s.is_empty()) else { return Answer::bad("malformed_body", "missing field `name`"); }; if self.is_base_file_hook(name) { return Self::base_defined_hook(name); } let Some(cfg) = doc.get("config").filter(|v| v.is_mapping()) else { return Answer::bad("malformed_body", "missing field `config`"); }; if let Some(sb) = cfg.get("settings") { if let Err(e) = validate_settings_bag(sb) { return e; } }
        let mut candidate = self.live_doc(); let existed = candidate.map_of("hooks").and_then(|m| m.get_key(name)); if let Some(old) = existed { if hook_grant_sig(name, old) != hook_grant_sig(name, cfg) { return Answer::conflict("immutable_grant", format!("hook `{name}` `kind`, `prompt`, and `user` are immutable; delete and re-register to change them")); } } let status = if existed.is_some() { 200 } else { 201 }; set_hook_in_doc(&mut candidate, name, cfg.clone()); self.apply_hook_change(status, name, &candidate, request, expected_gen, None).await }
    /// Async mutating hook routes (`PUT /hooks/{name}`, `DELETE /hooks/{name}`, `PATCH /hooks/{name}/settings`, attachments).
    async fn mutate_hook(&self, method: &str, route: &str, request: &Request, expected_gen: Option<u64>) -> Option<Answer> { let body = request.body.as_slice(); let (name, sub) = split_hook_route(route)?; let target = sub.and_then(|s| s.strip_prefix("attachments/")); if self.is_base_file_hook(name) { return Some(Self::base_defined_hook(name)); } let bad_obj = |k: &str| Answer::bad("malformed_body", format!("`{k}` must be a JSON object")); let mut candidate = self.live_doc(); let mut attach_target = None; let status = match (method, sub, target) { ("PUT", None, _) => { let Some(raw) = object(body) else { return Some(malformed_body()); };
                let cfg = match raw.get("config") { Some(v) if v.is_mapping() => v.clone(), Some(_) => return Some(bad_obj("config")), None => raw }; let Some(existing) = candidate.map_of("hooks").and_then(|m| m.get_key(name)) else { return Some(missing_hook(name)); }; if hook_grant_sig(name, existing) != hook_grant_sig(name, &cfg) { return Some(Answer::conflict("immutable_grant", format!("hook `{name}` `kind`, `prompt`, and `user` are immutable; delete and re-register to change them"))); }
                if let Some(sb) = cfg.get("settings") { if let Err(e) = validate_settings_bag(sb) { return Some(e); } } set_hook_in_doc(&mut candidate, name, cfg); 200 } ("DELETE", None, _) => { let removed = hooks_map_mut(&mut candidate).is_some_and(|m| { let before = m.len(); m.retain(|(k, _)| k.as_str() != Some(name)); m.len() != before }); if !removed { return Some(missing_hook(name)); } 204 } ("PATCH", Some("settings"), _) => { let Some(patch) = object(body) else { return Some(malformed_body()); };
                if let Some(u) = unknown_field(&patch, &["settings", "edit"]) { return Some(Answer::bad("malformed_body", format!("unknown field `{u}`, expected `settings` or `edit`"))); } match (patch.get("settings"), patch.get("edit")) { (Some(_), Some(_)) => return Some(Answer::bad("malformed_body", "`settings` and `edit` are mutually exclusive")), (None, None) => return Some(Answer::bad("malformed_body", "expected `settings` or `edit`")), (Some(s), None) => { if let Err(e) = validate_settings_bag(s) { return Some(e); } else if let Err(e) = patch_hook_settings_in_doc(&mut candidate, name, Some(s), None) { return Some(e); } }
                    (None, Some(ed)) => { if !ed.is_mapping() { return Some(bad_obj("edit")); }
                        if let Some(u) = unknown_field(ed, &["set", "remove"]) { return Some(Answer::bad("malformed_body", format!("unknown field `{u}` in `edit`"))); }
                        if let Err(e) = patch_hook_settings_in_doc(&mut candidate, name, None, Some(ed)) { return Some(e); } } } 200 } ("PUT", _, Some(target)) if !target.is_empty() => { let asked = object(body).filter(|d| unknown_field(d, &["position"]).is_none()); let p = asked.as_ref().and_then(|d| d.get("position")); let at = p.and_then(|p| p.as_u64()?.try_into().ok()).or((p.and_then(Value::as_str) == Some("last")).then_some(usize::MAX)); let Some(at) = at else { return Some(Answer::bad("malformed_body", "`position` must be `last` or a zero-based place")); }; attach_in_doc(&mut candidate, name, target, Some(at));
                attach_target = Some(target); 200 } ("DELETE", _, Some(target)) if !target.is_empty() => { if !attach_in_doc(&mut candidate, name, target, None) { return Some(Answer::unknown(format!("hook `{name}` is not attached to `{target}`"))); } attach_target = Some(target); 200 } _ => return None, }; Some(self.apply_hook_change(status, name, &candidate, request, expected_gen, attach_target).await) } async fn delete_overlay(&self, section: &str, request: &Request, expected_gen: Option<u64>) -> (Answer, Option<(u64, u64)>) { match section { "root" | "hooks" => { let boot_chain = Arc::clone(&rlock(&self.boot_chain));
                let chain_changed = section == "root" && names(&self.chain()) != names(&boot_chain); let admin_auth_raw = match (section, self.node.store()) { ("root", Some(store)) => match read_overlay_key(store, b"admin_auth").await { Ok(v) => v, Err(refused) => return (refused, None) }, _ => None, }; let auth_changed = chain_changed || admin_auth_raw.is_some(); if auth_changed && !self.allows_full_caller(&boot_chain, request, &self.live(), None, true) {
                    return (Answer::conflict("lockout_self", "restoring config.yaml's admin_auth chain would not grant THIS caller full scope — refusing to lock you out"), None); } let (base_src, disk_cat_opt, base_pp) = match self.resolve_overlay_base(expected_gen).await { Ok(v) => v, Err(e) => return (e, None) }; let (boot, live_snap, live_doc) = (yaml::from_str::<Value>(&base_src).unwrap_or(Value::Null), self.live(), self.live_doc()); if section == "root" && !busbar_config::load::same_section(&base_src, &live_snap.source.0, "store") {
                    return (Answer::conflict("store_transition_active", "cannot reset root overlay while running on an overlay-selected store that differs from config.yaml; update config.yaml `store:` to match first"), None); } let (dur_cfg, dur_root, dur_prov, dur_cfg_raw, dur_gen_raw) = match self.durable_overlay_state(&base_src) { Ok(v) => v, Err(e) => return (e, None) }; let remerging = self.config_only && !self.overlay_remerged.load(std::sync::atomic::Ordering::Acquire); let mut candidate = if remerging { dur_cfg.clone().unwrap_or_else(|| live_doc.clone()) } else { live_doc.clone() };
                let mut durable_cand = dur_cfg.clone().or_else(|| yaml::from_str::<Value>(&rlock(&self.desired_source)).ok()).unwrap_or_else(|| boot.clone());
                let mut reset_keys: Vec<String> = if section == "root" { let mut ks: Vec<String> = ROOT_SETTINGS_KEYS.iter().map(|s| (*s).to_owned()).collect(); for src_rs in [&live_snap.root_settings()].into_iter().chain(dur_root.as_ref()) { for (k, _) in src_rs.as_mapping().into_iter().flatten() { if let Some(s) = k.as_str().filter(|s| !ks.iter().any(|x| x == s)) { ks.push(s.to_owned()); } } } ks } else { vec!["global_hooks".to_owned(), "hooks".to_owned()] }; reset_keys.sort(); for target_doc in [&mut candidate, &mut durable_cand] { if let Some(map) = target_doc.as_mapping_mut() {
                    for key in &reset_keys { match boot.get(key.as_str()) { Some(v) => { map.insert_key(Value::Text(key.clone()), v.clone()); } None => map.retain(|(k, _)| k.as_str() != Some(key.as_str())) } } } } let (mut next_ds, cur_ps, mut cur_tov, cur_bdig_raw) = if !self.locked && (remerging || dur_cfg_raw.is_some()) { dur_cfg_raw.as_deref().map(decode_overlay_meta).unwrap_or_else(|| (Vec::new(), Vec::new(), Value::Map(Vec::new()), String::new())) } else { (rlock(&self.doc_stages).clone(), rlock(&self.prov_stages).clone(), rlock(&self.typed_overrides).clone(), rlock(&self.overlay_base_digest).clone()) };
                let cur_bdig = if cur_bdig_raw.is_empty() { hex(&busbar_crypto::sha256(base_src.as_bytes())) } else { cur_bdig_raw }; let has_sec_stage = stage_touches_any(&next_ds, &reset_keys); let has_sec_tov = reset_keys.iter().any(|k| cur_tov.get(k.as_str()).is_some()); let dur_has_sec = (section == "root" && dur_root.as_ref().is_some_and(|v| v.as_mapping().is_some_and(|m| !m.is_empty()))) || dur_cfg.as_ref().is_some_and(|d| reset_keys.iter().any(|k| !yaml::same_tree(d.get(k.as_str()).unwrap_or(&Value::Null), boot.get(k.as_str()).unwrap_or(&Value::Null))));
                let had_override = dur_has_sec || has_sec_stage || has_sec_tov || (section == "root" && (!live_snap.reload_to_apply.is_empty() || live_snap.root_settings().as_mapping().is_some_and(|m| !m.is_empty()))); if yaml::same_tree(&candidate, &live_doc) && !auth_changed && !had_override { return match self.groups.verify_gen_noop(expected_gen).await { Ok(g) => (self.cleared_answer(section, false, g, live_snap.version), None), Err(e) => (e, None) }; }
                if section == "root" { let (live_cand, _) = Self::split_settings_candidate(if remerging { &durable_cand } else { &candidate }, &live_doc); if is_protected_policy_change(&live_doc, &durable_cand) && !self.allows_full_caller(&self.chain(), request, &live_snap, None, true) { return (Answer::refuse(403, "insufficient_scope", "clearing protected policy sections in the root overlay requires unrestricted full scope"), None); } let (_, restart_fields) = Self::split_settings_candidate(&durable_cand, &live_cand); let desired_text = to_json(&durable_cand); let live_cat = rlock(&self.live_providers).clone(); let prov_explicit = dur_cfg_raw.as_deref().is_some_and(decode_overlay_prov_explicit); let prov_auth = !cur_ps.is_empty() || prov_explicit; let base_cat = match disk_cat_opt { Some(d) => d, None => match read_providers_disk(&base_pp) { Ok(d) => d, Err(e) => return (e, None) } }; let durable_disk = if prov_auth && dur_prov.is_some() { dur_prov.clone().unwrap_or_default() } else { base_cat.clone() }; let disk = if remerging && prov_auth && dur_prov.is_some() { dur_prov.unwrap_or_default() } else if !live_cat.is_empty() { live_cat.clone() } else { base_cat.clone() };
                    let persist = self.node.store().is_some() && !self.locked; for rk in &reset_keys { strip_stage_section(&mut next_ds, rk); if let Some(m) = cur_tov.as_mapping_mut() { m.retain(|(k, _)| k.as_str() != Some(rk.as_str())); } } let overlay_empty = next_ds.is_empty() && cur_ps.is_empty() && cur_tov.as_mapping().is_none_or(Vec::is_empty) && !prov_auth; let (durable_src, durable_cat) = if overlay_empty { (base_src.as_str(), base_cat.as_str()) } else { (desired_text.as_str(), durable_disk.as_str()) }; if yaml::same_tree(&live_cand, &live_doc) && same_catalog(&disk, &live_cat) {
                        let enc = if persist && !overlay_empty { match prepare_overlay_bundle(&desired_text, (prov_auth && !durable_disk.is_empty()).then_some(durable_disk.as_str()), (prov_auth, prov_explicit), None, &next_ds, &cur_ps, &cur_tov, &cur_bdig) { Ok(b) => Some(b), Err(e) => return (e, None) } } else { None }; let mut entries: Vec<(&[u8], Option<&[u8]>)> = Vec::new(); if persist { entries.push((b"config", enc.as_deref())); entries.push((b"providers", None)); }
                        if auth_changed && self.node.store().is_some() { entries.push((b"admin_auth", None)); } let mut guards: Vec<(&[u8], Option<&[u8]>)> = Vec::new(); if self.node.store().is_some() { guards.push((b"config", dur_cfg_raw.as_deref())); guards.push((b"admin_auth", admin_auth_raw.as_deref())); } let servings = self.node.servings(); let sets: Vec<&str> = servings.iter().flat_map(|s| s.snapshot.set_names()).collect();
                        let (g, rebased) = match self.groups.publish_with_overlay(Some(&live_snap.source.0), Some((durable_src, durable_cat, "{}")), !remerging, &sets, &guards, &entries, expected_gen, remerging.then_some(dur_gen_raw.as_deref())).await { Ok(v) => v, Err(e) => return (e, None) }; self.groups.install_rebased(rebased, g); if auth_changed { *wlock(&self.chain) = Arc::clone(&rlock(&self.boot_chain)); } durable_src.clone_into(&mut wlock(&self.desired_source)); *wlock(&self.doc_stages) = next_ds; *wlock(&self.typed_overrides) = cur_tov; *wlock(&self.overlay_base_digest) = if overlay_empty { String::new() } else { cur_bdig };
                        if persist { *wlock(&self.persisted_overlay_raw) = enc; } self.overlay_remerged.store(true, std::sync::atomic::Ordering::Release); let v = self.publish_meta(g, Some(restart_fields), Some(Value::Map(Vec::new()))); return (self.cleared_answer(section, true, g, v), Some((g, v))); } let settled = match read_with(&to_json(&live_cand), &disk, base_pp) { Ok(s) => s, Err(r) => return (invalid(r.to_string()), None) };
                    let overlay = persist.then(|| if overlay_empty { OverlayOp::Clear } else { OverlayOp::Save { config: desired_text.clone(), providers: (prov_auth && !durable_disk.is_empty()).then_some(durable_disk), providers_authored: prov_auth, providers_explicit: prov_explicit, root_settings: None, doc_stages: next_ds, prov_stages: cur_ps, typed_overrides: cur_tov, base_digest: cur_bdig } });
                    return match Box::pin(self.next_with(settled, (auth_changed, !remerging), overlay, Some(disk.clone()), Some(request), expected_gen, (Some(durable_src.to_owned()), restart_fields, Some(Value::Map(Vec::new()))), (Some(dur_cfg_raw.as_deref()), remerging.then_some(dur_gen_raw.as_deref()), overlay_empty.then_some((base_src, base_cat))))).await { Ok((g, v)) => { self.overlay_remerged.store(true, std::sync::atomic::Ordering::Release); (self.cleared_answer(section, true, g, v), Some((g, v))) } Err(refused) => (refused, None), }; } match Box::pin(self.apply_doc(&candidate, auth_changed, Some(request), expected_gen, true, Some("hooks"), (None, None))).await {
                    Ok((g, v)) => (self.cleared_answer(section, true, g, v), Some((g, v))), Err(refused) => (refused, None), } } "config" => { let (base_src, disk_opt, base_pp) = match self.resolve_overlay_base(expected_gen).await { Ok(v) => v, Err(e) => return (e, None) }; let disk = match disk_opt { Some(d) => d, None => match read_providers_disk(&base_pp) { Ok(d) => d, Err(e) => return (e, None) } }; if !busbar_config::load::same_section(&base_src, &self.live().source.0, "store") {
                    return (Answer::conflict("store_transition_active", "cannot clear config overlay while running on an overlay-selected store that differs from config.yaml; update config.yaml `store:` to match first"), None); } let (_, _, _, dur_cfg_raw, dur_gen_raw) = match self.durable_overlay_state(&base_src) { Ok(v) => v, Err(e) => return (e, None) }; let prov_raw = match self.node.store() { Some(s) => match read_overlay_key(s, b"providers").await { Ok(v) => v, Err(e) => return (e, None) }, None => None }; let had_overlay = dur_cfg_raw.is_some() || prov_raw.is_some(); let same_cat = same_catalog(&disk, &rlock(&self.live_providers));
                let boot = yaml::from_str::<Value>(&base_src).unwrap_or(Value::Null); if yaml::same_tree(&boot, &self.live_doc()) && same_cat { if !had_overlay { let cur_ver = self.live().version; return match self.groups.verify_gen_noop(expected_gen).await { Ok(g) => (self.cleared_answer(section, false, g, cur_ver), None), Err(e) => (e, None) }; } let entries: &[(&[u8], Option<&[u8]>)] = if self.node.store().is_some() { &[(b"config", None), (b"providers", None)] } else { &[] }; let guards: &[(&[u8], Option<&[u8]>)] = if self.node.store().is_some() { &[(b"config", dur_cfg_raw.as_deref()), (b"providers", prov_raw.as_deref())] } else { &[] };
                    let servings = self.node.servings(); let sets: Vec<&str> = servings.iter().flat_map(|s| s.snapshot.set_names()).collect(); let (g, rebased) = match self.groups.publish_with_overlay(Some(&base_src), Some((&base_src, &disk, "{}")), false, &sets, guards, entries, expected_gen, Some(dur_gen_raw.as_deref())).await { Ok(v) => v, Err(e) => return (e, None) }; self.groups.install_rebased(rebased, g); self.sync_hooks_cache(&base_src); *wlock(&self.providers_path) = base_pp; *wlock(&self.desired_source) = base_src; wlock(&self.doc_stages).clear(); wlock(&self.prov_stages).clear();
                    *wlock(&self.typed_overrides) = Value::Map(Vec::new()); wlock(&self.overlay_base_digest).clear(); *wlock(&self.persisted_overlay_raw) = None; self.overlay_remerged.store(true, std::sync::atomic::Ordering::Release); let v = self.publish_meta(g, Some(Vec::new()), Some(Value::Map(Vec::new()))); return (self.cleared_answer(section, true, g, v), Some((g, v))); } let clear_op = had_overlay.then_some(OverlayOp::Clear); let settled = match busbar_config::load::read_with(&base_src, &disk, base_pp) { Ok(s) => s, Err(r) => return (invalid(r.to_string()), None) };
                let fut = self.next_with(settled, (false, false), clear_op, Some(disk.clone()), Some(request), expected_gen, (Some(base_src.clone()), Vec::new(), Some(Value::Map(Vec::new()))), (Some(dur_cfg_raw.as_deref()), Some(dur_gen_raw.as_deref()), Some((base_src, disk)))); match Box::pin(fut).await { Ok((g, v)) => { self.overlay_remerged.store(true, std::sync::atomic::Ordering::Release); (self.cleared_answer(section, true, g, v), Some((g, v))) } Err(e) => (e, None), } } "plugin_versions" => match self.groups.clear_plugin_versions_durable(expected_gen).await { Ok((true, g)) => { let v = self.publish_meta(g, None, None); (self.cleared_answer(section, true, g, v), Some((g, v))) }
                Ok((false, g)) => { let cur_ver = self.live().version; (self.cleared_answer(section, false, g, cur_ver), None) } Err(e) => (e, None), }, "identity-providers" | "export" => { let (base_src, _, _) = match self.resolve_overlay_base(expected_gen).await { Ok(v) => v, Err(e) => return (e, None) }; let (boot, live_snap, live_doc) = (yaml::from_str::<Value>(&base_src).unwrap_or(Value::Null), self.live(), self.live_doc()); let mut candidate = live_doc.clone(); if let Some(map) = candidate.as_mapping_mut() {
                    match boot.get(section) { Some(v) => { map.insert_key(Value::Text(section.to_owned()), v.clone()); } None => map.retain(|(k, _)| k.as_str() != Some(section)) } } let had_sec_ov = stage_touches_any(&rlock(&self.doc_stages), &[section.to_owned()]) || rlock(&self.typed_overrides).get(section).is_some() || !yaml::same_tree(yaml::from_str::<Value>(&rlock(&self.desired_source)).unwrap_or(Value::Null).get(section).unwrap_or(&Value::Null), boot.get(section).unwrap_or(&Value::Null)); if yaml::same_tree(&candidate, &live_doc) && !had_sec_ov {
                    return match self.groups.verify_gen_noop(expected_gen).await { Ok(g) => (self.cleared_answer(section, false, g, live_snap.version), None), Err(e) => (e, None) }; }
                if section == "identity-providers" { let removed: Vec<&str> = live_doc.map_of(section).into_iter().flatten().filter_map(|(k, _)| k.as_str()).filter(|n| boot.map_of(section).is_none_or(|bm| bm.iter().all(|(bk, _)| bk.as_str() != Some(*n)))).collect(); let refs: Vec<&str> = live_doc.get("auth").into_iter().flat_map(|a| [a.seq_of("chain"), a.seq_of("admin_auth")]).flatten().flatten().filter_map(Value::as_str).collect();
                    if let Some(used) = removed.into_iter().find(|n| refs.contains(n)) { return (Answer::conflict("conflict", format!("cannot reset `identity-providers`: `{used}` is still referenced by `auth.chain` or `auth.admin_auth`")), None); } } match Box::pin(self.apply_doc(&candidate, false, Some(request), expected_gen, true, Some(section), (None, None))).await { Ok((g, v)) => (self.cleared_answer(section, true, g, v), Some((g, v))), Err(refused) => (refused, None) } } "groups" => match self.groups.clear_overlay_durable(self.node.keys(), &self.live().source.0, expected_gen) {
                Ok((true, g)) => { let v = self.publish_meta(g, None, None); (self.cleared_answer(section, true, g, v), Some((g, v))) } Ok((false, g)) => { let cur_ver = self.live().version; (self.cleared_answer(section, false, g, cur_ver), None) } Err(e) => (e, None), }, _ => (Answer::bad("invalid_request", format!("unknown overlay section `{section}`")), None), } }
        /// Read-only `/hooks/{name}` and sub-resources (`/health`, `/schema`, `/status`).
        pub(crate) fn route_hooks(&self, method: &str, route: &str, _body: &[u8]) -> Option<Answer> { let (name, sub) = split_hook_route(route)?; if !matches!(method, "GET" | "HEAD") || !matches!(sub, None | Some("health" | "status" | "schema")) { return None; } let (store, live_doc) = (rlock(&self.hooks_store), self.live_doc()); let Some((_, cfg)) = store.iter().find(|(n, _)| n == name) else { return Some(missing_hook(name)); }; let module = cfg.str_of("module").or_else(|| cfg.str_of("plugin")).unwrap_or(""); let (qn, qm) = (quote(name), quote(module)); Some(match sub { None => Answer::new(200, hook_item_json_in(name, cfg, &live_doc)), Some("health") => { let ok = module.is_empty() || self.hook_plugins.iter().any(|p| p == module || p.ends_with(module)); let (kind, target, detail) = if module.is_empty() { ("none", "null".to_owned(), "this hook has no plugin transport".to_owned()) } else if ok { ("plugin", qm, format!("resolves to the loaded hook plugin `{module}`")) } else { ("plugin", qm, format!("no loaded hook plugin answers to `{module}`")) }; Answer::new(200, format!(r#"{{"name":{qn},"transport":{{"kind":"{kind}","target":{target}}},"reachable":{ok},"detail":{}}}"#, quote(&detail))) } Some("status") => Answer::new(200, format!(r#"{{"name":{qn},"desired":{{"settings_keys":[{}],"settings_version":{}}},"reported":null,"drift":null,"drift_keys":[],"metrics":[{}],"as_of":{},"source":"live","note":"native hooks do not echo running settings"}}"#, settings_keys_json(cfg), self.live().version, busbar_engine::metrics::hook_samples_json(name), crate::now_secs())), Some("schema") => Answer::new(200, format!(r#"{{"name":{qn},"schema":null}}"#)), _ => return None }) }
        pub(crate) fn route_overlay_and_plugins(&self, method: &str, route: &str, body: &[u8]) -> Option<Answer> { match (method, route) { ("POST", "/plugins" | "/plugins/inspect") => Some(if object(body).is_none() { malformed_body() } else { Answer::bad("plugins_disabled", "plugin staging is disabled") }), ("POST", "/plugins/reload" | "/plugins/rollback") => Some(Answer::refuse(501, "not_implemented", "live plugin reload/rollback is not supported; update the plugins directory and restart busbar")), _ => { let rest = route.strip_prefix("/plugins/")?; if let Some((kind, name)) = rest.strip_suffix("/reopen").and_then(|r| r.split_once('/')).filter(|_| method == "POST") { let found = self.instances.iter().any(|i| i.kind == kind && i.id == name) || kind == "hook" && rlock(&self.hooks_store).iter().any(|(n, _)| n == name); let why = format!("{kind} instance `{name}` {}", ["not found", "is not open"][usize::from(found)]); return Some(if found { Answer::conflict("state_conflict", why) } else { Answer::unknown(why) }); } let file = match method { "DELETE" => Some(rest), "GET" | "HEAD" => rest.strip_suffix("/schema"), _ => None }.filter(|f| !f.is_empty() && !f.contains('/'))?; Some(Answer::refuse(404, "not_found", format!("plugin `{file}` not found"))) } } }
    /// `POST /config/apply` and `/config/reload` for `who`, off the synchronous route table: a generation's kept
    /// trust rulings are read from the store before it is published. `None`: not one of the two.
    #[cfg(test)]
    pub(crate) async fn config_write(&self, who: &Who, method: &str, route: &str, request: &Request) -> Option<Answer> { self.config_write_checked(who, method, route, request, false).await } pub(crate) async fn config_write_checked(&self, who: &Who, method: &str, route: &str, request: &Request, reauth: bool) -> Option<Answer> { let overlay = route.strip_prefix("/overlay/").filter(|s| method == "DELETE" && !s.is_empty() && !s.contains('/')); let hook = route == "/hooks" && method == "POST" || route.starts_with("/hooks/") && matches!(method, "PUT" | "DELETE" | "PATCH"); let config = matches!((method, route), ("POST", "/config/apply" | "/config/reload" | "/config/rollback") | ("PUT", "/admin-auth" | "/config/settings")); if !config && !hook && overlay.is_none() { return None; } let action = crate::audit_action(method, route).unwrap_or(if hook { "hook.replace" } else { "overlay.reset" }); let is_reload = route == "/config/reload"; let summary = match route { "/config/apply" => "config.apply (request body)", "/config/reload" => "config.reload (from disk)", _ => action }; let honors_lock = !is_reload; let head = Records::new(&request.head);
        let (_, target) = busbar_host::kinds::method_and_target(head); let meta_own = Self::request_audit_meta(method, target, &request.body, head); let meta = (meta_own.0.as_deref(), meta_own.1.as_deref(), meta_own.2.as_deref(), meta_own.3); let rb_res; let audit_res = if action == "config.rollback" { rb_res = rollback_audit_resource(&request.body); rb_res.as_str() } else { route }; if who.scope != "full" { self.node.ledger().admin_config_meta_async(action, audit_res, "rejected", &who.principal, None, meta).await; return Some(Answer::new(403, "")); }
        if honors_lock && self.locked { self.node.ledger().admin_config_meta_async(action, audit_res, "rejected", &who.principal, None, meta).await; return Some(locked_refusal()); } let _serial = self.admin_auth_lock.lock().await; let fresh_w; let who = if reauth { fresh_w = match self.revalidate_write(request, who, method, route) { Ok(w) => w, Err(refused) => return Some(refused) }; &fresh_w } else { who }; let p = who.principal.as_str(); if who.verbs.is_some() && object(&request.body).is_some_and(|doc| quotes_reference(&to_json(&doc))) { self.node.ledger().admin_config_meta_async(action, audit_res, "rejected", p, None, meta).await; return Some(Answer::refuse(403, "insufficient_scope", "a `${VAR}` in the body is read from the node's environment, which requires unrestricted full scope")); } let audited = std::cell::Cell::new(false); let decide = async {
            if let Err(refused) = if is_reload { Ok(()) } else { self.precondition(head) } { audited.set(true); self.node.ledger().admin_config_meta_async(action, audit_res, "rejected", p, None, meta).await; return (refused, false); } let exp_gen = crate::if_match_gen(head).filter(|_| !is_reload); let (answer, committed) = if let Some(sec) = overlay { Box::pin(self.delete_overlay(sec, request, exp_gen)).await } else { let ans = match (method, route) { ("POST", "/config/apply") => Box::pin(self.apply(request, exp_gen)).await, ("POST", "/config/reload") => Box::pin(self.reload_for(Some(request), exp_gen)).await,
                    ("POST", "/config/rollback") => { audited.set(true); let rolled = Box::pin(self.rollback(who, request, exp_gen, meta)).await; let ok = rolled.status < 300; return (rolled, ok); } ("PUT", "/admin-auth") => Box::pin(self.put_admin_auth(request, exp_gen)).await, ("PUT", "/config/settings") => Box::pin(self.put_settings(request, exp_gen)).await, ("POST", "/hooks") => Box::pin(self.post_hook(request, exp_gen)).await, _ => match Box::pin(self.mutate_hook(method, route, request, exp_gen)).await { Some(answer) => answer, None => return (Answer::new(404, ""), false) }, };
                let committed = (ans.status < 300).then(|| { let g = ans.etag.as_deref().and_then(|e| e.trim_matches('"').rsplit_once('.')).and_then(|(_, g)| g.parse::<u64>().ok())?; Some((g, ans.config_version?)) }).flatten();
                (ans, committed) }; let applied = answer.status < 300; let outcome = if applied { "applied" } else if crate::keys::is_indeterminate(&answer) { "degraded" } else { "rejected" }; let committed_gen = committed.filter(|_| applied).map(|(g, _)| g); audited.set(true); self.node.ledger().admin_config_meta_async(action, audit_res, outcome, p, committed_gen, meta).await; let Some((_, ver)) = committed.filter(|_| applied) else { return (answer, applied); }; (self.recorded_at(who, answer, summary, ver), applied) }; let by = crate::trust::By::of(&self.node, p, request);
        let ans = crate::trust::replayable(&by, method, request, decide, |_, _, _| {}).await; if !audited.get() && ans.status >= 300 { self.node.ledger().admin_config_meta_async(action, audit_res, "rejected", p, None, meta).await; }
        Some(ans)
    }
    }
}

busbar_engine::impl_one! {
    fn store_err(msg: &str, e: impl std::fmt::Debug) -> Answer { Answer::refuse(503, "store_unavailable", format!("{msg}: {e:?}")) }
    fn overlay_scope() -> Result<Scope, Answer> { Scope::host_private("admin-overlay").map_err(|e| store_err("invalid overlay scope", e)) }
}

async fn read_overlay_key(store: &CoreStore, key: &[u8]) -> Result<Option<Vec<u8>>, Answer> {
    store
        .get(&overlay_scope()?, "overlay", key)
        .await
        .map(|v| v.map(|s| s.to_vec()))
        .map_err(|e| store_err("cannot read overlay key", e))
}

enum OverlayOp {
    Save {
        config: String,
        providers: Option<String>,
        providers_authored: bool,
        providers_explicit: bool,
        root_settings: Option<busbar_plugin_sdk::secure::SecureString>,
        doc_stages: Vec<Value>,
        prov_stages: Vec<Value>,
        typed_overrides: Value,
        base_digest: String,
    },
    Clear,
}

busbar_engine::impl_one! {
    fn prepare_overlay_bundle(cfg: &str, prov: Option<&str>, (prov_auth, prov_explicit): (bool, bool), root_settings: Option<&str>, doc_stages: &[Value], prov_stages: &[Value], typed_ov: &Value, base_dig: &str) -> Result<Vec<u8>, Answer> { let doc = yaml::from_str::<Value>(cfg).map_err(|e| invalid(format!("invalid config document: {e}")))?; if doc.u64_of("config_version") != Some(1) { return Err(invalid("config.yaml: missing required `config_version: 1`".into())); } else if let Some(rs) = root_settings { let rv = yaml::from_str::<Value>(rs).ok().filter(Value::is_mapping).ok_or_else(|| invalid("root_settings must be a JSON object".into()))?; validate_root_settings(&rv, cfg, prov.unwrap_or("")).map_err(invalid)?; } let too_many_ops = stage_ops_count(doc_stages) > OVERLAY_MAX_OPS || stage_ops_count(prov_stages) > OVERLAY_MAX_OPS; if too_many_ops { return Err(Answer::bad("invalid_request", "cumulative overlay patch exceeds 4096 operations limit")); } let (ds_j, ps_j, tov_j) = (to_json(&Value::Array(doc_stages.to_vec())), to_json(&Value::Array(prov_stages.to_vec())), to_json(typed_ov)); let out = format!(r#"{{"__busbar_overlay_bundle":1,"config":{},"providers":{},"providers_authored":{prov_auth},"providers_explicit":{prov_explicit},"root_settings":{},"doc_stages":{ds_j},"prov_stages":{ps_j},"typed_overrides":{tov_j},"base_digest":{}}}"#, quote(cfg), crate::opt_quote(prov), crate::opt_quote(root_settings), quote(base_dig)).into_bytes(); if out.len() > OVERLAY_MAX_BYTES { return Err(Answer::bad("invalid_request", "serialized overlay exceeds 1 MiB limit")); } Ok(out) }
    fn restart_required_reason(live: &Live, settled: &busbar_config::Settled, next_doc: &Value) -> Option<&'static str> { if live.source.0.is_empty() { return None; } let live_doc = yaml::from_str::<Value>(&live.source.0).unwrap_or(Value::Null); let next_mtls = !matches!(next_doc.get("admin_require_mtls"), Some(Value::Bool(false))); let (lp, np) = (&live.plugins, &settled.plugins); let same_plugins = lp.enabled == np.enabled && lp.dir == np.dir && lp.allow_untrusted == np.allow_untrusted && lp.fips_strict == np.fips_strict && lp.publishers == np.publishers && lp.min_versions == np.min_versions && lp.fetch == np.fetch; let same = |k: &str| yaml::same_tree(live_doc.get(k).unwrap_or(&Value::Null), next_doc.get(k).unwrap_or(&Value::Null)); let boot_lim_diff = BOOT_NESTED.iter().any(|&(sec, k)| !yaml::same_tree(live_doc.path(sec, k).unwrap_or(&Value::Null), next_doc.path(sec, k).unwrap_or(&Value::Null))); if !same("issuer") { Some("issuer changes require a restart") } else if !same("store") { Some("store changes require a restart") } else if live.listeners.0 != settled.listen || live.listeners.1 != settled.admin_listen { Some("listener changes require a restart") } else if live.tls != settled.tls { Some("tls changes require a restart") } else if live.admin_require_mtls != next_mtls { Some("admin_require_mtls changes require a restart") } else if !same_plugins { Some("plugins changes require a restart") } else if boot_lim_diff { Some("boot-bound limits and worker thread changes require a restart") } else { None } }
    fn settled_err(s: &busbar_config::Settled) -> Option<Answer> { s.unset.first().map(|n| invalid(format!("config.yaml: unset environment variable: {n}"))).or_else(|| (!s.refusals.is_empty()).then(|| invalid(listed(&s.refusals)))) }
    fn hooks_map_mut(doc: &mut Value) -> Option<&mut Vec<(Value, Value)>> { doc.as_mapping_mut().and_then(|r| r.get_key_mut("hooks")).and_then(Value::as_mapping_mut) }
    fn ensure_map(v: &mut Value) -> Option<&mut Vec<(Value, Value)>> { if !v.is_mapping() { *v = Value::Map(Vec::new()); } v.as_mapping_mut() }
    fn set_hook_in_doc(doc: &mut Value, name: &str, cfg: Value) { if let Some(map) = ensure_map(doc).and_then(|r| ensure_map(r.entry_or_insert_with("hooks", || Value::Map(Vec::new())))) { map.insert_key(Value::Text(name.to_owned()), cfg); } }
    /// Puts hook `name` at place `at` (`None`: detaches it) of the `hooks:` list of `target`; false when a detach finds it absent.
    fn attach_in_doc(doc: &mut Value, name: &str, target: &str, at: Option<usize>) -> bool { let mut node = doc; for seg in target_segs(target) { let Some(map) = ensure_map(node) else { return false; }; node = map.entry_or_insert_with(seg, || Value::Map(Vec::new())); } let list = ensure_map(node).map(|m| m.entry_or_insert_with("hooks", || Value::Array(vec![]))); let Some(items) = list.and_then(Value::as_sequence_mut) else { return false; }; let before = items.len(); items.retain(|h| h.as_str() != Some(name)); if let Some(at) = at { items.insert(at.min(items.len()), Value::Text(name.to_owned())); } at.is_some() || items.len() != before }
    fn patch_hook_settings_in_doc(doc: &mut Value, name: &str, replace: Option<&Value>, edit: Option<&Value>) -> Result<(), Answer> { let Some(map) = hooks_map_mut(doc).and_then(|m| m.get_key_mut(name)).and_then(Value::as_mapping_mut) else { return Err(missing_hook(name)); }; let settings = map.entry_or_insert_with("settings", || Value::Map(Vec::new())); if let Some(rep) = replace { settings.clone_from(rep); return Ok(()); } else if let Some(ed) = edit { let mut set_keys: Vec<String> = Vec::new(); let mut rem_keys: Vec<String> = Vec::new(); if let Some(sv) = ed.get("set") { validate_settings_bag(sv)?; for (k, _) in sv.as_mapping().into_iter().flatten() { let Some(ks) = k.as_str() else { return Err(Answer::bad("malformed_body", "invalid key in `edit.set`")); }; set_keys.push(ks.to_owned()); } } let rem_v = ed.get("remove"); if let Some(rv) = rem_v { let Some(seq) = rv.as_sequence() else { return Err(Answer::bad("malformed_body", "`edit.remove` must be an array of strings")); }; for item in seq { let Some(ks) = item.as_str() else { return Err(Answer::bad("malformed_body", "`edit.remove` entries must be strings")); }; if set_keys.iter().any(|s| s == ks) { return Err(Answer::bad("invalid_request", format!("overlapping key `{ks}` in `edit.set` and `edit.remove`"))); } rem_keys.push(ks.to_owned()); } } let Some(dst) = ensure_map(settings) else { return Err(Answer::bad("invalid_request", "hook settings must be an object")); }; if let Some(sm) = ed.get("set").and_then(Value::as_mapping) { for (k, v) in sm { if let Some(ks) = k.as_str() { dst.insert_key(Value::Text(ks.to_owned()), v.clone()); } } } let has_rem = !rem_keys.is_empty(); if has_rem { dst.retain(|(k, _)| !k.as_str().is_some_and(|ks| rem_keys.iter().any(|r| r == ks))); } validate_settings_bag(settings)?; } Ok(()) }
    fn settings_keys_json(cfg: &Value) -> String { let mut keys: Vec<&str> = cfg.map_of("settings").map(|m| m.iter().filter_map(|(k, _)| k.as_str()).collect()).unwrap_or_default(); keys.sort(); crate::quoted_join(&keys) }
    fn strs_of(member: Option<&Value>) -> Vec<&str> { member.and_then(Value::as_sequence).into_iter().flatten().chain(member).filter_map(Value::as_str).collect() }
    /// The section a hook attachment target names, then the whole name after its first dot: a member set's name may hold more.
    fn target_segs(target: &str) -> impl Iterator<Item = &str> { let (section, name) = target.split_once('.').map_or((target, None), |(s, n)| (s, Some(n))); std::iter::once(section).chain(name) }
    /// Every list hook `name` is attached to, as `HookAttachment` objects ordered by target.
    fn hook_attachments(doc: &Value, name: &str) -> String { let mut out: Vec<(String, String)> = Vec::new(); let mut add = |target: String, instance: Option<&str>, at: &Value| { if let Some(place) = at.seq_of("hooks").and_then(|l| l.iter().position(|h| h.as_str() == Some(name))) { let row = format!(r#"{{"target":{},"instance":{},"position":{place}}}"#, quote(&target), crate::opt_quote(instance)); out.push((target, row)); } }; for (section, v) in doc.pairs() { let Some(section) = section.as_str().filter(|s| *s != "hooks") else { continue }; add(section.to_owned(), None, v); for (set, sv) in v.pairs() { if let Some(set) = set.as_str().filter(|s| *s != "hooks") { add(format!("{section}.{set}"), (section != LEGACY_TERM).then_some(set), sv); } } } out.sort(); out.into_iter().map(|(_, row)| row).collect::<Vec<_>>().join(",") }
    /// Renders one hook as the admin API's flat `HookView` (`busbar_config::hook_of`), including live firing-order `attachments`, never a secret (`M54`).
    pub(crate) fn hook_item_json_in(name: &str, cfg: &Value, doc: &Value) -> String { let def = busbar_config::hook_of(name, cfg); let word = |s: &busbar_config::HookStage| ["request", "send", "output", "response"][*s as usize]; let phase: Vec<&str> = ["stages", "stage", "phase", "phases"].iter().find_map(|k| cfg.get(k).filter(|v| !v.is_null())).map_or_else(Vec::new, |stated| strs_of(Some(stated))); let mut fires = def.stages.clone(); fires.sort_by_key(|s| *s as usize); let mut fires_at: Vec<&str> = fires.iter().map(word).collect(); if fires_at.is_empty() { fires_at.push("request"); } let (prompt, on_error) = (["no", "ro", "rw"][def.grant as usize], ["reject", "weighted", "first"][def.on_error as usize]); let user = ["no", "ro"][usize::from(matches!(cfg.str_of("user"), Some("ro" | "read_only")))]; let transport = format!(r#"{{"kind":"plugin","target":{}}}"#, quote(&def.module)); let priority = cfg.u64_of("priority").and_then(|p| u16::try_from(p).ok()); let is_global = def.global || doc.seq_of("global_hooks").is_some_and(|a| a.iter().any(|x| x.as_str() == Some(name))); let atts = hook_attachments(doc, name); format!(r#"{{"name":{},"kind":"{}","transport":{transport},"prompt":"{prompt}","user":"{user}","priority":{},"on_error":"{on_error}","on_empty":{},"signals":[{}],"timeout_ms":{},"settings_keys":[{}],"global":{is_global},"default":{},"phase":[{}],"fires_at":[{}],"groups":[{}],"attachments":[{}]}}"#, quote(name), if def.tap { "tap" } else { "gate" }, priority.unwrap_or(0), crate::opt_quote(cfg.str_of("on_empty")), crate::quoted_join(&strs_of(cfg.get("signals"))), def.timeout_ms, settings_keys_json(cfg), cfg.bool_of("default").unwrap_or(false), crate::quoted_join(&phase), crate::quoted_join(&fires_at), crate::quoted_join(&strs_of(cfg.get("groups"))), atts) }
    #[cfg(test)]
    pub(crate) fn hook_item_json(name: &str, cfg: &Value) -> String { hook_item_json_in(name, cfg, &Value::Null) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_listing_names_each_instance_by_its_image() {
        let instances = vec![
            Instance {
                kind: "store",
                id: "store".into(),
                plugin: "busbar-store-memory".into(),
                version: "1.6.0".into(),
            },
            Instance {
                kind: "transport",
                id: "busbar-transport-http".into(),
                plugin: "busbar-transport-http".into(),
                version: "1.6.0".into(),
            },
        ];
        let listed = kinds(
            &instances,
            &[],
            None,
            &Value::Null,
            7_000,
            "GET",
            "/kinds/transport/instances",
            "",
        )
        .expect("a kinds route");
        assert_eq!(listed.status, 200);
        assert!(
            listed.body.contains(r#""id":"busbar-transport-http""#),
            "{}",
            listed.body
        );
        assert!(
            !listed.body.contains("busbar-store-memory"),
            "{}",
            listed.body
        );
        let stores = kinds(
            &instances,
            &[],
            None,
            &Value::Null,
            7_000,
            "GET",
            "/kinds/store/instances",
            "",
        )
        .expect("a kinds route");
        assert!(
            stores.body.contains(r#""name":"busbar-store-memory""#),
            "{}",
            stores.body
        );
        assert!(stores.body.contains(r#""since":7,"#), "{}", stores.body);
        assert_eq!(
            kinds(
                &instances,
                &[],
                None,
                &Value::Null,
                0,
                "GET",
                "/kinds/nope/instances",
                ""
            )
            .map(|a| a.status),
            Some(404)
        );
        assert!(kinds(&instances, &[], None, &Value::Null, 0, "GET", "/keys", "").is_none());
    }

    #[test]
    fn fix1_a_patch_over_the_operation_cap_is_refused_before_its_pointers_are_judged() {
        let mut ptrs: Vec<Value> = (0..OVERLAY_MAX_OPS)
            .map(|i| Value::Text(format!("/k{i}")))
            .collect();
        ptrs.push(Value::Text(format!("/k{}/x", OVERLAY_MAX_OPS - 1)));
        let patch = Value::Map(vec![(Value::Text("remove".into()), Value::Array(ptrs))]);
        let mut doc = Value::Map(Vec::new());
        let refused =
            apply_pointer_patch(&mut doc, &patch, false, None, None, &[], (false, false), 1)
                .expect_err("over the cap");
        let why = refused.refusal.map(|r| r.1).unwrap_or_default();
        assert!(why.contains("4096 operations limit"), "{why}");
    }

    #[test]
    fn mixed_index_and_name_removals_are_totally_ordered() {
        let names = ["2", "2a", "30", "3", "x", "10", "1b"];
        let mut rows: Vec<(Value, Value)> = Vec::new();
        for i in 0..64 {
            for name in names {
                rows.push((Value::Text(format!("{name}{i}")), Value::Null));
            }
        }
        let gone = rows
            .iter()
            .filter_map(|(k, _)| k.as_str())
            .map(|k| Value::Text(format!("/{k}")))
            .collect();
        let patch = Value::Map(vec![(Value::Text("remove".into()), Value::Array(gone))]);
        let mut doc = Value::Map(rows);
        assert!(
            apply_pointer_patch(&mut doc, &patch, false, None, None, &[], (false, false), 1)
                .expect("removes every key")
        );
        assert_eq!(to_json(&doc), "{}");
    }

    #[test]
    fn chain_names_follow_the_chain() {
        assert_eq!(
            names(&Chain(vec![Link::Keys, Link::Anonymous])),
            ["keys", "anonymous"]
        );
        assert_eq!(
            strings(&[String::from("a"), String::from("b\"")]),
            r#"["a","b\""]"#
        );
    }

    #[test]
    fn reload_refuses_restart_only_keys_with_409_and_keeps_live_config() {
        let dir = std::env::temp_dir().join(format!(
            "busbar-admin-reload-409-{}-{}",
            std::process::id(),
            busbar_crypto::u64().unwrap_or(1)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let cfg = dir.join("config.yaml");
        let base = concat!(
            "config_version: 1\n",
            "listen: \"127.0.0.1:8080\"\n",
            "admin_listen: \"127.0.0.1:8081\"\n",
            "admin_require_mtls: true\n",
            "store:\n  module: memory\n  settings: {}\n",
            "plugins:\n  enabled: false\n  dir: \"/tmp/busbar-plugins-a\"\n",
            "auth:\n  chain: [anonymous]\n  admin_auth: [anonymous]\n",
            "log: info\n",
        );
        std::fs::write(&cfg, base).expect("write base config");
        let settled = busbar_config::load(&cfg, None).expect("base config settles");
        let node = Arc::new(busbar_engine::Node::default());
        let admin = Admin::new(
            Arc::clone(&node),
            Chain(vec![Link::Anonymous]),
            &settled,
            "1.6.0",
            false,
        )
        .reloading(cfg.clone(), None)
        .rebuilding(|_| {
            Ok((
                Vec::new(),
                Chain(vec![Link::Anonymous]),
                Chain(vec![Link::Anonymous]),
            ))
        });

        let rt = busbar_host::rt::current_thread().expect("tokio runtime");

        let cases = [
            (
                "store module",
                base.replace(
                    "store:\n  module: memory\n  settings: {}\n",
                    "store:\n  module: sqlite\n  settings: {db_path: \"/tmp/a.db\"}\n",
                ),
            ),
            (
                "store settings",
                base.replace(
                    "store:\n  module: memory\n  settings: {}\n",
                    "store:\n  module: memory\n  settings: {max_keys: 10}\n",
                ),
            ),
            (
                "listen",
                base.replace("listen: \"127.0.0.1:8080\"", "listen: \"127.0.0.1:9080\""),
            ),
            (
                "admin_listen",
                base.replace(
                    "admin_listen: \"127.0.0.1:8081\"",
                    "admin_listen: \"127.0.0.1:9081\"",
                ),
            ),
            (
                "tls",
                format!(
                    "{base}tls:\n  cert: {{file: \"/tmp/c.pem\"}}\n  key: {{file: \"/tmp/k.pem\"}}\n"
                ),
            ),
            (
                "admin_tls",
                format!(
                    "{base}admin_tls:\n  cert: {{file: \"/tmp/c.pem\"}}\n  key: {{file: \"/tmp/k.pem\"}}\n  client_ca: {{file: \"/tmp/ca.pem\"}}\n"
                ),
            ),
            (
                "admin_require_mtls",
                base.replace("admin_require_mtls: true", "admin_require_mtls: false"),
            ),
            (
                "plugins enabled",
                base.replace("enabled: false", "enabled: true"),
            ),
            (
                "plugins dir",
                base.replace("/tmp/busbar-plugins-a", "/tmp/busbar-plugins-b"),
            ),
            (
                "issuer",
                format!("{base}issuer:\n  access_token_ttl_secs: 300\n"),
            ),
        ];

        for (label, candidate) in cases {
            std::fs::write(&cfg, &candidate).expect("write candidate");
            let answer = rt.block_on(admin.reload(None));
            assert_eq!(
                answer.status, 409,
                "changing {label} on reload must return 409 restart_required, got {} {}",
                answer.status, answer.body
            );
            assert_eq!(
                answer.refusal.as_ref().map(|r| r.0),
                Some("restart_required"),
                "changing {label} must return restart_required code, got {:?}",
                answer.refusal
            );
            assert_eq!(
                admin.live().source.0,
                base,
                "failed reload for {label} must leave live config intact"
            );
        }

        // Safe hot-reloadable change (log level + groups) still succeeds with 200.
        let safe = format!("{base}groups:\n  team-a: {{}}\n").replace("log: info", "log: debug");
        std::fs::write(&cfg, &safe).expect("write safe config");
        let ok = rt.block_on(admin.reload(None));
        assert_eq!(
            ok.status, 200,
            "safe reload must succeed, got {} {}",
            ok.status, ok.body
        );
        assert!(admin.live().source.0.contains("team-a"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn root_settings_contradiction_pointer_arrays_and_etag_strength_are_enforced() {
        // M23: contradictory authored root_settings must fail closed while matching root_settings passes.
        let cfg =
            r#"{"config_version":1,"listen":"127.0.0.1:8080","auth":{"chain":["anonymous"]}}"#;
        let bad_rs = yaml::from_str::<Value>(r#"{"listen":"127.0.0.1:9090"}"#).expect("rs");
        assert!(
            validate_root_settings(&bad_rs, cfg, "").is_err(),
            "contradictory listener must be rejected"
        );
        let ok_rs = yaml::from_str::<Value>(r#"{"listen":"127.0.0.1:8080"}"#).expect("rs");
        assert!(validate_root_settings(&ok_rs, cfg, "").is_ok());

        // M27: JSON Pointer array semantics (leaf edit preserving hidden tags, `-` append, descending removal, overlap refusal).
        let mut doc = yaml::from_str::<Value>(
            r#"{"pools":{"west":{"members":[{"model":"a","weight":1,"tags":{"secret":"keep"}},{"model":"b","weight":2},{"model":"c","weight":3}]}}}"#,
        ).expect("doc");
        let patch = yaml::from_str::<Value>(
            r#"{"set":{"/pools/west/members/0/weight":5,"/pools/west/members/-":{"model":"d","weight":4}},"remove":["/pools/west/members/1","/pools/west/members/2"]}"#,
        ).expect("patch");
        assert!(
            apply_pointer_patch(&mut doc, &patch, false, None, None, &[], (false, false), 1)
                .expect("valid array patch")
        );
        let out = to_json(&doc);
        assert!(
            out.contains(r#""weight":5"#) && out.contains(r#""secret":"keep""#),
            "leaf edit must preserve hidden fields: {out}"
        );
        assert!(
            out.contains(r#""model":"d""#)
                && !out.contains(r#""model":"b""#)
                && !out.contains(r#""model":"c""#),
            "append + descending removal: {out}"
        );
        // Snapshot validation: appending `-` and removing newly appended index `/2` in one request on a 2-element array must fail.
        let bad_snap = yaml::from_str::<Value>(
            r#"{"set":{"/pools/west/members/-":{"model":"e"}},"remove":["/pools/west/members/2"]}"#,
        )
        .expect("bs");
        assert!(apply_pointer_patch(
            &mut doc,
            &bad_snap,
            false,
            None,
            None,
            &[],
            (false, false),
            1
        )
        .is_err());
        // Parent/child overlap, shadowed root edit, and non-canonical array indices must be rejected.
        let overlap = yaml::from_str::<Value>(
            r#"{"set":{"/pools/west":{}}, "remove":["/pools/west/members"]}"#,
        )
        .expect("ov");
        assert!(apply_pointer_patch(
            &mut doc,
            &overlap,
            false,
            None,
            None,
            &[],
            (false, false),
            1
        )
        .is_err());
        let bad_idx =
            yaml::from_str::<Value>(r#"{"set":{"/pools/west/members/01/weight":9}}"#).expect("bi");
        assert!(apply_pointer_patch(
            &mut doc,
            &bad_idx,
            false,
            None,
            None,
            &[],
            (false, false),
            1
        )
        .is_err());
        let shadow = yaml::from_str::<Value>(r#"{"listen":"127.0.0.1:8080"}"#).expect("sh");
        let shad_patch =
            yaml::from_str::<Value>(r#"{"set":{"/listen":"127.0.0.1:9090"}}"#).expect("sp");
        assert_eq!(
            apply_pointer_patch(
                &mut doc,
                &shad_patch,
                false,
                Some(&shadow),
                None,
                &[],
                (false, false),
                1
            )
            .expect_err("shadowed")
            .status,
            409
        );
        // Strong If-Match rejects weak W/ prefix.
        assert_eq!(
            crate::check_etag(Some("W/\"dep.1\""), true, "config", || Some(
                "\"dep.1\"".into()
            ))
            .expect_err("weak etag")
            .status,
            400
        );
    }
}

#[cfg(test)]
#[path = "control_tests.rs"]
mod control_tests;
