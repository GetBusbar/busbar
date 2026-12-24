// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The closed-key table: every key core reads in its own blocks, and the type each must have. A key that is not here,
//! or a value of another type, is refused by name; the readers' defaults stand only for a key that is absent or null.

use busbar_plugin_sdk::yaml::prelude::*;

use crate::load::{coded, DocExt as _};

/// One row per block: its path (`*`: every entry of the map), then its keys. A key's `:` suffix is its type (`b` a
/// boolean, `n` a whole number, `t` text, `l` a list of text, `m` a mapping); a key without one is judged by its reader.
const BLOCKS: &str = "\
limits max_keys_per_principal max_auto_provisioned_groups upstream_request_timeout_secs:n idle_conn_timeout_secs:n idle_conns_per_host:n max_idle_per_host:n hard_down_cooldown_secs:n tls_handshake_timeout_secs request_body_read_timeout_secs:n max_honored_retry_after_secs:n upstream_error_body_max_bytes:n caller_watch_reauth_s:n plane_watch_lines:n watch_memory_bytes:n request_body_max_bytes:n max_inbound_concurrent:n default_max_tokens:n reasoning_effort_budgets:m
limits.reasoning_effort_budgets minimal:n low:n medium:n high:n
health default_probe_interval_secs:n default_probe_timeout_secs:n
routing default_policy_timeout_ms:n
security blocked_metadata_hosts allow_metadata_hosts allow_all_metadata:b
store module:t settings:m private_reach:l insecure_transport
secrets.* module:t settings:m cache_ttl_s:n cache_ttl_secs:n private_reach:l insecure_transport
export.* module:t settings:m streams fields durable:b uninstalled private_reach:l insecure_transport
identity-providers.* module:t settings:m token max_admin_scope browser_login issued_kinds:l provisioning private_reach:l insecure_transport
identity-providers.*.provisioning enabled:b max_subjects:n max_groups:n mass_deprovision_guard:m
identity-providers.*.provisioning.mass_deprovision_guard max_deprovisions:n window_secs:n
identity-providers.*.browser_login client_id:t client_secret max_failures failure_window
outbound block_private_addresses:b proxy_resolution http1_only:b h2_prior_knowledge:b tls
plugins enabled:b dir:t trust:m min_versions:m fetch breakers:m
plugins.trust publishers allow_untrusted:b allow_unsigned:b allow_third_party:b fips_strict:b
telemetry enabled:b retention_seconds:n max_lane_series:n response_headers:m
telemetry.response_headers server_timing:b route_policy:b strict_transport_security content_type_options
shutdown deregister_delay
audit to:t seal_every:n
advanced usage_flush_interval_ms:n worker_threads:n wait_for_commit:b response_headers:m rate_sweep_interval allow_destinations shutdown trusted_proxies forwarded_header block_private_addresses proxy_resolution upstream_http1_only upstream_h2_prior_knowledge tls
auth unknown_key_refresh_s:n require_if_match:b signing_key signing_keys_verify_only chain admin_auth role_bindings:m key_ttl policy:m login_limits verdict_cache outbound one_time_tokens
auth.policy self_mint:b max_ttl binding_modes mint_ceilings delegated_mint:m
auth.policy.mint_ceilings.* max_ttl binding_modes allow_caller_credential allowed_*
auth.policy.delegated_mint enabled:b principals:m max_ttl max_depth require_ceiling:b max_ceiling_micros:n rate:m instances:m
auth.policy.delegated_mint.principals groups:l labels ids:l
auth.policy.delegated_mint.rate max:n window
auth.role_bindings.*.* group:t admin_scope verbs allow_caller_credential:l allowed_*:l
groups.* parent enabled limits child_default
groups.*.child_default limits";

/// Settings the grammar documents and this release does not act on: `path|value it may still state|what to do`.
const NOT_AVAILABLE: &str = "\
auth.login_limits||hosted sign-in and the admin API run their built-in limits
client_address||a client is told apart by its socket address; set the address at the proxy that fronts busbar
plugins.breakers||a plugin instance's breaker is fixed and takes no settings
pricing||price a plane under its own `rate_card` and `fees`
advanced.wait_for_commit|false|an answer is released before its audit line is committed
outbound.http1_only|false|the HTTP transport chooses the protocol
outbound.h2_prior_knowledge|false|the HTTP transport chooses the protocol
outbound.proxy_resolution|local|the engine resolves and judges every destination itself";

/// The keys older documents wrote under `advanced:`, each with the block and key that took it over.
const MOVED: &str = "\
block_private_addresses outbound block_private_addresses
tls outbound tls
response_headers telemetry response_headers
shutdown.deregister_delay shutdown deregister_delay";
/// The `advanced:` keys that stopped being settings.
const REMOVED: &str =
    "rate_sweep_interval allow_destinations trusted_proxies forwarded_header proxy_resolution \
    upstream_http1_only upstream_h2_prior_knowledge";

impl_one! {
    /// What a value of type `kind` is asked to be, or `None` when `value` is one.
    fn mistyped(kind: &str, value: &Value) -> Option<&'static str> {
        let (fits, expected) = match kind {
            "b" => (value.as_bool().is_some(), "true or false"),
            "n" => (value.as_u64().is_some(), "a whole number"),
            "t" => (value.as_str().is_some(), "text; quote numbers"),
            "l" => (crate::load::all_text(value), "a list of text"),
            "m" => (value.is_mapping(), "a mapping"),
            _ => (true, ""),
        };
        (!fits).then_some(expected)
    }
    /// Every node of `doc` at `path`, with its own spelled-out path.
    fn nodes<'v>(doc: &'v Value, path: &str) -> Vec<(String, &'v Value)> {
        let mut at = vec![(String::new(), doc)];
        for step in path.split('.') {
            let down = |(above, node): (String, &'v Value)| node.pairs().iter().filter_map(move |(key, value)| { let key = key.as_str().filter(|key| step == "*" || step == *key)?; Some((if above.is_empty() { key.to_owned() } else { format!("{above}.{key}") }, value)) }).collect::<Vec<_>>();
            at = at.into_iter().flat_map(down).collect();
        }
        at
    }
    /// Refuses every unknown key and mistyped value of [`BLOCKS`].
    pub(crate) fn judge(doc: &Value, out: &mut Vec<String>) {
        for block in BLOCKS.lines() {
            let (path, keys) = block.split_once(' ').unwrap_or((block, ""));
            let row: Vec<(&str, &str)> = keys.split(' ').map(|key| key.split_once(':').unwrap_or((key, ""))).collect();
            for (at, node) in nodes(doc, path) {
                if node.is_null() || (path.ends_with("provisioning") && node.as_bool().is_some()) { continue; }
                if !node.is_mapping() { out.push(coded(3129, format!("{at} must be a mapping"))); }
                for (key, value) in node.pairs() {
                    let key = key.as_str().unwrap_or("<a key that is not text>");
                    let known = row.iter().find(|(name, _)| name.strip_suffix('*').map_or(*name == key, |stem| key.starts_with(stem)));
                    let Some((_, kind)) = known else { let names: Vec<String> = row.iter().map(|(n, _)| format!("`{n}`")).collect(); out.push(format!("{at}: unknown field `{key}`, expected one of {}", names.join(", "))); continue; };
                    out.extend(mistyped(kind, value).filter(|_| !value.is_null()).map(|asked| format!("{at}.{key} must be {asked}")));
                }
            }
        }
        not_available(doc, out);
    }
    /// Refuses every setting of [`NOT_AVAILABLE`] that states more than its inert value (a list of one says what its entry says).
    fn not_available(doc: &Value, out: &mut Vec<String>) {
        for row in NOT_AVAILABLE.lines() {
            let mut fields = row.splitn(3, '|');
            let (Some(path), Some(inert), Some(instead)) = (fields.next(), fields.next(), fields.next()) else { continue; };
            for (at, value) in nodes(doc, path) {
                let one = match value.items() { [only] => only, _ => value };
                let stated = one.as_bool().map(|b| b.to_string()).or_else(|| one.as_str().map(str::to_owned));
                if value.is_null() || stated.is_some_and(|stated| stated == inert) { continue; }
                out.push(coded(3171, format!("{at} is not available in this release and would do nothing: {instead}. Remove it")));
            }
        }
    }
    /// `doc` with each old `advanced:` key's value carried to the key that took it over (which wins when it is written too), and
    /// one warning line per old key.
    pub(crate) fn carried(doc: &Value) -> (Value, Vec<String>) {
        let (mut doc, mut said) = (doc.clone(), Vec::new());
        let Some(advanced) = doc.get("advanced").cloned().filter(Value::is_mapping) else { return (doc, said); };
        for row in MOVED.lines() {
            let mut words = row.split(' ');
            let (Some(old), Some(block), Some(key)) = (words.next(), words.next(), words.next()) else { continue; };
            let Some((_, value)) = nodes(&advanced, old).pop().filter(|(_, v)| !v.is_null()) else { continue; };
            carry(&mut doc, block, key, value);
            said.push(format!("warning: advanced.{old} moved to {block}.{key}; its value is read there (a value written at the new key wins). Move it"));
        }
        for key in REMOVED.split(' ').filter(|key| advanced.get(key).is_some()) { said.push(format!("warning: advanced.{key} is no longer a setting and is ignored. Remove it")); }
        (doc, said)
    }
    /// Sets `<block>.<key>` to `value` where it is unset; two mappings merge key by key, the one written there winning.
    fn carry(doc: &mut Value, block: &str, key: &str, value: &Value) {
        let Value::Map(root) = doc else { return };
        if root.get_key(block).is_none_or(Value::is_null) { root.insert_key(Value::Text(block.to_owned()), Value::Map(Vec::new())); }
        let Some(Value::Map(home)) = root.get_key_mut(block) else { return };
        match home.get_key_mut(key) {
            Some(Value::Map(new)) => for (name, old) in value.pairs() { if !new.iter().any(|(n, _)| n == name) { new.push((name.clone(), old.clone())); } },
            Some(new) if !new.is_null() => {}
            _ => { home.insert_key(Value::Text(key.to_owned()), value.clone()); }
        }
    }
}
