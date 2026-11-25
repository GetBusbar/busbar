// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! 1d, the 1.5.5 -> 1 step's own passes over core's sections (MIGRATE-ON-BOOT §A7 "STEPS[0],
//! enumerated"): each converts a shape v1.5.5 ran and 1.6.0 reads differently. They work on R, the
//! template tree, and decide on I, the interpolated twin, where 1.5.5 decided on resolved values
//! (§A3 1t). `module:` values and settings bags are left as written: plugins own them (step 2).
//!
//! Not here, by the dead-pass rule: nothing converts a marker's input (1a refuses it) or a section a
//! plane owns (its plane's own `migrate`). 1.5.5 had no section for any plane but the one it ran, and no
//! `transport:` or `trust:` section, so no pass converts one.

use busbar_contract::yaml::{MappingExt, Pairs, Value, ValueExt};

use crate::templates::{computed, is_template};
use crate::{Facts, Refusal};

/// The cache-write TTL units: slices of a cache write, so a migrated rate card prices them at the
/// entry's write rate, its `cache_write_utok` as [`convert_by_protocol`] converted it for the lane's
/// 1.5.5 protocol (else `input_utok`, for a document no legacy plane prices).
const WRITE_TIER_UNITS: [&str; 2] = ["cache_write_30m", "cache_write_12h"];

/// What 1.5.5 billed an open unit at: nothing. 0 keeps it.
const UNPRICED_RATE: i32 = 0;

/// The passes, in dev's order (`migrate_1_6::migrate`).
pub(crate) fn run(
    root: &mut Pairs,
    resolved: &Value,
    catalog: &Value,
    facts: &Facts,
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
    // The carve-out check is first, after the overlay fold (`steps::v0`): its warning leads the
    // 1d lines and sees the document as the operator wrote it.
    retire_metadata_carve_outs(root, report);
    migrate_plugin_trust(root, resolved, report)?;
    drop_overlay_selector(root, report);
    move_login_client_to_settings(root, report)?;
    // `advanced.response_headers.route_policy` (true or false) is carried as written (owner, UD-34):
    // 1.6.0 reads it, and core moves the block to `telemetry.response_headers` at load.
    carry_worker_threads(root, resolved, report);
    convert_by_protocol(root, resolved, catalog, facts, report)?;
    drop_hostless_metadata_entries(root, resolved, report);
    price_open_units(root, facts, report)?;
    // One predicate for every 1.5.5 spelling of the empty chain (no `auth:`, a bare `chain:`,
    // `chain: []`): the same open relay. The caller-credential grant follows only a passthrough member.
    let wrote_absent = write_absent_auth(root, resolved, report);
    let wrote_empty = open_empty_chain(root, resolved, report);
    let opened = (wrote_absent || wrote_empty) && has_passthrough_member(resolved);
    let grant = group_grant(facts);
    bind_ungoverned_principals(
        root,
        grant
            .as_ref()
            .map(|(field, kind)| (field.as_str(), kind.as_str())),
        opened,
        report,
    );
    keep_group_reach(
        root,
        grant.as_ref().map(|(field, _)| field.as_str()),
        report,
    );
    crate::former_builtins::carry_exporters(
        root,
        resolved,
        &facts.moves.installed_exporters,
        report,
    );
    crate::former_builtins::report_plugins(resolved, facts.moves.modules.as_deref(), report);
    Ok(())
}

/// Replace old opt-ins only when both grant the same permission. Validate before any mutation,
/// so an ambiguous trust decision or unscoped publisher leaves the input intact.
fn migrate_plugin_trust(
    root: &mut Pairs,
    resolved: &Value,
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
    let trust = resolved.at("plugins").at("trust");
    let Some(policy) = trust.as_mapping() else {
        return Ok(());
    };
    if let Some(publishers) = trust.at("publishers").as_sequence() {
        for publisher in publishers {
            if publisher.get("public_key").is_some()
                || publisher.get("plugins").is_none()
                || publisher.get("keys").is_none()
            {
                return Err(Refusal::Config(
                    "plugins.trust.publishers requires explicit plugin scope: use {name: vendor, plugins: [exact-plugin-name], keys: [{public_key: <existing-hex-key>, revoked: false}]}; no wildcard scope is inferred".into(),
                ));
            }
        }
    }
    let has_old = policy.contains_key("allow_unsigned") || policy.contains_key("allow_third_party");
    if !has_old {
        return Ok(());
    }
    if policy.contains_key("allow_untrusted") {
        return Err(Refusal::Config("plugins.trust mixes obsolete allow_unsigned/allow_third_party with allow_untrusted; remove the old fields and explicitly decide allow_untrusted".into()));
    }
    let read_flag = |name: &str| -> Result<bool, Refusal> {
        match policy.get_key(name) {
            None => Ok(false),
            Some(value) => value.as_bool().ok_or_else(|| Refusal::Config(format!("plugins.trust.{name} must resolve to a boolean; explicitly decide allow_untrusted"))),
        }
    };
    let unsigned = read_flag("allow_unsigned")?;
    let third_party = read_flag("allow_third_party")?;
    if unsigned != third_party {
        return Err(Refusal::Config("plugins.trust has exactly one old opt-in enabled; the combined permission would broaden intent. Replace both old fields with an explicit allow_untrusted decision".into()));
    }
    let Some(plugins) = mapping_mut(root, "plugins") else {
        return Ok(());
    };
    let Some(policy) = mapping_mut(plugins, "trust") else {
        return Ok(());
    };
    remove_kept(policy, "allow_unsigned");
    remove_kept(policy, "allow_third_party");
    policy.insert_key("allow_untrusted", Value::from(unsigned));
    report.push(format!("plugins.trust.allow_unsigned/allow_third_party replaced with allow_untrusted: {unsigned}; invalid known-publisher signatures, revoked keys and integrity failures always refuse"));
    Ok(())
}

/// Remove `key`, keeping the order of the rest (the patch writer never reorders an entry).
pub(crate) fn remove_kept(m: &mut Pairs, key: &str) -> Option<Value> {
    let at = m.iter().position(|(k, _)| k.as_str() == Some(key))?;
    Some(m.remove(at).1)
}

fn mapping_mut<'a>(m: &'a mut Pairs, key: &str) -> Option<&'a mut Pairs> {
    match m.get_key_mut(key) {
        Some(Value::Map(inner)) => Some(inner),
        _ => None,
    }
}

/// The 1.5.5 login client keys under `identity-providers.<name>.browser_login`.
const LOGIN_CLIENT_KEYS: [&str; 2] = ["client_id", "client_secret"];

/// 1.5.5's hosted-login client credentials (`identity-providers.<name>.browser_login.client_id` /
/// `.client_secret`) are the auth instance's own settings in 1.6.0 (KR-I9): core keeps no login
/// client key. Each moves, as written (a secret stays the same reference, never resolved), into the
/// definition's `settings`; the `browser_login` block stays, since its presence is the hosted-login
/// button. A `settings` key of the same name that already holds the same value is kept; one that
/// holds a different value is refused, naming the definition and the key, never a value, because
/// either choice would silently change which client signs in.
fn move_login_client_to_settings(
    root: &mut Pairs,
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
    let Some(defs) = mapping_mut(root, "identity-providers") else {
        return Ok(());
    };
    for (name, def) in defs.iter_mut() {
        let Value::Map(def) = def else {
            continue;
        };
        let name = name.as_str().unwrap_or_default();
        let Some(login) = mapping_mut(def, "browser_login") else {
            continue;
        };
        let moving: Vec<(&str, Value)> = LOGIN_CLIENT_KEYS
            .iter()
            .filter_map(|key| login.get_key(*key).map(|value| (*key, value.clone())))
            .collect();
        if moving.is_empty() {
            continue;
        }
        if let Some(settings) = def.get_key("settings") {
            if !settings.is_null() && settings.as_mapping().is_none() {
                return Err(Refusal::Config(format!(
                    "identity-providers.{name}.settings must be a mapping to receive the login \
                     client keys that 1.6.0 reads there"
                )));
            }
            for (key, value) in &moving {
                if settings.get(*key).is_some_and(|held| held != value) {
                    return Err(Refusal::Config(format!(
                        "identity-providers.{name}: browser_login.{key} and settings.{key} differ; \
                         1.6.0 reads the login client only from settings: keep one value under \
                         settings.{key} and remove browser_login.{key}"
                    )));
                }
            }
        }
        if let Some(login) = mapping_mut(def, "browser_login") {
            for key in LOGIN_CLIENT_KEYS {
                remove_kept(login, key);
            }
        }
        if def.get_key("settings").is_some_and(Value::is_null) {
            def.insert_key("settings", Value::Map(Pairs::new()));
        }
        let Value::Map(settings) =
            def.entry_or_insert_with("settings", || Value::Map(Pairs::new()))
        else {
            continue;
        };
        for (key, value) in moving {
            report.push(format!(
                "identity-providers.{name}.browser_login.{key} moved to \
                 identity-providers.{name}.settings.{key}: the login client is the auth \
                 instance's own setting in 1.6.0"
            ));
            if !settings.contains_key(key) {
                settings.insert_key(key, value);
            }
        }
    }
    Ok(())
}

/// `config.overlay` selected 1.5.5's overlay file; the fold (1b, 1c) has read it by now, and 1.6.0
/// keeps config in config.yaml and the store.
fn drop_overlay_selector(root: &mut Pairs, report: &mut Vec<String>) {
    if let Some(config) = mapping_mut(root, "config") {
        if remove_kept(config, "overlay").is_some() {
            report.push(
                "config.overlay removed; current management uses config.locked and the configured \
                 Store"
                    .into(),
            );
        }
    }
}

/// `advanced.worker_threads` is carried unchanged: 1.6.0 reads a positive count as 1.5.5 did. The
/// one value 1.5.5 ran differently is `0`, which it warned about and ignored (running the default
/// count) and 1.6.0 refuses; it is removed and reported, so the default count runs as before.
/// Decided on the resolved value (a `${WORKERS}` that resolves to 0 is the same value).
fn carry_worker_threads(root: &mut Pairs, resolved: &Value, report: &mut Vec<String>) {
    if resolved.at("advanced").at("worker_threads").as_u64() != Some(0) {
        return;
    }
    if let Some(advanced) = mapping_mut(root, "advanced") {
        if remove_kept(advanced, "worker_threads").is_some() {
            report.push(
                "advanced.worker_threads: 0 removed (1.5.5 ignored it and ran the default worker \
                 count; 1.6.0 refuses 0); the default count, one data worker per CPU core the \
                 process may use, runs as before"
                    .into(),
            );
        }
    }
}

/// The 1.5.5 rate card entry's fields (v1.5.5 crates/busbar/src/config/mod.rs:3274-3283,
/// `RateEntryCfg`, `deny_unknown_fields`: exactly these four), in its order. 1.5.5 config words the
/// upgrade reads; what each converts to is the legacy plane's (`D_LEGACY_CLASS`).
const RATE_FIELDS_1_5_5: [&str; 4] = [
    "input_utok",
    "output_utok",
    "cache_read_utok",
    "cache_write_utok",
];

/// Whether `source` needs the lanes' 1.5.5 protocols read (and so the providers catalog): a plane
/// declares the legacy names and the 1.5.5 root rate card holds a lane.
pub(crate) fn reads_protocols(resolved: &Value, facts: &Facts) -> bool {
    facts.moves.legacy.is_some()
        && resolved
            .at("rate_card")
            .as_mapping()
            .is_some_and(|lanes| !lanes.is_empty())
}

/// The 1.5.5 protocol of `lane`, by the 1.5.5 config words 1.5.5 resolved it from: the lane is a
/// routed entry of a section the legacy plane declares it adopts
/// ([`crate::legacy_credentials::routed_entries`]; 1.5.5 refused any other), its one `provider`,
/// and that provider's `protocol` in config.yaml, else in the catalog 1.5.5 read (v1.5.5
/// config/mod.rs `resolve`:
/// `deploy.protocol.unwrap_or(def.protocol)`). `None` when any step cannot be read.
fn lane_protocol<'v>(
    resolved: &'v Value,
    catalog: &'v Value,
    moves: &crate::moves::Moves,
    lane: &str,
) -> Option<&'v str> {
    let provider = crate::legacy_credentials::routed_entries(resolved, moves)
        .into_iter()
        .find_map(|section| section.at(lane).at("provider").as_str())?;
    resolved
        .at("providers")
        .at(provider)
        .at("protocol")
        .as_str()
        .or_else(|| catalog.at(provider).at("protocol").as_str())
}

/// A resolved 1.5.5 rate as the report shows it.
fn shown_rate(rate: Option<&Value>) -> String {
    match rate {
        None => "omitted".to_owned(),
        Some(rate) if rate.is_null() => "null".to_owned(),
        Some(rate) => exact_rate(rate).map_or_else(
            || {
                busbar_contract::yaml::to_string(rate)
                    .map(|text| text.trim_end().to_owned())
                    .unwrap_or_default()
            },
            |(_, shown)| shown,
        ),
    }
}

/// Whether a resolved 1.5.5 rate states a figure: present, not `null`, not 0. 1.5.5 billed an
/// omitted, a `null` and a `0` field alike, at 0 (v1.5.5 cost.rs `RateNanos::from_cfg`).
fn states_figure(rate: Option<&Value>) -> bool {
    rate.is_some_and(|rate| !rate.is_null() && rate.as_f64() != Some(0.0))
}

/// RULING (c) EXACT PER PROTOCOL (pm/designs/UNITS-CACHE-WRITE.md). 1.5.5 billed some tokens in a
/// different tier on different protocols (a cache write inside the input on one, its own count on
/// another), and 1.6.0 counts each class on its own. The legacy plane states, per 1.5.5 rate field
/// and 1.5.5 protocol word, the class 1.5.5 billed that field's tokens in (`D_LEGACY_CLASS` rows
/// `<field>.<protocol>`); the upgrade applies those rows and knows no protocol and no class.
///
/// For each root lane and each 1.5.5 field the plane gives a class: a field the plane qualifies by no
/// protocol is kept as written when it states a figure, and REFUSES the upgrade when omitted, `null`
/// or 0 (the plane does not say what 1.5.5 billed those tokens at: never guessed, never free). A
/// qualified field reads the lane's protocol (unreadable, or a protocol the plane names no row for:
/// REFUSED): the row names the field's own class, and the field is kept (omitted, `null` and 0 are
/// its 0); or another class, and the field takes the lane's figure for that class, as written (a
/// reference stays a reference; that field omitted, 0), since that is what 1.5.5 billed; a figure
/// the lane stated for it, which 1.5.5 never applied there, is reported with the 1.6.0 spelling
/// that applies it. One report line per lane lists every field before and after. Decided on the
/// resolved values, edited on the template tree.
fn convert_by_protocol(
    root: &mut Pairs,
    resolved: &Value,
    catalog: &Value,
    facts: &Facts,
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
    let Some(legacy) = &facts.moves.legacy else {
        return Ok(());
    };
    let Some(lanes) = resolved.at("rate_card").as_mapping() else {
        return Ok(());
    };
    let term = escape_control(&legacy.term);
    for (lane, entry) in lanes {
        let Some(lane) = lane.as_str() else { continue };
        if lane.contains(busbar_kernel::governance::PLANE_LANE_SEP) || entry.as_mapping().is_none()
        {
            // A qualified lane or a non-mapping entry is refused by the move in its own words.
            continue;
        }
        let shown_lane = escape_control(lane);
        let protocol = lane_protocol(resolved, catalog, &facts.moves, lane);
        // (field, the field whose figure it takes, or None to keep it)
        let mut plan: Vec<(&str, Option<&str>)> = Vec::new();
        let mut protocol_used = false;
        for field in RATE_FIELDS_1_5_5 {
            let Some(own) = legacy.class_of(field) else {
                continue;
            };
            let rate = entry.get(field);
            if !legacy.qualifies(field) {
                if !states_figure(rate) {
                    return Err(Refusal::Config(format!(
                        "`rate_card.{shown_lane}.{field}` is {}, and the plane `{term}` maps \
                         `{field}` to its class `{}` but states for no 1.5.5 protocol which class \
                         1.5.5 billed those tokens in (its `D_LEGACY_CLASS` rows \
                         `{field}{}<protocol>`), so this rate cannot convert exactly and is never \
                         guessed; admit the release of that plane that states them, then boot \
                         again; nothing was written",
                        shown_rate(rate),
                        escape_control(own),
                        crate::moves::PROTOCOL_QUALIFIER
                    )));
                }
                plan.push((field, None));
                continue;
            }
            protocol_used = true;
            let remedy = format!(
                "give the provider of `models.{shown_lane}` a 1.5.5 `protocol` the plane names, or \
                 remove `rate_card.{shown_lane}` from the 1.5.5 config and price the lane by hand \
                 under `{term}.rate_card.{shown_lane}.units` after the upgrade, then boot again; \
                 nothing was written"
            );
            let Some(protocol) = protocol else {
                return Err(Refusal::Config(format!(
                    "`rate_card.{shown_lane}.{field}`: the plane `{term}` converts this 1.5.5 rate by \
                     the 1.5.5 protocol of the lane, and that protocol cannot be read (`models.\
                     {shown_lane}.provider`, then that provider's `protocol` in config.yaml or the \
                     providers catalog); it is never guessed: {remedy}"
                )));
            };
            let Some(class) = legacy.on_protocol(field, protocol) else {
                return Err(Refusal::Config(format!(
                    "`rate_card.{shown_lane}.{field}`: the lane's 1.5.5 protocol is `{}`, and the \
                     plane `{term}` states no conversion of `{field}` for it, so this rate cannot \
                     convert exactly and is never guessed: {remedy}",
                    escape_control(protocol)
                )));
            };
            if class == own {
                plan.push((field, None));
                continue;
            }
            let source = RATE_FIELDS_1_5_5
                .into_iter()
                .find(|name| legacy.class_of(name) == Some(class));
            plan.push((field, Some(source.unwrap_or_default())));
        }
        if !protocol_used {
            continue;
        }
        let Some(Value::Map(fields)) =
            mapping_mut(root, "rate_card").and_then(|table| table.get_key_mut(lane))
        else {
            return Err(computed(&format!("rate_card.{lane}")));
        };
        let mut lines: Vec<String> = Vec::new();
        let mut unapplied: Vec<String> = Vec::new();
        for (field, source) in plan {
            let own = legacy.class_of(field).unwrap_or_default();
            let rate = entry.get(field);
            let before = shown_rate(rate);
            let after = match source {
                None => {
                    if states_figure(rate) {
                        before.clone()
                    } else {
                        // Omitted, `null` or 0: written 0, what 1.5.5 billed it at (the write tier
                        // units then take 0, never the input rate).
                        fields.insert_key(field, Value::from(0));
                        "0".to_owned()
                    }
                }
                Some(source) => {
                    let taken = entry.get(source);
                    let figure = if states_figure(taken) {
                        shown_rate(taken)
                    } else {
                        "0".to_owned()
                    };
                    match fields.get_key(source).cloned() {
                        Some(value) if states_figure(taken) => {
                            fields.insert_key(field, value);
                        }
                        _ => {
                            fields.insert_key(field, Value::from(0));
                        }
                    }
                    if states_figure(rate) {
                        unapplied.push(format!(
                            "WARNING rate_card.{shown_lane}.{field}: the stated {before} was never \
                             applied by 1.5.5 on the lane's protocol `{}`, which billed these \
                             tokens at `{source}` ({figure}); the upgrade converts it to {figure}, \
                             so the bill does not change. To bill them at {before} in 1.6.0, write \
                             `{term}.rate_card.{shown_lane}.units.{}: \"{before}\"` after the \
                             upgrade",
                            escape_control(protocol.unwrap_or_default()),
                            escape_control(own)
                        ));
                    }
                    figure
                }
            };
            lines.push(format!(
                "{}: {field} {before} -> {after}",
                escape_control(own)
            ));
        }
        report.push(format!(
            "rate_card.{shown_lane}: converted for the lane's 1.5.5 protocol `{}`, by the classes \
             the plane `{term}` states 1.5.5 billed each field in on it: {}",
            escape_control(protocol.unwrap_or_default()),
            lines.join(", ")
        ));
        report.extend(unapplied);
    }
    Ok(())
}

/// `security.blocked_metadata_hosts` entries that name no host matched nothing on 1.5.5, and 1.6.0
/// refuses them. Each is judged on its resolved text.
fn drop_hostless_metadata_entries(root: &mut Pairs, resolved: &Value, report: &mut Vec<String>) {
    let judged: Vec<Option<&'static str>> = resolved
        .at("security")
        .at("blocked_metadata_hosts")
        .as_sequence()
        .map(|entries| {
            entries
                .iter()
                .map(|entry| {
                    entry
                        .as_str()
                        .and_then(busbar_kernel::config_validate::metadata_entry_names_no_host)
                })
                .collect()
        })
        .unwrap_or_default();
    let Some(security) = mapping_mut(root, "security") else {
        return;
    };
    let Some(Value::Array(entries)) = security.get_key_mut("blocked_metadata_hosts") else {
        return;
    };
    if judged.len() != entries.len() {
        return;
    }
    let mut at = 0;
    entries.retain(|entry| {
        let why = judged[at];
        at += 1;
        match why {
            Some(why) => {
                let text = entry.as_str().unwrap_or("?");
                report.push(format!(
                    "security.blocked_metadata_hosts: removed entry '{text}' ({why}); it never \
                     matched any destination on 1.5.5, and 1.6.0 refuses a list entry that names \
                     no usable host, so removing it changes nothing that was blocked or allowed"
                ));
                false
            }
            None => true,
        }
    });
}

/// The 1.5.5 cloud-metadata carve-outs, retired in 1.6.0 (BUSBAR-3136): `security.allow_metadata_hosts`,
/// `security.allow_all_metadata` and each provider's `allow_metadata_hosts` are removed, whatever
/// they hold (owner-signed: removal plus a warning, not a refusal). ONE BUSBAR-3411 line names every
/// removed path, built from the template tree with control characters escaped, and never an entry's
/// value: cloud metadata is refused for every outbound connection, so a destination one reached is
/// now refused.
fn retire_metadata_carve_outs(root: &mut Pairs, report: &mut Vec<String>) {
    const CODE: busbar_contract::diagnostic::Banner =
        busbar_kernel::diagnostics::MIGRATE_METADATA_CARVE_OUT_REMOVED.banner();
    let mut paths: Vec<String> = Vec::new();
    if let Some(security) = mapping_mut(root, "security") {
        for key in ["allow_metadata_hosts", "allow_all_metadata"] {
            if remove_kept(security, key).is_some() {
                paths.push(format!("security.{key}"));
            }
        }
    }
    if let Some(providers) = mapping_mut(root, "providers") {
        for (name, provider) in providers.iter_mut() {
            let (Some(name), Value::Map(provider)) = (name.as_str(), provider) else {
                continue;
            };
            if remove_kept(provider, "allow_metadata_hosts").is_some() {
                paths.push(format!(
                    "providers.{}.allow_metadata_hosts",
                    escape_control(name)
                ));
            }
        }
    }
    if paths.is_empty() {
        return;
    }
    report.push(format!(
        "{CODE}: removed the retired cloud-metadata carve-out key(s) {}; 1.6.0 refuses cloud \
         metadata for every outbound connection and no configuration admits it, so a destination \
         they reached is now refused (use workload-identity federation for instance credentials)",
        paths.join(", ")
    ));
}

/// MIG-155-SHAPES (owner, 20 Nov: "old settings are migrated, never refused") and designer 2A's
/// ruling YAML-3.0-MOVE r3 (MATCH, 24 Nov): 1.5.5 read its data chain with `#[serde(default)]` and
/// ran an EMPTY one as the open front door (1.5.5 `config/mod.rs:680-683`, `main.rs:3057-3066`),
/// however the document spelled it ([`open_chain_spelling`]); 1.6.0 refuses each spelling (BUSBAR-8014
/// by omission, `EMPTY_CHAIN_REFUSED` for an empty list). The upgrade writes the ONE explicit
/// spelling of what 1.5.5 served, `chain: [anonymous]` (the rest of an `auth:` block kept as
/// written), and [`bind_ungoverned_principals`] then writes the binding that keeps the 1.5.5 reach
/// (`role_bindings.anonymous."*": { <group grant>: ["*"] }`). One loud BUSBAR-8014 line names the
/// spelling found, says the node still serves callers that present no credential, and how to close
/// it. Decided once, on the resolved document, as 1.5.5 decided it.
fn write_absent_auth(root: &mut Pairs, resolved: &Value, report: &mut Vec<String>) -> bool {
    const CODE: busbar_contract::diagnostic::Banner =
        busbar_kernel::diagnostics::OPEN_RELAY_NO_AUTH.banner();
    let Some(found) = open_chain_spelling(resolved) else {
        return false;
    };
    let anonymous = Value::Array(vec![Value::from("anonymous")]);
    // An `auth:` block keeps its place and every key it states; only its chain is written. Else, at
    // the position the 1.6.0 schema declares (patch writer, MIGRATE-ON-BOOT §A7), as every other
    // top-level key a pass adds: appended last, it moved the block the store step adds after it. A
    // null `auth:` the operator wrote is filled where it stands; inserting beside it would leave the
    // document with two `auth` keys.
    match root.get_key_mut("auth") {
        Some(Value::Map(auth)) => {
            auth.insert_key("chain", anonymous);
        }
        Some(slot) => *slot = Value::Map(vec![(Value::from("chain"), anonymous)]),
        None => crate::patch::schema_insert(
            root,
            "auth",
            Value::Map(vec![(Value::from("chain"), anonymous)]),
        ),
    }
    report.push(format!(
        "{CODE}: {found}: 1.5.5 ran this config as an open relay, so the upgrade wrote \
         `auth: {{ chain: [anonymous] }}` and a `role_bindings.anonymous` binding granting every \
         item, which keeps serving callers that present no credential exactly as 1.5.5 did. \
         Anyone who can reach the listener can spend the configured provider credentials: {}",
        busbar_kernel::config_validate::OPEN_RELAY_REMEDY
    ));
    true
}

/// Whether the 1.5.5 config has a passthrough member: a pool whose `upstream_credentials` is
/// `passthrough`, stated on the pool or inherited from the all-pools default `pools.upstream_credentials`
/// (a pool's own scalar replaces the default). BYOK-MODEL rule 3: only such a config gets the
/// caller-credential grant on the open relay's binding; a set added later is the operator's decision.
fn has_passthrough_member(resolved: &Value) -> bool {
    const PASSTHROUGH: &str = "passthrough";
    let Some(pools) = resolved.get("pools").and_then(|pools| pools.as_mapping()) else {
        return false;
    };
    let default = pools
        .get_key("upstream_credentials")
        .and_then(|mode| mode.as_str());
    pools.iter().any(|(name, pool)| {
        name.as_str() != Some("upstream_credentials")
            && name.as_str() != Some("hooks")
            && pool.as_mapping().is_some()
            && pool
                .get("upstream_credentials")
                .filter(|mode| !mode.is_null())
                .map_or(default, |mode| mode.as_str())
                == Some(PASSTHROUGH)
    })
}

/// 1.5.5's open front door was written `auth.chain: []` or a bare `auth.chain:` (docs/configuration.md, "`[]` =
/// open/anonymous"; its BYOK recipe, docs/protocols.md Track A, is `chain: []` with
/// `pools.upstream_credentials: passthrough`). 1.6.0 refuses an empty chain (nobody could be
/// admitted), and names the open relay `anonymous`. The upgrade writes that spelling of what 1.5.5
/// served, `auth.chain: [anonymous]`, and [`bind_ungoverned_principals`] then writes the binding that
/// keeps the 1.5.5 reach and, BYOK-MODEL rule 3, the caller-credential grant
/// (`allow_caller_credential: ["*"]`), only when the config has a passthrough member ([`has_passthrough_member`]). Only an empty data chain is converted: a chain naming any member
/// is the operator's and is kept as written, and `auth.admin_auth` is never touched. One loud
/// BUSBAR-8014 line says the node still serves every caller and how to close it. Answers whether it
/// converted.
fn open_empty_chain(root: &mut Pairs, resolved: &Value, report: &mut Vec<String>) -> bool {
    const CODE: busbar_contract::diagnostic::Banner =
        busbar_kernel::diagnostics::OPEN_RELAY_NO_AUTH.banner();
    let chain = resolved.get("auth").and_then(|auth| auth.get("chain"));
    let empty = chain.is_some_and(|chain| {
        chain.is_null()
            || chain
                .as_sequence()
                .is_some_and(|members| members.is_empty())
    });
    if !empty {
        return false;
    }
    let Some(auth) = mapping_mut(root, "auth") else {
        return false;
    };
    let anonymous = Value::Array(vec![Value::from(
        busbar_kernel::auth::native_chain::ANONYMOUS,
    )]);
    match auth.get_key_mut("chain") {
        Some(slot) => *slot = anonymous,
        None => auth.insert_key("chain", anonymous),
    }
    let (forwarded, grant) = if has_passthrough_member(resolved) {
        (
            ", and with `upstream_credentials: passthrough` forwarded the caller's own credential",
            " and every passthrough member set (`allow_caller_credential: [\"*\"]`)",
        )
    } else {
        ("", "")
    };
    report.push(format!(
        "{CODE}: `auth.chain: []`: 1.5.5 ran this config as an open relay (an empty chain admitted \
         every caller{forwarded}), and 1.6.0 refuses an empty chain, so the upgrade wrote \
         `auth: {{ chain: [anonymous] }}` and a `role_bindings.anonymous` binding granting every \
         item{grant}, which keeps \
         serving callers as 1.5.5 did. Anyone who can reach the listener can spend the configured \
         provider credentials: {}",
        busbar_kernel::config_validate::OPEN_RELAY_REMEDY
    ));
    true
}

/// The one predicate of [`write_absent_auth`]: the data chain 1.5.5 resolved is empty. `Some` names
/// the 1.5.5 spelling of it: no `auth:` block (or a null one), an `auth:` block with no `chain:`
/// (1.5.5 serde-defaulted it to empty), a bare `auth.chain:`, or `auth.chain: []`. `None`: the chain
/// names a member, or `auth` / `auth.chain` is not a shape 1.5.5 read, which the 1.6 reader refuses
/// as written.
fn open_chain_spelling(resolved: &Value) -> Option<&'static str> {
    let Some(auth) = resolved.get("auth").filter(|auth| !auth.is_null()) else {
        return Some("no `auth:` block");
    };
    if !auth.is_mapping() {
        return None;
    }
    match auth.get("chain") {
        None => Some("an `auth:` block with no `chain:`"),
        Some(chain) if chain.is_null() => Some("`auth.chain:` written with no value"),
        Some(chain) => chain
            .as_sequence()
            .filter(|members| members.is_empty())
            .map(|_| "`auth.chain: []`"),
    }
}

/// Operator text for a log line: control characters shown as escapes.
pub(crate) fn escape_control(text: &str) -> String {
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

/// Whether a 1.5.5 rate card entry states its write rate: `cache_write_utok` present and not `null`
/// (1.5.5 read a `null` as the field omitted).
fn states_write_rate(entry: &Pairs) -> bool {
    entry
        .get_key("cache_write_utok")
        .is_some_and(|rate| !rate.is_null())
}

/// A write tier's rate key and, when exact, the rate value and its rendering.
type WriteRate = (&'static str, Option<(Value, String)>);

/// The entry's cache-write rate as an exact `UnitRate` value and its rendering: `cache_write_utok`
/// when present (never falling back), else `input_utok`. `Ok(None)`: not an exact rate (the units
/// stay unpriced). A template slot refuses by 1t: the rate would be computed from it.
fn write_unit_rate(lane: &str, entry: &Pairs, missing: &[&str]) -> Result<WriteRate, Refusal> {
    let key = if states_write_rate(entry) {
        "cache_write_utok"
    } else {
        "input_utok"
    };
    let Some(source) = entry.get_key(key) else {
        return Ok((key, None));
    };
    if is_template(source) {
        let source_path = format!("rate_card.{lane}.{key}");
        let destinations = missing
            .iter()
            .map(|unit| format!("`rate_card.{lane}.units.{unit}`"))
            .collect::<Vec<_>>()
            .join(", ");
        let mut refusal = computed(&source_path);
        if let Refusal::Config(reason) = &mut refusal {
            reason.push_str(&format!(
                "; add {destinations}, each at the same rate as `{source_path}` in \
             micro-units per unit, keeping the template as a quoted decimal reference \
             (open-unit rates require an exact decimal string, not a bare float)"
            ));
        }
        return Err(refusal);
    }
    Ok((key, exact_rate(source)))
}

/// A rate card rate (micro-units per unit) as the exact `UnitRate` value the 1.6.0 rate card holds, and its
/// rendering; `None` when it is not a number the rate card can hold exactly.
pub(crate) fn exact_rate(source: &Value) -> Option<(Value, String)> {
    source
        .as_f64()
        .and_then(busbar_kernel_ledger::cost::representable_nano_rate)
        .map(busbar_kernel_ledger::cost::UnitRate::from_nanos)
        .and_then(|rate| busbar_contract::yaml::to_value(rate).ok())
        .map(|value| {
            let shown = match &value {
                Value::Text(text) => text.clone(),
                other => busbar_contract::yaml::to_string(other)
                    .map(|text| text.trim_end().to_owned())
                    .unwrap_or_default(),
            };
            (value, shown)
        })
}

/// 1.6.0 requires every billable unit of the fallback plane to be priced; a 1.5.5 lane billed the
/// open ones at nothing. Each lane gains the open units it does not price: the cache-write TTL
/// units at the lane's write rate, the rest at 0. The open units are the boot's facts (`Facts`),
/// never a plane list read here.
fn price_open_units(
    root: &mut Pairs,
    facts: &Facts,
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
    if facts.open_units.is_empty() {
        return Ok(());
    }
    let Some(table) = mapping_mut(root, "rate_card") else {
        return Ok(());
    };
    for (lane, entry) in table.iter_mut() {
        let Some(lane) = lane.as_str() else { continue };
        if lane.contains(busbar_kernel::governance::PLANE_LANE_SEP) {
            continue;
        }
        let Value::Map(entry) = entry else {
            continue;
        };
        let missing = |units: Option<&Value>, unit: &str| {
            !units
                .and_then(Value::as_mapping)
                .is_some_and(|units| units.contains_key(unit))
        };
        let (written, added): (Vec<&str>, Vec<&str>) = facts
            .open_units
            .iter()
            .map(String::as_str)
            .filter(|unit| missing(entry.get_key("units"), unit))
            .partition(|unit| WRITE_TIER_UNITS.contains(unit));
        if written.is_empty() && added.is_empty() {
            continue;
        }
        let write_rate = if written.is_empty() {
            None
        } else {
            Some(write_unit_rate(lane, entry, &written)?)
        };
        let units = entry.entry_or_insert_with("units", || Value::Map(Pairs::new()));
        let Value::Map(units) = units else {
            continue;
        };
        if let Some((source, rate)) = write_rate {
            match rate {
                Some((rate, shown)) => {
                    for unit in &written {
                        units.insert_key(*unit, rate.clone());
                    }
                    report.push(format!(
                        "rate_card.{lane}.units: added {} at {shown} (the entry's \
                         cache_write_utok, as converted for the lane's 1.5.5 protocol, else \
                         input_utok)",
                        written.join(", ")
                    ));
                }
                None => report.push(format!(
                    "rate_card.{lane}.units: {} left unpriced: {source} is not an exact rate",
                    written.join(", ")
                )),
            }
        }
        for unit in &added {
            units.insert_key(*unit, Value::from(UNPRICED_RATE));
        }
        if !added.is_empty() {
            report.push(format!(
                "rate_card.{lane}.units: added {} at 0 (1.6.0 requires every billable unit to be \
                 priced; 1.5.5 billed these units at nothing, which 0 keeps)",
                added.join(", ")
            ));
        }
    }
    Ok(())
}

/// The 1.5.5 grant a role binding and a stored key carried (1.5.5 judged no other kind): the grant
/// field of the plane that declares the 1.5.5 names ([`crate::LegacyReach`]), named by the one rule
/// that names a grant field (`allowed_<root term>`, the kernel's `grant_field_in`), and the scope kind
/// it grants; never a core literal. `None` when no installed plane declares them: no plane owns the
/// 1.5.5 member sets, so a grant would reach nothing and no pass writes one.
pub(crate) fn group_grant(facts: &Facts) -> Option<(String, String)> {
    let reach = facts.moves.reach.as_ref()?;
    let kinds = [reach.kind.as_str()];
    let field = busbar_kernel::plane_grants::grant::grant_field_in(
        [(reach.term.as_str(), &kinds[..])],
        &reach.kind,
    )?;
    Some((field, reach.kind.clone()))
}
/// The 1.6.0 spelling of "every item of the kind".
pub(crate) const EVERY: &str = "*";

/// KEY ACCESS = DENY BY DEFAULT (owner, the architecture rulings doc §7): in 1.6.0 a binding with no
/// `allowed_*` reaches nothing, and in 1.5.5 (one plane only) an omitted group grant ([`group_grant`]) was
/// every item. Each role binding that states none gains `<grant>: ["*"]`, so it reaches what it
/// reached; a stated list is kept exactly, and no other kind is written. One line names them all.
fn keep_group_reach(root: &mut Pairs, grant: Option<&str>, report: &mut Vec<String>) {
    let Some(grant) = grant else {
        return;
    };
    let Some(bindings) =
        mapping_mut(root, "auth").and_then(|auth| mapping_mut(auth, "role_bindings"))
    else {
        return;
    };
    let mut kept: Vec<String> = Vec::new();
    for (provider, roles) in bindings.iter_mut() {
        let (Some(provider), Value::Map(roles)) = (provider.as_str(), roles) else {
            continue;
        };
        for (role, binding) in roles.iter_mut() {
            let (Some(role), Value::Map(fields)) = (role.as_str(), binding) else {
                continue;
            };
            if fields.contains_key(grant) {
                continue;
            }
            fields.insert_key(grant, Value::Array(vec![Value::from(EVERY)]));
            kept.push(format!(
                "{}.\"{}\"",
                escape_control(provider),
                escape_control(role)
            ));
        }
    }
    if !kept.is_empty() {
        report.push(format!(
            "auth.role_bindings: `{grant}: [\"{EVERY}\"]` written on {} (no `{grant}` on \
             1.5.5 meant every item, and 1.6.0 grants nothing a binding does not name); review and \
             narrow them",
            kept.join(", ")
        ));
    }
}

/// 1.5.5 admitted a principal of a non-`keys` chain provider with no grant; 1.6.0 refuses one
/// (401) unless a binding grants it. Each such provider gains a `"*"` binding granting every item
/// (`<grant>: ["*"]`, [`group_grant`]: a binding that names no grant reaches nothing, the architecture
/// rulings doc §7), which keeps 1.5.5's access, unless it has one. With no grant key no plane owns
/// what 1.5.5 reached, and nothing is written.
fn bind_ungoverned_principals(
    root: &mut Pairs,
    grant: Option<(&str, &str)>,
    opened: bool,
    report: &mut Vec<String>,
) {
    let Some((grant, kind)) = grant else {
        return;
    };
    let role = busbar_kernel::config::auth::UNGOVERNED_ROLE;
    let Some(auth) = mapping_mut(root, "auth") else {
        return;
    };
    let providers: Vec<String> = match auth.get_key("chain") {
        Some(Value::Array(seq)) => seq
            .iter()
            .filter_map(|e| e.as_str().map(str::to_owned))
            .filter(|p| p != busbar_kernel::config::KEYS_MODULE)
            .collect(),
        _ => return,
    };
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
        if table.contains_key(role) {
            continue;
        }
        let had_roles = !table.is_empty();
        let mut every_item = Pairs::new();
        every_item.insert_key(grant, Value::Array(vec![Value::from(EVERY)]));
        // BYOK-MODEL rule 3: the open relay a 1.5.5 `chain: []` ran ([`open_empty_chain`]) relayed the caller's
        // own upstream key on its passthrough pools; its anonymous binding keeps that with the caller-credential
        // grant (BUSBAR-8014 says so at every boot).
        if opened && provider == busbar_kernel::auth::native_chain::ANONYMOUS {
            every_item.insert_key(
                busbar_kernel::config::auth::ALLOW_CALLER_CREDENTIAL,
                Value::Array(vec![Value::from(EVERY)]),
            );
        }
        table.insert_key(role, Value::Map(every_item));
        let who = if had_roles {
            "a principal it identifies that asserts no roles"
        } else {
            "every principal it identifies"
        };
        report.push(format!(
            "auth.role_bindings.{provider}.\"{role}\": added a binding granting every item (no \
             group, no budget). 1.5.5 admitted {who} with no grant; 1.6.0 refuses \
             such a principal (401) unless a binding grants it, and a binding that names no grant \
             reaches nothing, so this binding keeps 1.5.5's access"
        ));
        report.push(
            busbar_kernel::diagnostics::coded::migrate_ungoverned_binding_added(
                &provider, role, who, kind, grant,
            )
            .into(),
        );
    }
}

#[cfg(test)]
#[path = "tests/migrate_1_6_tests.rs"]
mod tests;
