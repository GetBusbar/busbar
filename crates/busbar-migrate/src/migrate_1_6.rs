// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! 1d, the 1.5.5 -> 1 step's own passes over core's sections (MIGRATE-ON-BOOT §A7 "STEPS[0],
//! enumerated"): each converts a shape v1.5.5 ran and 1.6.0 reads differently. They work on R, the
//! template tree, and decide on I, the interpolated twin, where 1.5.5 decided on resolved values
//! (§A3 1t). `module:` values and settings bags are left as written: plugins own them (step 2).
//!
//! Not here, by the dead-pass rule: nothing converts a marker's input (1a refuses it) or a section a
//! plane owns (its plane's own `migrate`). Two things are taken out of the 1.5.5
//! server section (`SERVER_SECTION`), both core's own: its approved item digests, which 1.6.0 keeps in core's `trust:`
//! ([`carry_item_approvals`]), and each registration's upstream credential (`token_exchange:`/`aud:`,
//! the delegated-login block), which 1.6.0 keeps as core's `auth` (`crate::upstream_auth_1_5`); the rest of the section
//! is left for the plane.

use busbar_contract::yaml::{MappingExt, Pairs, Value, ValueExt};

use crate::templates::{computed, is_template};
use crate::{Facts, Refusal};

/// The cache-write TTL units. 1.5.5 billed these tokens inside the input, never at 0, so a migrated
/// rate card prices them at the entry's write rate (its `cache_write_utok`, else `input_utok`).
const WRITE_TIER_UNITS: [&str; 2] = ["cache_write_30m", "cache_write_12h"];

/// What 1.5.5 billed an open unit at: nothing. 0 keeps it.
const UNPRICED_RATE: i32 = 0;

/// The passes, in dev's order (`migrate_1_6::migrate`).
pub(crate) fn run(
    root: &mut Pairs,
    resolved: &Value,
    facts: &Facts,
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
    // The carve-out check is first, after the overlay fold (`steps::v0`): its warning leads the
    // 1d lines and sees the document as the operator wrote it.
    retire_metadata_carve_outs(root, report);
    crate::retired_carriers::drop_retired(root, resolved, report);
    migrate_plugin_trust(root, resolved, report)?;
    carry_item_approvals(root, resolved, report);
    crate::upstream_auth_1_5::carry(root, resolved, report)?;
    drop_overlay_selector(root, report);
    move_login_client_to_settings(root, report)?;
    // `advanced.response_headers.route_policy` (true or false) is carried as written (owner, UD-34):
    // 1.6.0 reads it, and core moves the block to `telemetry.response_headers` at load.
    carry_worker_threads(root, resolved, report);
    unfold_zero_cache_write(root, resolved, report);
    drop_hostless_metadata_entries(root, resolved, report);
    price_open_units(root, facts, report)?;
    write_absent_auth(root, resolved, report);
    bind_ungoverned_principals(root, report);
    keep_group_reach(root, report);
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

/// The 1.5.5 section of upstream server registrations, and the `trust:` section key their approvals are
/// filed under in 1.6.0 (`trust.<section key>.<upstream>`, docs/configuration.md `### trust`).
const SERVER_SECTION: &str = "tools";
/// The members of a 1.5.5 `SERVER_SECTION` that are not a registration.
pub(crate) const SERVER_SECTION_MEMBERS: [&str; 6] = [
    "hooks",
    "upstream_credentials",
    "endpoint",
    "routes",
    "pools",
    "usage_observations",
];
/// A 1.5.5 registration's approved items, and each item's approved digest within it.
const ITEM_APPROVALS: &str = "tools_allow";
const ITEM_DIGEST: &str = "schema_hash";
/// A 1.5.5 registration's pin, and the out-of-band key its authenticity root is (absent: no root).
const SERVER_PIN: &str = "pin";
const SERVER_PIN_KEY: &str = "key";
/// Core's approvals section, and the item digests of one upstream's approval.
const TRUST: &str = "trust";
const TRUST_ITEMS: &str = "items";

/// 1.5.5 approved an item at `<SERVER_SECTION>.<server>.<ITEM_APPROVALS>.<item>.<ITEM_DIGEST>`; 1.6.0 keeps
/// approval in core's trust, `trust.<SERVER_SECTION>.<server>.items.<item>`, the one place core's Approve reads,
/// and the old slot is no approval. Each digest moves, as written; decided on the resolved value:
///
/// - a `sha256:` digest is filed there. An approval already held there is the operator's in core's
///   home and is kept; the 1.5.5 digest is removed and reported, never written over it.
/// - at a registration with no authenticity root (no `pin.key`, `unpinned`) 1.5.5 approved nothing:
///   removed and reported, never filed.
/// - a blank one approved nothing and is removed.
/// - any other text matched no item 1.5.5 was offered, so it approved nothing: removed and reported.
///   The item stays allowed and is refused until it is approved, as it was.
///
/// Nothing is refused and nothing is served that 1.5.5 did not serve. A current section (`format:`
/// written) is the plane's and is left as written. The report names places, never a digest.
fn carry_item_approvals(root: &mut Pairs, resolved: &Value, report: &mut Vec<String>) {
    let Some(Value::Map(section)) = root.get_key(SERVER_SECTION) else {
        return;
    };
    if section.contains_key("format") {
        return;
    }
    let mut approvals: Vec<(String, String, Value)> = Vec::new();
    for (server, def) in section {
        let (Some(server), Value::Map(def)) = (server.as_str(), def) else {
            continue;
        };
        if SERVER_SECTION_MEMBERS.contains(&server) {
            continue;
        }
        let Some(Value::Map(allowed)) = def.get_key(ITEM_APPROVALS) else {
            continue;
        };
        for (item, entry) in allowed {
            let (Some(item), Value::Map(entry)) = (item.as_str(), entry) else {
                continue;
            };
            if let Some(written) = entry.get_key(ITEM_DIGEST) {
                approvals.push((server.to_owned(), item.to_owned(), written.clone()));
            }
        }
    }
    for (server, item, written) in approvals {
        let old = format!("{SERVER_SECTION}.{server}.{ITEM_APPROVALS}.{item}.{ITEM_DIGEST}");
        let new = format!("{TRUST}.{SERVER_SECTION}.{server}.{TRUST_ITEMS}.{item}");
        let registration = resolved.at(SERVER_SECTION).at(server.as_str());
        let digest = registration
            .at(ITEM_APPROVALS)
            .at(item.as_str())
            .at(ITEM_DIGEST)
            .as_str()
            .map(str::trim)
            .unwrap_or_default()
            .to_ascii_lowercase();
        // 1.5.5 approved nothing at a registration with no authenticity root (a pin with no key):
        // its digests move nowhere, or 1.6.0 would serve what 1.5.5 refused.
        let rooted = registration
            .at(SERVER_PIN)
            .at(SERVER_PIN_KEY)
            .as_str()
            .is_some_and(|key| !key.trim().is_empty());
        // A blank digest approved nothing: it is removed, and nothing moves.
        let approved = busbar_kernel::trust::plane_book::digest_of(&digest).is_some();
        if approved && !rooted {
            report.push(format!(
                "{old} removed: `{SERVER_SECTION}.{server}` has no authenticity root \
                 (`{SERVER_PIN}.{SERVER_PIN_KEY}`), so 1.5.5 approved nothing there; the item stays \
                 allowed and is refused until the registration is pinned and the item approved at \
                 `{new}`"
            ));
        } else if approved {
            let Some(items) = trust_items(root, &server) else {
                report.push(format!(
                    "{old} kept: `{TRUST}.{SERVER_SECTION}.{server}` is written as something other \
                     than a mapping, so the approval cannot be filed at `{new}`, the only place \
                     1.6.0 approves the item"
                ));
                continue;
            };
            if items.contains_key(item.as_str()) {
                report.push(format!(
                    "{old} removed: `{new}` already holds the operator's approval in core's \
                     trust, which 1.6.0 reads and keeps"
                ));
            } else {
                items.push((Value::from(item.as_str()), written));
                report.push(format!(
                    "{old} moved to `{new}`: 1.6.0 keeps item approvals in core's trust"
                ));
            }
        } else if !digest.is_empty() {
            report.push(format!(
                "{old} removed: it is not a `sha256:` digest, so it approved nothing; the item \
                 stays allowed and is refused until it is approved at `{new}`"
            ));
        }
        remove_item_digest(root, &server, &item);
    }
}

/// `trust.<SERVER_SECTION>.<server>.items`, each level created when absent; `None` when one is written as
/// something other than a mapping (the boot's strict parse names it).
fn trust_items<'a>(root: &'a mut Pairs, server: &str) -> Option<&'a mut Pairs> {
    if root.get_key(TRUST).is_none() {
        crate::patch::schema_insert(root, TRUST, Value::Map(Pairs::new()));
    }
    let mut at: &mut Pairs = root;
    for key in [TRUST, SERVER_SECTION, server, TRUST_ITEMS] {
        let slot = at.entry_or_insert_with(key, || Value::Map(Pairs::new()));
        if slot.is_null() {
            *slot = Value::Map(Pairs::new());
        }
        let Value::Map(inner) = slot else {
            return None;
        };
        at = inner;
    }
    Some(at)
}

/// Remove the 1.5.5 digest of `<item>` at `<server>`, keeping the item allowed.
fn remove_item_digest(root: &mut Pairs, server: &str, item: &str) {
    let Some(section) = mapping_mut(root, SERVER_SECTION) else {
        return;
    };
    let Some(def) = mapping_mut(section, server) else {
        return;
    };
    let Some(allowed) = mapping_mut(def, ITEM_APPROVALS) else {
        return;
    };
    if let Some(entry) = mapping_mut(allowed, item) {
        remove_kept(entry, ITEM_DIGEST);
    }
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

/// A root `rate_card.<lane>.cache_write_utok: 0` is the 1.5.5 spelling of "no separate write
/// tariff": 1.5.5 billed cache writes inside the input. The key is removed and writes price at
/// `input_utok`, never 0. Decided on the resolved value (a `${RATE}` that resolves to 0 is the same
/// spelling).
fn unfold_zero_cache_write(root: &mut Pairs, resolved: &Value, report: &mut Vec<String>) {
    let lanes = resolved
        .as_mapping()
        .map(zero_cache_write_models)
        .unwrap_or_default();
    let Some(table) = mapping_mut(root, "rate_card") else {
        return;
    };
    for lane in lanes {
        if let Some(Value::Map(entry)) = table.get_key_mut(lane.as_str()) {
            if remove_kept(entry, "cache_write_utok").is_some() {
                report.push(format!(
                    "rate_card.{lane}.cache_write_utok: 0 removed (1.5.5 spelling of 'no separate \
                     write tariff'); cache writes price at input_utok"
                ));
            }
        }
    }
}

/// The lanes of a 1.5.5 root `rate_card:` mapping whose `cache_write_utok` is the number 0 (`0` or
/// `0.0`): 1.5.5's "no separate write tariff" (1.5.5 billed cache writes inside the input and wrote
/// `0` into every rate card), never a free write class. Root entries only (a plane-qualified lane is
/// no 1.5.5 shape), and only a number (a non-number is refused downstream as written).
pub(crate) fn zero_cache_write_models(root: &Pairs) -> Vec<String> {
    let Some(card) = root.get_key("rate_card").and_then(Value::as_mapping) else {
        return Vec::new();
    };
    card.iter()
        .filter(|(_, entry)| {
            entry
                .get("cache_write_utok")
                .and_then(Value::as_f64)
                .is_some_and(|rate| rate == 0.0)
        })
        .filter_map(|(model, _)| model.as_str())
        .filter(|model| !model.contains(busbar_kernel_ledger::cost::PLANE_LANE_SEP))
        .map(str::to_owned)
        .collect()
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

/// MIG-155-SHAPES (owner, 20 Nov: "old settings are migrated, never refused"): 1.5.5 ran a config
/// with no `auth:` block, or a null one, as an open relay, and 1.6.0 refuses to boot one by omission
/// (BUSBAR-8014). The upgrade writes the explicit spelling of what 1.5.5 served,
/// `auth: { chain: [anonymous] }`, and [`bind_ungoverned_principals`] then writes the binding that
/// keeps the 1.5.5 reach (`role_bindings.anonymous."*": { <GROUP_GRANT>: ["*"] }`). One loud
/// BUSBAR-8014 line says the node still serves callers that present no credential and how to close
/// it. Decided on the resolved document, as 1.5.5 decided it.
fn write_absent_auth(root: &mut Pairs, resolved: &Value, report: &mut Vec<String>) {
    const CODE: busbar_contract::diagnostic::Banner =
        busbar_kernel::diagnostics::OPEN_RELAY_NO_AUTH.banner();
    if resolved.get("auth").is_some_and(|auth| !auth.is_null()) {
        return;
    }
    let mut auth = Pairs::new();
    auth.insert_key("chain", Value::Array(vec![Value::from("anonymous")]));
    // At the position the 1.6.0 schema declares (patch writer, MIGRATE-ON-BOOT §A7), as every other
    // top-level key a pass adds: appended last, it moved the block the store step adds after it.
    // A null `auth:` the operator wrote is filled where it stands; inserting beside it would leave
    // the document with two `auth` keys.
    match root.get_key_mut("auth") {
        Some(slot) => *slot = Value::Map(auth),
        None => crate::patch::schema_insert(root, "auth", Value::Map(auth)),
    }
    report.push(format!(
        "{CODE}: no `auth:` block: 1.5.5 ran this config as an open relay, so the upgrade wrote \
         `auth: {{ chain: [anonymous] }}` and a `role_bindings.anonymous` binding granting every \
         item, which keeps serving callers that present no credential exactly as 1.5.5 did. \
         Anyone who can reach the listener can spend the configured provider credentials: {}",
        busbar_kernel::config_validate::OPEN_RELAY_REMEDY
    ));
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

/// 1.5.5's rate card priced an omitted `cache_write_utok` at the lane's `input_utok` (docs/configuration.md
/// `rate_card`). Before the rate card moves to a plane's own rate card, where an unpriced class is not
/// defaulted, that rate is written out on every lane that omits it, the input's value as written
/// (a reference stays a reference), so no figure changes. One line per lane.
/// A `null` write rate is 1.5.5's omitted one (its field was optional) and is written the same way.
pub(crate) fn spell_write_rate(table: &mut Pairs, report: &mut Vec<String>) {
    for (lane, entry) in table.iter_mut() {
        let Value::Map(fields) = entry else { continue };
        if states_write_rate(fields) {
            continue;
        }
        let Some(input) = fields.get_key("input_utok").cloned() else {
            // No input rate: 1.5.5 billed the input, and so the write, at 0, which the move writes
            // for a lane that omits both; a `null` write rate is dropped to read as omitted.
            remove_kept(fields, "cache_write_utok");
            continue;
        };
        fields.insert_key("cache_write_utok", input);
        report.push(format!(
            "rate_card.{}.cache_write_utok: written at input_utok, the rate 1.5.5 billed cache \
             writes at when the lane named none",
            escape_control(lane.as_str().unwrap_or_default())
        ));
    }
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
                         cache_write_utok, else input_utok; 1.5.5 billed cache writes inside \
                         input, never at 0)",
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

/// The 1.5.5 grant key a role binding and a stored key carried; 1.5.5 judged no other kind.
pub(crate) const GROUP_GRANT: &str = "allowed_pools";
/// The 1.6.0 spelling of "every item of the kind".
pub(crate) const EVERY: &str = "*";

/// KEY ACCESS = DENY BY DEFAULT (owner, ARCH-DECISIONS.md §7): in 1.6.0 a binding with no
/// `allowed_*` reaches nothing, and in 1.5.5 (one plane only) an omitted `GROUP_GRANT` was
/// every item. Each role binding that states none gains `<GROUP_GRANT>: ["*"]`, so it reaches what it
/// reached; a stated list is kept exactly, and no other kind is written. One line names them all.
fn keep_group_reach(root: &mut Pairs, report: &mut Vec<String>) {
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
            if fields.contains_key(GROUP_GRANT) {
                continue;
            }
            fields.insert_key(GROUP_GRANT, Value::Array(vec![Value::from(EVERY)]));
            kept.push(format!(
                "{}.\"{}\"",
                escape_control(provider),
                escape_control(role)
            ));
        }
    }
    if !kept.is_empty() {
        report.push(format!(
            "auth.role_bindings: `{GROUP_GRANT}: [\"{EVERY}\"]` written on {} (no `{GROUP_GRANT}` on \
             1.5.5 meant every item, and 1.6.0 grants nothing a binding does not name); review and \
             narrow them",
            kept.join(", ")
        ));
    }
}

/// 1.5.5 admitted a principal of a non-`keys` chain provider with no grant; 1.6.0 refuses one
/// (401) unless a binding grants it. Each such provider gains a `"*"` binding granting every item
/// (`<GROUP_GRANT>: ["*"]`: a binding that names no grant reaches nothing, ARCH-DECISIONS §7), which
/// keeps 1.5.5's access, unless it has one.
fn bind_ungoverned_principals(root: &mut Pairs, report: &mut Vec<String>) {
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
        every_item.insert_key(GROUP_GRANT, Value::Array(vec![Value::from(EVERY)]));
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
                &provider, role, who,
            )
            .into(),
        );
    }
}

#[cfg(test)]
#[path = "tests/migrate_1_6_tests.rs"]
mod tests;
