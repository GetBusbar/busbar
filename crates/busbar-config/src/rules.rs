// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cross-field semantic validation rules (secrets, transport acceptances, limits, metadata lists, instance IDs).

use crate::load::{coded, DocExt as _, Key, Provider};
use busbar_plugin_sdk::yaml::{self, prelude::*};
use busbar_plugin_sdk::{codec, net};

/// config.yaml's core-owned top-level keys (`DeployCfg` fields, in order). Plane-owned root sections
/// (`D_ROOT_TERM` and `D_ADOPTS_ROOT`) are admitted dynamically from the loaded plane plugins.
const CORE_ROOT_KEYS: &str = "config_version listen public_url tls listen_insecure_transport \
    admin_listen config providers_file log issuer admin_tls admin_listen_insecure_transport \
    admin_require_mtls auth identity-providers providers hooks groups pricing store secrets \
    advanced shutdown node client_address outbound export plugins security limits health routing \
    telemetry records audit trust";

const OPEN_RELAY_REMEDY: &str = "add `auth: { chain: [anonymous] }` explicitly to serve callers that present no \
     credential, naming under `auth.role_bindings.anonymous` what such a caller may reach (each role an \
     `allowed_<root term>` grant; `[]` for none), or configure a chain (`auth: { chain: [keys] }` with virtual \
     keys minted through the admin API)";

/// Refusal text for a malformed service-account JSON credential.
const NOT_A_SERVICE_ACCOUNT: &str = "service-account JSON is invalid: not a service-account key (the jwt-bearer \
     credential is the service-account JSON with client_email and private_key; a 1.5.5 key-file name is not read \
     as a path: name the file with an explicit file reference, api_key: {file: <path>})";

/// The rules' verdict on one document.
pub(crate) struct Judged {
    /// One line per refusal, in rule order.
    pub refusals: Vec<String>,
    /// The 1.5.5 upgrade's lines for an unstamped document.
    pub migration: Vec<String>,
}

/// Judges `doc` (the interpolated config document) and its provider library.
pub(crate) fn judge(doc: &Value, providers: &[Provider]) -> Judged {
    let (mut refusals, stamped) = (Vec::new(), doc.get("config_version").is_some());
    if doc.at_seq("auth", "admin_auth").is_some_and(Vec::is_empty) {
        refusals.push(coded(3115, "auth.admin_auth is empty: no verifier".into()));
    }
    // Stamped configs must not omit or leave `auth.chain` empty (prevents accidental open relay).
    if let Some(found) = open_relay(doc).filter(|_| stamped) {
        refusals.push(format!(
            "{found}: auth.chain is empty: no verifier (BUSBAR-8014): busbar refuses to boot as an open relay \
             that anyone who can reach the listener may use to spend the configured provider credentials; {OPEN_RELAY_REMEDY}"
        ));
    }
    // A hook's unread keys and invalid stage or group shapes are refused stamped or not: never silently ignored.
    crate::hooks::judge(doc, &mut refusals);
    crate::auth::judge_shapes(doc, &mut refusals);
    if stamped {
        crate::strict::judge(doc, &mut refusals);
        auth_keys(doc, &mut refusals);
        crate::auth::judge_durations(doc, &mut refusals);
        match doc.get("config").filter(|v| !v.is_null()) {
            Some(c) if c.as_mapping().is_none() => refusals.push("config must be a mapping".into()),
            config => {
                unknown_keys(config, "locked overlay", "config", &mut refusals);
                if doc
                    .path("config", "locked")
                    .is_some_and(|v| v.as_bool().is_none())
                {
                    refusals.push("config.locked must be true or false".into());
                }
            }
        }
    }
    if doc
        .path("shutdown", "deregister_delay")
        .is_some_and(|v| crate::load::deregister(v).is_none())
    {
        refusals.push("shutdown.deregister_delay must be a duration from 0s to 300s: whole seconds, `<n>ms` or `<n><s|m>`".into());
    }
    public_url(doc, &mut refusals);
    admin_mtls(doc, &mut refusals);
    accept_backend_section_with(
        doc,
        busbar_host::crypto::CONFIG_SECTION,
        busbar_host::crypto::BACKEND,
        busbar_host::crypto::accept_section,
        &mut refusals,
    );
    refusals.extend(crate::launch::listeners(doc).0);
    signing_key(doc, &mut refusals);
    inline_credentials(doc, &mut refusals);
    store_references(doc, &mut refusals);
    if stamped {
        storeless(doc, &mut refusals);
    }
    acceptances(doc, &mut refusals);
    budgets(doc, &mut refusals);
    crate::money::judge_groups(doc, &mut refusals);
    browser_login(doc, stamped, &mut refusals);
    published_names(doc, &mut refusals);
    crate::exports::judge(doc, &mut refusals);
    crate::node::judge(doc, &mut refusals);
    instance_ids(doc, &mut refusals);
    metadata_lists(doc, stamped, &mut refusals);
    ranges(doc, &mut refusals);
    if doc
        .at_str("store", "module")
        .is_some_and(|m| m.trim().is_empty())
    {
        let msg = "store.module must be non-empty; name the configured Store plugin".into();
        refusals.push(coded(3120, msg));
    }
    for provider in providers {
        refusals.extend(provider.acceptance_refused.clone());
        if holds_userinfo(&provider.base_url) {
            refusals.push(format!(
                "providers.{}.base_url holds a user name or password: remove it and state the credential in `api_key`",
                provider.name
            ));
        }
        credential(provider, stamped, &mut refusals);
    }
    let migration = match open_relay(doc).filter(|_| !stamped) {
        Some(found) => vec![format!(
            "BUSBAR-8014: {found}: 1.5.5 ran this config as an open relay, so the upgrade wrote `auth: {{ chain: \
             [anonymous] }}` and a `role_bindings.anonymous` binding granting every item, which keeps serving \
             callers that present no credential exactly as 1.5.5 did. Anyone who can reach the listener can spend \
             the configured provider credentials: {OPEN_RELAY_REMEDY}"
        )],
        None => Vec::new(),
    };
    Judged {
        refusals,
        migration,
    }
}

/// Whether `url`'s authority carries `user[:password]@`.
fn holds_userinfo(url: &str) -> bool {
    url.split_once("://")
        .and_then(|(_, rest)| rest.split(['/', '?', '#']).next())
        .is_some_and(|authority| authority.contains('@'))
}

const ACCEPT_MISSING: &str = "is missing: name plaintext, unverified_tls or both";
const ACCEPT_BAD: &str = "is not plaintext, unverified_tls or a list of them";
const ACCEPT_EMPTY: &str = "is an empty list: name plaintext, unverified_tls or both";

pub(crate) fn acceptance_words(at: &str, value: &Value) -> Result<Vec<u8>, String> {
    let refuse = |key: &str, why: &str| format!("BUSBAR-3163: {at}{key} {why}");
    let Some(pairs) = value.as_mapping() else {
        return Err(refuse(
            "",
            "must be a map: { accept: plaintext | unverified_tls | [plaintext, unverified_tls], reason: \"...\" }",
        ));
    };
    for (key, _) in pairs {
        match key.as_str() {
            Some("accept" | "reason") => {}
            Some(other) => {
                return Err(refuse(
                    &format!(".{other}"),
                    "is not a key of an acceptance: the keys are accept and reason",
                ))
            }
            None => {
                return Err(refuse(
                    "",
                    "has a key that is not a word: the keys are accept and reason",
                ))
            }
        }
    }
    let bit = |v: &Value| match v.as_str() {
        Some("plaintext") => Some(1u8),
        Some("unverified_tls") => Some(2u8),
        _ => None,
    };
    let words: Vec<u8> = match value.get("accept") {
        None => return Err(refuse(".accept", ACCEPT_MISSING)),
        Some(one) if bit(one).is_some() => bit(one).into_iter().collect(),
        Some(list) => match list
            .as_sequence()
            .map(|items| items.iter().map(bit).collect::<Option<Vec<u8>>>())
        {
            Some(Some(bits)) => bits,
            _ => return Err(refuse(".accept", ACCEPT_BAD)),
        },
    };
    let reason = value.get("reason").filter(|reason| !reason.is_null());
    if reason.is_some_and(|reason| reason.as_str().is_none()) {
        return Err(refuse(".reason", "must be one line of text"));
    }
    Ok(words)
}

/// Parses `<path>.insecure_transport` into an `Accept` bitmask (`1` plaintext, `2` unverified TLS).
pub(crate) fn acceptance_at(at: &str, value: &Value) -> Result<u8, String> {
    let refuse = |key: &str, why: &str| format!("BUSBAR-3163: {at}{key} {why}");
    let words = acceptance_words(at, value)?;
    if words.is_empty() {
        return Err(refuse(".accept", ACCEPT_EMPTY));
    }
    let mut bits = 0u8;
    for word in words {
        if bits & word != 0 {
            return Err(refuse(
                ".accept",
                "repeats a value: each of plaintext and unverified_tls is named once",
            ));
        }
        bits |= word;
    }
    let reason = value
        .get("reason")
        .filter(|reason| !reason.is_null())
        .and_then(Value::as_str)
        .unwrap_or_default();
    let bad = if reason.trim().is_empty() {
        Some("is missing or empty: say why this instance may not use verified TLS")
    } else if reason.chars().count() > 256 {
        Some("is longer than 256 characters")
    } else if reason.chars().any(char::is_control) {
        Some("holds a newline or a control character: one printable line")
    } else if reason.trim_start().starts_with("<why") {
        Some("is the <why ...> placeholder: write the real reason")
    } else {
        None
    };
    match bad {
        Some(why) => Err(refuse(".reason", why)),
        None => Ok(bits),
    }
}

fn acceptances(doc: &Value, out: &mut Vec<String>) {
    const SECTIONS: [&str; 4] = ["secrets", "identity-providers", "hooks", "export"];
    let at = |path: &str, block: &Value, out: &mut Vec<String>| {
        if let Some(value) = block.get("insecure_transport").filter(|v| !v.is_null()) {
            if let Err(why) = acceptance_at(&format!("{path}.insecure_transport"), value) {
                out.push(why);
            }
        }
        if path == "store"
            || path.starts_with("secrets.")
            || path.starts_with("identity-providers.")
            || path.starts_with("export.")
        {
            if let Err(why) = crate::hooks::private_reach(path, block) {
                out.push(why);
            }
        }
    };
    if let Some(store) = doc.get("store") {
        at("store", store, out);
    }
    for section in SECTIONS {
        for (name, block) in doc.map_of(section).into_iter().flatten() {
            if let Some(name) = name.as_str() {
                at(&format!("{section}.{name}"), block, out);
            }
        }
    }
    // A plane's block: any other top-level section holding an acceptance (the listeners' own keys are judged apart).
    for (key, block) in doc.pairs() {
        if let Some(key) = key
            .as_str()
            .filter(|k| *k != "store" && !SECTIONS.contains(k))
        {
            if block.is_mapping() {
                at(key, block, out);
            }
        }
    }
}

// Non-loopback `admin_listen` requires `admin_tls.client_ca` unless `admin_require_mtls: false`.
fn admin_mtls(doc: &Value, out: &mut Vec<String>) {
    let default = crate::load::DEFAULT_ADMIN_LISTEN;
    let Some(admin) = crate::launch::listener_address(doc, "admin_listen", default) else {
        return;
    };
    // Judged on the parsed block, never the raw key: a `client_ca` the reader refused is no mTLS.
    let mtls = crate::launch::tls_blocks(doc).iter().any(|(slot, tls)| {
        *slot == "admin_listen"
            && tls
                .as_ref()
                .is_ok_and(|t| t.client_ca.is_some() && !t.optional)
    });
    if !crate::launch::loopback_only(admin)
        && !mtls
        && !matches!(doc.get("admin_require_mtls"), Some(Value::Bool(false)))
    {
        out.push(
            busbar_host::errors::Refusal::new(
                3130,
                format!(
                    "admin_listen '{admin}' is network-exposed but the admin plane has no mTLS \
             (admin_tls.client_ca is unset, or admin_tls.client_auth is optional). Require client certificates by \
             supplying admin_tls.client_ca, bind admin_listen to loopback, or set admin_require_mtls: false to \
             deliberately run a token-only admin plane (e.g. behind a mesh).",
                ),
            )
            .to_string(),
        );
    }
}

fn unknown_key(keys: &str, name: &str, prefix: &str) -> String {
    let expected: Vec<String> = keys.split(' ').map(|k| format!("`{k}`")).collect();
    let tail = expected.join(", ");
    format!("{prefix}unknown field `{name}`, expected one of {tail}")
}

/// The pairs of the map `v`: none when it is absent or no map.
fn pairs_of(v: Option<&Value>) -> &[(Value, Value)] {
    v.and_then(Value::as_mapping).map_or(&[], Vec::as_slice)
}

/// Each key of the map `block` (written at `at`) that is not one of `keys`, refused in serde's words.
pub(crate) fn unknown_keys(block: Option<&Value>, keys: &str, at: &str, out: &mut Vec<String>) {
    for (key, _) in pairs_of(block) {
        let name = key.as_str().unwrap_or_default();
        if !keys.split(' ').any(|k| k == name) {
            out.push(unknown_key(keys, name, &format!("{at}: ")));
        }
    }
}

fn auth_keys(doc: &Value, out: &mut Vec<String>) {
    let bad = |v: &Value| {
        !v.is_null() && !matches!(v.as_str().map(str::trim), Some("read-only" | "full"))
    };
    let name = |key: &Value| key.as_str().unwrap_or_default().to_owned();
    let mut chk = |at: String, scope: Option<&Value>| {
        if scope.is_some_and(bad) {
            out.push(format!("{at}: must be `read-only` or `full`"));
        }
    };
    for (p, e) in pairs_of(doc.get("identity-providers")) {
        let at = format!("identity-providers.{}.max_admin_scope", name(p));
        chk(at, e.get("max_admin_scope"));
    }
    for (m, roles) in pairs_of(doc.path("auth", "role_bindings")) {
        for (r, b) in pairs_of(Some(roles)) {
            let at = format!("auth.role_bindings.{}.{}.admin_scope", name(m), name(r));
            chk(at, b.get("admin_scope"));
        }
    }
}

pub(crate) fn accept_backend_section_with(
    doc: &Value,
    section: Option<&str>,
    backend: &str,
    accept: impl FnOnce(Option<&str>) -> Result<(), String>,
    out: &mut Vec<String>,
) {
    let text = section.and_then(|key| doc.get(key)).map(|v| {
        let mut s = String::new();
        crate::load::json(v, &mut s);
        s
    });
    if let Err(refused) = accept(text.as_deref()) {
        let said = format!("{}: {refused}", section.unwrap_or(backend));
        out.push(coded(3129, said));
    }
}

impl_one! {
    /// Validates a member set's `failover.hedge` mapping (`after_ms >= 1`, `max_extra <= 8`, `retry_on_status` in `400..=599`).
    pub(crate) fn judge_hedge(at: &str, value: &Value, out: &mut Vec<String>) { let Some(_) = value.as_mapping() else { out.push(coded( 3106, format!("{at}: failover.hedge must be a mapping"), )); return; }; unknown_keys( Some(value), "after_ms max_extra retry_on_status max_body_bytes", &format!("{at}: failover.hedge"), out, ); if !value .get("after_ms") .and_then(Value::as_u64) .is_some_and(|ms| (1..=86_400_000).contains(&ms)) { out.push(coded( 3106, format!("{at}: failover.hedge.after_ms must be an integer >= 1"), )); }
    if !value .get("max_extra") .and_then(Value::as_u64) .is_some_and(|n| n <= u64::from(crate::HEDGE_MAX_EXTRA)) { out.push(coded( 3106, format!( "{at}: failover.hedge.max_extra must be an integer 0..={}", crate::HEDGE_MAX_EXTRA ), )); }
    if let Some(statuses) = value.get("retry_on_status").filter(|v| !v.is_null()) { let valid = statuses.as_sequence().is_some_and(|seq| { seq.iter() .all(|item| item.as_u64().is_some_and(|s| (400..=599).contains(&s))) }); if !valid { out.push(coded( 3106, format!( "{at}: failover.hedge.retry_on_status must be a list of HTTP status codes in 400..=599" ), )); } }
    if let Some(max_body) = value.get("max_body_bytes").filter(|v| !v.is_null()) { if max_body .as_u64() .and_then(|n| usize::try_from(n).ok()) .is_none() { out.push(coded( 3106, format!("{at}: failover.hedge.max_body_bytes must be a non-negative integer"), )); } } }
}

/// A top-level key neither core nor any admitted plane (`D_ROOT_TERM` / `D_ADOPTS_ROOT`) owns, in serde's words.
pub(crate) fn judge_roots(doc: &Value, planes: &[crate::Plane], out: &mut Vec<String>) {
    judge_roots_with(doc, planes, busbar_host::crypto::CONFIG_SECTION, out);
}

pub(crate) fn judge_roots_with(
    doc: &Value,
    planes: &[crate::Plane],
    backend_section: Option<&str>,
    out: &mut Vec<String>,
) {
    for (key, _) in doc.pairs() {
        let name = key.as_str().unwrap_or_default();
        let known_plane = planes
            .iter()
            .any(|p| p.term == name || p.adopts.iter().any(|k| k == name));
        if !CORE_ROOT_KEYS.split(' ').any(|k| k == name)
            && !known_plane
            && backend_section != Some(name)
        {
            out.push(unknown_key(CORE_ROOT_KEYS, name, ""));
        }
    }
}

const INLINE_LITERAL: &str = "a secret value must be a REFERENCE, never an inline literal (the value is not echoed); use \
     { module: <secret-module>, settings: {…} }, an admitted source shorthand, or the bare scalar `none` to declare an \
     upstream needs no credential";

fn inline_credentials(doc: &Value, out: &mut Vec<String>) {
    for (name, entry) in doc.map_of("providers").into_iter().flatten() {
        if let Some(Value::Text(key)) = entry.get("api_key") {
            if key != "none" {
                let name = name.as_str().unwrap_or_default();
                out.push(format!("providers.{name}.api_key: {INLINE_LITERAL}"));
            }
        }
    }
}

fn public_url(doc: &Value, out: &mut Vec<String>) {
    let Some(url) = doc.str_of("public_url") else {
        return;
    };
    let rest = url.split_once("://").map_or("", |(_, rest)| rest);
    // A bare origin holds no `@`: one anywhere (a mistyped `https:/user:pw@host` too) is userinfo, never echoed.
    if url.contains('@') {
        out.push(
            "public_url must not carry userinfo (a name or password before '@') in its authority; it is handed \
             to clients verbatim as their base URL"
                .to_owned(),
        );
        return;
    }
    let https = net::scheme_is(url, "https");
    let shown = busbar_host::image::fetch::printable_url(url);
    if !https && !net::scheme_is(url, "http") {
        let why = format!("public_url must be an absolute http(s) URL (got '{shown}')");
        out.push(why);
        return;
    }
    let Some(host) = net::extract_normalized_host(url) else {
        out.push(format!("public_url '{shown}' has no host"));
        return;
    };
    let url = shown;
    if !https && !net::host_is_private_or_loopback(&host) {
        out.push(format!(
            "public_url must use https for a public host (got '{url}'); plaintext http is permitted only for \
             a loopback/private base"
        ));
    }
    let rest = rest.replace('\\', "/");
    if let Some(at) = rest.find(['/', '?', '#']) {
        let tail = rest.get(at + 1..).unwrap_or_default();
        if !rest.get(at..).is_some_and(|t| t.starts_with('/')) || !tail.is_empty() {
            out.push(format!(
                "public_url must be a bare origin (scheme://host[:port]) with no path, query, or fragment (got \
                 '{url}'); BYOK clients append their own suffix"
            ));
        }
    }
    if net::host_is_cloud_metadata(&host) {
        let why = format!("public_url '{url}' targets a blocked cloud-metadata host '{host}'");
        out.push(why);
    }
}

/// `auth.signing_key`: required when the chain names `keys`, and never `none`.
fn signing_key(doc: &Value, out: &mut Vec<String>) {
    let Some(auth) = doc.get("auth") else {
        return;
    };
    let keys = auth.seq_of("chain").is_some_and(|chain| {
        chain
            .iter()
            .any(|entry| entry.as_str() == Some("keys") || entry.str_of("module") == Some("keys"))
    });
    match auth.get("signing_key") {
        Some(Value::Text(none)) if none == "none" => out.push(
            "auth.signing_key: `none` declares that there is NO credential, which is only meaningful for a \
             provider `api_key` (a keyless local upstream); auth.signing_key requires a real secret reference, \
             e.g. auth.signing_key: { env: MY_SECRET_VAR }"
                .to_owned(),
        ),
        Some(Value::Text(_)) => out.push(format!("auth.signing_key: {INLINE_LITERAL}")),
        None | Some(Value::Null) if keys => out.push(coded(
            3115,
            "auth.signing_key is required for signed-token auth (auth.chain names the built-in `keys` verifier), \
             but none is set - and busbar no longer auto-generates one. Generate a key with `busbar \
             --generate-signing-key`, then set auth.signing_key to a secret reference for it (a shorthand an \
             admitted secret module declares, or `{ module: \u{2026}, settings: \u{2026} }`; a SHARED secret \
             across nodes for a fleet)."
                .to_owned(),
        )),
        _ => {}
    }
}

fn store_references(doc: &Value, out: &mut Vec<String>) {
    let Some(store) = doc.get("store") else {
        return;
    };
    let module = store.str_of("module");
    if module.is_some_and(|m| m != "memory") {
        return;
    }
    let found = store
        .get("settings")
        .and_then(|settings| first_reference(settings, &mut Vec::new()));
    if let Some(at) = found {
        out.push(format!(
            "store.settings.{at}: this setting holds a secret reference, but the plugin 'memory' did not declare \
             it as a secret, so busbar will not resolve a secret into it; write the value itself here instead \
             (or, if the object is the plugin's own data, wrap it as {{ literal: \u{2026} }})"
        ));
    }
}

fn storeless(doc: &Value, out: &mut Vec<String>) {
    const REMEDY: &str =
        "this config names no `store:`; add a `store:` block naming a store module";
    if doc.get("store").is_some_and(|s| !s.is_null()) {
        return;
    }
    for entry in doc.at_seq("auth", "chain").into_iter().flatten() {
        let name = entry
            .as_str()
            .or_else(|| entry.str_of("name").or_else(|| entry.str_of("module")));
        if let (Some(name), Some("keys")) = (name, entry.str_of("module").or(name)) {
            out.push(format!(
                "auth.chain names `{name}`: keys minted by the admin API are kept in the store, and {REMEDY}, \
                 or take `{name}` out of auth.chain"
            ));
        }
    }
    for (name, group) in doc.map_of("groups").into_iter().flatten() {
        if let Some(name) = name
            .as_str()
            .filter(|_| group.seq_of("limits").is_some_and(|l| !l.is_empty()))
        {
            out.push(format!(
                "groups.{name} sets limits: a group's usage and spend are kept in the store, and {REMEDY}, \
                 or remove groups.{name}.limits"
            ));
        }
    }
}

impl_one! {
    /// Refuses the `browser_login` `login` written `at` on a deployment that cannot serve it, and an attempt limit out of range.
    fn hosted_login(doc: &Value, at: &str, login: &Value, out: &mut Vec<String>) {
        let url = doc.str_of("public_url").map(str::trim).unwrap_or_default();
        let host = net::extract_normalized_host(url).unwrap_or_default();
        let carries = !url.contains('@') && !host.is_empty() && (net::scheme_is(url, "https") || (net::scheme_is(url, "http") && net::host_is_loopback(&host)));
        if !url.is_empty() && !carries { out.push(coded(3179, format!("{at} needs `public_url` to be an absolute https URL with no user info (http only for a loopback host)"))); }
        if doc.path("auth", "signing_key").is_none_or(|k| k.is_null() || k.as_str() == Some("none")) { out.push(coded(3182, format!("{at} needs `auth.signing_key`: the login cookie and the attempt limiter are keyed from it on every node"))); }
        let stated = |key: &str| login.get(key).filter(|v| !v.is_null());
        let window = |v: &Value| matches!(v.as_str().map(busbar_plugin_sdk::duration::parse_duration_secs), Some(Ok(60..=86_400)));
        if stated("max_failures").is_some_and(|v| v.as_u64().is_none_or(|n| !(1..=100).contains(&n))) { out.push(coded(3133, format!("{at}.max_failures must be 1 to 100"))); }
        if stated("failure_window").is_some_and(|v| !window(v)) { out.push(coded(3133, format!("{at}.failure_window must be a duration from 1m to 24h"))); }
    }
}

fn browser_login(doc: &Value, stamped: bool, out: &mut Vec<String>) {
    let public_url = doc.str_of("public_url").map(str::trim);
    let has_public_url = public_url.is_some_and(|s| !s.is_empty());
    let providers = doc.map_of("identity-providers");
    for (name, def) in providers.into_iter().flatten() {
        let Some(login) = def.get("browser_login").filter(|v| !v.is_null()) else {
            continue;
        };
        let at = format!(
            "identity-providers.{}.browser_login",
            name.as_str().unwrap_or_default()
        );
        if stamped {
            hosted_login(doc, &at, login, out);
        }
        if let Some(key) = login
            .get("client_secret")
            .and_then(crate::load::env_or_file)
            .filter(|k| k.value().is_none())
        {
            out.push(format!(
                "{at}.client_secret: {} did not resolve (unset, unreadable or empty)",
                key.reference()
            ));
        }
        if !has_public_url {
            let msg = format!("{at} requires top-level `public_url`");
            out.push(coded(3113, msg));
        }
    }
}

/// Any plane's server-capability published-name rule (over every capability of every server in
/// name order): one published wire name is one (server, capability).
fn published_names(doc: &Value, out: &mut Vec<String>) {
    let Some(root) = doc.as_mapping() else {
        return;
    };
    let named = |pairs: &Pairs| -> Vec<(String, Value)> {
        let mut named: Vec<(String, Value)> = pairs
            .iter()
            .filter_map(|(k, v)| Some((k.as_str()?.to_owned(), v.clone())))
            .collect();
        named.sort_by(|a, b| a.0.cmp(&b.0));
        named
    };
    for (term, block) in named(root) {
        let Some(servers) = block.map_of("servers") else {
            continue;
        };
        let mut seen: Vec<(String, String)> = Vec::new();
        for (server, def) in named(servers) {
            for (family, caps_val) in def.as_mapping().map(named).into_iter().flatten() {
                if !family.ends_with("_allow") {
                    continue;
                }
                for (capability, allow) in caps_val.as_mapping().map(named).into_iter().flatten() {
                    let at = format!("{term}.{server}.{family}.{capability}");
                    let (name, claim) = match allow.str_of("publish_as") {
                        Some(name) => (name.to_owned(), format!("`{at}.publish_as:`")),
                        None => (
                            format!("{server}_{capability}"),
                            format!("the default `{{server}}_{{capability}}` name of `{at}`"),
                        ),
                    };
                    if let Some((_, prior)) = seen.iter().find(|(n, _)| *n == name) {
                        out.push(format!(
                            "`{term}`: two capabilities would both be published as `{name}` \u{2014} {prior} and {claim}. A \
                             published name is the wire name busbar's listings emit, the name a call or read dispatches \
                             on, AND the value a capability grant names, so one name meaning two (server, capability) \
                             pairs would make one grant silently authorize both. busbar refuses to boot rather than \
                             pick one. Change or remove a `publish_as:`, or rename one capability."
                        ));
                        return;
                    }
                    seen.push((name, claim));
                }
            }
        }
    }
}

/// Whether `value` is a secret reference (`{env: ..}` or `{file: ..}`).
fn is_reference(value: &Value) -> bool {
    value
        .as_mapping()
        .is_some_and(|p| p.len() == 1 && matches!(p[0].0.as_str(), Some("env" | "file")))
}

/// The first position under `value` (`.`-joined) holding a secret reference; a `{literal: ..}` is not crossed.
fn first_reference(value: &Value, at: &mut Vec<String>) -> Option<String> {
    let items: Vec<(String, &Value)> = match value {
        Value::Map(pairs) if pairs.len() == 1 && pairs.contains_key("literal") => return None,
        Value::Map(pairs) => pairs
            .iter()
            .map(|(k, v)| (k.as_str().unwrap_or_default().to_owned(), v))
            .collect(),
        Value::Array(items) => items
            .iter()
            .enumerate()
            .map(|(n, v)| (n.to_string(), v))
            .collect(),
        _ => return None,
    };
    for (key, item) in items {
        at.push(key);
        let found = if is_reference(item) {
            Some(at.join("."))
        } else {
            first_reference(item, at)
        };
        at.pop();
        if found.is_some() {
            return found;
        }
    }
    None
}

fn credential(provider: &Provider, stamped: bool, out: &mut Vec<String>) {
    let name = &provider.name;
    let style = provider.style.as_deref().unwrap_or_default();
    if let Some(url) = provider.token_url.as_deref() {
        let host = net::url_host(url).unwrap_or_default();
        let loopback = net::host_is_loopback(&host);
        let plaintext = net::scheme_is(url, "http");
        let at = format!("providers.{name}.insecure_transport");
        if provider.accepts_plaintext && !loopback {
            out.push(format!(
                "BUSBAR-3163: {at} is set, but the provider's token_url is not on a loopback host: plaintext is \
                 accepted for a provider's token endpoint on loopback only (127.0.0.0/8, ::1, localhost), never \
                 toward another host. Serve the token endpoint over verified TLS and remove {at}"
            ));
        } else if plaintext && !loopback {
            out.push(format!(
                "provider '{name}' {style} binding `auth.{name}-outbound` was refused: settings.token_url: must use \
                 https (host {host}): plaintext http is allowed only toward loopback"
            ));
        } else if plaintext && !provider.accepts_plaintext && stamped {
            out.push(plaintext_refusal(&format!("{name}-outbound"), url, &host));
        }
    }
    let Some(key) = &provider.api_key else {
        return;
    };
    let from = key.reference();
    let Some(value) = key.value() else {
        if let Key::Env(_) | Key::File(_) | Key::Text(_) = key {
            let (desc, detail) = match key {
                Key::Text(_) => ("(inline)", " (empty)".into()),
                Key::Env(var) => (
                    "(secret module 'env')",
                    format!(" (env:{var} unset or empty)"),
                ),
                Key::File(p)
                    if std::fs::metadata(p)
                        .is_ok_and(|m| m.len() > crate::load::SECRET_FILE_MAX) =>
                {
                    (
                        "(secret module 'file')",
                        " (invalid settings or value)".into(),
                    )
                }
                _ => (
                    "(secret module 'file')",
                    " (unset, unreadable or empty)".into(),
                ),
            };
            out.push(if key.is_blank() {
                format!(
                    "providers.{name}.api_key: provider '{name}' api_key {desc} did not resolve: \
                     secret {from} resolved to an EMPTY or whitespace-only (BLANK) value; a secret must be non-empty \
                     (fail-closed)"
                )
            } else {
                format!(
                    "BUSBAR-8020: providers.{name}.api_key: provider '{name}' api_key {desc} did not resolve{detail}. A provider credential \
                     that cannot resolve refuses boot; if this upstream takes NO credential (a local server), declare it: \
                     `api_key: none`"
                )
            });
        }
        return;
    };
    let judged = match style {
        s if s.ends_with("-client-credentials") => client_pair(&value),
        "jwt-bearer" => service_account(&value),
        _ => Ok(()),
    };
    if let Err(why) = judged {
        let said = format!("provider '{name}' {style} credential (from {from}) is invalid: {why}");
        out.push(said);
    }
}

fn plaintext_refusal(instance: &str, dest: &str, host: &str) -> String {
    let base = dest.split(['?', '#']).next().unwrap_or(dest);
    let safe = base.split_once("://").map_or_else(
        || base.to_owned(),
        |(s, r)| {
            let r = r.trim_start_matches('/');
            let i = r.find('/').unwrap_or(r.len());
            let host = r[..i].rsplit('@').next().unwrap_or(&r[..i]);
            format!("{s}://{host}{}", &r[i..])
        },
    );
    format!(
        "BUSBAR-3160: {instance} would connect to {safe} without TLS (http, plaintext).\n\
         busbar 1.6.0 connects only over verified TLS, and nothing is exempt: not loopback, not unix sockets.\n\
         Fix it one of two ways:\n\
         \x20 1. Turn on TLS for this connection (the plugin's docs name its TLS setting) and make the server's\n\
         \x20    certificate verifiable: put its CA under outbound.tls.trust_anchors, or pin its key under\n\
         \x20    outbound.tls.destinations (match: {host}, verify: pin).\n\
         \x20 2. If verified TLS is not possible here, accept the risk explicitly. Add this line to the {instance}\n\
         \x20    block of your configuration, and replace the reason:\n\
         \x20      insecure_transport: {{ accept: plaintext, reason: \"<why this is acceptable>\" }}\n\
         See https://getbusbar.com/docs/1.6/errors/BUSBAR-3160 and docs/migration-1.6.md#transport-security"
    )
}

/// A client-credentials pair: `client_id:client_secret`, both non-empty.
fn client_pair(value: &str) -> Result<(), &'static str> {
    match value.split_once(':') {
        Some((id, secret)) if !id.is_empty() && !secret.is_empty() => Ok(()),
        _ => Err("expected `client_id:client_secret`"),
    }
}

/// A `jwt-bearer` credential: the service-account JSON, with a client_email and a PKCS#8 private_key (PEM or
/// bare base64 DER).
fn service_account(value: &str) -> Result<(), &'static str> {
    let account: Value = yaml::from_str(value).map_err(|_| NOT_A_SERVICE_ACCOUNT)?;
    let text = |field: &str| account.str_of(field);
    let (Some(email), Some(key)) = (text("client_email"), text("private_key")) else {
        return Err(NOT_A_SERVICE_ACCOUNT);
    };
    if email.trim().is_empty() {
        return Err("the service-account JSON names no client_email");
    }
    const BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
    const END: &str = "-----END PRIVATE KEY-----";
    const BAD_ARMOR: &str =
        "the service-account private_key must use matching PRIVATE KEY PEM boundaries";
    let mut lines = key.trim().lines();
    if lines.clone().next().map(str::trim) == Some(BEGIN) {
        let _ = lines.next();
        if lines.next_back().map(str::trim) != Some(END) {
            return Err(BAD_ARMOR);
        }
    }
    let mut body = String::new();
    for line in lines {
        if line.trim_start().starts_with("-----") {
            return Err(BAD_ARMOR);
        }
        body.extend(line.chars().filter(|c| !c.is_whitespace()));
    }
    if body.is_empty() {
        return Err("the service-account private_key has no base64 key body");
    }
    codec::base64_decode(body.as_bytes()).map(|_| ()).ok_or(
        "the service-account private_key does not base64-decode (a stray character, a truncated body or a \
         URL-safe `-` or `_` where `+` or `/` belong)",
    )
}

/// Any plane's or root's reasoning-effort table (`limits` / `<section>.limits`):
/// every rung above zero and ascending, unset rungs at defaults.
fn budgets(doc: &Value, out: &mut Vec<String>) {
    const DEFAULTS: [u64; 4] = [1024, 4096, 8192, 16384];
    const RUNGS: [&str; 4] = ["minimal", "low", "medium", "high"];
    let blocks = doc
        .get("limits")
        .into_iter()
        .chain(doc.pairs().iter().filter_map(|(_, v)| v.get("limits")));
    for table in blocks.filter_map(|limits| {
        limits
            .get("reasoning_effort_budgets")
            .filter(|t| t.is_mapping())
    }) {
        let mut b = DEFAULTS;
        for (rung, slot) in RUNGS.iter().zip(b.iter_mut()) {
            *slot = table.u64_of(rung).unwrap_or(*slot);
        }
        let got = format!("{}/{}/{}/{}", b[0], b[1], b[2], b[3]);
        if b.contains(&0) {
            let why = format!("limits.reasoning_effort_budgets entries must be > 0 (got {got})");
            out.push(why);
        }
        if !b.is_sorted() {
            out.push(format!("limits.reasoning_effort_budgets must be ascending (minimal <= low <= medium <= high); got {got}"));
        }
    }
}

pub(crate) const MAX_DURATION_SECS: u64 = 30 * 365 * 86_400;
const CEILED: &str = "limits.upstream_request_timeout_secs limits.idle_conn_timeout_secs \
    limits.hard_down_cooldown_secs limits.tls_handshake_timeout_secs \
    limits.request_body_read_timeout_secs limits.max_honored_retry_after_secs \
    health.default_probe_interval_secs health.default_probe_timeout_secs \
    advanced.usage_flush_interval_ms routing.default_policy_timeout_ms";
const AT_LEAST_ONE: [&str; 9] = [
    "limits.upstream_request_timeout_secs must be >= 1 (0 would time out every upstream call instantly)",
    "limits.request_body_read_timeout_secs must be >= 1 (0 would abort every request whose body is not instantly \
     buffered)",
    "limits.max_honored_retry_after_secs must be >= 1 (a 0 ceiling would clamp every honored Retry-After to 0)",
    "limits.hard_down_cooldown_secs must be >= 1 (a 0 sticky cooldown would re-ready a hard-down lane immediately)",
    "limits.upstream_error_body_max_bytes must be >= 1 (0 would buffer no upstream error body)",
    "health.default_probe_interval_secs must be >= 1",
    "health.default_probe_timeout_secs must be >= 1",
    "routing.default_policy_timeout_ms must be >= 1 (0 would make every policy decision time out instantly)",
    "advanced.worker_threads must be >= 1 (0 would start no data worker); leave it out for one per core",
];
const BOUNDED: [(u64, u64, &str); 6] = [
    (1, 1_000, "audit.seal_every ({v}) must be 1 to 1000 milliseconds"),
    (1, u64::MAX, "limits.caller_watch_reauth_s must be a positive representable duration"),
    (0, 4096, "limits.plane_watch_lines must be at most 4096"),
    (0, u64::MAX >> 1, "limits.watch_memory_bytes exceeds addressable storage"),
    (65_536, u64::MAX, "limits.request_body_max_bytes ({v}) is below the 65536-byte floor \u{2014} too small to admit a minimal request"),
    (0, 1_073_741_824, "limits.request_body_max_bytes ({v}) exceeds the 1073741824-byte ceiling \u{2014} the body is buffered per request, so this risks memory exhaustion"),
];
/// The inbound cap above tokio's `Semaphore::MAX_PERMITS` (`usize::MAX >> 3`), judged last.
const INBOUND: &str = "limits.max_inbound_concurrent must be <= 2305843009213693951 (tokio::sync::Semaphore's hard \
     permit ceiling \u{2014} a value above it panics at build time instead of failing validation), or 0 to disable \
     the inbound-concurrency layer entirely";

fn ranges(doc: &Value, out: &mut Vec<String>) {
    let number = |path: &str| {
        path.split('.')
            .try_fold(doc, |node, key| node.get(key))?
            .as_u64()
    };
    for name in CEILED.split(' ') {
        let (max, unit) = if name.ends_with("_ms") {
            (MAX_DURATION_SECS * 1_000, "ms")
        } else {
            (MAX_DURATION_SECS, "s")
        };
        if let Some(v) = number(name).filter(|v| *v > max) {
            out.push(coded(
                3117,
                format!(
                    "{name} ({v}) exceeds the maximum of {max} {unit} (30 years, the async runtime's own 'never' \
                     horizon); a larger duration overflows the clock arithmetic it feeds. Lower it to <= {max}"
                ),
            ));
        }
    }
    let now = std::time::Instant::now();
    let one = |text: &&'static str| (1, u64::MAX, *text);
    let (before, after) = AT_LEAST_ONE.split_at(4);
    let rows = before.iter().map(one).chain(BOUNDED);
    let rows = rows.chain(after.iter().map(one));
    for (least, most, text) in rows.chain([(0, u64::MAX >> 3, INBOUND)]) {
        let name = text.split(' ').next().unwrap_or_default();
        let Some(v) = number(name) else { continue };
        let endless = name == "limits.caller_watch_reauth_s"
            && now.checked_add(std::time::Duration::from_secs(v)).is_none();
        if endless || !(least..=most).contains(&v) {
            out.push(coded(3117, text.replace("{v}", &v.to_string())));
        }
    }
}

const CORE_INSTANCES: &str =
    "process routing units limits ledger credentials durability connector trust";

fn instance_ids(doc: &Value, out: &mut Vec<String>) {
    let mut seen: Vec<(&str, String)> = Vec::new();
    for section in [
        "identity-providers",
        "export",
        "hooks",
        "secrets",
        "providers",
    ] {
        let found = doc.map_of(section).into_iter().flatten();
        let mut names: Vec<&str> = found.filter_map(|(n, _)| n.as_str()).collect();
        if matches!(section, "hooks" | "providers") {
            names.sort();
            names.dedup();
        }
        for id in names {
            let pos = format!("{section}.{id}");
            if CORE_INSTANCES.split(' ').any(|c| c == id) {
                out.push(format!("instance id \"{id}\" is reserved for the core instance core/{id}; rename {pos}"));
            } else if let Some((_, first)) = seen.iter().find(|(n, _)| *n == id) {
                out.push(format!(
                    "instance id \"{id}\" is used by both {first} and {pos}; instance ids are unique across \
                     the deployment in 1.6, rename one"
                ));
            } else {
                seen.push((id, pos));
            }
        }
    }
}

fn carve_out(key: &str) -> String {
    format!(
        "{key} is retired (BUSBAR-3136): cloud metadata is refused for every outbound connection and no \
         configuration admits it; remove the key. security.blocked_metadata_hosts still extends the denylist"
    )
}

/// Maps a retired 1.5.5 key or unmappable metadata host entry to its refusal code and remedy text.
#[must_use]
pub fn unmappable(entry: &str) -> Option<(&'static str, &'static str)> {
    let trimmed = entry.trim();
    if !trimmed.is_ascii()
        && !net::url_host_to_ascii(trimmed).is_ok_and(|m| !m.trim_end_matches('.').is_empty())
    {
        return Some((
            "UTS #46 refuses it, so it is no name a URL client would dial",
            "Write the host in ASCII (an internationalized name as its punycode 'xn--' form), or remove it",
        ));
    }
    net::judged_host(trimmed).err()?;
    let bare = trimmed.trim_start_matches('[');
    let zone = bare.find('%').is_some_and(|at| {
        bare.get(..at)
            .is_some_and(|ip| ip.parse::<std::net::Ipv6Addr>().is_ok())
    });
    Some(if trimmed.contains('%') && !zone {
        (
            "it holds a '%' escape outside an IPv6 zone id, which a URL client decodes before it dials",
            "Write the host decoded (the name or address it spells), or remove it",
        )
    } else {
        (
            "its last label reads as a number but it is no IPv4 address a URL client reads",
            "Write an address as a dotted quad, or a name whose last label is not a number, or remove it",
        )
    })
}

fn metadata_lists(doc: &Value, stamped: bool, out: &mut Vec<String>) {
    let security = doc.get("security");
    fn list<'v>(block: Option<&'v Value>, key: &str) -> &'v [Value] {
        block.and_then(|b| b.seq_of(key)).map_or(&[], Vec::as_slice)
    }
    let refused = |entry: &str, why: String| {
        let said = format!("security.blocked_metadata_hosts entry '{entry}' {why}");
        coded(3122, said)
    };
    let stated = security.and_then(|s| s.get("blocked_metadata_hosts"));
    if stated.is_some_and(|v| !v.is_null() && !crate::load::all_text(v)) {
        let why = "security.blocked_metadata_hosts must be a list of host strings";
        out.push(coded(3122, why.into()));
    }
    let (cidr, hosts): (Vec<&str>, Vec<&str>) = list(security, "blocked_metadata_hosts")
        .iter()
        .filter_map(Value::as_str)
        .partition(|entry| entry.contains('/'));
    out.extend(cidr.into_iter().map(|entry| {
        let why = "contains '/' (CIDR is not supported here): these lists are matched by EXACT IP or hostname, so a \
                   CIDR/slash entry silently never matches and is a no-op. List exact IPs/hostnames instead (e.g. \
                   '169.254.169.254', not '169.254.0.0/16')";
        refused(entry, why.to_owned())
    }));
    const ALLOW: &str = "allow_metadata_hosts";
    if stamped && !list(security, ALLOW).is_empty() {
        out.push(carve_out("security.allow_metadata_hosts"));
    }
    let all = security.and_then(|s| s.get("allow_all_metadata"));
    if stamped && matches!(all, Some(Value::Bool(true))) {
        out.push(carve_out("security.allow_all_metadata"));
    }
    out.extend(hosts.into_iter().filter_map(|entry| {
        let (why, fix) = unmappable(entry)?;
        let why =
            format!("names no usable host: {why}, so it could never match a destination. {fix}");
        Some(refused(entry, why))
    }));
    let providers = doc.map_of("providers");
    for (name, entry) in providers.into_iter().flatten() {
        if stamped && !list(Some(entry), ALLOW).is_empty() {
            let name = name.as_str().unwrap_or_default();
            out.push(carve_out(&format!("provider '{name}' {ALLOW}")));
        }
    }
}

fn open_relay(doc: &Value) -> Option<&'static str> {
    let Some(auth) = doc.get("auth").filter(|auth| !auth.is_null()) else {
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

#[cfg(test)]
#[path = "rules_tests.rs"]
mod m17_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// The refusals of `text` on a data listener that serves plaintext by its written acceptance.
    fn refusals(text: &str) -> Vec<String> {
        let accepted =
            format!("listen_insecure_transport: {{accept: plaintext, reason: test}}\n{text}");
        crate::load::read(&accepted).expect("settles").refusals
    }

    fn raw(text: &str) -> Vec<String> {
        crate::load::read(text).expect("settles").refusals
    }

    #[test]
    fn a_listener_without_tls_or_acceptance_is_refused_unless_it_is_loopback() {
        let refused = raw(
            "config_version: 1\nauth: {chain: [anonymous]}\nlisten: \"0.0.0.0:8080\"\nadmin_listen: \"127.0.0.1:9\"\nadmin_require_mtls: false\n",
        );
        assert!(
            refused
                .iter()
                .any(|r| r.contains("`listen` 0.0.0.0:8080 has no TLS and no acceptance")),
            "{refused:?}"
        );
        for loopback in ["127.0.0.1:1", "[::1]:1", "[::ffff:127.0.0.1]:1"] {
            let refused = raw(&format!("listen: \"{loopback}\"\n"));
            assert!(refused.is_empty(), "{loopback}: {refused:?}");
        }
    }

    #[test]
    fn tls_beside_an_acceptance_is_a_contradiction() {
        let refused = raw("listen: \"127.0.0.1:1\"\ntls: {cert: {env: C}, key: {env: K}}\nlisten_insecure_transport: {accept: plaintext, reason: r}\n");
        assert!(
            refused
                .iter()
                .any(|r| r.contains("is written beside `tls`")),
            "{refused:?}"
        );
    }

    #[test]
    fn a_client_ca_the_reader_cannot_use_never_reads_as_no_mtls() {
        let head = "listen: \"127.0.0.1:1\"\nadmin_listen: \"0.0.0.0:9\"\n";
        for ca in ["{path: x}", "[a]", "{env: A, extra: 1}"] {
            let text = format!(
                "{head}admin_tls: {{cert: {{env: C}}, key: {{env: K}}, client_ca: {ca}}}\n"
            );
            let refused = raw(&text);
            assert!(
                refused.iter().any(|r| r.contains("admin_tls:")),
                "{ca}: {refused:?}"
            );
            assert!(
                refused.iter().any(|r| r.contains("BUSBAR-3130")),
                "{ca}: {refused:?}"
            );
        }
        let refused = raw(&format!("{head}admin_tls: {{cert: {{env: C}}, key: {{env: K}}, client_ca: {{env: A}}, client_auth: maybe}}\n"));
        assert!(
            refused
                .iter()
                .any(|r| r.contains("`client_auth` is `required` or `optional`")),
            "{refused:?}"
        );
        let refused = raw(&format!(
            "{head}admin_tls: {{cert: {{env: C}}, key: {{env: K}}, clent_ca: {{env: A}}}}\n"
        ));
        assert!(
            refused
                .iter()
                .any(|r| r.contains("unknown field `clent_ca`")),
            "{refused:?}"
        );
        let ok = raw(&format!(
            "{head}admin_tls: {{cert: {{env: C}}, key: {{env: K}}, client_ca: {{env: A}}}}\n"
        ));
        assert!(ok.is_empty(), "{ok:?}");
    }

    #[test]
    fn client_auth_required_without_ca_and_plaintext_url_creds_are_safe() {
        let head = "listen: \"127.0.0.1:1\"\nadmin_listen: \"127.0.0.1:9\"\n";
        let refused = raw(&format!(
            "{head}admin_tls: {{cert: {{env: C}}, key: {{env: K}}, client_auth: required}}\n"
        ));
        assert!(
            refused
                .iter()
                .any(|r| r.contains("client_auth needs client_ca")),
            "client_auth: required without client_ca must refuse: {refused:?}"
        );
        for url in [
            "http://user:s3cr3t@127.0.0.1:8080/tok?client_secret=xyz",
            "http:///user:s3cr3t@127.0.0.1:8080/tok?client_secret=xyz",
        ] {
            let msg = plaintext_refusal("p-outbound", url, "127.0.0.1");
            assert!(!msg.contains("s3cr3t"), "userinfo leaked in {msg}");
            assert!(!msg.contains("client_secret"), "query leaked in {msg}");
        }
    }

    #[test]
    fn a_handshake_bound_of_zero_or_the_wrong_type_is_refused() {
        for bound in ["0", "\"ten\"", "-1"] {
            let refused = raw(&format!(
                "listen: \"127.0.0.1:1\"\nlimits: {{tls_handshake_timeout_secs: {bound}}}\n"
            ));
            assert!(
                refused
                    .iter()
                    .any(|r| r.contains("tls_handshake_timeout_secs")),
                "{bound}: {refused:?}"
            );
        }
    }

    #[test]
    fn an_unknown_root_key_is_named_and_a_plane_section_is_not() {
        let settled = crate::load::read("goovernance: {}\npools: {}\nauth: {chain: [anonymous]}\n")
            .expect("loads");
        let plane = crate::Plane {
            term: "pools".to_owned(),
            ..crate::Plane::default()
        };
        let refused = settled.judge_planes(&[plane], &[]);
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(
            refused[0].starts_with("unknown field `goovernance`, expected one of `config_version`")
        );
    }

    #[test]
    fn public_url_is_a_bare_https_origin_or_a_private_http_one() {
        for (url, needle) in [
            ("ftp://127.0.0.1", "absolute http(s) URL"),
            ("https://", "has no host"),
            ("http://example.com", "must use https for a public host"),
            ("https://127.0.0.1/v1", "must be a bare origin"),
            (
                "https://169.254.169.254",
                "blocked cloud-metadata host '169.254.169.254'",
            ),
        ] {
            let refused = refusals(&format!(
                "public_url: \"{url}\"\nauth: {{chain: [anonymous]}}\n"
            ));
            assert!(
                refused.iter().any(|r| r.contains(needle)),
                "{url}: {refused:?}"
            );
        }
        for url in [
            "https://busbar.example.com",
            "http://127.0.0.1:8080",
            "https://h/",
        ] {
            let refused = refusals(&format!(
                "public_url: \"{url}\"\nauth: {{chain: [anonymous]}}\n"
            ));
            assert!(refused.is_empty(), "{url}: {refused:?}");
        }
    }

    #[test]
    fn a_keys_chain_needs_a_signing_key_that_is_not_none() {
        let refused = refusals("auth:\n  chain: [keys]\n");
        assert!(
            refused[0].contains("auth.signing_key is required"),
            "{refused:?}"
        );
        let refused = refusals("auth:\n  chain: [keys]\n  signing_key: none\n");
        assert!(refused[0].contains("NO credential"), "{refused:?}");
        assert!(refusals("auth:\n  chain: [keys]\n  signing_key: {env: K}\n").is_empty());
    }

    #[test]
    fn an_inline_credential_is_refused_without_its_value() {
        let refused = refusals("providers:\n  p:\n    api_key: sk-planted-value\n");
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(
            refused[0].starts_with(
                "providers.p.api_key: a secret value must be a REFERENCE, never an inline literal"
            ),
            "{refused:?}"
        );
        assert!(!refused[0].contains("sk-planted-value"), "{refused:?}");
        assert!(refusals("providers:\n  p:\n    api_key: none\n").is_empty());
        assert!(refusals("providers:\n  p:\n    api_key: {env: PATH}\n").is_empty());
        let refused = refusals("auth:\n  chain: [keys]\n  signing_key: 0011aabb\n");
        assert!(
            refused.iter().any(
                |line| line.starts_with("auth.signing_key: a secret value must be a REFERENCE")
            ),
            "{refused:?}"
        );
        assert!(
            !refused.iter().any(|line| line.contains("0011aabb")),
            "{refused:?}"
        );
    }

    #[test]
    fn an_open_relay_in_an_unstamped_document_is_said_once() {
        let settled = crate::load::read("listen: \"127.0.0.1:0\"\n").expect("settles");
        assert!(settled.migration[0].starts_with("BUSBAR-8014: no `auth:` block: "));
        let settled = crate::load::read("auth: {chain: []}\n").expect("settles");
        assert!(settled.migration[0].contains("`auth.chain: []`"));
        let settled = crate::load::read("config_version: 1\n").expect("settles");
        assert!(settled.migration.is_empty());
    }

    #[test]
    fn a_stamped_empty_auth_block_is_refused_naming_auth_chain() {
        let settled = crate::load::read("config_version: 1\nlisten: \"127.0.0.1:0\"\nauth: {}\n")
            .expect("settles");
        assert!(
            settled
                .refusals
                .iter()
                .any(|r| r.contains("BUSBAR-8014") && r.contains("auth.chain")),
            "{:?}",
            settled.refusals
        );
    }

    #[test]
    fn a_reference_in_the_memory_stores_settings_is_refused_by_its_path() {
        let refused = refusals(
            "store: {module: memory, settings: {pool: {path: {env: X}}}}\nauth: {chain: [anonymous]}\n",
        );
        assert!(
            refused[0].starts_with("store.settings.pool.path: "),
            "{refused:?}"
        );
        assert!(refused[0].contains("'memory' did not declare it as a secret"));
    }

    #[test]
    fn an_unresolvable_browser_login_secret_is_named() {
        let refused = refusals(
            "identity-providers:\n  corp:\n    module: oidc\n    browser_login:\n      client_secret: \
             {env: BUSBAR_RC3_RULES_TEST_NEVER_SET}\nauth: {chain: [anonymous]}\n",
        );
        assert!(
            refused[0].starts_with("identity-providers.corp.browser_login.client_secret: "),
            "{refused:?}"
        );
    }

    #[test]
    fn a_publish_as_naming_a_default_name_is_refused_naming_both() {
        let tools = |publish: &str| {
            refusals(&format!(
                "tools:\n  servers:\n    foo: {{tools_allow: {{bar: {{}}}}}}\n    other: {{tools_allow: \
                 {{anything: {{publish_as: {publish}}}}}}}\nauth: {{chain: [anonymous]}}\n"
            ))
        };
        let refused = tools("foo_bar");
        assert!(refused[0].contains("published as `foo_bar`"), "{refused:?}");
        assert!(refused[0].contains("`tools.foo.tools_allow.bar`"));
        assert!(refused[0].contains("`tools.other.tools_allow.anything.publish_as:`"));
        assert!(tools("greet").is_empty());
    }

    #[test]
    fn credential_shapes_follow_the_auth_style() {
        assert!(client_pair("id:secret").is_ok());
        assert!(client_pair("no-colon").is_err());
        assert!(client_pair(":secret").is_err());
        assert_eq!(
            service_account("client-id:secret"),
            Err(NOT_A_SERVICE_ACCOUNT)
        );
        let bad = service_account(r#"{"client_email":"a@b","private_key":"not-a-key"}"#);
        assert!(bad.expect_err("refused").contains("does not base64-decode"));
        assert!(service_account(r#"{"client_email":"a@b","private_key":"AAAA"}"#).is_ok());
    }

    #[test]
    fn interpolation_notes_an_unset_variable_by_name() {
        let settled =
            crate::load::read("# ${BUSBAR_RC3_RULES_TEST_UNSET}\nauth: {chain: [anonymous]}\n")
                .expect("settles");
        assert_eq!(settled.unset, ["BUSBAR_RC3_RULES_TEST_UNSET"]);
    }
}

#[cfg(test)]
mod review_tests {
    use super::*;

    #[test]
    fn an_inline_signing_key_is_refused_without_its_value() {
        let doc: Value = busbar_plugin_sdk::yaml::from_str(
            "config_version: 1\nauth:\n  chain: [keys]\n  signing_key: 00112233aabbccdd\n",
        )
        .expect("a document");
        let mut refused = Vec::new();
        signing_key(&doc, &mut refused);
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(
            refused[0].starts_with(
                "auth.signing_key: a secret value must be a REFERENCE, never an inline literal"
            ),
            "{refused:?}"
        );
        assert!(!refused[0].contains("00112233aabbccdd"));
    }

    #[test]
    fn an_instance_acceptance_is_judged_as_rc1_judges_it() {
        let judged = |block: &str| {
            let value: Value = busbar_plugin_sdk::yaml::from_str(block).expect("a value");
            acceptance_at("store.insecure_transport", &value)
        };
        assert_eq!(judged("{accept: plaintext, reason: lab}"), Ok(1));
        assert_eq!(
            judged("{accept: [plaintext, unverified_tls], reason: lab}"),
            Ok(3)
        );
        let refused = [
            (
                "plaintext",
                "BUSBAR-3163: store.insecure_transport must be a map",
            ),
            (
                "{accept: plaintext, why: x}",
                "BUSBAR-3163: store.insecure_transport.why is not a key",
            ),
            (
                "{reason: lab}",
                "BUSBAR-3163: store.insecure_transport.accept is missing",
            ),
            (
                "{accept: tls, reason: lab}",
                "BUSBAR-3163: store.insecure_transport.accept is not plaintext",
            ),
            (
                "{accept: [], reason: lab}",
                "BUSBAR-3163: store.insecure_transport.accept is an empty list",
            ),
            (
                "{accept: [plaintext, plaintext], reason: lab}",
                "BUSBAR-3163: store.insecure_transport.accept repeats a value",
            ),
            (
                "{accept: plaintext}",
                "BUSBAR-3163: store.insecure_transport.reason is missing or empty",
            ),
            (
                "{accept: plaintext, reason: \"<why this is acceptable>\"}",
                "BUSBAR-3163: store.insecure_transport.reason is the <why ...> placeholder",
            ),
        ];
        for (block, said) in refused {
            assert!(
                judged(block).is_err_and(|why| why.starts_with(said)),
                "{block}"
            );
        }
        let doc: Value = busbar_plugin_sdk::yaml::from_str(
            "store:\n  module: memory\n  insecure_transport: {accept: plaintext}\npools:\n  insecure_transport: x\n",
        )
        .expect("a document");
        let mut out = Vec::new();
        acceptances(&doc, &mut out);
        assert_eq!(out.len(), 2, "{out:?}");
    }
}
