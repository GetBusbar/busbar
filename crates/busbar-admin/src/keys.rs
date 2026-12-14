// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The key routes (rc1's `/api/v1/admin/keys` family) over the engine's key table: mint (`POST /keys`, the token
//! shown once), list, read, and revoke (`POST /keys/{id}/revoke`). A key's view is rc1's `key_meta` members this
//! core holds; the members it does not hold yet are `null`. A mint naming a `group` binds the key to it; naming a
//! `parent` too auto-provisions the group as a leaf under that parent ([`Groups::plan_mint`]).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use busbar_engine::authn::{Key, KeyAudit, Mint};
use busbar_engine::store::CoreStore;
use busbar_engine::Keys;
use busbar_plugin_sdk::host_side::codec::auth::IssuedShape;
use busbar_plugin_sdk::yaml::prelude::*;

use crate::groups::Groups;
use crate::{hex, quote, Answer};

/// The admin scopes a key's admin grant may hold.
const SCOPES: [&str; 2] = ["full", "read-only"];

/// The answer to `method` on `route` (below the mount) when it is a key route.
#[cfg(test)]
fn route(keys: &Keys, groups: &Groups, method: &str, route: &str, body: &[u8]) -> Option<Answer> {
    route_query(keys, groups, method, route, "", body, None)
}

const KEY_REPLAY_SECS: u64 = 600;
const IDEMP_INST: &str = "busbar.idemp";
const IDEMP_SCHEMA: &str = "key.v1";

static KEY_REPLAYS: LazyLock<Mutex<BTreeMap<(String, String), crate::trust::Held>>> =
    LazyLock::new(Mutex::default);

pub(crate) fn is_indeterminate(answer: &Answer) -> bool {
    answer
        .refusal
        .as_ref()
        .is_some_and(|(r, _)| *r == "store_indeterminate")
}

/// Computes a stable quoted ETag over a key's mutable metadata fields (`DE-E13`).
pub(crate) fn key_etag(key: &Key) -> String {
    let digest = busbar_crypto::sha256(view(key, None).as_bytes());
    format!("\"{}\"", hex(&digest[..16]))
}

/// Enforces `If-Match` against a single key's ETag for `PATCH`/`DELETE /keys/{id}`.
pub(crate) fn check_key_if_match(
    keys: &Keys,
    id: &str,
    if_match: Option<&str>,
    require_if_match: bool,
) -> Result<(), Answer> {
    let Some(raw) = if_match.map(str::trim) else {
        return if require_if_match {
            Err(Answer::refuse(
                428,
                "precondition_required",
                "If-Match header is required when auth.require_if_match is true",
            ))
        } else {
            Ok(())
        };
    };
    if raw == "*" {
        return Ok(());
    }
    let bare = raw.strip_prefix("W/").unwrap_or(raw);
    if !(bare.len() >= 2 && bare.starts_with('"') && bare.ends_with('"')) {
        return Err(Answer::bad(
            "malformed_if_match",
            "malformed If-Match: expected the quoted key ETag or *",
        ));
    }
    let Some(key) = keys.get(id) else {
        return Ok(());
    };
    let current = key_etag(&key);
    if bare != current {
        return Err(Answer::conflict(
            "stale_if_match",
            format!("If-Match {bare} is stale (current is {current})"),
        ));
    }
    Ok(())
}

/// Honors `Idempotency-Key` on `POST /keys` and `POST /keys/{id}/rotate` (docs/admin-api.md).
pub(crate) fn with_idempotency(
    store: Option<&Arc<CoreStore>>,
    actor: &str,
    method: &str,
    route: &str,
    key_raw: Option<&[u8]>,
    body: &[u8],
    run: impl FnOnce() -> Answer,
) -> (Answer, bool) {
    use crate::trust::Held;
    use busbar_engine::store as st;
    let nope = |a: Answer| (a.with("x-busbar-effect", "not_applied"), false);
    let conflict = |r, m| nope(Answer::conflict(r, m));
    let Some(raw) = key_raw else {
        return (run(), false);
    };
    let ok = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-');
    if raw.is_empty() || raw.len() > 128 || !raw.iter().all(ok) {
        return nope(Answer::bad(
            "malformed_idempotency_key",
            "Idempotency-Key must be 1 to 128 of A-Z a-z 0-9 . _ : -",
        ));
    }
    let key = std::str::from_utf8(raw).unwrap_or_default();
    let digest =
        busbar_crypto::sha256(&[method.as_bytes(), b"\0", route.as_bytes(), b"\0", body].concat());
    let (dh, now) = (hex(&digest), crate::now_secs());
    let slot = (actor.to_owned(), format!("{method}:{route}:{key}"));
    let skey = busbar_crypto::sha256(format!("{actor}\0{method}\0{route}\0{key}").as_bytes());
    let (in_val, done_val) = (
        format!("in_flight|{dh}").into_bytes(),
        format!("applied|{dh}").into_bytes(),
    );
    let (mismatch_m, flight_m) = (
        "this Idempotency-Key was already used with a different request body",
        "a request with this Idempotency-Key is already in flight",
    );
    {
        let mut held = KEY_REPLAYS.lock().unwrap_or_else(PoisonError::into_inner);
        held.retain(|_, h| h.status == 0 || now.saturating_sub(h.at) < KEY_REPLAY_SECS);
        if let Some(first) = held.get(&slot) {
            return if first.digest != digest {
                conflict("idempotency_mismatch", mismatch_m)
            } else if first.status == 0 {
                conflict("idempotency_in_flight", flight_m)
            } else {
                (first.replay(), true)
            };
        }
        if let Some(s) = store {
            let unavail = |m| (Answer::refuse(503, "store_unavailable", m), false);
            match st::host_get_sync(s, IDEMP_INST, IDEMP_SCHEMA, &skey) {
                Ok(Some(prev)) => {
                    let txt = String::from_utf8_lossy(&prev);
                    let (state, hx) = txt.split_once('|').unwrap_or(("", ""));
                    if hx != dh {
                        return conflict("idempotency_mismatch", mismatch_m);
                    }
                    return if state == "applied" {
                        (Answer::conflict("idempotency_replayed", "this Idempotency-Key was already applied; secret cannot be replayed after restart"), false)
                    } else {
                        conflict("idempotency_in_flight", flight_m)
                    };
                }
                Ok(None) => {
                    match st::host_cas_sync(s, IDEMP_INST, IDEMP_SCHEMA, &skey, None, &in_val) {
                        Ok(true) => {}
                        Ok(false) => return conflict("idempotency_in_flight", flight_m),
                        Err(_) => return unavail("cannot claim Idempotency-Key in store"),
                    }
                }
                Err(_) => return unavail("cannot check Idempotency-Key in store"),
            }
        }
        held.insert(slot.clone(), Held::pending(now, digest));
    }
    let answer = run();
    let mut held = KEY_REPLAYS.lock().unwrap_or_else(PoisonError::into_inner);
    if answer.status < 300 {
        held.insert(slot, Held::from_answer(crate::now_secs(), digest, &answer));
        if let Some(s) = store {
            let _ = st::host_cas_sync(s, IDEMP_INST, IDEMP_SCHEMA, &skey, Some(&in_val), &done_val);
        }
    } else if !is_indeterminate(&answer) {
        held.remove(&slot);
        if let Some(s) = store {
            let _ = st::host_del_if_sync(s, IDEMP_INST, IDEMP_SCHEMA, &skey, &in_val);
        }
    }
    (answer, false)
}

/// The answer to `method` on `route` (below the mount) with raw URL `query` when it is a key route.
pub(crate) fn route_query(
    keys: &Keys,
    groups: &Groups,
    method: &str,
    route: &str,
    query: &str,
    body: &[u8],
    audit: Option<KeyAudit<'_>>,
) -> Option<Answer> {
    if route == "/keys" {
        return match method {
            "GET" | "HEAD" => Some(Answer::new(200, list(keys, query))),
            "POST" => Some(mint_issuing_audited(
                keys,
                groups,
                body,
                &[],
                ("full", None),
                audit,
            )),
            _ => None,
        };
    }
    let rest = route.strip_prefix("/keys/")?;
    let not_found = || Answer::refuse(404, "unknown_resource", format!("key `{rest}` not found"));
    match (method, rest.split_once('/')) {
        ("GET" | "HEAD", None) => Some(keys.get(rest).map_or_else(not_found, |key| {
            let etag = key_etag(&key);
            Answer::new(200, view(&key, None)).tagged(etag)
        })),
        ("PATCH", None) => Some(patch(keys, groups, rest, body, audit)),
        ("DELETE", None) => Some(match keys.delete_with(rest, audit) {
            Ok(Some(_)) => Answer::new(204, ""),
            Ok(None) => not_found(),
            Err(why) => store_err("delete_key", &why),
        }),
        ("POST", Some((id, "rotate"))) => Some(match keys.rotate_with(id, audit) {
            Ok(Some((key, token))) => Answer::new(200, view(&key, Some(&token))),
            Ok(None) => Answer::refuse(404, "unknown_resource", format!("key `{id}` not found")),
            Err(why) => store_err("rotate_key", &why),
        }),
        ("POST", Some((id, "revoke"))) => Some(match keys.revoke_with(id, audit) {
            Ok(Some(key)) => Answer::new(200, format!(r#"{{"revoked":{}}}"#, quote(&key.id))),
            Ok(None) => Answer::refuse(404, "unknown_resource", format!("key `{id}` not found")),
            Err(why) => store_err("revoke_key", &why),
        }),
        _ => None,
    }
}

/// `POST /keys`: the body names the key (`name`) and states its grants (`admin: {scope}`, `group`, each
/// `allowed_<term>` list); `parent` names the group a new `group` is provisioned under. 201 with the key's view, its
/// token and whether the mint provisioned its group; 400 for a body that is not a JSON object or names an admin scope
/// there is none of; the group refusals of [`Groups::acquire_for_mint`].
#[cfg(test)]
fn mint(keys: &Keys, groups: &Groups, body: &[u8]) -> Answer {
    mint_issuing(keys, groups, body, &[], ("full", None))
}

#[cfg(test)]
fn mint_issuing(
    keys: &Keys,
    groups: &Groups,
    body: &[u8],
    shapes: &[(String, IssuedShape)],
    caller: (&str, Option<&[String]>),
) -> Answer {
    mint_issuing_audited(keys, groups, body, shapes, caller, None)
}

/// [`mint`], an `issue: [<kind>]` judged against the issued kinds the linked auth plugins declare (`shapes`): at most
/// one, a declared one, its credential drawn in the declared shape and shown once beside the token.
pub(crate) fn mint_issuing_audited(
    keys: &Keys,
    groups: &Groups,
    body: &[u8],
    shapes: &[(String, IssuedShape)],
    caller: (&str, Option<&[String]>),
    audit: Option<KeyAudit<'_>>,
) -> Answer {
    let (caller_scope, caller_verbs) = caller;
    if caller_scope != "full" {
        return Answer::refuse(
            403,
            "forbidden",
            "admin credential does not hold the required permission",
        );
    }
    let Some(doc) = crate::object(body) else {
        return Answer::new(400, "");
    };
    let opt_str = |v: Option<&Value>| match v.filter(|v| !v.is_null()) {
        None => Ok(None),
        Some(v) => v.as_str().map(|s| Some(s.to_owned())).ok_or(()),
    };
    let admin = doc.get("admin").filter(|admin| !admin.is_null());
    let scope = match admin {
        None => None,
        Some(a) => match a
            .get("scope")
            .and_then(Value::as_str)
            .filter(|s| SCOPES.contains(s))
        {
            Some(scope) => Some(scope.to_owned()),
            None => return Answer::new(400, ""),
        },
    };
    let opt_str_list = |v: Option<&Value>| -> Result<Option<Vec<String>>, ()> {
        v.filter(|v| !v.is_null())
            .map(|l| {
                l.as_sequence()
                    .and_then(|s| s.iter().map(|i| i.as_str().map(str::to_owned)).collect())
                    .ok_or(())
            })
            .transpose()
    };
    let Ok(admin_verbs) = opt_str_list(admin.and_then(|a| a.get("verbs"))) else {
        return Answer::new(400, "");
    };
    let admin_verbs = admin_verbs.filter(|v| !v.is_empty());
    if let (Some(allowed), Some(_)) = (caller_verbs, &scope) {
        if admin_verbs
            .as_ref()
            .is_none_or(|req| req.iter().any(|v| !allowed.iter().any(|h| h == v)))
        {
            return Answer::refuse(
                403,
                "forbidden",
                "cannot mint an admin key with broader permissions than the caller",
            );
        }
    }
    const KNOWN_FIELDS: &str =
        "name admin group parent audience expires_at expires_in issue labels enabled metadata notes";
    let mut grants = Vec::new();
    for (field, list) in doc.as_mapping().into_iter().flatten() {
        let Some(field) = field.as_str() else {
            return Answer::new(400, "");
        };
        if field.starts_with("allowed_") {
            if !is_str_list(list) {
                return Answer::new(400, "");
            }
            let mut json = String::new();
            busbar_config::load::json(list, &mut json);
            grants.push((field.to_owned(), json));
        } else if !KNOWN_FIELDS.split(' ').any(|k| k == field) {
            return Answer::new(400, "");
        }
    }
    let Ok(labels) = parse_labels(doc.get("labels")) else {
        return Answer::new(400, "");
    };
    let bad_opt = |k, ok: fn(&Value) -> bool| doc.get(k).is_some_and(|v| !v.is_null() && !ok(v));
    if bad_opt("enabled", |v| v.as_bool().is_some())
        || bad_opt("notes", |v| v.as_str().is_some())
        || bad_opt("metadata", Value::is_mapping)
    {
        return Answer::new(400, "");
    }
    let Ok(issue) = opt_str_list(doc.get("issue")) else {
        return Answer::new(400, "");
    };
    let issued = match issue.as_deref().unwrap_or(&[]) {
        [] => None,
        [want] => match shapes.iter().find(|(kind, _)| kind == want) {
            Some((kind, shape)) => Some((kind.as_str(), shape)),
            None => return Answer::bad("malformed_body", format!("`issue` names `{want}`, which no admitted auth plugin declares as its issued kind")),
        },
        _ => return Answer::bad("malformed_body", "`issue` names more than one kind; a mint issues at most one"),
    };
    let (Ok(name), Ok(group), Ok(parent), Ok(audience), Ok(expires_in)) = (
        opt_str(doc.get("name")),
        opt_str(doc.get("group")),
        opt_str(doc.get("parent")),
        opt_str(doc.get("audience")),
        opt_str(doc.get("expires_in")),
    ) else {
        return Answer::new(400, "");
    };
    // The token's expiry: `expires_at` (Unix seconds) or `expires_in` (`<n>s`, `m`, `h` or `d`), never both.
    let exp = match (doc.get("expires_at").filter(|v| !v.is_null()), expires_in) {
        (None, None) => None,
        (Some(at), None) => match at.as_u64() {
            Some(at) if at <= busbar_engine::authn::now_s() => return past(),
            Some(at) => Some(at),
            None => return Answer::new(400, ""),
        },
        (None, Some(span)) => match lifetime(&span) {
            Some(secs) => Some(busbar_engine::authn::now_s().saturating_add(secs)),
            None => return Answer::new(400, ""),
        },
        (Some(_), Some(_)) => return Answer::new(400, ""),
    };
    let pin = match (group.as_deref(), parent.as_deref()) {
        (None, Some(_)) => return Answer::bad("parent_without_group", "`parent` was given without `group`; `parent` names the group to auto-provision `group` under, so `group` is required with it"),
        (None, None) => None,
        (Some(g), p) => match groups.acquire_for_mint(g, p) {
            Ok(pin) => Some(pin),
            Err(refused) => return refused,
        },
    };
    let provision = pin.as_ref().is_some_and(|p| p.provisioned);
    let asked = Mint {
        name: name.unwrap_or_default(),
        admin: scope,
        admin_verbs,
        group: group.clone(),
        audience,
        grants,
        labels,
        exp,
    };
    let minted = keys.mint_audited(asked, issued, audit);
    match minted {
        Ok((key, token, credential)) => {
            if let Some(pin) = pin {
                pin.commit();
            }
            let mut body = view(&key, Some(&token));
            body.pop();
            if let (Some((kind, _)), Some((public_id, secret))) = (issued, credential) {
                let _ = write!(
                    body,
                    r#","issued":[{{"kind":{},"public_id":{},"secret":{}}}]"#,
                    quote(kind),
                    quote(&public_id),
                    quote(&secret)
                );
            }
            let _ = write!(body, r#","group_provisioned":{provision}}}"#);
            Answer::new(201, body)
        }
        Err(why) => {
            if let Some(pin) = pin {
                if why.starts_with("indeterminate:") {
                    pin.commit();
                } else {
                    pin.rollback(keys);
                }
            }
            store_err("create_key", &why)
        }
    }
}

fn is_str_list(v: &Value) -> bool {
    v.as_sequence()
        .is_some_and(|items| items.iter().all(|item| item.as_str().is_some()))
}

fn store_err(op: &str, why: &str) -> Answer {
    eprintln!("ERROR busbar: admin store operation failed operation={op} error={why}");
    if why.starts_with("indeterminate:") {
        Answer::refuse(
            503,
            "store_indeterminate",
            "store commit outcome indeterminate; check resource state before retrying",
        )
    } else {
        Answer::new(500, "")
    }
}

/// `PATCH /keys/{id}`: the body changes what it states of `enabled`, `group` (an existing group, or `null`),
/// `expires_at` (Unix seconds, or `null`) and each `allowed_<term>` list (`labels` is accepted and kept by no
/// member). 200 with the key's view; 400 for a body that is no JSON object, a member of the wrong type, an unknown
/// group or any other member, and nothing changes; 404 for no such key.
fn patch(
    keys: &Keys,
    groups: &Groups,
    id: &str,
    body: &[u8],
    audit: Option<KeyAudit<'_>>,
) -> Answer {
    let Some(doc) = crate::object(body) else {
        return Answer::new(400, "");
    };
    let pairs = doc.as_mapping().map_or(&[][..], Vec::as_slice);
    let (mut enabled, mut group, mut expires_at, mut labels, mut grants) =
        (None, None, None, None, Vec::new());
    for (field, value) in pairs {
        match (field.as_str().unwrap_or_default(), value) {
            ("enabled", value) if value.as_bool().is_some() => enabled = value.as_bool(),
            ("group", value) if value.is_null() => group = Some(None),
            ("group", value) => match value.as_str() {
                Some(name) => group = Some(Some(name.to_owned())),
                None => return Answer::new(400, ""),
            },
            ("expires_at", value) if value.is_null() => expires_at = Some(None),
            ("expires_at", value) if value.as_u64().is_some() => {
                if value
                    .as_u64()
                    .is_some_and(|at| at <= busbar_engine::authn::now_s())
                {
                    return past();
                }
                expires_at = Some(value.as_u64());
            }
            ("labels", value) => match parse_labels(Some(value)) {
                Ok(parsed) => labels = Some(parsed),
                Err(()) => return Answer::new(400, ""),
            },
            (field, list) if field.starts_with("allowed_") && is_str_list(list) => {
                let mut json = String::new();
                busbar_config::load::json(list, &mut json);
                grants.push((field.to_owned(), json));
            }
            _ => return Answer::new(400, ""),
        }
    }
    let group_pin = match group.as_ref().and_then(|g| g.as_deref()) {
        Some(name) => match groups.acquire_for_mint(name, None) {
            Ok(pin) => Some(pin),
            Err(_) => return Answer::new(400, ""),
        },
        None => None,
    };
    let changed = keys.try_change_with(id, audit, |key| {
        if enabled == Some(true) && key.revoked {
            return Err("BUSBAR-4044: a revoked key is never re-enabled");
        }
        if let Some(enabled) = enabled {
            key.enabled = enabled;
        }
        if let Some(ref group) = group {
            key.group.clone_from(group);
        }
        if let Some(expires_at) = expires_at {
            key.expires_at = expires_at;
        }
        if let Some(ref labels) = labels {
            key.labels.clone_from(labels);
        }
        for (field, json) in &grants {
            match key.grants.iter_mut().find(|(held, _)| held == field) {
                Some((_, list)) => list.clone_from(json),
                None => key.grants.push((field.clone(), json.clone())),
            }
        }
        Ok(())
    });
    let finish_pin = |pin: Option<crate::groups::GroupPin<'_>>, commit: bool| {
        if let Some(p) = pin {
            if commit {
                p.commit();
            } else {
                p.rollback(keys);
            }
        }
    };
    match changed {
        Ok(Some(Ok(key))) => {
            finish_pin(group_pin, true);
            let etag = key_etag(&key);
            Answer::new(200, view(&key, None)).tagged(etag)
        }
        Ok(Some(Err(why))) => {
            finish_pin(group_pin, false);
            Answer::conflict("state_conflict", why)
        }
        Ok(None) => {
            finish_pin(group_pin, false);
            Answer::refuse(404, "unknown_resource", format!("key `{id}` not found"))
        }
        Err(why) => {
            finish_pin(group_pin, why.starts_with("indeterminate:"));
            store_err("patch_key", &why)
        }
    }
}

/// rc1's refusal of a key expiry that has already passed.
fn past() -> Answer {
    Answer::refuse(400, "key_expiry_fields", "expires_at is in the past")
}

/// A duration as rc1 writes one (`3600s`, `30m`, `24h`, `7d`), in seconds; `None` for anything else or zero.
fn lifetime(span: &str) -> Option<u64> {
    let unit = match span.as_bytes().last()? {
        b's' => 1,
        b'm' => 60,
        b'h' => 3_600,
        b'd' => 86_400,
        _ => return None,
    };
    let count: u64 = span.get(..span.len() - 1)?.parse().ok()?;
    count.checked_mul(unit).filter(|secs| *secs > 0)
}

/// Whether a mint body states a grant field (`allowed_*`) that is none of `grants` (each linked plane's
/// `allowed_<root term>`, the term exactly as the plane declares it): rc1 refuses it 400 and mints nothing.
pub(crate) fn misnamed_grant(grants: &[String], body: &[u8]) -> bool {
    crate::object(body)
        .as_ref()
        .and_then(Value::as_mapping)
        .into_iter()
        .flatten()
        .filter_map(|(field, _)| field.as_str())
        .any(|field| field.starts_with("allowed_") && !grants.iter().any(|g| g == field))
}

/// Parses a `labels` object (or absent/`null` -> empty map). Refuses non-string keys or values.
fn parse_labels(value: Option<&Value>) -> Result<BTreeMap<String, String>, ()> {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Ok(BTreeMap::new());
    };
    value
        .as_mapping()
        .ok_or(())?
        .iter()
        .map(|(k, v)| Some((k.as_str()?.to_owned(), v.as_str()?.to_owned())))
        .collect::<Option<_>>()
        .ok_or(())
}

/// Decodes percent-escapes in a query parameter value (`%3A` -> `:`, `+` -> ` `).
fn decode_query(raw: &str) -> String {
    let bytes = busbar_plugin_sdk::codec::percent_decode_lossy(raw.as_bytes(), true);
    String::from_utf8_lossy(&bytes).into_owned()
}

/// `GET /keys`: every matching key, oldest first, as one page (filtered by `?label=k:v` when stated).
fn list(keys: &Keys, query: &str) -> String {
    let filters: Vec<(String, String)> = query
        .split('&')
        .filter(|part| !part.is_empty())
        .filter_map(|part| part.split_once('='))
        .filter(|(k, _)| *k == "label")
        .filter_map(|(_, v)| {
            let decoded = decode_query(v);
            let (lk, lv) = decoded.split_once(':')?;
            Some((lk.to_owned(), lv.to_owned()))
        })
        .collect();
    let mut out = String::from(r#"{"items":["#);
    let mut written = 0usize;
    for key in keys.list() {
        if !filters
            .iter()
            .all(|(k, v)| key.labels.get(k).is_some_and(|have| have == v))
        {
            continue;
        }
        if written > 0 {
            out.push(',');
        }
        written += 1;
        out.push_str(&view(&key, None));
    }
    out.push_str(r#"],"next_cursor":null}"#);
    out
}

/// One key's view; a mint's adds the token, once.
fn view(key: &Key, token: Option<&str>) -> String {
    let opt = |value: Option<&str>| value.map_or_else(|| "null".to_owned(), quote);
    let secs = |value: Option<u64>| value.map_or_else(|| "null".to_owned(), |at| at.to_string());
    let mut out = String::with_capacity(512);
    let _ = write!(
        out,
        r#"{{"id":{},"name":{},"group":{},"enabled":{},"created_at":{},"labels":{{"#,
        quote(&key.id),
        quote(&key.name),
        opt(key.group.as_deref()),
        key.enabled,
        key.created_at,
    );
    for (n, (k, v)) in key.labels.iter().enumerate() {
        if n > 0 {
            out.push(',');
        }
        let _ = write!(out, "{}:{}", quote(k), quote(v));
    }
    out.push('}');
    for (field, list) in &key.grants {
        let _ = write!(out, ",{}:{list}", quote(field));
    }
    let admin = key.admin.as_deref().map_or_else(
        || "null".to_owned(),
        |scope| {
            let (verbs, all) = key
                .admin_verbs
                .as_deref()
                .map_or((String::new(), true), |v| {
                    (
                        v.iter().map(|s| quote(s)).collect::<Vec<_>>().join(","),
                        false,
                    )
                });
            format!(
                r#"{{"scope":{},"verbs":[{verbs}],"verbs_all":{all}}}"#,
                quote(scope)
            )
        },
    );
    let etag = hex(&busbar_crypto::sha256(
        format!("{}\n{}\n{}", key.id, key.name, key.created_at).as_bytes(),
    ));
    let _ = write!(
        out,
        r#","expires_at":{},"deleted_at":{},"minted_by":null,"minted_via":null,"idp_subject":{},"binding_mode":null,"admin":{admin},"rotation":{{"generation":"1","rotated_at":null,"count":"0"}},"origin":"created","etag":{},"state":{}"#,
        secs(key.expires_at),
        secs(key.deleted_at),
        opt(key.idp.as_ref().map(|(_, subject)| subject.as_str())),
        quote(etag.get(..16).unwrap_or_default()),
        quote(if key.revoked { "revoked" } else { "active" }),
    );
    if let Some(token) = token {
        let _ = write!(out, r#","token":{}"#, quote(token));
    }
    out.push('}');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_minted_key_is_listed_read_and_revoked() {
        let (keys, groups) = (
            Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok()),
            Groups::default(),
        );
        let minted = mint(
            &keys,
            &groups,
            br#"{"name":"console","admin":{"scope":"full"},"allowed_pools":["*"]}"#,
        );
        let (status, minted) = (minted.status, minted.body);
        assert_eq!(status, 201, "{minted}");
        assert!(minted.contains(r#""token":"bbk_"#), "{minted}");
        assert!(minted.contains(r#""allowed_pools":["*"]"#), "{minted}");
        assert!(minted.contains(r#""admin":{"scope":"full""#), "{minted}");
        assert!(
            minted.ends_with(r#","group_provisioned":false}"#),
            "{minted}"
        );
        let id = keys.list()[0].id.clone();
        let read = route(&keys, &groups, "GET", &format!("/keys/{id}"), b"").expect("a key route");
        assert_eq!(read.status, 200);
        assert!(
            !read.body.contains("token"),
            "a read never shows the token: {}",
            read.body
        );
        let revoked =
            route(&keys, &groups, "POST", &format!("/keys/{id}/revoke"), b"").expect("a key route");
        assert_eq!(revoked.status, 200);
        assert_eq!(&*revoked.body, format!(r#"{{"revoked":"{id}"}}"#));
        assert_eq!(
            route(&keys, &groups, "GET", "/keys/vk_none", b"").map(|a| a.status),
            Some(404)
        );
    }

    #[test]
    fn a_body_that_is_no_object_or_names_no_scope_is_refused() {
        let (keys, groups) = (
            Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok()),
            Groups::default(),
        );
        assert_eq!(mint(&keys, &groups, b"[1]").status, 400);
        assert_eq!(
            mint(&keys, &groups, br#"{"name":"x","admin":{"scope":"root"}}"#).status,
            400
        );
        assert!(keys.list().is_empty());
    }

    #[test]
    fn a_mint_binds_an_existing_group_or_provisions_one_under_its_parent() {
        let (keys, groups) = (
            Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok()),
            Groups::from_config("groups:\n  team-a: {}\n"),
        );
        let at = |body: &[u8]| mint(&keys, &groups, body);
        assert_eq!(at(br#"{"name":"a","group":"team-a"}"#).status, 201);
        assert_eq!(at(br#"{"name":"b","group":"missing"}"#).status, 400);
        assert_eq!(at(br#"{"name":"c","parent":"team-a"}"#).status, 400);
        let leaf = at(br#"{"name":"d","group":"leaf","parent":"team-a"}"#);
        assert_eq!(leaf.status, 201);
        assert!(
            leaf.body.ends_with(r#","group_provisioned":true}"#),
            "{}",
            leaf.body
        );
        assert!(groups.exists("leaf"));
        assert_eq!(keys.list().len(), 2);
    }

    #[test]
    fn a_grant_field_no_linked_plane_names_is_misnamed() {
        let grants = ["allowed_pools".to_owned(), "allowed_streams".to_owned()];
        for body in [
            &br#"{"name":"k","allowed_pools":["*"]}"#[..],
            br#"{"name":"k","allowed_streams":["*"],"group":"g"}"#,
            br#"{"name":"k"}"#,
        ] {
            assert!(!misnamed_grant(&grants, body));
        }
        for field in [
            "allowed_pool",
            "allowed_poolss",
            "allowed_",
            "allowed_Pools",
            "allowed_mcp_tools",
        ] {
            let body = format!(r#"{{"name":"k","{field}":["*"]}}"#);
            assert!(misnamed_grant(&grants, body.as_bytes()), "{field}");
        }
    }
}

#[cfg(test)]
mod review_tests {
    use super::*;

    #[test]
    fn a_mint_or_patch_of_a_past_expiry_is_refused_and_a_mint_expiry_is_the_rows() {
        let (keys, groups) = (
            Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok()),
            Groups::default(),
        );
        let past = mint(&keys, &groups, br#"{"name":"k","expires_at":1}"#);
        assert_eq!(past.status, 400);
        assert_eq!(
            past.refusal,
            Some(("key_expiry_fields", "expires_at is in the past".to_owned()))
        );
        assert!(keys.list().is_empty());
        let at = busbar_engine::authn::now_s() + 600;
        let body = format!(r#"{{"name":"k","expires_at":{at}}}"#);
        let minted = mint(&keys, &groups, body.as_bytes());
        assert_eq!(minted.status, 201);
        assert!(
            minted.body.contains(&format!(r#""expires_at":{at}"#)),
            "{}",
            minted.body
        );
        let id = keys.list()[0].id.clone();
        let patched = route(
            &keys,
            &groups,
            "PATCH",
            &format!("/keys/{id}"),
            br#"{"expires_at":1}"#,
        )
        .expect("a key route");
        assert_eq!(patched.status, 400);
        assert_eq!(keys.list()[0].expires_at, Some(at));
    }
}

#[cfg(test)]
mod issue_tests {
    use super::*;

    fn shape() -> IssuedShape {
        IssuedShape {
            id_prefix: "AKIA".into(),
            id_len: 20,
            id_alphabet: "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".into(),
            secret_len: 40,
            secret_alphabet: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
                .into(),
        }
    }

    #[test]
    fn a_mint_issues_the_one_declared_kind_beside_its_token() {
        let (keys, groups) = (
            Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok()),
            Groups::default(),
        );
        let shapes = vec![("sigv4".to_owned(), shape())];
        let minted = mint_issuing(
            &keys,
            &groups,
            br#"{"name":"k","issue":["sigv4"]}"#,
            &shapes,
            ("full", None),
        );
        assert_eq!(minted.status, 201, "{}", minted.body);
        assert!(
            minted
                .body
                .contains(r#""issued":[{"kind":"sigv4","public_id":"AKIA"#),
            "{}",
            minted.body
        );
        assert!(minted.body.contains(r#""token":"bbk_"#), "{}", minted.body);
        let unknown = mint_issuing(
            &keys,
            &groups,
            br#"{"name":"k","issue":["oauth"]}"#,
            &shapes,
            ("full", None),
        );
        assert_eq!(unknown.status, 400);
        let two = mint_issuing(
            &keys,
            &groups,
            br#"{"name":"k","issue":["sigv4","sigv4"]}"#,
            &shapes,
            ("full", None),
        );
        assert_eq!(two.status, 400);
        let plain = mint_issuing(
            &keys,
            &groups,
            br#"{"name":"plain"}"#,
            &shapes,
            ("full", None),
        );
        assert_eq!(plain.status, 201);
        assert!(!plain.body.contains("issued"), "{}", plain.body);
        assert_eq!(keys.list().len(), 2, "a refused mint mints nothing");
    }

    #[test]
    fn a_verb_restricted_caller_cannot_mint_a_broader_admin_key() {
        let (keys, groups) = (
            Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok()),
            Groups::default(),
        );
        let held = vec!["post_keys".to_owned()];
        let data = mint_issuing(
            &keys,
            &groups,
            br#"{"name":"data-only"}"#,
            &[],
            ("full", Some(&held)),
        );
        assert_eq!(data.status, 201, "{}", data.body);
        let unrestricted = mint_issuing(
            &keys,
            &groups,
            br#"{"name":"escalate","admin":{"scope":"full"}}"#,
            &[],
            ("full", Some(&held)),
        );
        assert_eq!(unrestricted.status, 403, "{}", unrestricted.body);
        let broader = mint_issuing(
            &keys,
            &groups,
            br#"{"name":"broader","admin":{"scope":"full","verbs":["post_keys","get_audit"]}}"#,
            &[],
            ("full", Some(&held)),
        );
        assert_eq!(broader.status, 403, "{}", broader.body);
        let equal = mint_issuing(
            &keys,
            &groups,
            br#"{"name":"same","admin":{"scope":"full","verbs":["post_keys"]}}"#,
            &[],
            ("full", Some(&held)),
        );
        assert_eq!(equal.status, 201, "{}", equal.body);
    }

    #[test]
    fn mint_refuses_wrong_typed_fields_with_400() {
        let (keys, groups) = (
            Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok()),
            Groups::default(),
        );
        for bad in [
            br#"{"name":"k","group":123}"#.as_slice(),
            br#"{"name":"k","audience":true}"#.as_slice(),
            br#"{"name":"k","parent":42}"#.as_slice(),
            br#"{"name":"k","expires_in":60}"#.as_slice(),
            br#"{"name":999}"#.as_slice(),
            br#"{"name":"k","issue":[123]}"#.as_slice(),
            br#"{"name":"k","enabled":"yes"}"#.as_slice(),
            br#"{"name":"k","allowed_pools":["*",123]}"#.as_slice(),
            br#"{"name":"k","allowed_pools":[null]}"#.as_slice(),
            br#"{"name":"k","allowed_pools":"*"}"#.as_slice(),
        ] {
            let ans = mint_issuing(&keys, &groups, bad, &[], ("full", None));
            assert_eq!(
                ans.status,
                400,
                "expected 400 for {:?}",
                String::from_utf8_lossy(bad)
            );
        }
        assert!(
            keys.list().is_empty(),
            "wrong-typed mints must mint nothing"
        );
    }

    #[test]
    fn patch_rejects_non_string_allowed_grants_and_enabling_revoked_key() {
        let (keys, groups) = (
            Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok()),
            Groups::from_config("groups:\n  team-a: {}\n  team-b: {}\n"),
        );
        let minted = mint(&keys, &groups, br#"{"name":"k","group":"team-a"}"#);
        assert_eq!(minted.status, 201);
        let id = keys.list()[0].id.clone();
        for bad in [
            br#"{"allowed_pools":["*",123]}"#.as_slice(),
            br#"{"allowed_pools":[true]}"#.as_slice(),
            br#"{"allowed_pools":"*"}"#.as_slice(),
        ] {
            let res = route(&keys, &groups, "PATCH", &format!("/keys/{id}"), bad).expect("route");
            assert_eq!(res.status, 400);
        }
        assert_eq!(
            route(
                &keys,
                &groups,
                "PATCH",
                &format!("/keys/{id}"),
                br#"{"enabled":false}"#
            )
            .expect("route")
            .status,
            200
        );
        assert_eq!(
            route(&keys, &groups, "POST", &format!("/keys/{id}/revoke"), b"")
                .expect("route")
                .status,
            200
        );
        let enable_revoked = route(
            &keys,
            &groups,
            "PATCH",
            &format!("/keys/{id}"),
            br#"{"enabled":true,"group":"team-b"}"#,
        )
        .expect("route");
        assert_eq!(enable_revoked.status, 409);
        let held = keys.get(&id).expect("still present");
        assert!(held.revoked);
        assert!(!held.enabled, "revoked key must not be re-enabled");
        assert_eq!(held.group.as_deref(), Some("team-a"));

        // Minting a leaf under team-a, then another mint naming the same leaf under team-b, must 409.
        assert_eq!(
            mint(
                &keys,
                &groups,
                br#"{"name":"a","group":"leaf","parent":"team-a"}"#
            )
            .status,
            201
        );
        let conflict = mint(
            &keys,
            &groups,
            br#"{"name":"b","group":"leaf","parent":"team-b"}"#,
        );
        assert_eq!(conflict.status, 409);
    }
}
