// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Admin key management routes (`/keys`, `/keys/{id}`, revoke, rotate) over the engine key table.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, LazyLock, Mutex};

use busbar_engine::authn::{now_s, Key, KeyAudit, Mint};
use busbar_engine::store::CoreStore;
use busbar_engine::Keys;
use busbar_plugin_sdk::host_side::codec::auth::IssuedShape;
use busbar_plugin_sdk::yaml::prelude::*;

use crate::groups::Groups;
use crate::{hex, quote, Answer};

const SCOPES: [&str; 2] = ["full", "read-only"];
/// The lifetime of a key whose mint states none.
const DEFAULT_TTL_S: u64 = 90 * 86_400;

#[cfg(test)]
fn route(keys: &Keys, groups: &Groups, method: &str, route: &str, body: &[u8]) -> Option<Answer> {
    route_query(keys, groups, method, route, "", body, None)
}

/// The longest lifetime (seconds) a key write may state under the minter's role ceilings, given its grants.
type CeilingOf<'a> = dyn Fn(&[(String, String)]) -> Result<Option<u64>, &'static str> + 'a;

/// Who asks for a key write, and what its grants are judged against.
#[derive(Clone, Copy)]
pub(crate) struct Caller<'a> {
    pub(crate) scope: &'a str,
    /// The verbs it is held to (`admin.verbs`), when it is.
    pub(crate) verbs: Option<&'a [String]>,
    pub(crate) ceiling: Option<&'a CeilingOf<'a>>,
    pub(crate) ceiled: bool,
    /// The member sets a key may be granted under `allow_caller_credential`, when they are known.
    pub(crate) caller_sets: Option<&'a [String]>,
    pub(crate) if_match: Option<&'a str>,
}

impl<'a> Caller<'a> {
    /// A caller of `scope` and `verbs` alone.
    #[cfg(test)]
    pub(crate) fn plain(scope: &'a str, verbs: Option<&'a [String]>) -> Self {
        Self {
            scope,
            verbs,
            ceiling: None,
            ceiled: false,
            caller_sets: None,
            if_match: None,
        }
    }

    /// Whether an admin grant (`scope`, `verbs`) is no broader than this caller's own.
    fn covers(&self, scope: &str, verbs: Option<&[String]>) -> bool {
        let scoped = self.scope == "full" || scope != "full";
        let held = self.verbs.is_none_or(|own| {
            verbs.is_some_and(|asked| asked.iter().all(|v| own.iter().any(|h| h == v)))
        });
        scoped && held
    }

    busbar_engine::impl_one! {
        /// Refuses a write on `key` when its stored admin grant is broader than this caller's.
        fn admits(&self, key: &Key) -> Result<(), Answer> { let broader = key.admin.as_deref().is_some_and(|scope| !self.covers(scope, key.admin_verbs.as_deref())); if broader { return Err(Answer::refuse(403, "insufficient_scope", "this admin key holds broader permissions than the caller; only an unrestricted admin may change it")); } self.unmoved(key) }
        /// Holds `key`'s grants and stored expiry within this caller's mint ceiling.
        fn within_ceiling(&self, key: &Key) -> Result<(), Answer> { if let Some(max) = self.capped(&key.grants)? { let latest = now_s().saturating_add(max); if key.expires_at.is_none_or(|at| at > latest) { return Err(Answer::refuse(403, "insufficient_scope", format!("this expiry is past the mint ceiling the minter's roles hold ({max} s, auth.policy.mint_ceilings)"))); } } Ok(()) }
    }

    /// Holds the caller's `If-Match` to the row the store is about to change.
    fn unmoved(&self, key: &Key) -> Result<(), Answer> {
        crate::check_etag(self.if_match, false, "key", || Some(key_etag(key)))
    }

    /// The ceiling on a write stating `grants`: its longest lifetime in seconds, or the refusal.
    fn capped(&self, grants: &[(String, String)]) -> Result<Option<u64>, Answer> {
        self.ceiling
            .map_or(Ok(None), |judge| judge(grants))
            .map_err(|why| Answer::refuse(403, "insufficient_scope", why))
    }

    busbar_engine::impl_one! {
        /// Refuses an `allow_caller_credential` name that is no passthrough member set of the running configuration.
        fn known_sets(&self, grants: &[(String, String)]) -> Result<(), Answer> { let Some(sets) = self.caller_sets else { return Ok(()); }; let asked = grants.iter().filter(|(field, _)| field == busbar_config::CALLER_GRANT).flat_map(|(_, list)| list_of(list)); for name in asked { if name != "*" && !sets.contains(&name) { return Err(body_err(format!("BUSBAR-3188: `allow_caller_credential` names `{name}`, which is no passthrough member set of the running configuration"))); } } Ok(()) }
    }
}

busbar_engine::impl_one! {
    fn body_err(why: impl Into<String>) -> Answer { Answer::bad("malformed_body", why) }
    fn field_err(field: &str, want: &str) -> Answer { body_err(format!("invalid `{field}`: expected {want}")) }
    fn no_object() -> Answer { body_err("the request body is not a valid JSON object") }
}

/// A group a key write provisioned (`true`) or took back (`false`), and the generation that did.
pub(crate) type GroupEvent = Option<(String, u64, bool)>;

busbar_engine::impl_one! {
    /// The names a grant's JSON list holds.
    fn list_of(json: &str) -> Vec<String> { let doc = busbar_plugin_sdk::yaml::from_str::<Value>(json).ok(); let items = doc.as_ref().and_then(Value::as_sequence); items.into_iter().flatten().filter_map(|v| v.as_str().map(str::to_owned)).collect() }
}

/// The longest key name, and 1.5.5's bounds on a key's labels.
const NAME_MAX: usize = 256;
const LABELS_MAX: usize = 16;
const LABEL_NAME_MAX: usize = 64;
const LABEL_VALUE_MAX: usize = 256;

const KEY_REPLAY_SECS: u64 = 600;

pub(crate) static KEY_REPLAYS: LazyLock<Mutex<BTreeMap<(String, String), crate::trust::Held>>> =
    LazyLock::new(Mutex::default);

busbar_engine::impl_one! {
    pub(crate) fn is_indeterminate(answer: &Answer) -> bool { answer.unsettled || answer.refusal.as_deref().is_some_and(|(r, _)| *r == "store_indeterminate") }
}

/// Computes the hex ETag digest over a key's mutable metadata fields, shared by HTTP `ETag` and body `etag`.
fn key_etag_raw(key: &Key) -> String {
    let mut raw = String::new();
    let _ = write!(
        raw,
        "{}\n{}\n{}\n{:?}\n{:?}\n{}\n{}\n{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{}\n{:?}",
        key.id,
        key.name,
        key.created_at,
        key.expires_at,
        key.deleted_at,
        key.revoked,
        key.enabled,
        key.group,
        key.audience,
        key.admin,
        key.admin_verbs,
        key.grants,
        key.labels,
        key.rotation_count,
        key.rotated_at,
    );
    hex(&busbar_crypto::sha256(raw.as_bytes())[..16])
}

busbar_engine::impl_one! {
    pub(crate) fn key_etag(key: &Key) -> String { format!("\"{}\"", key_etag_raw(key)) }
    pub(crate) fn check_key_if_match(keys: &Keys, id: &str, if_match: Option<&str>, require_if_match: bool) -> Result<(), Answer> { crate::check_etag(if_match, require_if_match, "key", || keys.get(id).map(|k| key_etag(&k))) }
}

/// Honors `Idempotency-Key` on `POST /keys` and `POST /keys/{id}/rotate`.
pub(crate) async fn with_idempotency(
    store: Option<&Arc<CoreStore>>,
    groups: &Groups,
    actor: &str,
    method: &str,
    target: &str,
    key_raw: Option<&[u8]>,
    body: &[u8],
    run: impl FnOnce() -> Answer,
) -> (Answer, crate::trust::IdempOutcome, bool) {
    use crate::trust::IdempOutcome;
    let Some(raw) = key_raw else {
        let a = run();
        let ok = a.status < 300;
        return (a, IdempOutcome::Executed, ok);
    };
    let ok = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-');
    if raw.is_empty() || raw.len() > 128 || !raw.iter().all(ok) {
        return (
            Answer::bad(
                "malformed_idempotency_key",
                "Idempotency-Key must be 1 to 128 of A-Z a-z 0-9 . _ : -",
            )
            .with("x-busbar-effect", "not_applied"),
            IdempOutcome::Refused,
            false,
        );
    }
    let key = std::str::from_utf8(raw).unwrap_or_default();
    let digest = crate::trust::request_digest(method, target, body);
    let slot = (actor.to_owned(), key.to_owned());
    let skey = crate::trust::idemp_store_key(actor, key);
    let path = target.split_once('?').map_or(target, |(r, _)| r);
    let route = path.strip_prefix("/api/v1/admin").unwrap_or(path);
    let leg_key = busbar_crypto::sha256(format!("{actor}\0{method}\0{route}\0{key}").as_bytes());
    let leg_dh = hex(&busbar_crypto::sha256(
        &[method.as_bytes(), b"\0", route.as_bytes(), b"\0", body].concat(),
    ));
    let did_apply = std::sync::atomic::AtomicBool::new(false);
    let did_ref = &did_apply;
    let (ans, _, outcome) = crate::trust::idemp_guard(
        store,
        crate::trust::IdempCfg {
            table: &KEY_REPLAYS,
            schema: "idemp.v1",
            replay_secs: KEY_REPLAY_SECS,
            replayed_msg:
                "this Idempotency-Key was already applied; secret cannot be replayed after restart",
            persist_response: false,
            legacy: Some(("key.v1", leg_key, leg_dh)),
        },
        (slot, skey, digest),
        async move {
            let a = run();
            let (applied, indet) = (a.status < 300, is_indeterminate(&a));
            did_ref.store(applied, std::sync::atomic::Ordering::Relaxed);
            (a, applied, indet, Some(groups.generation()))
        },
    )
    .await;
    let applied = did_apply.load(std::sync::atomic::Ordering::Relaxed);
    if applied {
        forget_secret_later();
    }
    (ans, outcome, applied)
}

busbar_engine::impl_one! {
    /// Drops a retained one-time secret once its replay window has passed, whether or not another request comes.
    fn forget_secret_later() { if let Ok(runtime) = tokio::runtime::Handle::try_current() { runtime.spawn(async { tokio::time::sleep(std::time::Duration::from_secs(KEY_REPLAY_SECS)).await; let mut held = crate::lock_of(&KEY_REPLAYS); crate::trust::expire(&mut held, crate::now_secs(), KEY_REPLAY_SECS); }); } }
}

busbar_engine::impl_one! {
    fn key_not_found(id: &str) -> Answer { Answer::refuse(404, "unknown_resource", format!("key `{id}` not found")) }
    /// Settles a write's group pin: the group event it leaves to record, as `(group, generation, created)`.
    fn settle_pin(pin: Option<crate::groups::GroupPin<'_>>, name: Option<&str>, keys: &Keys, commit: bool) -> Result<GroupEvent, Answer> { let Some(p) = pin else { return Ok(None); }; let gen = if commit { p.commit() } else { p.rollback(keys)? }; Ok(name.zip(gen).map(|(n, g)| (n.to_owned(), g, commit))) }
}

#[cfg(test)]
pub(crate) fn route_query(
    keys: &Keys,
    groups: &Groups,
    method: &str,
    route: &str,
    query: &str,
    body: &[u8],
    audit: Option<KeyAudit<'_>>,
) -> Option<Answer> {
    let full = Caller::plain("full", None);
    route_as(
        keys, groups, method, route, query, body, audit, &full, &mut None,
    )
}

busbar_engine::impl_one! {
    /// The key routes for `caller`.
    pub(crate) fn route_as(keys: &Keys, groups: &Groups, method: &str, route: &str, query: &str, body: &[u8], audit: Option<KeyAudit<'_>>, caller: &Caller<'_>, recorded: &mut GroupEvent) -> Option<Answer> { if route == "/keys" { return match method { "GET" | "HEAD" => Some(list_page(keys, query)), "POST" => Some(mint_issuing_audited(keys, groups, body, &[], caller, audit, recorded)), _ => None, }; } let rest = route.strip_prefix("/keys/")?; match (method, rest.split_once('/')) { ("GET" | "HEAD", None) => Some(keys.get(rest).map_or_else(|| key_not_found(rest), |key| Answer::new(200, view(keys, &key, None)).tagged(key_etag(&key)))), ("PATCH", None) => Some(patch(keys, groups, rest, body, audit, caller, recorded)), ("DELETE", None) => Some(match keys.delete_checked(rest, audit, |key| { caller.admits(key)?; caller.unmoved(key) }) { Ok(Some(Ok(_))) => Answer::new(204, ""), Ok(Some(Err(refused))) => refused, Ok(None) => key_not_found(rest), Err(why) => store_err("delete_key", &why), }), ("POST", Some((id, "rotate"))) => Some(match keys.rotate_checked(id, audit, |key| { caller.admits(key)?; if key.admin.is_some() && caller.ceiled { return Err(Answer::refuse(403, "insufficient_scope", "a caller under a mint ceiling cannot rotate an admin key")); } caller.within_ceiling(key) }) { Ok(Some(Ok((key, token, exp)))) => { Answer::new(200, view(keys, &key, Some((token.as_str(), exp)))) } Ok(Some(Err(refused))) => refused, Ok(None) => key_not_found(id), Err(why) => store_err("rotate_key", &why), }), ("POST", Some((id, "revoke"))) => Some(match keys.revoke_checked(id, audit, |key| caller.admits(key)) { Ok(Some(Ok(key))) => Answer::new(200, format!(r#"{{"revoked":{}}}"#, quote(&key.id))), Ok(Some(Err(refused))) => refused, Ok(None) => key_not_found(id), Err(why) => store_err("revoke_key", &why), }), _ => None, } }
}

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
    let caller = Caller::plain(caller.0, caller.1);
    mint_issuing_audited(keys, groups, body, shapes, &caller, None, &mut None)
}

/// Handles `POST /keys`, validating grants, optional group provisioning, and issued auth-plugin credentials.
pub(crate) fn mint_issuing_audited(
    keys: &Keys,
    groups: &Groups,
    body: &[u8],
    shapes: &[(String, IssuedShape)],
    caller: &Caller<'_>,
    audit: Option<KeyAudit<'_>>,
    recorded: &mut GroupEvent,
) -> Answer {
    if caller.scope != "full" {
        let msg = "admin credential does not hold the required permission";
        return Answer::refuse(403, "insufficient_scope", msg);
    }
    let Some(doc) = crate::object(body) else {
        return no_object();
    };
    let opt_str = |field: &str| match doc.get(field).filter(|v| !v.is_null()) {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .map(|s| Some(s.to_owned()))
            .ok_or_else(|| field_err(field, "a string")),
    };
    let admin = doc.get("admin").filter(|admin| !admin.is_null());
    if admin.is_some_and(|a| !a.is_mapping()) {
        return field_err("admin", "an object with `scope` and `verbs`");
    }
    if let Some(other) = admin.and_then(|a| crate::control::unknown_field(a, &["scope", "verbs"])) {
        return body_err(format!(
            "unknown field `{other}` in `admin`, expected `scope` or `verbs`"
        ));
    }
    let scope = match admin {
        None => None,
        Some(a) => match a
            .get("scope")
            .and_then(Value::as_str)
            .filter(|s| SCOPES.contains(s))
        {
            Some(scope) => Some(scope.to_owned()),
            None => return field_err("admin.scope", "`read-only` or `full`"),
        },
    };
    let opt_str_list = |field: &str, v: Option<&Value>| -> Result<Option<Vec<String>>, Answer> {
        v.filter(|v| !v.is_null())
            .map(|l| {
                l.as_sequence()
                    .and_then(|s| s.iter().map(|i| i.as_str().map(str::to_owned)).collect())
                    .ok_or_else(|| field_err(field, "a list of strings"))
            })
            .transpose()
    };
    let admin_verbs = match opt_str_list("admin.verbs", admin.and_then(|a| a.get("verbs"))) {
        Ok(verbs) => verbs,
        Err(refused) => return refused,
    };
    if let Some(unknown) = admin_verbs
        .iter()
        .flatten()
        .find(|verb| !crate::known_verb(verb))
    {
        return body_err(format!(
            "`admin.verbs` names `{unknown}`, which is no admin operation"
        ));
    }
    if scope.is_some() && caller.ceiled {
        return Answer::refuse(
            403,
            "insufficient_scope",
            "a caller under a mint ceiling cannot mint an admin key",
        );
    }
    if scope
        .as_deref()
        .is_some_and(|scope| !caller.covers(scope, admin_verbs.as_deref()))
    {
        let msg = "cannot mint an admin key with broader permissions than the caller";
        return Answer::refuse(403, "insufficient_scope", msg);
    }
    const KNOWN_FIELDS: &str =
        "name admin group parent audience expires_at expires_in issue labels enabled";
    let mut grants = Vec::new();
    for (field, list) in doc.as_mapping().into_iter().flatten() {
        let field = field.as_str().unwrap_or_default();
        if is_grant(field) && is_str_list(list) {
            grants.push((field.to_owned(), crate::control::to_json(list)));
        } else if is_grant(field) {
            return field_err(field, "a list of strings");
        } else if !KNOWN_FIELDS.split(' ').any(|k| k == field) {
            return body_err(format!("unknown field `{field}`"));
        }
    }
    if let Err(refused) = caller.known_sets(&grants) {
        return refused;
    }
    let longest = match caller.capped(&grants) {
        Ok(longest) => longest,
        Err(refused) => return refused,
    };
    let labels = match parse_labels(doc.get("labels")) {
        Ok(labels) => labels,
        Err(refused) => return refused,
    };
    let issue = match opt_str_list("issue", doc.get("issue")) {
        Ok(issue) => issue,
        Err(refused) => return refused,
    };
    let issued = match issue.as_deref().unwrap_or(&[]) {
        [] => None,
        [want] => match shapes.iter().find(|(kind, _)| kind == want) {
            Some((kind, shape)) => Some((kind.as_str(), shape)),
            None => return Answer::bad("malformed_body", format!("`issue` names `{want}`, which no admitted auth plugin declares as its issued kind")),
        },
        _ => return Answer::bad("malformed_body", "`issue` names more than one kind; a mint issues at most one"),
    };
    let (name, group, parent, audience, expires_in) = match (
        opt_str("name"),
        opt_str("group"),
        opt_str("parent"),
        opt_str("audience"),
        opt_str("expires_in"),
    ) {
        (Ok(n), Ok(g), Ok(p), Ok(a), Ok(e)) => (n, g, p, a, e),
        (Err(e), ..)
        | (_, Err(e), ..)
        | (_, _, Err(e), ..)
        | (_, _, _, Err(e), _)
        | (.., Err(e)) => return e,
    };
    let Some(name) = name else {
        return body_err("missing field `name`");
    };
    if name.len() > NAME_MAX {
        let why = format!(
            "`name` is {} bytes; it must be at most {NAME_MAX}",
            name.len()
        );
        return Answer::bad("overlong", why);
    }
    if audience.as_deref().is_some_and(|a| a.trim().is_empty()) {
        return field_err("audience", "a non-empty string");
    }
    if audience.is_some() && issued.is_some() {
        return body_err("`audience` cannot be combined with `issue`: an issued credential is bound to no audience");
    }
    // The token's expiry: `expires_at` (Unix seconds) or `expires_in` (`<n>s`, `m`, `h` or `d`), never both.
    let exp = match (doc.get("expires_at").filter(|v| !v.is_null()), expires_in) {
        (None, None) => None,
        (Some(at), None) => match at.as_u64() {
            Some(at) if at <= now_s() => return past(),
            Some(at) => Some(at),
            None => return field_err("expires_at", "a Unix time in whole seconds"),
        },
        (None, Some(span)) => match lifetime(&span) {
            Some(secs) => Some(now_s().saturating_add(secs)),
            None => return field_err("expires_in", "a duration such as `30m`, `24h` or `7d`"),
        },
        (Some(_), Some(_)) => {
            let why = "`expires_in` and `expires_at` are mutually exclusive; set at most one";
            return Answer::bad("key_expiry_fields", why);
        }
    };
    let exp = match within(longest, exp) {
        Ok(exp) => exp,
        Err(refused) => return refused,
    };
    let enabled = match doc.get("enabled").filter(|v| !v.is_null()) {
        Some(v) if v.as_bool().is_some() => v.as_bool(),
        Some(_) => return field_err("enabled", "a boolean"),
        None => None,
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
    let provisioned_gen = pin.as_ref().and_then(|p| p.committed_gen);
    let asked = Mint {
        name,
        admin: scope,
        admin_verbs,
        group: group.clone(),
        audience,
        grants,
        labels,
        exp,
        enabled,
    };
    let group_guard = pin.as_ref().and_then(crate::groups::GroupPin::gen_guard);
    let minted = keys.mint_audited_guarded(asked, issued, audit, group_guard, provisioned_gen);
    match minted {
        Ok((key, token, credential)) => {
            if let Ok(event) = settle_pin(pin, group.as_deref(), keys, true) {
                *recorded = event;
            }
            let signed_to = key.expires_at.unwrap_or_default();
            let mut body = view(keys, &key, Some((token.as_str(), signed_to)));
            body.pop();
            if let (Some((kind, _)), Some((public_id, secret))) = (issued, credential) {
                let (k, p) = (quote(kind), quote(&public_id));
                let _ = write!(body, r#","issued":[{{"kind":{k},"public_id":{p},"secret":"#);
                busbar_host::errors::quote_into(&mut body, &secret);
                body.push_str("}]");
            }
            let _ = write!(body, r#","group_provisioned":{provision}}}"#);
            Answer::new(201, body)
        }
        Err(why) => {
            let indet = why.starts_with("indeterminate:");
            match settle_pin(pin, group.as_deref(), keys, indet) {
                Ok(event) => *recorded = event,
                Err(refused) => return refused,
            }
            store_err("create_key", &why)
        }
    }
}

fn is_str_list(v: &Value) -> bool {
    v.as_sequence()
        .is_some_and(|items| items.iter().all(|item| item.as_str().is_some()))
}

busbar_engine::impl_one! {
    /// What a key write is answered that the Store or the table refused, by the first words of the engine's reason.
    fn store_err(op: &str, why: &str) -> Answer { busbar_host::say!(1, "ERROR busbar: admin store operation failed operation={op} error={why}"); if why.starts_with("indeterminate:") { return Answer::refuse(503, "store_indeterminate", "store commit outcome indeterminate; check resource state before retrying"); }; if why.starts_with("store ") { return Answer::refuse(503, "store_unavailable", "the store could not be read or written; retry later"); }; if why.starts_with("group_changed:") { return Answer::conflict("stale_if_match", "group configuration changed during key mutation"); }; if let Some(over) = why.strip_prefix(busbar_engine::authn::OVER_KEY_CAP).or_else(|| why.strip_prefix("key_table_full: ")) { return Answer::conflict("at_key_cap", over); }; if why.ends_with("no signing key is configured") { return Answer::conflict("no_signing_key", "signed-token keys are unavailable: no signing key is configured; set auth.signing_key (`busbar --generate-signing-key` writes one)"); } Answer::new(500, "") }
    /// The expiry a write may state under a ceiling of `longest` seconds, refused past it; where it states none, the
    /// default lifetime or the ceiling, whichever ends first.
    fn within(longest: Option<u64>, exp: Option<u64>) -> Result<Option<u64>, Answer> { let Some(longest) = longest else { return Ok(exp); }; let latest = now_s().saturating_add(longest); match exp { Some(at) if at > latest => Err(Answer::refuse(403, "insufficient_scope", format!("this expiry is past the mint ceiling the minter's roles hold ({longest} s, auth.policy.mint_ceilings)"))), Some(at) => Ok(Some(at)), None => Ok(Some(latest.min(now_s().saturating_add(DEFAULT_TTL_S)))), } }
}

/// Handles `PATCH /keys/{id}` for `enabled`, `group`, `expires_at`, `labels`, and `allowed_<term>` grants.
fn patch(
    keys: &Keys,
    groups: &Groups,
    id: &str,
    body: &[u8],
    audit: Option<KeyAudit<'_>>,
    caller: &Caller<'_>,
    recorded: &mut GroupEvent,
) -> Answer {
    let Some(doc) = crate::object(body) else {
        return no_object();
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
                None => return field_err("group", "a group name or null"),
            },
            ("expires_at", value) if value.is_null() => expires_at = Some(None),
            ("expires_at", value) if value.as_u64().is_some() => {
                if value.as_u64().is_some_and(|at| at <= now_s()) {
                    return past();
                }
                expires_at = Some(value.as_u64());
            }
            ("labels", value) => match parse_labels(Some(value)) {
                Ok(parsed) => labels = Some(parsed),
                Err(refused) => return refused,
            },
            (field, list) if is_grant(field) && is_str_list(list) => {
                grants.push((field.to_owned(), crate::control::to_json(list)));
            }
            ("enabled", _) => return field_err("enabled", "a boolean"),
            ("expires_at", _) => {
                return field_err("expires_at", "a Unix time in whole seconds or null")
            }
            (field, _) if is_grant(field) => return field_err(field, "a list of strings"),
            (field, _) => return body_err(format!("unknown field `{field}`")),
        }
    }
    if let Err(refused) = caller.known_sets(&grants) {
        return refused;
    }
    match caller.capped(&grants) {
        Ok(Some(longest)) => match expires_at {
            Some(None) => return Answer::refuse(403, "insufficient_scope", "the minter's roles hold a mint ceiling (auth.policy.mint_ceilings), so this key's expiry cannot be cleared"),
            Some(asked) => {
                if let Err(refused) = within(Some(longest), asked) {
                    return refused;
                }
            }
            None => {}
        },
        Ok(None) => {}
        Err(refused) => return refused,
    }
    let group_pin = match group.as_ref().and_then(|g| g.as_deref()) {
        Some(name) => match groups.acquire_for_mint(name, None) {
            Ok(pin) => Some(pin),
            Err(refused) => return refused,
        },
        None => None,
    };
    let group_guard = group_pin
        .as_ref()
        .and_then(crate::groups::GroupPin::gen_guard);
    let changed = keys.try_change_guarded(id, audit, group_guard, |key| {
        caller.admits(key)?;
        if enabled == Some(true) && key.revoked {
            let why = "BUSBAR-4044: a revoked key is never re-enabled";
            return Err(Answer::conflict("key_revoked", why));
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
        if expires_at.is_some() || !grants.is_empty() {
            caller.within_ceiling(key)?;
        }
        Ok(())
    });
    let ok = matches!(changed, Ok(Some(Ok(_))));
    let commit = ok
        || changed
            .as_ref()
            .is_err_and(|w| w.starts_with("indeterminate:"));
    let named = group.as_ref().and_then(|g| g.as_deref());
    match settle_pin(group_pin, named, keys, commit) {
        Ok(event) => *recorded = event,
        Err(refused) => return refused,
    }
    match changed {
        Ok(Some(Ok(key))) => Answer::new(200, view(keys, &key, None)).tagged(key_etag(&key)),
        Ok(Some(Err(refused))) => refused,
        Ok(None) => key_not_found(id),
        Err(why) => store_err("patch_key", &why),
    }
}

busbar_engine::impl_one! {
    /// The grants of `key`, each as it states it; the caller-credential one is always written (`null`: it states none at all).
    fn write_grants(out: &mut String, key: &Key) { for (field, list) in &key.grants { let _ = write!(out, ",{}:{list}", quote(field)); } if !key.grants.iter().any(|(field, _)| field == busbar_config::CALLER_GRANT) { let none = if key.grants.is_empty() { "null" } else { "[]" }; let _ = write!(out, ",{}:{none}", quote(busbar_config::CALLER_GRANT)); } }
    fn past() -> Answer { Answer::refuse(400, "key_expiry_fields", "expires_at is in the past") } fn unread() -> Answer { Answer::refuse(503, "store_unavailable", "cannot read the deleted keys from store") }
}

/// Parses a positive duration string (`3600s`, `30m`, `24h`, `7d`) into seconds.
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

busbar_engine::impl_one! {
    fn is_grant(field: &str) -> bool { field.starts_with("allowed_") || field == busbar_config::CALLER_GRANT }
    /// Refuses a body stating an `allowed_*` grant no loaded plane declares.
    pub(crate) fn misnamed_grant(grants: &[String], body: &[u8]) -> Option<Answer> { let doc = crate::object(body)?; let field = doc.as_mapping()?.iter().filter_map(|(f, _)| f.as_str()).find(|f| f.starts_with("allowed_") && !grants.iter().any(|g| g == f))?; Some(body_err(format!("`{field}` names no loaded plane's grant; this node takes {}", grants.join(", ")))) }
}

busbar_engine::impl_one! {
    /// Parses a `labels` object (or absent/`null` -> empty map), refusing names or values that are no text or too long.
    fn parse_labels(value: Option<&Value>) -> Result<BTreeMap<String, String>, Answer> { let bad = |why: String| Answer::bad("invalid_labels", why); let Some(value) = value.filter(|v| !v.is_null()) else { return Ok(BTreeMap::new()); }; let labels: BTreeMap<String, String> = value.as_mapping().and_then(|pairs| { pairs.iter().map(|(k, v)| Some((k.as_str()?.to_owned(), v.as_str()?.to_owned()))).collect() }).ok_or_else(|| bad("`labels` must be an object of text values".to_owned()))?; if labels.len() > LABELS_MAX { return Err(bad(format!("too many labels: {} (max {LABELS_MAX})", labels.len()))); } for (name, text) in &labels { if name.is_empty() || name.len() > LABEL_NAME_MAX || text.len() > LABEL_VALUE_MAX { return Err(bad(format!("a label name must be 1 to {LABEL_NAME_MAX} bytes and its value at most {LABEL_VALUE_MAX}"))); } } Ok(labels) }
}

busbar_engine::impl_one! {
    fn decode_query(raw: &str) -> String { String::from_utf8_lossy(&busbar_plugin_sdk::codec::percent_decode_lossy(raw.as_bytes(), true)).into_owned() }
}

/// `GET /keys`: id-sorted matching keys with strict filters and keyset pagination.
fn list_page(keys: &Keys, query: &str) -> Answer {
    let bad = |msg: &str| Answer::bad("invalid_query_value", msg);
    let (mut enabled, mut prefix, mut group, mut tombstoned) = (None, None, None, false);
    let mut labels: Vec<(String, String)> = Vec::new();
    for part in query.split('&').filter(|p| !p.is_empty()) {
        let Some((k, v)) = part.split_once('=') else {
            return bad("malformed query parameter");
        };
        let dec = decode_query(v);
        match k {
            "limit" | "cursor" => {}
            "enabled" if enabled.is_none() => match dec.as_str() {
                "true" => enabled = Some(true),
                "false" => enabled = Some(false),
                _ => return bad("`enabled` must be `true` or `false`"),
            },
            "prefix" if prefix.is_none() => prefix = Some(dec),
            "group" if group.is_none() => group = Some(dec),
            "include" if !tombstoned && dec == "tombstoned" => tombstoned = true,
            "include" => return bad("`include` must be `tombstoned`"),
            "label" => {
                let Some((lk, lv)) = dec.split_once(':') else {
                    return bad("`label` must be `key:value`");
                };
                labels.push((lk.to_owned(), lv.to_owned()));
            }
            _ => return bad("unknown or duplicate query parameter"),
        }
    }
    labels.sort();
    let fkey = format!("{enabled:?}|{prefix:?}|{group:?}|{tombstoned}|{labels:?}");
    let fhash = hex(&busbar_crypto::sha256(fkey.as_bytes())[..8]);
    let cur_prefix = format!("k1.keys.{fhash}..");
    let allowed = ["enabled", "prefix", "group", "include", "label"];
    let (limit, cursor) = match crate::parse_page_query(query, &cur_prefix, 200, &allowed) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let rows = keys.page(limit, cursor.as_deref(), tombstoned, |key| {
        (tombstoned || key.deleted_at.is_none())
            && enabled.is_none_or(|e| key.enabled == e)
            && prefix.as_deref().is_none_or(|p| key.id.starts_with(p))
            && (group.is_none() || key.group == group)
            && labels.iter().all(|(k, v)| key.labels.get(k) == Some(v))
    });
    let Ok(rows) = rows else { return unread() };
    crate::finish_keyset_page(
        rows,
        limit,
        &cur_prefix,
        |k| k.id.clone(),
        |key| view(keys, key, None),
    )
}

/// `KeyView.state`: tombstoned, revoked, disabled, expired or active, the first that holds.
fn state(key: &Key) -> &'static str {
    if key.deleted_at.is_some() {
        "tombstoned"
    } else if key.revoked {
        "revoked"
    } else if !key.enabled {
        "disabled"
    } else if key.expires_at.is_some_and(|exp| exp <= now_s()) {
        "expired"
    } else {
        "active"
    }
}

/// A key's `KeyView`; `token` adds a just-signed token and the Unix second it is signed to expire at.
fn view(keys: &Keys, key: &Key, token: Option<(&str, u64)>) -> String {
    let secs = |value: Option<u64>| value.map_or_else(|| "null".to_owned(), |at| at.to_string());
    let mut out = String::with_capacity(512);
    let _ = write!(
        out,
        r#"{{"id":{},"name":{},"group":{},"enabled":{},"created_at":{},"labels":{{"#,
        quote(&key.id),
        quote(&key.name),
        crate::opt_quote(key.group.as_deref()),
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
    write_grants(&mut out, key);
    let admin = key.admin.as_deref().map_or_else(
        || "null".to_owned(),
        |scope| {
            let (verbs, all) = key
                .admin_verbs
                .as_deref()
                .map_or((String::new(), true), |v| (crate::quoted_join(v), false));
            format!(
                r#"{{"scope":{},"verbs":[{verbs}],"verbs_all":{all}}}"#,
                quote(scope)
            )
        },
    );
    let etag = key_etag_raw(key);
    let via = key.idp.as_ref().map(|(provider, _)| provider.as_str());
    if let Some(audience) = key.audience.as_deref() {
        let _ = write!(out, r#","aud":{}"#, quote(audience));
    }
    let revocation = key.revoked_at.filter(|_| key.revoked).map_or_else(
        || "null".to_owned(),
        |at| format!(r#"{{"reason":"revoked","at":{at}}}"#),
    );
    let issued: Vec<String> = keys
        .issued_ids(&key.id)
        .iter()
        .map(|(kind, id)| {
            format!(
                r#"{{"public_id":{},"kind":{},"slot":0,"created_at":{}}}"#,
                quote(id),
                quote(kind),
                key.created_at
            )
        })
        .collect();
    let _ = write!(
        out,
        r#","revocation":{revocation},"credentials":[{}]"#,
        issued.join(",")
    );
    let _ = write!(
        out,
        r#","expires_at":{},"deleted_at":{},"minted_by":null,"minted_via":{},"idp_subject":{},"binding_mode":null,"admin":{admin},"rotation":{{"generation":"{}","rotated_at":{},"count":"{}"}},"origin":"created","etag":{},"state":{}"#,
        secs(token.map(|(_, exp)| exp).or(key.expires_at)),
        secs(key.deleted_at),
        crate::opt_quote(via.filter(|provider| !provider.is_empty())),
        crate::opt_quote(key.idp.as_ref().map(|(_, subject)| subject.as_str())),
        key.rotation_count.saturating_add(1),
        secs(key.rotated_at),
        key.rotation_count,
        quote(&etag),
        quote(state(key)),
    );
    if let Some((token, _)) = token {
        // Room for all its caller may add, so no growth leaves the token behind. Base64url and dots need no escaping.
        out.reserve(token.len() + 4096);
        let _ = write!(out, r#","token":"{token}""#);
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
    fn fix1_mint_refuses_fields_it_does_not_apply() {
        let (keys, groups) = (
            Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok()),
            Groups::default(),
        );
        for body in [
            r#"{"name":"k","notes":"x"}"#,
            r#"{"name":"k","metadata":{}}"#,
        ] {
            assert_eq!(mint(&keys, &groups, body.as_bytes()).status, 400, "{body}");
        }
        assert!(keys.list().is_empty());
    }

    #[test]
    fn fix1_mint_refuses_a_misspelled_admin_field() {
        let (keys, groups) = (
            Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok()),
            Groups::default(),
        );
        let body = br#"{"name":"k","admin":{"scope":"full","verb":["get_keys"]}}"#;
        assert_eq!(mint(&keys, &groups, body).status, 400);
        assert!(keys.list().is_empty());
    }

    #[test]
    fn fix1_a_rotation_moves_the_key_etag() {
        let (keys, groups) = (
            Keys::signed_by(busbar_engine::tokens::Signer::of_secret(&[7; 32]).ok()),
            Groups::default(),
        );
        assert_eq!(mint(&keys, &groups, br#"{"name":"k"}"#).status, 201);
        let id = keys.list()[0].id.clone();
        let before = key_etag(&keys.list()[0]);
        let rotated =
            route(&keys, &groups, "POST", &format!("/keys/{id}/rotate"), b"").expect("a key route");
        assert_eq!(rotated.status, 200);
        assert_ne!(key_etag(&keys.list()[0]), before);
        let stale = check_key_if_match(&keys, &id, Some(&before), false).expect_err("stale");
        assert_eq!(stale.status, 409);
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
            assert!(misnamed_grant(&grants, body).is_none());
        }
        for field in [
            "allowed_pool",
            "allowed_poolss",
            "allowed_",
            "allowed_Pools",
            "allowed_mcp_tools",
        ] {
            let body = format!(r#"{{"name":"k","{field}":["*"]}}"#);
            assert!(
                misnamed_grant(&grants, body.as_bytes()).is_some(),
                "{field}"
            );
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
            past.refusal.as_deref(),
            Some(&("key_expiry_fields", "expires_at is in the past".to_owned()))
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

        // Body `etag` must match the HTTP `ETag` / `If-Match` value.
        let key = keys.list().into_iter().next().expect("minted key");
        let body = view(&keys, &key, None);
        let expected_hdr = key_etag(&key);
        let unquoted = expected_hdr.trim_matches('"');
        assert!(
            body.contains(&format!(r#""etag":"{unquoted}""#)),
            "body etag must match HTTP ETag {expected_hdr}: {body}"
        );

        // Explicit `admin.verbs: []` stays deny-all (never wildcard None), and `enabled`/`labels` advance `key_etag`.
        let empty_v = mint_issuing(
            &keys,
            &groups,
            br#"{"name":"deny-all","admin":{"scope":"full","verbs":[]}}"#,
            &[],
            ("full", None),
        );
        assert_eq!(empty_v.status, 201);
        assert!(
            empty_v.body.contains(r#""verbs_all":false"#),
            "empty verbs list must not become wildcard: {}",
            empty_v.body
        );
        let mut mutated = keys
            .list()
            .into_iter()
            .find(|k| k.name == "deny-all")
            .expect("minted");
        assert_eq!(mutated.admin_verbs, Some(Vec::new()));
        let tag_before = key_etag(&mutated);
        mutated.enabled = false;
        assert_ne!(tag_before, key_etag(&mutated), "enabled must affect etag");
        mutated.enabled = true;
        mutated.labels.insert("env".into(), "prod".into());
        assert_ne!(tag_before, key_etag(&mutated), "labels must affect etag");
    }
}

#[cfg(test)]
#[path = "keys_tests.rs"]
mod keys_tests;
