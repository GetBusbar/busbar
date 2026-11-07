// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Data-listener `/auth` credential endpoints (`POST /auth/token`, `POST /auth/delegate`).
//!
//! All requests pass the data auth chain first. `/auth/token` exchanges an IdP identity for one self-serve key
//! (never a `bbk_`/`bbd_` credential or anonymous principal); `/auth/delegate` mints a stateless narrowed `bbd_`
//! token under `auth.policy.delegated_mint`.

use std::fmt::Write as _;

use busbar_host::carriers::Respond;
use busbar_host::errors::quote;
use busbar_plugin_sdk::json;
use busbar_plugin_sdk::secure::SecureString;

use crate::authn::{
    now_s, Principal, SelfMint, CHALLENGE, CHALLENGE_REJECTED, UNVERIFIED, VERIFIER_UNAVAILABLE,
};
use crate::pipeline::{answer_core, warn, whole, Node, REJECTED_HDR};

pub const PATH: &str = "/auth/token";
pub const DELEGATE: &str = "/auth/delegate";

const JSON: &[u8] = b"application/json";
const SELF_KEY_TTL_S: u64 = 90 * 86_400;
const SELF_GROUP: &str = "user:";
const STATIC_KEY: &str = "present an IdP identity, not a busbar key";
const DISABLED: &str = "BUSBAR-4060: self-serve minting is disabled by policy. See \
     https://getbusbar.com/docs/1.6/errors/BUSBAR-4060";
const UNBOUND: &str = "BUSBAR-4061: no self-serve grant for this identity. See \
     https://getbusbar.com/docs/1.6/errors/BUSBAR-4061";
const BAD_SUBJECT: &str = "BUSBAR-4012: identity is not a valid subject. See \
     https://getbusbar.com/docs/1.6/errors/BUSBAR-4012";
const MINT_FAILED: &str = "could not issue a key";
const OVER_CEILING: &str =
    "BUSBAR-4062: the key this identity would mint is over the mint ceiling (auth.policy). See \
     https://getbusbar.com/docs/1.6/errors/BUSBAR-4062";
/// The refusal of an admin key write over its minter's ceilings.
const OVER_CEILING_ADMIN: &str =
    "BUSBAR-4062: this key is over the mint ceiling its minter's roles hold (auth.policy). See \
     https://getbusbar.com/docs/1.6/errors/BUSBAR-4062";
const BOUND_TOKEN: &str =
    "BUSBAR-4032: sender-constrained token cannot be exchanged for a bearer key. See \
     https://getbusbar.com/docs/1.6/errors/BUSBAR-4032";
const SELF_BINDING_MODE: &str = "user-bound";

pub(crate) async fn exchange<R: Respond>(node: &Node, principal: &Principal, out: &mut R) {
    let (provider, subject, roles, bound) = match principal {
        Principal::Key { .. } | Principal::Delegate { .. } => {
            return refused(out, 400, STATIC_KEY);
        }
        Principal::Anonymous => {
            return answer_core(out, 401, UNVERIFIED, &[("www-authenticate", CHALLENGE)]);
        }
        Principal::Identity {
            provider,
            subject,
            roles,
            facts,
            ..
        } => (provider.as_str(), subject.as_str(), roles, facts.bound),
    };
    if bound {
        return refused(out, 403, BOUND_TOKEN);
    }
    let minting = node.minting();
    if minting.self_mint == Some(false) {
        return deny(node, (provider, subject), out, DISABLED).await;
    }
    // The bindings of the roles it holds grant it, and the first of them naming a group is its team.
    let Some((grants, granting)) = node.bound(provider, roles) else {
        return deny(node, (provider, subject), out, UNBOUND).await;
    };
    let team = granting.iter().find_map(|role| {
        minting
            .teams
            .iter()
            .find(|(member, bound, _)| member == provider && bound == role)
            .map(|(_, _, team)| team.as_str())
    });
    let Some(team) = team else {
        return deny(node, (provider, subject), out, UNBOUND).await;
    };
    if !safe_subject(subject) {
        return refused(out, 403, BAD_SUBJECT);
    }
    let Some(ttl) = ceiling(&minting, roles, &grants) else {
        return deny(node, (provider, subject), out, OVER_CEILING).await;
    };
    let exp = now_s().saturating_add(ttl);
    let Some(tree) = node.tree() else {
        warn("token-exchange mint failed: no group tree is open");
        return refused(out, 500, MINT_FAILED);
    };
    // Claim replay protection after every other check but the hold on its own key, which the table write judges.
    match node.keys().claim_identity(principal).await {
        Some(true) => {}
        Some(false) => {
            if node.mint_refused((provider, subject), "replay_lost").await {
                warn("BUSBAR-4063: a single-use credential was exchanged before");
            }
            return answer_core(out, 401, UNVERIFIED, REJECTED_HDR);
        }
        None => return answer_core(out, 503, VERIFIER_UNAVAILABLE, &[("retry-after", b"1")]),
    }
    match mint_self(node, tree, (provider, subject, team), grants, exp).await {
        Ok((key, token)) => {
            let exp = key.expires_at.map_or(exp, |at| exp.min(at));
            let mut body = SecureString::with_capacity(token.len() + 1024);
            // A token is base64url and dots: it needs no escaping.
            let _ = write!(
                body,
                r#"{{"api_key":"{}","base_url":{},"exp":{exp},"group":{},"key_id":{}}}"#,
                token.as_str(),
                quote(minting.public_url.as_deref().unwrap_or("")),
                quote(key.group.as_deref().unwrap_or("")),
                quote(&key.id)
            );
            whole(out, 200, JSON, &body, &[]);
        }
        Err(SelfMint::Held(words, _)) => refused(out, 403, words),
        Err(SelfMint::Failed(why)) => {
            warn(&format!("token-exchange mint failed: {why}"));
            refused(out, 500, MINT_FAILED);
        }
    }
}

impl_one! {
    // Refuses a verified identity's self-serve mint by policy, with its audit row.
    async fn deny<R: Respond>(node: &Node, who: (&str, &str), out: &mut R, words: &'static str) { let reason = match words { DISABLED => "self_mint_disabled", UNBOUND => "unbound", _ => "over_ceiling" }; node.mint_refused(who, reason).await; refused(out, 403, words); }
    // Computes effective self-serve TTL under `auth.key_ttl`, block max_ttl, and held role ceilings; `None` refuses.
    fn ceiling(minting: &busbar_config::Minting, roles: &[String], grants: &crate::grants::Grants) -> Option<u64> { let held = held_ceilings(minting, roles); let max = match (minting.max_ttl_secs, role_ttl(&held)) { (Some(a), Some(b)) => Some(a.min(b)), (a, b) => a.or(b), }; let ttl = minting.key_ttl_secs.unwrap_or(SELF_KEY_TTL_S); let ttl = max.map_or(ttl, |max| ttl.min(max)); let granting = !held.is_empty() && held.iter().all(|c| !c.grants.is_empty()); if (granting && grants.listed().is_empty()) || !grants_within(&held, grants) { return None; }; if let Some(block) = &minting.binding_modes { if !block.iter().any(|mode| mode == SELF_BINDING_MODE) { return None; } } let capped = !held.is_empty() && held.iter().all(|c| c.binding_modes.is_some()); let allowed = held.iter().any(|c| { c.binding_modes.as_ref().is_some_and(|modes| modes.iter().any(|mode| mode == SELF_BINDING_MODE)) }); (!capped || allowed).then_some(ttl) }
    // Mints on a blocking thread, where its Store writes wait instead of on the worker other requests share, and records the
    // key or its hold there: a caller that leaves drops neither the row nor an unwiped token.
    async fn mint_self(node: &Node, tree: std::sync::Arc<dyn crate::pipeline::GroupTree>, (provider, subject, team): (&str, &str, &str), grants: crate::grants::Grants, exp: u64) -> Result<(crate::authn::Key, SecureString), SelfMint> { let (keys, ledger, group) = (node.keys_arc(), node.ledger_arc(), format!("{SELF_GROUP}{subject}")); let (provider, subject, team) = (provider.to_owned(), subject.to_owned(), team.to_owned()); let mint = move || { let mut issued = None; let done = tree.with_leaf(&group, &team, &keys, &mut |guard| { issued = Some(keys.issue_self_guarded((provider.as_str(), subject.as_str()), grants.fields(), group.clone(), exp, guard)?); Ok(()) }); let minted = done.and_then(|()| issued.ok_or_else(|| SelfMint::Failed("no key was issued".to_owned()))); let row = match &minted { Ok((key, ..)) => Some((format!("key:{}", key.id), "applied")), Err(SelfMint::Held(_, on)) => Some((on.clone(), "rejected")), Err(SelfMint::Failed(_)) => None }; if let Some((on, outcome)) = row { ledger.admin("self_serve.mint", &on, outcome, &format!("{provider}:{subject}")); }; if let Ok((_, _, true)) = &minted { warn(&format!("BUSBAR-4072: the self-serve key of subject {} named no identity provider and is now bound to {}", quote(&subject), quote(&provider))); } minted.map(|(key, token, _)| (key, token)) }; tokio::task::spawn_blocking(mint).await.unwrap_or_else(|e| Err(SelfMint::Failed(format!("the mint task failed: {e}")))) }
    fn refuse_delegate<R: Respond>(out: &mut R, Refusal(status, code, reason): &Refusal) { whole(out, *status, JSON, &format!(r#"{{"code":"BUSBAR-{code}","error":"{reason}"}}"#), &[]); }
    /// Answers `DELETE /auth/delegate/<id>` with `status`; at 503 the Store did not keep the revoke and the delegate still stands.
    pub(crate) fn revoked<R: Respond>(out: &mut R, status: u16) { if status == R_STORE.0 { refuse_delegate(out, &R_STORE); } else { crate::pipeline::bare(out, status); } }
    /// 401 for a caller no key stands behind: one that presented no credential is asked for one, any other is told its is refused (RFC 6750 section 3.1).
    pub(crate) fn keyless<R: Respond>(principal: &Principal, out: &mut R) { let anon = matches!(principal, Principal::Anonymous); let challenge = if anon { CHALLENGE } else { CHALLENGE_REJECTED }; answer_core(out, 401, UNVERIFIED, &[("www-authenticate", challenge)]); }
}

// The mint ceilings of the roles held.
fn held_ceilings<'m>(
    minting: &'m busbar_config::Minting,
    roles: &[String],
) -> Vec<&'m busbar_config::Ceiling> {
    roles
        .iter()
        .filter_map(|role| {
            minting
                .ceilings
                .iter()
                .find(|(r, _)| r == role)
                .map(|(_, c)| c)
        })
        .collect()
}

// The longest lifetime the held ceilings allow, when every one of them states one.
fn role_ttl(held: &[&busbar_config::Ceiling]) -> Option<u64> {
    if held.iter().any(|c| c.max_ttl_secs.is_none()) {
        return None;
    }
    held.iter().filter_map(|c| c.max_ttl_secs).max()
}

// Whether every grant stated is one the held ceilings allow.
fn grants_within(held: &[&busbar_config::Ceiling], grants: &crate::grants::Grants) -> bool {
    let allows = |list: &[String], name: &str| match list {
        [only] if only == crate::grants::ALL => true,
        _ => name != crate::grants::ALL && list.iter().any(|a| a == name),
    };
    if !held.is_empty() && held.iter().all(|c| !c.grants.is_empty()) {
        for (term, names) in grants.listed() {
            let field = if term == crate::grants::CALLER {
                busbar_config::CALLER_GRANT.to_owned()
            } else {
                format!("allowed_{term}")
            };
            let caps: Vec<&[String]> = held
                .iter()
                .filter_map(|c| {
                    c.grants
                        .iter()
                        .find(|(f, _)| *f == field)
                        .map(|(_, l)| l.as_slice())
                })
                .collect();
            if !names
                .iter()
                .all(|name| caps.iter().any(|cap| allows(cap, name.as_str())))
            {
                return false;
            }
        }
    }
    // Held ceilings default-deny `allow_caller_credential` unless explicitly listed.
    if !held.is_empty() {
        let callers = grants
            .listed()
            .iter()
            .filter(|(term, _)| term == crate::grants::CALLER)
            .flat_map(|(_, names)| names);
        for name in callers {
            let capped = held.iter().any(|c| {
                c.grants
                    .iter()
                    .find(|(field, _)| field == busbar_config::CALLER_GRANT)
                    .is_some_and(|(_, list)| allows(list.as_slice(), name.as_str()))
            });
            if !capped {
                return false;
            }
        }
    }
    true
}

impl Node {
    impl_one! {
        /// Holds a key write by an admin of `roles` to the mint ceilings those roles hold (`auth.policy.mint_ceilings`):
        /// the longest lifetime it may state, in seconds (`None`: unlimited), or `Err` when a grant of `fields` (each
        /// `allowed_<term>` or `allow_caller_credential` and its JSON list) is over them.
        pub fn mint_ceiling(&self, roles: &[String], fields: &[(String, String)]) -> Result<Option<u64>, &'static str> { let minting = self.minting(); let held = held_ceilings(&minting, roles); if !grants_within(&held, &crate::grants::Grants::of_key(fields)) { return Err(OVER_CEILING_ADMIN); } Ok(role_ttl(&held)) }
        pub fn has_mint_ceiling(&self, roles: &[String]) -> bool { !held_ceilings(&self.minting(), roles).is_empty() }
    }
}

fn safe_subject(sub: &str) -> bool {
    !(sub.is_empty()
        || sub.contains('/')
        || sub.chars().any(char::is_control)
        || reserved_subject(sub))
}

// Rejects prefixes core reserves for keys (`vk_`) and synthetic principals (`user:`, `group:`).
pub(crate) fn reserved_subject(sub: &str) -> bool {
    let reserved = ["vk_", "user:", "group:"];
    reserved.iter().any(|p| sub.starts_with(p))
}

fn refused<R: Respond>(out: &mut R, status: u16, words: &str) {
    whole(
        out,
        status,
        JSON,
        &format!("{{\"error\":{}}}", quote(words)),
        &[],
    );
}

struct Refusal(u16, u16, &'static str);

const R_DISABLED: Refusal = Refusal(403, 4046, "delegated_mint disabled");
const R_PRINCIPAL: Refusal = Refusal(403, 4047, "principal not allowed");
const R_ADMIN: Refusal = Refusal(403, 4048, "admin key");
const R_CALLER: Refusal = Refusal(403, 4048, "foreign authority");
const R_SCOPE_INVALID: Refusal = Refusal(403, 4051, "scope invalid");
const R_SCOPE_NOT_HELD: Refusal = Refusal(403, 4051, "scope not held");
const R_AUDIENCE: Refusal = Refusal(403, 4052, "audience change");
const R_TTL: Refusal = Refusal(403, 4053, "ttl refused");
const R_EXPIRED: Refusal = Refusal(403, 4053, "caller expired");
const R_DEPTH: Refusal = Refusal(403, 4054, "delegation depth exceeded");
const R_CEILING: Refusal = Refusal(403, 4055, "spend ceiling not enforced");
const R_RATE: Refusal = Refusal(429, 4056, "rate limited");
const R_TOO_LARGE: Refusal = Refusal(413, 4057, "delegated token too large");
const R_SIGNER: Refusal = Refusal(503, 4058, "delegate signer unavailable");
const R_STORE: Refusal = Refusal(503, 4059, "store unavailable");

fn delegate_caller(principal: &Principal) -> Option<(&str, &crate::authn::Held, Option<Own<'_>>)> {
    match principal {
        Principal::Key { id, held, .. } => Some((id.as_str(), held, None)),
        Principal::Delegate {
            id,
            held,
            scopes,
            ids,
            ..
        } => Some((id.as_str(), held, Some((scopes, ids)))),
        Principal::Anonymous | Principal::Identity { .. } => None,
    }
}

pub(crate) fn delegate<R: Respond>(node: &Node, principal: &Principal, body: &[u8], out: &mut R) {
    let Some((root, held, own)) = delegate_caller(principal) else {
        if !matches!(principal, Principal::Anonymous) {
            return refuse_delegate(out, &R_CALLER);
        }
        return keyless(principal, out);
    };
    let Some(asked) = Asked::read(body) else {
        return crate::pipeline::bare(out, 400);
    };
    match mint(node, (root, held), own, &asked, None) {
        Ok((id, token, exp)) => {
            let (id, token) = (quote(&id), crate::snapshot::Secret(token));
            let mut doc = SecureString::with_capacity(id.len() + token.0.len() + 64);
            // A token is base64url and dots: it needs no escaping.
            let _ = write!(doc, r#"{{"id":{id},"token":"{}","exp":{exp}}}"#, token.0);
            whole(out, 200, JSON, &doc, &[]);
        }
        Err(refusal) => refuse_delegate(out, &refusal),
    }
}

struct Asked {
    scopes: Vec<(String, Vec<String>)>,
    ttl_secs: u64,
    audience: Option<String>,
    ceiling: bool,
}

impl Asked {
    fn read(body: &[u8]) -> Option<Self> {
        if !json::is_document(body) {
            return None;
        }
        let doc = json::parse_value(body).ok()?;
        let fields = doc.as_object()?;
        let known = ["scopes", "ttl_secs", "audience", "spend_ceiling_micros"];
        if !fields
            .iter()
            .all(|(name, _)| known.contains(&name.as_str()))
        {
            return None;
        }
        let mut scopes = Vec::new();
        for (kind, items) in fields.get("scopes")?.as_object()? {
            let mut names = Vec::new();
            for item in items.as_array()? {
                names.push(item.as_str()?.to_owned());
            }
            scopes.push((kind.clone(), names));
        }
        let audience = match fields.get("audience") {
            None => None,
            Some(value) if value.is_null() => None,
            Some(value) => Some(value.as_str()?.to_owned()),
        };
        let ceiling = match fields.get("spend_ceiling_micros") {
            None => false,
            Some(value) if value.is_null() => false,
            Some(value) => value.as_u64().map(|_| true)?,
        };
        Some(Self {
            scopes,
            ttl_secs: fields.get("ttl_secs")?.as_u64()?,
            audience,
            ceiling,
        })
    }
}

type Own<'a> = (&'a Vec<(String, Vec<String>)>, &'a Vec<String>);

// Answers a plane `CREDENTIAL` (`MINT`) intent, restricting scopes to `allowed_kinds` and stamping `via: "plugin:<instance>"`.
pub(crate) fn delegate_for_plane(
    node: &Node,
    principal: &Principal,
    instance: &str,
    allowed_kinds: &[&str],
    body: &[u8],
) -> Option<(String, String, u64)> {
    let (root, held, own) = delegate_caller(principal)?;
    if !plane_delegation_allowed(node, instance) {
        return None;
    }
    let asked = Asked::read(body)?;
    if asked
        .scopes
        .iter()
        .any(|(kind, _)| !allowed_kinds.iter().any(|k| k == kind))
    {
        return None;
    }
    mint(
        node,
        (root, held),
        own,
        &asked,
        Some(&format!("plugin:{instance}")),
    )
    .ok()
}

/// Checks whether `instance` is authorized by `auth.policy.delegated_mint.instances`.
pub(crate) fn plane_delegation_allowed(node: &Node, instance: &str) -> bool {
    node.minting()
        .delegated
        .as_ref()
        .is_some_and(|d| d.instances.iter().any(|i| i == instance))
}

fn mint(
    node: &Node,
    (root, held): (&str, &crate::authn::Held),
    own: Option<Own<'_>>,
    asked: &Asked,
    via: Option<&str>,
) -> Result<(String, String, u64), Refusal> {
    let minting = node.minting();
    let delegated = minting.delegated.as_ref().ok_or(R_DISABLED)?;
    let entry = node.keys().entry(root).ok_or(R_CALLER)?;
    let key = &entry.key;
    if key.admin.is_some() {
        return Err(R_ADMIN);
    }
    let admits = delegated.ids.contains(&key.id)
        || key
            .group
            .as_deref()
            .is_some_and(|group| delegated.groups.iter().any(|g| g == group))
        || (!delegated.labels.is_empty()
            && delegated
                .labels
                .iter()
                .all(|(k, v)| key.labels.get(k).is_some_and(|hv| hv == v)));
    if !admits {
        return Err(R_PRINCIPAL);
    }
    let ancestors = own.map_or(0, |(_, ids)| ids.len());
    let depth_cap = usize::try_from(delegated.max_depth).unwrap_or(usize::MAX);
    if ancestors >= depth_cap || ancestors > 2 {
        return Err(R_DEPTH);
    }
    // A delegate never changes its caller's audience: the root key's, which judges the delegate as well.
    if asked.audience.is_some() && asked.audience != key.audience {
        return Err(R_AUDIENCE);
    }
    if asked.scopes.is_empty() {
        return Err(R_SCOPE_INVALID);
    }
    let grants = key.data_grants();
    for (kind, items) in &asked.scopes {
        let term = node
            .term_of(kind)
            .filter(|_| !kind.is_empty() && !items.is_empty());
        let Some(term) = term else {
            return Err(R_SCOPE_INVALID);
        };
        let held_by_caller = own.map(|(scopes, _)| {
            scopes
                .iter()
                .find(|(scoped, _)| scoped == kind)
                .map_or(&[][..], |(_, names)| names.as_slice())
        });
        for item in items {
            if item.is_empty() || item == crate::grants::ALL {
                return Err(R_SCOPE_INVALID);
            }
            if !grants.permits(&term, item)
                || held_by_caller.is_some_and(|names| !names.contains(item))
            {
                return Err(R_SCOPE_NOT_HELD);
            }
        }
    }
    let cap = minting
        .max_ttl_secs
        .map_or(delegated.max_ttl_secs, |block| {
            block.min(delegated.max_ttl_secs)
        });
    if asked.ttl_secs == 0 || asked.ttl_secs > cap {
        return Err(R_TTL);
    }
    if delegated.require_ceiling || asked.ceiling {
        return Err(R_CEILING);
    }
    let now = now_s();
    let exp = now
        .saturating_add(asked.ttl_secs)
        .min(held.exp)
        .min(key.expires_at.unwrap_or(u64::MAX));
    if exp <= now {
        return Err(R_EXPIRED);
    }
    // Chain order: ancestors outermost first, then the caller itself.
    let ch: Vec<String> = own.map_or_else(Vec::new, |(_, ids)| {
        ids.iter().skip(1).chain(ids.first()).cloned().collect()
    });
    if !node.charge(&key.id, now, delegated.rate_max, delegated.rate_window_secs) {
        return Err(R_RATE);
    }
    match node.keys().sign_delegate_via(
        (key.id.as_str(), held.g.as_str()),
        &ch,
        &asked.scopes,
        (now, exp),
        via,
    ) {
        Ok((id, token)) => Ok((id, token, exp)),
        Err(crate::tokens::TOO_LARGE) => Err(R_TOO_LARGE),
        Err(_) => Err(R_SIGNER),
    }
}

#[cfg(test)]
#[path = "token_exchange_tests.rs"]
mod token_exchange_tests;

#[cfg(test)]
mod ceiling_tests {
    use super::*;
    use busbar_config::{Ceiling, Minting};

    fn grants(names: &[&str]) -> crate::grants::Grants {
        crate::grants::Grants::stated([(
            "allowed_pools",
            names.iter().map(|n| (*n).to_owned()).collect(),
        )])
    }

    #[test]
    fn a_self_serve_mint_is_held_to_the_ceilings_of_the_roles_it_holds() {
        let roles = vec!["eng".to_owned()];
        let open = Minting::default();
        assert_eq!(
            ceiling(&open, &roles, &grants(&["e2e"])),
            Some(SELF_KEY_TTL_S)
        );
        let capped = Minting {
            max_ttl_secs: Some(86_400),
            ceilings: vec![(
                "eng".to_owned(),
                Ceiling {
                    max_ttl_secs: Some(3_600),
                    binding_modes: Some(vec!["user-bound".to_owned()]),
                    grants: vec![("allowed_pools".to_owned(), vec!["e2e".to_owned()])],
                },
            )],
            ..Minting::default()
        };
        assert_eq!(ceiling(&capped, &roles, &grants(&["e2e"])), Some(3_600));
        assert_eq!(ceiling(&capped, &roles, &grants(&["spare"])), None);
        assert_eq!(ceiling(&capped, &roles, &grants(&["*"])), None);
        assert_eq!(
            ceiling(&capped, &["ops".to_owned()], &grants(&["spare"])),
            Some(86_400),
            "a role holding no ceiling is capped by the block alone"
        );
        let modes = Minting {
            binding_modes: Some(vec!["time-bound".to_owned()]),
            ..Minting::default()
        };
        assert_eq!(ceiling(&modes, &roles, &grants(&["e2e"])), None);
    }
}

#[cfg(test)]
mod caller_ceiling_tests {
    use super::*;
    use busbar_config::{Ceiling, Minting};

    #[test]
    fn a_held_ceiling_that_names_no_caller_grant_caps_it_at_none() {
        let grants =
            crate::grants::Grants::stated([("allow_caller_credential", vec!["byok".to_owned()])]);
        let roles = vec!["eng".to_owned()];
        let held = |grants: Vec<(String, Vec<String>)>| Minting {
            ceilings: vec![(
                "eng".to_owned(),
                Ceiling {
                    grants,
                    ..Ceiling::default()
                },
            )],
            ..Minting::default()
        };
        assert_eq!(ceiling(&held(Vec::new()), &roles, &grants), None);
        let naming = held(vec![(
            "allow_caller_credential".to_owned(),
            vec!["byok".to_owned()],
        )]);
        assert!(ceiling(&naming, &roles, &grants).is_some());
        assert!(
            ceiling(&Minting::default(), &roles, &grants).is_some(),
            "no held ceiling, no cap"
        );
    }
}
