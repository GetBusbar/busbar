// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! rc1's `/auth` credential surface on the data listener, every request judged by the data chain first (an
//! unverified caller gets the one 401):
//!
//! - `POST /auth/token`, the headless token exchange: an identity an IdP verified is exchanged for its ONE self-serve
//!   key (rc1's `issue_self_scoped`), granted what its provider's role bindings grant and charged to its personal
//!   group `user:<sub>`, provisioned under the binding's team. A core-signed credential (a stored key's `bbk_`, a
//!   delegated `bbd_`) is never exchanged (400); the open relay's anonymous principal is nobody's identity (401).
//! - `POST /auth/delegate`, the delegate mint (rc1's `mint_delegate`): a stored key or a delegate hands a strict
//!   subset of its own grant to a short-lived signed `bbd_` token, under `auth.policy.delegated_mint`. Nothing is
//!   stored. `DELETE /auth/delegate/{id}` (the revoke) is the pipeline's.

use busbar_errors::quote;
use busbar_host::carriers::Respond;
use busbar_plugin_sdk::yaml::{self, prelude::*};

use crate::authn::{now_s, Principal, SelfMint, CHALLENGE, CHALLENGE_REJECTED, UNVERIFIED};
use crate::pipeline::{answer_core, warn, whole, Node};

/// The exchange's path, and the delegate surface's.
pub const PATH: &str = "/auth/token";
pub const DELEGATE: &str = "/auth/delegate";

const JSON: &[u8] = b"application/json";
/// rc1's self-serve key lifetime when `auth.key_ttl` states none, and its personal group's prefix.
const SELF_KEY_TTL_S: u64 = 90 * 86_400;
const SELF_GROUP: &str = "user:";
/// rc1's `ExchangeError` bodies.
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
/// rc1's binding mode of a self-serve key.
const SELF_BINDING_MODE: &str = "user-bound";

/// `POST /auth/token`'s answer for the verified `principal`.
pub(crate) async fn exchange<R: Respond>(node: &Node, principal: &Principal, out: &mut R) {
    let (provider, subject, roles, replay) = match principal {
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
            replay,
            ..
        } => (provider.as_str(), subject.as_str(), roles, replay),
    };
    let minting = node.minting();
    if minting.self_mint == Some(false) {
        return refused(out, 403, DISABLED);
    }
    // The bindings of the roles it holds grant it, and the first of them naming a group is its team.
    let Some((grants, granting)) = node.bound(provider, roles) else {
        return refused(out, 403, UNBOUND);
    };
    let team = granting.iter().find_map(|role| {
        minting
            .teams
            .iter()
            .find(|(member, bound, _)| member == provider && bound == role)
            .map(|(_, _, team)| team.as_str())
    });
    let Some(team) = team else {
        return refused(out, 403, UNBOUND);
    };
    if !safe_subject(subject) {
        return refused(out, 403, BAD_SUBJECT);
    }
    let Some(ttl) = ceiling(&minting, roles, &grants) else {
        return refused(out, 403, OVER_CEILING);
    };
    let exp = now_s().saturating_add(ttl);
    // The identity's replay claim is won last, after every decision that could still refuse.
    if let Some((key, ttl)) = replay {
        if node.keys().claim_replay_async(provider, key, *ttl).await != Some(true) {
            return answer_core(
                out,
                401,
                UNVERIFIED,
                &[("www-authenticate", CHALLENGE_REJECTED)],
            );
        }
    }
    let group = format!("{SELF_GROUP}{subject}");
    let Some(tree) = node.tree() else {
        warn("token-exchange mint failed: no group tree is open");
        return refused(out, 500, MINT_FAILED);
    };
    let mut issued = None;
    let res = tree.with_leaf(&group, team, node.keys(), &mut |guard| {
        issued = Some(node.keys().issue_self_guarded(
            (provider, subject),
            grants.fields(),
            group.clone(),
            exp,
            guard,
        )?);
        Ok(())
    });
    match res {
        Ok(()) => {
            let Some((key, token)) = issued else {
                return refused(out, 500, MINT_FAILED);
            };
            let body = format!(
                "{{\"api_key\":{},\"base_url\":{},\"exp\":{exp},\"group\":{},\"key_id\":{}}}",
                quote(&token),
                quote(minting.public_url.as_deref().unwrap_or("")),
                quote(key.group.as_deref().unwrap_or("")),
                quote(&key.id)
            );
            whole(out, 200, JSON, &body, &[]);
        }
        Err(SelfMint::Held(words)) => refused(out, 403, words),
        Err(SelfMint::Failed(why)) => {
            warn(&format!("token-exchange mint failed: {why}"));
            refused(out, 500, MINT_FAILED);
        }
    }
}

/// rc1's `check_mint` for a self-serve key (not an explicit ttl, binding mode `user-bound`) by a principal holding
/// `roles`, its grant `grants`: the ttl it mints with (its `auth.key_ttl`, cut to the block `max_ttl` and the held
/// ceilings' longest when every held ceiling caps it), or `None` when a held ceiling caps the grant and the key
/// would hold a name none allows, or the block or the held ceilings cap the binding modes and none allows
/// `user-bound`.
fn ceiling(
    minting: &busbar_config::Minting,
    roles: &[String],
    grants: &crate::grants::Grants,
) -> Option<u64> {
    let held: Vec<&busbar_config::Ceiling> = roles
        .iter()
        .filter_map(|role| {
            minting
                .ceilings
                .iter()
                .find(|(r, _)| r == role)
                .map(|(_, c)| c)
        })
        .collect();
    let role_ttl = if held.is_empty() || held.iter().any(|c| c.max_ttl_secs.is_none()) {
        None
    } else {
        held.iter().filter_map(|c| c.max_ttl_secs).max()
    };
    let max = match (minting.max_ttl_secs, role_ttl) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let ttl = minting.key_ttl_secs.unwrap_or(SELF_KEY_TTL_S);
    let ttl = max.map_or(ttl, |max| ttl.min(max));
    let allows = |list: &[String], name: &str| match list {
        [only] if only == crate::grants::ALL => true,
        _ => name != crate::grants::ALL && list.iter().any(|a| a == name),
    };
    if !held.is_empty() && held.iter().all(|c| !c.grants.is_empty()) {
        let listed = grants.listed();
        if listed.is_empty() {
            return None;
        }
        for (term, names) in listed {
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
            if caps.is_empty()
                || !names
                    .iter()
                    .all(|name| caps.iter().any(|cap| allows(cap, name.as_str())))
            {
                return None;
            }
        }
    }
    // The caller-credential grant is a kind no held ceiling leaves uncapped: under any held ceiling, one that does not
    // name `allow_caller_credential` caps it at none (rc1's BYOK K3).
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
                return None;
            }
        }
    }
    if let Some(block) = &minting.binding_modes {
        if !block.iter().any(|mode| mode == SELF_BINDING_MODE) {
            return None;
        }
    }
    let capped = !held.is_empty() && held.iter().all(|c| c.binding_modes.is_some());
    let allowed = held.iter().any(|c| {
        c.binding_modes
            .as_ref()
            .is_some_and(|modes| modes.iter().any(|mode| mode == SELF_BINDING_MODE))
    });
    (!capped || allowed).then_some(ttl)
}

/// rc1's self-serve subject rule: not empty, no `/`, no control character, no reserved `vk_`, `user:` or `group:`
/// prefix.
fn safe_subject(sub: &str) -> bool {
    !(sub.is_empty()
        || sub.contains('/')
        || sub.chars().any(char::is_control)
        || reserved_subject(sub))
}

/// 88-multi-tenant M1: whether `sub` takes a prefix core reserves for its own callers (`vk_` keys, `user:` and
/// `group:` principals), refused from a self-serve exchange and from an auth plugin's verdict alike.
pub(crate) fn reserved_subject(sub: &str) -> bool {
    let reserved = ["vk_", "user:", "group:"];
    reserved.iter().any(|p| sub.starts_with(p))
}

/// `{"error":"<words>"}`, rc1's exchange refusal body.
fn refused<R: Respond>(out: &mut R, status: u16, words: &str) {
    whole(
        out,
        status,
        JSON,
        &format!("{{\"error\":{}}}", quote(words)),
        &[],
    );
}

/// One delegate mint refusal: rc1's status, its coded diagnostic and its stable reason.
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

/// `POST /auth/delegate`'s answer for the verified `principal` asking `body`.
pub(crate) fn delegate<R: Respond>(node: &Node, principal: &Principal, body: &[u8], out: &mut R) {
    let Some((root, held, own)) = delegate_caller(principal) else {
        return answer_core(
            out,
            401,
            UNVERIFIED,
            &[("www-authenticate", CHALLENGE_REJECTED)],
        );
    };
    let Some(asked) = Asked::read(body) else {
        return crate::pipeline::bare(out, 400);
    };
    match mint(node, (root, held), own, &asked, None) {
        Ok((id, token, exp)) => whole(
            out,
            200,
            JSON,
            &format!(
                r#"{{"id":{},"token":{},"exp":{exp}}}"#,
                quote(&id),
                quote(&token)
            ),
            &[],
        ),
        Err(Refusal(status, code, reason)) => whole(
            out,
            status,
            JSON,
            &format!(r#"{{"code":"BUSBAR-{code}","error":"{reason}"}}"#),
            &[],
        ),
    }
}

/// What a delegate mint asks for (rc1's `DelegateRequest`, its fields only).
struct Asked {
    scopes: Vec<(String, Vec<String>)>,
    ttl_secs: u64,
    audience: Option<String>,
    ceiling: bool,
}

impl Asked {
    /// The body as rc1 decodes it: a JSON object of `scopes` (kind to a list of names) and `ttl_secs`, `audience`
    /// and `spend_ceiling_micros` optional, nothing else.
    fn read(body: &[u8]) -> Option<Self> {
        let doc = yaml::from_str::<Value>(std::str::from_utf8(body).ok()?).ok()?;
        let fields = doc.as_mapping()?;
        let known = ["scopes", "ttl_secs", "audience", "spend_ceiling_micros"];
        if !fields
            .iter()
            .all(|(name, _)| name.as_str().is_some_and(|name| known.contains(&name)))
        {
            return None;
        }
        let mut scopes = Vec::new();
        for (kind, items) in doc.get("scopes")?.as_mapping()? {
            let mut names = Vec::new();
            for item in items.as_sequence()? {
                names.push(item.as_str()?.to_owned());
            }
            scopes.push((kind.as_str()?.to_owned(), names));
        }
        let audience = match doc.get("audience") {
            None => None,
            Some(value) if value.is_null() => None,
            Some(value) => Some(value.as_str()?.to_owned()),
        };
        let ceiling = match doc.get("spend_ceiling_micros") {
            None => false,
            Some(value) if value.is_null() => false,
            Some(value) => value.as_u64().map(|_| true)?,
        };
        Some(Self {
            scopes,
            ttl_secs: doc.get("ttl_secs")?.as_u64()?,
            audience,
            ceiling,
        })
    }
}

/// A delegate caller's own scopes (by kind) and token ids.
type Own<'a> = (&'a Vec<(String, Vec<String>)>, &'a Vec<String>);

/// rc1's `mint_presented` over the root key `root` (verified at `held`), for a delegate caller its own scopes and
/// ids (`own`): the policy, the key, depth, audience, scopes, ttl and ceiling judged in rc1's order, the rate charged,
/// the token signed.
/// Answers a plane `CREDENTIAL` (`MINT`) intent for `principal` on `instance`, restricting scopes to `allowed_kinds`
/// declared by the requesting plane and stamping `via: "plugin:<instance>"`.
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
    let key = node.keys().get(root).ok_or(R_CALLER)?;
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
    // A delegate never changes its caller's audience; this core's callers carry none.
    if asked.audience.is_some() {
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
    // rc1's `ch`: the caller's ancestors, outermost first, then the caller itself.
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
