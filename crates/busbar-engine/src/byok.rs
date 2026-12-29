// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Caller-supplied upstream credentials (`upstream_credentials: passthrough`, BYOK).
//!
//! Each passthrough set, and each passthrough member a call names directly, binds at assembly to one unconsumed
//! `D_PROTOCOL_CALLER_CARRIER` header; a set is of a single provider. On the request path, access requires
//! `allow_caller_credential`; the key is read only at send time and is never passed to the plane, logged, audited,
//! or echoed, and Busbar's own key never stands in for it.

use busbar_config::{Member as ChainMember, Settled};
use busbar_host::errors::Refusal;

use crate::snapshot::{Caller, Member, Route, Set};

const UNDECLARED: u16 = 3413;
const CONSUMED: u16 = 3414;
const MIXED: u16 = 3415;
const GRANT_UNKNOWN: u16 = 3416;
const CROSSES: u16 = 3184;
const RESERVED: u16 = 3186;
const KEY_FIELDS: [&str; 3] = [
    "authorization",
    crate::frozen_customer_text::HEADER_API_KEY,
    crate::frozen_customer_text::HEADER_GOOG_API_KEY,
];
/// Head fields no caller key may arrive on: they frame or route the upstream request, or carry a credential to Busbar.
const RESERVED_FIELDS: &str =
    "host content-length transfer-encoding connection te upgrade trailer keep-alive \
    forwarded cookie";

/// A plane's declared caller carriers: `(protocol, place, field, scheme)`.
pub(crate) type Carriers = [(String, u32, String, Option<String>)];

/// The credentials core reads from a request itself, which are never sent upstream.
#[derive(Default)]
struct Gate {
    /// The head fields the chains and core's own verifiers read.
    consumed: Vec<&'static str>,
    /// The chain positions whose fields core does not hold.
    unjudged: Vec<String>,
}

impl Gate {
    impl_one! {
        /// Every reader that may gate a route of `routes`: the data chain, each route's own `auth_instances`, and core's
        /// ticket verifier, which reads `authorization` once a signing key is set.
        fn of(settled: &Settled, routes: &[Route]) -> Self {
            let mut gate = Self::default();
            for member in settled.chains().data {
                match member { ChainMember::Anonymous => {} ChainMember::Keys => gate.consumed.extend(KEY_FIELDS), ChainMember::Provider { name, .. } => gate.unjudged.push(name) }
            }
            for name in routes.iter().flat_map(|route| &route.auth_instances) {
                match name.as_str() { "anonymous" => {} "keys" => gate.consumed.extend(KEY_FIELDS), name => gate.unjudged.push(name.to_owned()) }
            }
            if settled.signing_key().is_some() { gate.consumed.push("authorization"); }
            gate.consumed.sort_unstable();
            gate.consumed.dedup();
            gate
        }

        /// The carrier a caller of `member` presents its own upstream key on, for the set or member written `at`.
        fn carrier(&self, at: &str, member: &Member, carriers: &Carriers) -> Result<Caller, Refusal> {
            let passes = format!("`{at}` is `upstream_credentials: passthrough`, but");
            if !self.unjudged.is_empty() {
                let text = format!("{passes} core holds no carriers for the data chain position(s) {}, so it cannot prove the caller's upstream key is not a credential the chain consumes", self.unjudged.join(", "));
                return Err(Refusal::new(CONSUMED, text));
            }
            let declared: Vec<_> = carriers.iter().filter(|(w, _, _, _)| *w == member.protocol && member.mints.is_none()).collect();
            if declared.is_empty() {
                let text = format!("{passes} its protocol `{}` declares no carrier a caller may present its own upstream key on; use `own` or `connection`, or a plane that declares one", member.protocol);
                return Err(Refusal::new(UNDECLARED, text));
            }
            let taken = |place: u32, field: &str| {
                place == busbar_plugin_sdk::auth::CF_HEADER
                    && self.consumed.iter().any(|t| t.eq_ignore_ascii_case(field))
            };
            let Some((_, place, field, scheme)) = declared.iter().find(|(_, p, f, _)| !taken(*p, f)) else {
                let fields: Vec<&str> = declared.iter().map(|(_, _, f, _)| f.as_str()).collect();
                let text = format!("{passes} every carrier its protocol `{}` declares for the caller's upstream key ({}) is read by the data chain ({}): a credential the gate consumed is never sent upstream. Have callers authenticate on a carrier the protocol does not declare, or use `own`", member.protocol, fields.join(", "), self.consumed.join(", "));
                return Err(Refusal::new(CONSUMED, text));
            };
            let bearer = scheme.as_deref().is_some_and(|s| s.eq_ignore_ascii_case("Bearer"));
            Ok(Caller { place: *place, field: field.clone(), bearer, scheme: scheme.clone() })
        }
    }
}

impl_one! {
    /// Binds each passthrough set of `sets`, and each passthrough member of `members`, to an unconsumed protocol caller
    /// carrier. A member that takes the block's default and has no such carrier is bound to none, so a call that names it
    /// is refused; one whose own word is `passthrough` refuses the configuration.
    pub(crate) fn assemble(settled: &Settled, plane: &busbar_config::Plane, routes: &[Route], mut sets: Vec<Set>, members: &mut [Member], carriers: &Carriers) -> Result<Vec<Set>, Refusal> {
        let term = plane.term.as_str();
        for (_, place, field, _) in carriers {
            if *place != busbar_plugin_sdk::auth::CF_HEADER {
                continue;
            }
            use crate::frozen_customer_text::{HEADER_PROOF, HEADER_RETIRED_ADMIN};
            let field = field.to_ascii_lowercase();
            let mut fixed = RESERVED_FIELDS.split(' ').chain([HEADER_PROOF, HEADER_RETIRED_ADMIN]);
            let mut stems = ["proxy-", "x-forwarded-"].iter();
            let reserved = fixed.any(|r| r == field) || stems.any(|p| field.starts_with(p));
            if reserved {
                return Err(Refusal::new(RESERVED, format!("the plane of `{term}` declares `{field}` as a carrier of the caller's own upstream key, a field core reserves")));
            }
        }
        let passthrough = settled.passthrough_sets(term);
        let own = settled.passthrough_members(plane);
        let gate = Gate::of(settled, routes);
        for set in &mut sets {
            let at = format!("{term}.{}", set.name);
            let of_set: Vec<&Member> = set.members.iter().filter_map(|a| members.get(*a)).collect();
            if !passthrough.contains(&set.name) {
                let stated = |m: &&Member| own.iter().any(|(name, word)| *word && *name == m.name);
                if let Some(member) = of_set.iter().copied().find(stated) {
                    return Err(Refusal::new(MIXED, format!("member set `{at}` sends Busbar's own key, but its member `{}` is `upstream_credentials: passthrough`: write `passthrough` on the set, or take the member out of it", member.name)));
                }
                continue;
            }
            let Some(first) = of_set.first() else { continue; };
            if let Some(other) = of_set.iter().find(|m| m.provider != first.provider) {
                return Err(Refusal::new(MIXED, format!("member set `{at}` has `upstream_credentials: passthrough` members of two providers (`{}`, `{}`): a caller's key is never sent to a second provider. Give each provider's passthrough members a set of their own", first.provider, other.provider)));
            }
            set.caller = Some(gate.carrier(&at, first, carriers)?);
        }
        crosses(term, &sets, members)?;
        for (name, stated) in &own {
            let Some(member) = members.iter_mut().find(|m| m.name == *name) else { continue; };
            let bound = gate.carrier(&format!("{term}.{name}"), member, carriers);
            member.caller = Some(if *stated { bound? } else { bound.unwrap_or_default() });
        }
        Ok(sets)
    }
}

impl_one! {
    /// Refuses a fallback between a passthrough set and one of another credential source: the walk would never take it.
    fn crosses(term: &str, sets: &[Set], members: &[Member]) -> Result<(), Refusal> {
        let provider = |set: &Set| set.members.first().and_then(|at| members.get(*at)).map(|m| &m.provider);
        for set in sets {
            let Some(next) = sets.iter().find(|s| Some(s.name.as_str()) == set.fallback.as_deref()) else { continue; };
            let same = set.caller == next.caller && (set.caller.is_none() || provider(set) == provider(next));
            if !same { return Err(Refusal::new(CROSSES, format!("member set `{term}.{}` falls back to `{term}.{}`, which takes another credential: a passthrough set falls back only to a passthrough set of the same provider, and any other set only to one that is not passthrough", set.name, next.name))); }
        }
        Ok(())
    }
    /// Refuses an `allow_caller_credential` grant that names no passthrough set or member of any plane of `planes`.
    pub fn judge_grants(settled: &Settled, planes: &[busbar_config::Plane]) -> Vec<String> {
        let mut known: Vec<String> = Vec::new();
        for plane in planes { known.extend(settled.passthrough_sets(&plane.term)); known.extend(settled.passthrough_members(plane).into_iter().map(|(name, _)| name)); }
        let unknown = |grant: &String| grant != crate::grants::ALL && !known.contains(grant);
        let refused = |grant: String| Refusal::new(GRANT_UNKNOWN, format!("`allow_caller_credential` names `{grant}`, which is no member set or member that is `upstream_credentials: passthrough`; name such a one, or `*`")).to_string();
        settled.caller_grants().into_iter().filter(unknown).map(refused).collect()
    }
}

impl_one! {
    /// Extracts the caller's upstream key from its declared carrier (`CF_HEADER`, `CF_QUERY`, `CF_COOKIE`) and optional scheme.
    pub(crate) fn presented<'h>(caller: &Caller, head: busbar_plugin_sdk::records::Records<'h>) -> Option<&'h str> { if caller.field.is_empty() { return None; } use busbar_plugin_sdk::auth::{CF_COOKIE, CF_QUERY}; use busbar_plugin_sdk::records::tag; let raw = match caller.place { CF_QUERY => head.flatten().find(|r| r.tag == tag::H_PATH).and_then(|r| r.text().ok())?.split_once('?')?.1.split('&').find_map(|p| p.split_once('=').and_then(|(k, v)| (k == caller.field).then_some(v)))?, CF_COOKIE => head.flatten().filter(|r| r.tag == tag::PAIR).filter_map(|r| r.pair().ok()).find(|(n, _)| n.eq_ignore_ascii_case("cookie")).and_then(|(_, v)| std::str::from_utf8(v).ok())?.split(';').find_map(|p| p.trim().split_once('=').and_then(|(k, v)| (k.trim() == caller.field).then_some(v.trim())))?, _ => head.flatten().filter(|r| r.tag == tag::PAIR).filter_map(|r| r.pair().ok()).find(|(n, _)| n.eq_ignore_ascii_case(&caller.field)).and_then(|(_, v)| std::str::from_utf8(v).ok())?.trim() }; let want = caller.scheme.as_deref().or_else(|| caller.bearer.then_some("Bearer")); let key = if let Some(w) = want { let (s, r) = raw.split_once(' ')?; s.eq_ignore_ascii_case(w).then(|| r.trim_start_matches(' '))? } else { raw }; (!key.is_empty() && !key.contains(['\r', '\n'])).then_some(key) }
    /// The `WWW-Authenticate` challenge of a request that presents no upstream key (RFC 9110 §15.5.2).
    pub(crate) fn challenge(caller: &Caller) -> Vec<u8> { if let Some(s) = caller.scheme.as_deref() { return s.as_bytes().to_vec(); } else if caller.bearer { return b"Bearer".to_vec(); } format!("ApiKey header=\"{}\"", caller.field).into_bytes() }
    /// Refusal text naming only the carrier field (never any credential value).
    pub(crate) fn absent(caller: &Caller) -> String { if caller.field.is_empty() { return "authentication required: this member takes the caller's own upstream key and has no field to present it on; name a member set (BUSBAR-4074)".to_owned(); } format!("authentication required: present your own upstream key on `{}` (BUSBAR-4074)", caller.field) }
}
