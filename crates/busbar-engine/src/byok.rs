// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Caller-supplied upstream credentials (`upstream_credentials: passthrough`, BYOK).
//!
//! Each passthrough set binds at assembly to one unconsumed `D_PROTOCOL_CALLER_CARRIER` header and a single
//! provider. On the request path, access requires `allow_caller_credential`; the key is read only at send time
//! and is never passed to the plane, logged, audited, or echoed.

use busbar_config::{Member as ChainMember, Settled};
use busbar_host::errors::Refusal;

use crate::snapshot::{Caller, Member, Set};

const UNDECLARED: u16 = 3413;
const CONSUMED: u16 = 3414;
const MIXED: u16 = 3415;
const GRANT_UNKNOWN: u16 = 3416;
const KEY_FIELDS: [&str; 3] = [
    "authorization",
    crate::frozen_customer_text::HEADER_API_KEY,
    crate::frozen_customer_text::HEADER_GOOG_API_KEY,
];

/// Binds each passthrough set in `sets` to an unconsumed protocol caller carrier.
pub(crate) fn assemble(
    settled: &Settled,
    term: &str,
    mut sets: Vec<Set>,
    members: &[Member],
    carriers: &[(String, String, Option<String>)],
) -> Result<Vec<Set>, Refusal> {
    let passthrough = settled.passthrough_sets(term);
    let (mut consumed, mut unjudged) = (Vec::new(), Vec::new());
    for member in settled.chains().data {
        match member {
            ChainMember::Anonymous => {}
            ChainMember::Keys => consumed.extend(KEY_FIELDS),
            ChainMember::Provider { name, .. } => unjudged.push(name),
        }
    }
    for set in sets.iter_mut().filter(|s| passthrough.contains(&s.name)) {
        let at = format!("{term}.{}", set.name);
        if !unjudged.is_empty() {
            return Err(Refusal::new(CONSUMED, format!("`{at}` is `upstream_credentials: passthrough`, but core holds no carriers for the data chain position(s) {}, so it cannot prove the caller's upstream key is not a credential the chain consumes", unjudged.join(", "))));
        }
        let ats = set.members.iter();
        let of_set: Vec<&Member> = ats.filter_map(|a| members.get(*a)).collect();
        let Some(first) = of_set.first() else {
            continue;
        };
        if let Some(other) = of_set.iter().find(|m| m.provider != first.provider) {
            return Err(Refusal::new(MIXED, format!("member set `{at}` has `upstream_credentials: passthrough` members of two providers (`{}`, `{}`): a caller's key is never sent to a second provider. Give each provider's passthrough members a set of their own", first.provider, other.provider)));
        }
        let readable = |field: &str, scheme: Option<&str>| {
            let bearer = field == "authorization";
            scheme.map_or(!bearer, |s| bearer && s == "Bearer")
        };
        let declared: Vec<_> = carriers
            .iter()
            .filter(|(w, f, s)| {
                *w == first.protocol && readable(f, s.as_deref()) && first.mints.is_none()
            })
            .collect();
        if declared.is_empty() {
            return Err(Refusal::new(UNDECLARED, format!("`{at}` is `upstream_credentials: passthrough`, but its protocol `{}` declares no carrier a caller may present its own upstream key on; use `own` or `connection`, or a plane that declares one", first.protocol)));
        }
        let Some((_, field, scheme)) = declared
            .iter()
            .find(|(_, f, _)| !consumed.iter().any(|t| t.eq_ignore_ascii_case(f)))
        else {
            let fields: Vec<&str> = declared.iter().map(|(_, f, _)| f.as_str()).collect();
            return Err(Refusal::new(CONSUMED, format!("`{at}` is `upstream_credentials: passthrough`, but every carrier its protocol `{}` declares for the caller's upstream key ({}) is read by the data chain ({}): a credential the gate consumed is never sent upstream. Have callers authenticate on a carrier the protocol does not declare, or use `own`", first.protocol, fields.join(", "), consumed.join(", "))));
        };
        set.caller = Some(Caller {
            field: field.clone(),
            bearer: scheme.as_deref() == Some("Bearer"),
        });
    }
    if term == crate::frozen_customer_text::LEGACY_TERM {
        for grant in settled.caller_grants() {
            if grant != crate::grants::ALL && !passthrough.contains(&grant) {
                return Err(Refusal::new(GRANT_UNKNOWN, format!("`allow_caller_credential` names `{grant}`, which is no member set whose members are `upstream_credentials: passthrough`; name such a set, or `*`")));
            }
        }
    }
    Ok(sets)
}

/// Extracts the caller's upstream key from `head`; `None` fails closed rather than falling back to provider keys.
pub(crate) fn presented<'h>(
    caller: &Caller,
    head: busbar_plugin_sdk::records::Records<'h>,
) -> Option<&'h str> {
    let value = head
        .flatten()
        .filter(|rec| rec.tag == busbar_plugin_sdk::records::tag::PAIR)
        .filter_map(|rec| rec.pair().ok())
        .find(|(name, _)| name.eq_ignore_ascii_case(&caller.field))
        .and_then(|(_, value)| std::str::from_utf8(value).ok())?
        .trim();
    let key = if caller.bearer {
        let (scheme, rest) = value.split_once(' ')?;
        scheme
            .eq_ignore_ascii_case("Bearer")
            .then(|| rest.trim_start_matches(' '))?
    } else {
        value
    };
    (!key.is_empty() && !key.contains(['\r', '\n'])).then_some(key)
}

/// The `WWW-Authenticate` challenge of a request that presents no upstream key (RFC 9110 §15.5.2): the scheme its carrier
/// takes one in, or the field that carries it bare.
pub(crate) fn challenge(caller: &Caller) -> Vec<u8> {
    if caller.bearer {
        return b"Bearer".to_vec();
    }
    format!("ApiKey header=\"{}\"", caller.field).into_bytes()
}

/// Refusal text naming only the carrier field (never any credential value).
pub(crate) fn absent(caller: &Caller) -> String {
    format!(
        "authentication required: present your own upstream key on `{}` (BUSBAR-4074)",
        caller.field
    )
}
