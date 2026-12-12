// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The caller's own upstream key (rc1's CALLER-KEY, BYOK): a member set whose members are
//! `upstream_credentials: passthrough` sends the key its caller presents, never the provider entry's own, to its
//! upstream. At assembly (boot and every apply) each such set is fixed to ONE carrier: the first head field its
//! protocol declares a caller may present the key on (D_PROTOCOL_CALLER_CARRIER) that the data chain does not read
//! as a credential of its own; a set that cannot have one, or whose members are not of one provider, refuses the
//! generation, with rc1's coded words. On the request path a passthrough walk is reached only by the caller-credential
//! grant (`allow_caller_credential`), and the key is read from that one carrier at the one point it is sent: it is
//! never handed to the plane, logged, audited or echoed.

use busbar_config::{Member as ChainMember, Settled};
use busbar_errors::Refusal;

use crate::snapshot::{Caller, Member, Set};

/// rc1's CONFIG_CALLER_CARRIER_UNDECLARED, _CONSUMED, CONFIG_CALLER_SET_MIXED and CONFIG_CALLER_GRANT_UNKNOWN.
const UNDECLARED: u16 = 3413;
const CONSUMED: u16 = 3414;
const MIXED: u16 = 3415;
const GRANT_UNKNOWN: u16 = 3416;
/// The head fields the built-in `keys` member reads a key from.
const KEY_FIELDS: [&str; 3] = [
    "authorization",
    crate::frozen_customer_text::HEADER_API_KEY,
    crate::frozen_customer_text::HEADER_GOOG_API_KEY,
];

/// `sets` of plane `term`, each passthrough set fixed to its carrier (`carriers`: the plane's declared caller
/// carriers, as protocol word, field and scheme).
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
    for set in sets
        .iter_mut()
        .filter(|set| passthrough.contains(&set.name))
    {
        let at = format!("{term}.{}", set.name);
        if !unjudged.is_empty() {
            return Err(Refusal::new(
                CONSUMED,
                format!(
                    "`{at}` is `upstream_credentials: passthrough`, but core holds no carriers for the data chain \
                     position(s) {}, so it cannot prove the caller's upstream key is not a credential the chain \
                     consumes",
                    unjudged.join(", ")
                ),
            ));
        }
        let of_set: Vec<&Member> = set
            .members
            .iter()
            .filter_map(|at| members.get(*at))
            .collect();
        let Some(first) = of_set.first() else {
            continue;
        };
        if let Some(other) = of_set.iter().find(|m| m.provider != first.provider) {
            return Err(Refusal::new(
                MIXED,
                format!(
                    "member set `{at}` has `upstream_credentials: passthrough` members of two providers (`{}`, \
                     `{}`): a caller's key is never sent to a second provider. Give each provider's passthrough \
                     members a set of their own",
                    first.provider, other.provider
                ),
            ));
        }
        // A protocol whose binding signs or mints its credential takes no bearer key of the caller's here.
        let readable = |field: &str, scheme: Option<&str>| {
            let bearer_field = field == "authorization";
            match scheme {
                Some(scheme) => bearer_field && scheme == "Bearer",
                None => !bearer_field,
            }
        };
        let declared: Vec<&(String, String, Option<String>)> = carriers
            .iter()
            .filter(|(word, field, scheme)| {
                *word == first.protocol && readable(field.as_str(), scheme.as_deref())
            })
            .filter(|_| first.mints.is_none())
            .collect();
        if declared.is_empty() {
            return Err(Refusal::new(
                UNDECLARED,
                format!(
                    "`{at}` is `upstream_credentials: passthrough`, but its protocol `{}` declares no carrier a \
                     caller may present its own upstream key on; use `own` or `connection`, or a plane that \
                     declares one",
                    first.protocol
                ),
            ));
        }
        let chosen = declared.iter().find(|(_, field, _)| {
            !consumed
                .iter()
                .any(|taken| taken.eq_ignore_ascii_case(field))
        });
        let Some((_, field, scheme)) = chosen else {
            let fields: Vec<&str> = declared
                .iter()
                .map(|(_, field, _)| field.as_str())
                .collect();
            return Err(Refusal::new(
                CONSUMED,
                format!(
                    "`{at}` is `upstream_credentials: passthrough`, but every carrier its protocol `{}` declares for \
                     the caller's upstream key ({}) is read by the data chain ({}): a credential the gate consumed \
                     is never sent upstream. Have callers authenticate on a carrier the protocol does not declare, \
                     or use `own`",
                    first.protocol,
                    fields.join(", "),
                    consumed.join(", ")
                ),
            ));
        };
        set.caller = Some(Caller {
            field: field.clone(),
            bearer: scheme.as_deref() == Some("Bearer"),
        });
    }
    // The grant names a passthrough set of the plane that serves the catalog, or `*`.
    if term == crate::frozen_customer_text::LEGACY_TERM {
        for grant in settled.caller_grants() {
            if grant != crate::grants::ALL && !passthrough.contains(&grant) {
                return Err(Refusal::new(
                    GRANT_UNKNOWN,
                    format!(
                        "`allow_caller_credential` names `{grant}`, which is no member set whose members are \
                         `upstream_credentials: passthrough`; name such a set, or `*`"
                    ),
                ));
            }
        }
    }
    Ok(sets)
}

/// The caller's own key on `caller`'s carrier in `head` (a request head's records): the value after `Bearer ` for a
/// bearer carrier, the value itself otherwise; `None` when absent or empty (the attempt then has no credential and
/// is refused, never sent on the provider's key).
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

/// rc1's refusal text when a passthrough walk's caller presented no key on its carrier (BUSBAR-4074): the carrier's
/// field name, never a value.
pub(crate) fn absent(caller: &Caller) -> String {
    format!(
        "authentication required: present your own upstream key on `{}` (BUSBAR-4074)",
        caller.field
    )
}
