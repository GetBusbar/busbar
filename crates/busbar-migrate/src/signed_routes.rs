// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! 1d, the signed door's binding (PLUG-NEEDS-2 r14, security). In 1.5.5 an `auth.chain` instance of
//! the then linked-in signature module (`SIGNATURE_MODULE`), variant `TELEPHONY_VARIANT`, verified the request
//! signature of the telephony door. 1.6.0 serves a door whose caller is a signed sender (a plane's
//! `D_ROUTE_CALLER` of `CALLER_SIGNED`) only once `<term>.routes.<id>.auth_instances` binds it, and
//! core then verifies every request against exactly those instances. The upgrade writes that binding
//! from what the 1.5.5 chain ran, so the door stays signed and bound to the instance that verified
//! it: never unauthenticated, never another instance.
//!
//! Which door is signed comes from the installed planes' declarations ([`SignedRoute`]), never from
//! a table here; the telephony signature rode a connection upgrade (media stream), so only a signed door
//! that is an upgrade route (`ROUTE_UPGRADE`) is bound, never a signed webhook POST route. Only the instances the chain named, of
//! that module and variant, are bound (an instance of another variant never verified a telephony
//! request). Nothing is written when no installed plane declares a signed upgrade door, or when more
//! than one does (the upgrade does not guess
//! which door the instance verified: the doors stay unserved, never open, and the report says to bind
//! them). A binding the operator already wrote is theirs and is kept.

use busbar_contract::yaml::{MappingExt, Pairs, Value, ValueExt};

use crate::migrate_1_6::escape_control;
use crate::patch::schema_insert;
use crate::Refusal;

/// The 1.5.5 linked-in module word whose instances verified a request signature.
const SIGNATURE_MODULE: &str = "webhook-signature";

/// The instance setting naming the signature scheme, and the scheme of the telephony door
/// (the telephony sender's request signature).
const VARIANT: &str = "variant";
const TELEPHONY_VARIANT: &str = "twilio";

/// The section auth instances are defined in (core's auth kind).
const AUTH_INSTANCES: &str = "identity-providers";

/// The route key naming the auth instances a route admits (core's, docs/configuration.md "Reserved
/// names").
const ROUTE_AUTH_INSTANCES: &str = "auth_instances";

/// One route an installed plane states a signed-sender caller for (`D_ROUTE_CALLER` of
/// `CALLER_SIGNED`): served only once config binds it to its auth instances.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRoute {
    /// The declaring plane's root term (`D_ROOT_TERM`).
    pub term: String,
    /// The route's `D_ROUTE` id.
    pub route: u32,
    /// Whether the route is a connection upgrade route (`ROUTE_UPGRADE` of its `D_ROUTE`): the kind of
    /// door 1.5.5 verified a telephony media-stream signature on, as against a signed webhook POST.
    pub upgrade: bool,
}

/// The chain's instances (in chain order) that 1.5.5 ran as the telephony door's signature verifier:
/// defined under `identity-providers` with the signature module and the telephony variant, decided
/// on the resolved document.
fn telephony_verifiers(resolved: &Value) -> Vec<String> {
    let Some(chain) = resolved.at("auth").at("chain").as_sequence() else {
        return Vec::new();
    };
    let mut names: Vec<String> = Vec::new();
    for name in chain.iter().filter_map(Value::as_str) {
        let entry = resolved.at(AUTH_INSTANCES).at(name);
        let module = entry.at("module").as_str();
        let variant = entry.at("settings").at(VARIANT).as_str();
        if module == Some(SIGNATURE_MODULE)
            && variant == Some(TELEPHONY_VARIANT)
            && !names.iter().any(|known| known == name)
        {
            names.push(name.to_owned());
        }
    }
    names
}

/// The mapping at `key` of `parent`, made when absent or null (a top-level key at the schema's
/// position). `Err` names `path` when it holds another kind.
pub(crate) fn mapping<'a>(
    parent: &'a mut Pairs,
    key: &str,
    top: bool,
    path: &str,
) -> Result<&'a mut Pairs, Refusal> {
    if !parent.contains_key(key) {
        if top {
            schema_insert(parent, key, Value::Map(Pairs::new()));
        } else {
            parent.insert_key(key, Value::Map(Pairs::new()));
        }
    }
    let slot = parent
        .get_key_mut(key)
        .ok_or_else(|| Refusal::Config(format!("`{path}` could not be written")))?;
    if slot.is_null() {
        *slot = Value::Map(Pairs::new());
    }
    match slot {
        Value::Map(inner) => Ok(inner),
        _ => Err(Refusal::Config(format!(
            "`{path}` is not a mapping, and the upgrade carries a 1.5.5 setting into it; write it \
             as a mapping, then boot again; nothing was written"
        ))),
    }
}

/// Whether `key` is route `id` as either YAML form writes it (`5` or `"5"`).
fn is_route(key: &Value, id: u32) -> bool {
    match key {
        Value::Text(text) => *text == id.to_string(),
        Value::Integer(number) => u32::try_from(i128::from(*number)).ok() == Some(id),
        _ => false,
    }
}

/// 1d: bind the one installed signed door to the 1.5.5 chain's telephony signature verifiers.
///
/// # Errors
/// CONFIG when the plane block, its `routes` or the route as written is not a mapping (nothing is
/// written).
pub(crate) fn bind_signed_route(
    root: &mut Pairs,
    resolved: &Value,
    signed: &[SignedRoute],
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
    let names = telephony_verifiers(resolved);
    if names.is_empty() {
        return Ok(());
    }
    let shown_names = names
        .iter()
        .map(|name| escape_control(name))
        .collect::<Vec<_>>()
        .join(", ");
    let upgrades: Vec<&SignedRoute> = signed.iter().filter(|door| door.upgrade).collect();
    let door = match upgrades.as_slice() {
        [] => return Ok(()),
        [door] => *door,
        doors => {
            report.push(format!(
                "auth.chain: {shown_names} verified the 1.5.5 telephony request signature, and the \
                 installed planes declare {} signed upgrade routes ({}); the upgrade binds none of them, so \
                 each stays unserved until `<term>.routes.<id>.{ROUTE_AUTH_INSTANCES}` binds it to \
                 the instances that verify its signature",
                doors.len(),
                doors
                    .iter()
                    .map(|door| format!("{}.routes.{}", escape_control(&door.term), door.route))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            return Ok(());
        }
    };
    let term = door.term.as_str();
    let id = door.route;
    let path = format!(
        "{}.routes.{id}.{ROUTE_AUTH_INSTANCES}",
        escape_control(term)
    );
    let block = mapping(root, term, true, &escape_control(term))?;
    let routes = mapping(
        block,
        "routes",
        false,
        &format!("{}.routes", escape_control(term)),
    )?;
    let at = match routes.iter().position(|(key, _)| is_route(key, id)) {
        Some(at) => at,
        None => {
            routes.push((
                Value::from(id.to_string().as_str()),
                Value::Map(Pairs::new()),
            ));
            routes.len() - 1
        }
    };
    let route = &mut routes[at].1;
    if route.is_null() {
        *route = Value::Map(Pairs::new());
    }
    let Value::Map(route) = route else {
        return Err(Refusal::Config(format!(
            "`{}.routes.{id}` is not a mapping, and the upgrade binds the 1.5.5 signed route there; \
             write it as a mapping, then boot again; nothing was written",
            escape_control(term)
        )));
    };
    if route
        .get_key(ROUTE_AUTH_INSTANCES)
        .is_some_and(|written| !written.is_null())
    {
        report.push(format!(
            "{path}: kept as written (which instances a route admits is the operator's); in 1.5.5 \
             {shown_names} verified this door's telephony request signature"
        ));
        return Ok(());
    }
    route.insert_key(
        ROUTE_AUTH_INSTANCES,
        Value::Array(
            names
                .iter()
                .map(|name| Value::from(name.as_str()))
                .collect(),
        ),
    );
    report.push(format!(
        "{path}: [{shown_names}] written, the `{SIGNATURE_MODULE}` instance(s) of variant \
         `{TELEPHONY_VARIANT}` 1.5.5's `auth.chain` verified this door's request signature with; \
         1.6.0 serves the signed door only once it is bound, and verifies every request against \
         exactly these instances"
    ));
    Ok(())
}
