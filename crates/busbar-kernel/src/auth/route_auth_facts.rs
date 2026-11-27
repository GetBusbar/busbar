// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! 1.6 growth (plane `D_ROUTE_AUTH_PATH`): the auth facts core's configuration binds to each route of
//! one plane instance, as the JSON object core writes at that position before the plane's schema
//! check, `check` and `open`. A plane that describes itself to its clients (a rate card, a metadata
//! document) states how a caller authenticates from these facts, never from any auth logic of its
//! own, and names no auth plugin.
//!
//! The object: one member per route a credential is presented on, keyed by the decimal D_ROUTE id;
//! its value the route's effective chain in order ([`effective_chain`], the rule the listener binds
//! by), one entry per chain member:
//! `{"instance": <name>, "carriers": [{"place": "header"|"query"|"cookie", "field": <name>,
//! "scheme": <word>?, "proof": true?}], "challenge": <text>?}`. `carriers` are what the member's
//! image states it reads (its D_CARRIER items), or for core's
//! own `keys` member the configured key carriers (`authorization` as `Bearer`); `challenge` is the
//! member's D_CHALLENGE text exactly as its image states it (`{public_url}` and `{mount}` unwritten).
//! The `anonymous` member reads nothing. No secret, credential, key or setting value is ever in it:
//! only field names, scheme words and the image's own challenge text.
//!
//! Not written for a route: an admin route (core's admin chain judges it), a signed route the
//! operator has not bound (it is not served), and a route no chain member judges (not served, or an
//! empty data chain).

use std::collections::BTreeMap;

use busbar_contract::json;
use busbar_ports::auth::{CarrierPlace, DeclaredCarrier};

use super::native_chain::ANONYMOUS;
use super::route_chain::{effective_chain, ConfiguredAuth, RouteAuth};
use crate::config::min3::RouteAuthInstances;
use crate::issued::{KeyCarriers, DEFAULT_KEY_CARRIER};

/// The scheme word core's `keys` member reads in `authorization` (`KeyCarriers::carried_key`).
const KEYS_SCHEME: &str = "Bearer";

/// One route of the plane instance, as its image declares it.
#[derive(Clone, Copy, Debug)]
pub struct PlaneRoute {
    /// The D_ROUTE id.
    pub id: u32,
    /// ROUTE_ADMIN: an admin verb, judged by the admin chain.
    pub admin: bool,
    /// D_ROUTE_CALLER `CALLER_SIGNED`: served only once the operator binds it.
    pub signed: bool,
}

/// One chain member's stated facts: an opened-to-be auth instance's image describe, or core's own
/// `keys` member ([`keys_member`]).
#[derive(Clone, Debug)]
pub struct MemberFacts<'a> {
    /// The member's configured name (its `identity-providers` key).
    pub name: &'a str,
    /// What the member reads (its D_CARRIER items).
    pub carriers: Vec<DeclaredCarrier>,
    /// D_CHALLENGE, as the image states it.
    pub challenge: Option<&'a str>,
}

/// Core's `keys` member named `name`: it reads the operator's key carriers, `authorization` as a
/// `Bearer` credential and every other field as its whole value (`KeyCarriers::carried_key`).
#[must_use]
pub fn keys_member<'a>(name: &'a str, carriers: &KeyCarriers) -> MemberFacts<'a> {
    MemberFacts {
        name,
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "boot (min3_boot), not per request: the carriers are collected once per keys member, bounded by the operator's configured key carriers"
            )
        )]
        carriers: carriers
            .names()
            .map(|field| DeclaredCarrier {
                place: CarrierPlace::Header,
                field: Box::from(field),
                scheme: (field == DEFAULT_KEY_CARRIER).then(|| Box::from(KEYS_SCHEME)),
                proof: false,
            })
            .collect(),
        challenge: None,
    }
}

#[derive(serde::Serialize)]
struct Carrier<'a> {
    place: &'static str,
    field: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    scheme: Option<&'a str>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    proof: bool,
}

#[derive(serde::Serialize)]
struct Member<'a> {
    instance: &'a str,
    carriers: Vec<Carrier<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    challenge: Option<&'a str>,
}

fn place_word(place: CarrierPlace) -> &'static str {
    match place {
        CarrierPlace::Header => "header",
        CarrierPlace::Query => "query",
        CarrierPlace::Cookie => "cookie",
    }
}

/// The object core writes at plane instance `plane`'s D_ROUTE_AUTH_PATH. `configured` = the auth
/// instances a plane route may be judged by (never one opened for the admin chain alone), in
/// opening order; `data_chain` = `auth.chain`'s names, in order;
/// `members` = the stated facts of every name either may yield (`anonymous` needs none).
///
/// # Errors
/// A chain member no `members` entry states: the facts would be wrong, so none are written.
pub fn route_auth_facts(
    plane: &str,
    routes: &[PlaneRoute],
    explicit: &RouteAuthInstances,
    configured: &[ConfiguredAuth<'_>],
    data_chain: &[&str],
    members: &[MemberFacts<'_>],
) -> Result<json::Value, String> {
    let mut out: BTreeMap<String, Vec<Member<'_>>> = BTreeMap::new();
    for route in routes {
        if route.admin {
            continue;
        }
        let bound = explicit
            .get(&(Box::from(plane), route.id))
            .filter(|names| !names.is_empty());
        if route.signed && bound.is_none() {
            continue;
        }
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "boot (min3_boot), once per plane instance, not per request: bounded by the plane's configured routes and chain members; the refusal text is a boot-time config error"
            )
        )]
        let id = route.id.to_string();
        let Ok(chain) = effective_chain(
            RouteAuth {
                plane,
                id: &id,
                auth_instances: bound.map(Vec::as_slice),
            },
            configured,
            data_chain,
        ) else {
            // Not served (a name the listener refuses): no facts.
            continue;
        };
        if chain.is_empty() {
            continue;
        }
        let mut stated = Vec::with_capacity(chain.len());
        for name in chain {
            if name == ANONYMOUS {
                stated.push(Member {
                    instance: name,
                    carriers: Vec::new(),
                    challenge: None,
                });
                continue;
            }
            let facts = members
                .iter()
                .find(|member| member.name == name)
                .ok_or_else(|| {
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_methods,
                            reason = "boot (min3_boot), once per plane instance, not per request: bounded by the plane's configured routes and chain members; the refusal text is a boot-time config error"
                        )
                    )]
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_macros,
                            reason = "boot (min3_boot), once per plane instance, not per request: bounded by the plane's configured routes and chain members; the refusal text is a boot-time config error"
                        )
                    )]
                    let message = format!(
                        "{plane}.routes.{id}: chain member '{name}' states no auth facts to write at \
                         its D_ROUTE_AUTH_PATH"
                    );
                    message
                })?;
            stated.push(Member {
                instance: facts.name,
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "boot (min3_boot), once per plane instance, not per request: bounded by the plane's configured routes and chain members; the refusal text is a boot-time config error"
                    )
                )]
                carriers: facts
                    .carriers
                    .iter()
                    .map(|carrier| Carrier {
                        place: place_word(carrier.place),
                        field: &carrier.field,
                        scheme: carrier.scheme.as_deref(),
                        proof: carrier.proof,
                    })
                    .collect(),
                challenge: facts.challenge,
            });
        }
        out.insert(id, stated);
    }
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "boot (min3_boot), once per plane instance, not per request: bounded by the plane's configured routes and chain members; the refusal text is a boot-time config error"
        )
    )]
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_macros,
            reason = "boot (min3_boot), once per plane instance, not per request: bounded by the plane's configured routes and chain members; the refusal text is a boot-time config error"
        )
    )]
    json::to_value(&out).map_err(|error| format!("{plane}: route auth facts: {error}"))
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/route_auth_facts.rs"]
mod tests;
