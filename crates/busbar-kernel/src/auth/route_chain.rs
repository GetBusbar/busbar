// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Route auth (IF §12.11): the effective class set of a route, the per-request classification of a
//! {PRINCIPAL, TICKET} route, and the route's effective chain (`routes.<id>.auth_instances`, else the data
//! chain). W1-K7 parses `routes.<id>.auth` and `routes.<id>.auth_instances`; these are their semantics, run at
//! config load (never per request). The class bits are core's own admission bits ([`route_who`]), derived from
//! the route's caller class; no plugin states them.

use busbar_ports::plane::route_who;

pub use crate::off_path::auth::route_chain::{effective_chain, effective_classes};

/// The two classes a {PRINCIPAL, TICKET} route takes together (round 15).
pub(crate) const EITHER: u32 = route_who::PRINCIPAL | route_who::TICKET;

/// Every core admission bit a route's class set may hold.
pub(crate) const CLASSES: [(u32, &str); 6] = [
    (route_who::PRINCIPAL, "principal"),
    (route_who::OPTIONAL, "optional"),
    (route_who::PUBLIC, "public"),
    (route_who::TICKET, "ticket"),
    (route_who::SIGNED_INGRESS, "signed_ingress"),
    (route_who::OPERATOR, "operator"),
];

/// The class word of one class bit, as `routes.<id>.auth` writes it.
#[must_use]
pub(crate) fn class_word(class: u32) -> Option<&'static str> {
    CLASSES
        .iter()
        .find(|(bit, _)| *bit == class)
        .map(|(_, w)| *w)
}

/// Round 15, per request: the class a request on a route with effective set `classes` is run under (core
/// admission bits; the plane sees the route's CALLER_* class in `PlaneReq.auth`). On a {PRINCIPAL, TICKET}
/// route, a bearer credential `is_ticket` holds for runs TICKET (a refused ticket is final, never retried as
/// PRINCIPAL); anything else runs PRINCIPAL. Every other set is one class.
pub fn applied_class(classes: u32, bearer: Option<&str>, is_ticket: impl Fn(&str) -> bool) -> u32 {
    if classes != EITHER {
        return classes;
    }
    match bearer {
        Some(credential) if is_ticket(credential) => route_who::TICKET,
        _ => route_who::PRINCIPAL,
    }
}

/// One configured auth instance as the route rule reads it: its configured name, in config order. Which
/// carriers it reads comes from its image's D_CARRIER items, not from the route rule.
#[derive(Clone, Copy, Debug)]
pub struct ConfiguredAuth<'a> {
    pub name: &'a str,
}

/// One route as the rule reads it.
#[derive(Clone, Copy, Debug)]
pub struct RouteAuth<'a> {
    /// The plane instance that declared the route.
    pub plane: &'a str,
    /// The route id.
    pub id: &'a str,
    /// `routes.<id>.auth_instances`, as configured.
    pub auth_instances: Option<&'a [Box<str>]>,
}
