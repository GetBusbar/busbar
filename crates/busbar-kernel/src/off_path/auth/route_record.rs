// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Off-path code for `auth::route_record`: a route's record is built once, when the mount table
//! is planned from a plane's describe (`plane_driver::port_routes`) or a route table is written
//! (the reference plane, a test's mount table), and is then only read on each request.

use std::sync::Arc;

use crate::auth::route_record::{
    header_value, quotable_url, wire, CallerState, Charges, Money, NoPublicUrl, RouteClass,
    RouteRecord, Scope, Who, CHALLENGE_PUBLIC_URL,
};

impl Scope {
    pub fn walk(kind: &str) -> Self {
        Self {
            walk: Some(kind.into()),
            selected: Arc::from(Vec::new()),
        }
    }

    pub fn selected(kinds: &[&str]) -> Self {
        Self {
            walk: None,
            selected: kinds.iter().map(|kind| Box::<str>::from(*kind)).collect(),
        }
    }

    pub fn walk_and_selected(kind: &str, kinds: &[&str]) -> Self {
        Self {
            walk: Some(kind.into()),
            selected: kinds.iter().map(|kind| Box::<str>::from(*kind)).collect(),
        }
    }
}

impl Who {
    /// The callers a route admits, decided from the caller class it states (`D_ROUTE_CALLER`, D6)
    /// by the one class -> bits derivation, [`busbar_ports::plane::route_who_of`]:
    ///
    /// - `CALLER_HOLDER`: a verified principal; on an admin route (`ROUTE_ADMIN`) an operator, judged
    ///   by the admin chain;
    /// - `CALLER_ANYONE`: verified when a credential is presented (a failing one is refused), else
    ///   anonymous;
    /// - `CALLER_PUBLIC`: no credential is read; a presented one is ignored;
    /// - `CALLER_SIGNED` on a data route that judges nothing and moves no money (scope none, money
    ///   none, callers shared): a signed sender, verified by the route's bound auth instances over
    ///   the bounded body before the plane sees a byte and served unbilled (the signed class's own
    ///   path); on any other route the bound instances yield the principal its unit is billed to.
    ///
    /// No class, or a word that is no caller class, admits nobody (0: the route is refused). A
    /// plugin's RouteRec.auth is never read (1.6.0: the loader refuses a nonzero one).
    ///
    /// `admission` = (scope, money, callers) words of the route's `D_ROUTE_ADMISSION`, if stated.
    pub fn of_route(class: Option<u32>, flags: u32, admission: Option<(u32, u32, u32)>) -> u32 {
        match class {
            Some(class) => busbar_ports::plane::route_who_of(class, flags, admission).unwrap_or(0),
            None => 0,
        }
    }
}

impl RouteRecord {
    /// The challenge core sends on this route's 401, with the plane instance's public URL written
    /// in. `Err` when the text asks for a public URL the operator did not configure: that route
    /// is not mounted (the operator's configuration does not meet its need). Off the request
    /// path: read when the listener plan admits the route and when the route is bound to its
    /// candidate (`auth::native_data`, `auth::native_signed_route`), once per mount.
    pub fn mounted_challenge(
        &self,
        public_url: Option<&str>,
    ) -> Result<Option<Box<str>>, NoPublicUrl> {
        let Some(challenge) = &self.challenge else {
            return Ok(None);
        };
        if !challenge.contains(CHALLENGE_PUBLIC_URL) {
            return Ok(Some(challenge.clone()));
        }
        let url = public_url.ok_or(NoPublicUrl)?.trim_end_matches('/');
        if !quotable_url(url) {
            return Err(NoPublicUrl);
        }
        let text = challenge.replacen(CHALLENGE_PUBLIC_URL, url, 1);
        if header_value(&text) {
            Ok(Some(text.into_boxed_str()))
        } else {
            Err(NoPublicUrl)
        }
    }

    /// The record of a route whose image declares its admission item. Every field is read from
    /// what the image stated; a word outside its vocabulary, a walk kind without the walk bit or
    /// the bit without a kind, and selected without kinds are `None` (the loader refuses the
    /// image, naming the route). The result still passes through [`RouteRecord::validate`].
    /// Off the request path: the mount table's plan builds it once per declared route.
    pub fn from_wire(
        flags: u32,
        auth: u32,
        cred_header: Option<&str>,
        resource_kinds: &[Box<str>],
        admission: &wire::AdmissionItem<'_>,
        challenge: Option<&str>,
    ) -> Option<Self> {
        let class = RouteClass::from_flags(flags)?;
        let who = Who::from_mask(auth)?;
        let walks = admission.scope & wire::SCOPE_WALK != 0;
        let selects = admission.scope & wire::SCOPE_SELECTED != 0;
        let none = admission.scope == wire::SCOPE_NONE;
        if admission.scope == 0
            || admission.scope & !(wire::SCOPE_NONE | wire::SCOPE_WALK | wire::SCOPE_SELECTED) != 0
            || (admission.scope & wire::SCOPE_NONE != 0 && !none)
            || walks == admission.walk_kind.is_empty()
            || selects == resource_kinds.is_empty()
        {
            return None;
        }
        let money = match admission.money {
            wire::MONEY_NONE => Money::None,
            wire::MONEY_UNIT => Money::Unit,
            _ => return None,
        };
        let caller_state = match admission.callers {
            wire::CALLERS_SHARED => CallerState::Shared,
            wire::CALLERS_DISTINCT => CallerState::Distinct,
            _ => return None,
        };
        Some(Self {
            class,
            who,
            cred_header: cred_header.map(|header| header.to_ascii_lowercase().into_boxed_str()),
            challenge: challenge.map(Box::from),
            scope: Scope {
                walk: walks.then(|| Box::from(admission.walk_kind)),
                selected: if selects {
                    resource_kinds.iter().cloned().collect()
                } else {
                    Arc::from(Vec::new())
                },
            },
            scope_stated: true,
            money,
            charges: Charges::Every,
            charged_fee_units: crate::auth::route_record::FeeUnits::EVERY,
            caller_state,
        })
    }
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
mod of_route_tests {
    use super::{wire, Who};
    use busbar_plugin_abi::plane::{
        CALLER_ANYONE, CALLER_HOLDER, CALLER_PUBLIC, CALLER_SIGNED, ROUTE_ADMIN, ROUTE_UPGRADE,
    };
    use busbar_ports::plane::route_who;

    const FREE: Option<(u32, u32, u32)> =
        Some((wire::SCOPE_NONE, wire::MONEY_NONE, wire::CALLERS_SHARED));
    const BILLED: Option<(u32, u32, u32)> =
        Some((wire::SCOPE_NONE, wire::MONEY_UNIT, wire::CALLERS_SHARED));

    /// A route is admitted by its stated class: a holder is a principal, an operator on an admin
    /// route; anyone is optional; public reads no credential.
    #[test]
    fn a_stated_class_decides_the_callers() {
        assert_eq!(
            Who::of_route(Some(CALLER_HOLDER), 0, BILLED),
            route_who::PRINCIPAL
        );
        assert_eq!(
            Who::of_route(Some(CALLER_HOLDER), 0, FREE),
            route_who::PRINCIPAL
        );
        assert_eq!(
            Who::of_route(Some(CALLER_HOLDER), ROUTE_ADMIN, FREE),
            route_who::OPERATOR
        );
        assert_eq!(
            Who::of_route(Some(CALLER_ANYONE), 0, FREE),
            route_who::OPTIONAL
        );
        assert_eq!(
            Who::of_route(Some(CALLER_PUBLIC), 0, FREE),
            route_who::PUBLIC
        );
    }

    /// A signed sender on a route that judges nothing and moves no money is the signed class's own
    /// path (verified by its bound instances, unbilled); on a billed or walking route its bound
    /// instances yield the billed principal.
    #[test]
    fn a_signed_class_is_signed_ingress_only_where_nothing_is_judged() {
        assert_eq!(
            Who::of_route(Some(CALLER_SIGNED), 0, FREE),
            route_who::SIGNED_INGRESS
        );
        assert_eq!(
            Who::of_route(Some(CALLER_SIGNED), 0, BILLED),
            route_who::PRINCIPAL
        );
        assert_eq!(
            Who::of_route(Some(CALLER_SIGNED), ROUTE_UPGRADE, FREE),
            route_who::PRINCIPAL
        );
        let distinct = Some((wire::SCOPE_NONE, wire::MONEY_NONE, wire::CALLERS_DISTINCT));
        assert_eq!(
            Who::of_route(Some(CALLER_SIGNED), 0, distinct),
            route_who::PRINCIPAL
        );
        assert_eq!(
            Who::of_route(Some(CALLER_SIGNED), 0, None),
            route_who::PRINCIPAL
        );
    }

    /// The legacy mask read is gone: a route that states no class, or a word that is no caller
    /// class, admits nobody (0, which `Who::from_mask` refuses), never the callers of a mask.
    #[test]
    fn a_route_without_a_caller_class_admits_nobody() {
        assert_eq!(Who::of_route(None, 0, FREE), 0);
        assert_eq!(Who::of_route(None, ROUTE_ADMIN, BILLED), 0);
        assert_eq!(Who::of_route(Some(0), 0, FREE), 0);
        assert_eq!(Who::of_route(Some(5), 0, FREE), 0);
        assert!(Who::from_mask(Who::of_route(None, 0, FREE)).is_none());
    }
}
