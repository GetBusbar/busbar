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
    /// The callers a route admits, decided from the caller class it states (`D_ROUTE_CALLER`, D6):
    ///
    /// - on an admin route (`ROUTE_ADMIN`) a holder is an operator: the admin chain judges it;
    /// - `CALLER_ANYONE`: verified when a credential is presented, else anonymous;
    /// - `CALLER_SIGNED` on a data route that judges nothing and moves no money (scope none, money
    ///   none, callers shared): a signed sender, verified by the route's bound auth instances over
    ///   the bounded body before the plane sees a byte and served unbilled (the signed class's own
    ///   path); on any other route the bound instances yield the principal its unit is billed to;
    /// - `CALLER_HOLDER` (and a signed sender on a billed route): a verified principal.
    ///
    /// `mask` is the route's `RouteRec.auth` as the loader handed it (for a route stating only its
    /// class, the mask the loader derived from it). The one place core reads that mask: a route of an
    /// image that states no class, or that states a mask beside its class other than the one its class
    /// derives (the loader holds such a mask inside its class's bits), keeps the callers its mask
    /// names, so an image written before the class item is served exactly as before. Deleted with the
    /// route mask (1.6.0 retire: `RouteRec.auth` must be 0).
    ///
    /// `admission` = (scope, money, callers) words of the route's `D_ROUTE_ADMISSION`, if stated.
    pub fn of_route(
        class: Option<u32>,
        mask: u32,
        flags: u32,
        admission: Option<(u32, u32, u32)>,
    ) -> u32 {
        use busbar_plugin_abi::plane::{CALLER_ANYONE, CALLER_SIGNED, ROUTE_ADMIN};
        let Some(class) = class else {
            return mask;
        };
        let derived = if class == CALLER_ANYONE {
            Self::OPTIONAL.mask()
        } else if flags & ROUTE_ADMIN != 0 {
            Self::OPERATOR.mask()
        } else {
            Self::PRINCIPAL.mask()
        };
        if mask != 0 && mask != derived {
            return mask;
        }
        let judges_nothing = admission.is_some_and(|(scope, money, callers)| {
            scope == wire::SCOPE_NONE
                && money == wire::MONEY_NONE
                && callers == wire::CALLERS_SHARED
        });
        if class == CALLER_SIGNED && flags == 0 && judges_nothing {
            Self::SIGNED_INGRESS.mask()
        } else {
            derived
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
            caller_state,
        })
    }
}

#[cfg(test)]
mod of_route_tests {
    use super::{wire, Who};
    use busbar_plugin_abi::plane::{
        AUTH_OPERATOR, AUTH_OPTIONAL, AUTH_PRINCIPAL, AUTH_PUBLIC, AUTH_SIGNED_INGRESS,
        AUTH_TICKET, CALLER_ANYONE, CALLER_HOLDER, CALLER_SIGNED, ROUTE_ADMIN, ROUTE_UPGRADE,
    };

    const FREE: Option<(u32, u32, u32)> =
        Some((wire::SCOPE_NONE, wire::MONEY_NONE, wire::CALLERS_SHARED));
    const BILLED: Option<(u32, u32, u32)> =
        Some((wire::SCOPE_NONE, wire::MONEY_UNIT, wire::CALLERS_SHARED));

    /// A route stating only its class is admitted by its class, whatever mask the loader derived
    /// for it (or none): a holder is a principal, an operator on an admin route; anyone is optional.
    #[test]
    fn a_stated_class_decides_the_callers() {
        for mask in [0, AUTH_PRINCIPAL] {
            assert_eq!(
                Who::of_route(Some(CALLER_HOLDER), mask, 0, BILLED),
                AUTH_PRINCIPAL
            );
            assert_eq!(
                Who::of_route(Some(CALLER_HOLDER), mask, 0, FREE),
                AUTH_PRINCIPAL
            );
        }
        for mask in [0, AUTH_OPERATOR] {
            assert_eq!(
                Who::of_route(Some(CALLER_HOLDER), mask, ROUTE_ADMIN, FREE),
                AUTH_OPERATOR
            );
        }
        for mask in [0, AUTH_OPTIONAL] {
            assert_eq!(
                Who::of_route(Some(CALLER_ANYONE), mask, 0, FREE),
                AUTH_OPTIONAL
            );
        }
    }

    /// A signed sender on a route that judges nothing and moves no money is the signed class's own
    /// path (verified by its bound instances, unbilled); on a billed or walking route its bound
    /// instances yield the billed principal.
    #[test]
    fn a_signed_class_is_signed_ingress_only_where_nothing_is_judged() {
        for mask in [0, AUTH_PRINCIPAL] {
            assert_eq!(
                Who::of_route(Some(CALLER_SIGNED), mask, 0, FREE),
                AUTH_SIGNED_INGRESS
            );
            assert_eq!(
                Who::of_route(Some(CALLER_SIGNED), mask, 0, BILLED),
                AUTH_PRINCIPAL
            );
            assert_eq!(
                Who::of_route(Some(CALLER_SIGNED), mask, ROUTE_UPGRADE, FREE),
                AUTH_PRINCIPAL
            );
            let distinct = Some((wire::SCOPE_NONE, wire::MONEY_NONE, wire::CALLERS_DISTINCT));
            assert_eq!(
                Who::of_route(Some(CALLER_SIGNED), mask, 0, distinct),
                AUTH_PRINCIPAL
            );
        }
    }

    /// An image that states no class, or a mask beside its class other than the one its class
    /// derives, keeps the callers its mask names (the legacy read, deleted with the mask).
    #[test]
    fn a_stated_mask_keeps_its_callers_until_it_retires() {
        assert_eq!(Who::of_route(None, AUTH_PUBLIC, 0, FREE), AUTH_PUBLIC);
        assert_eq!(
            Who::of_route(Some(CALLER_ANYONE), AUTH_PUBLIC, 0, FREE),
            AUTH_PUBLIC
        );
        let either = AUTH_PRINCIPAL | AUTH_TICKET;
        assert_eq!(
            Who::of_route(Some(CALLER_HOLDER), either, 0, BILLED),
            either
        );
        assert_eq!(
            Who::of_route(Some(CALLER_SIGNED), AUTH_SIGNED_INGRESS, 0, FREE),
            AUTH_SIGNED_INGRESS
        );
    }
}
