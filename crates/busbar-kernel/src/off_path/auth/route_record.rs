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
