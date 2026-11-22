// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! CORE-SERVE-PRM: core's RFC 9728 protected-resource metadata documents on the `listen` slot, one
//! per resource a plane seat is bound to under its public URL (D6: the operator's written audience,
//! or `<public_url><mount>` for a plane that states D_MOUNT). The resource is core's binding, so
//! its discovery document is core's too: a public `GET` core route at the path the seat's 401
//! challenge names (`busbar_kernel::auth::resource_metadata`), answered by core with the document
//! built once per generation. No plane states a route or a challenge for it.
//!
//! A seat is published only when one of its routes reads a caller's credential (a seat whose every
//! route is public is asked for no credential, so no client looks for one). A path a plane route
//! states itself stays the plane's: core mounts nothing over a plane's own route.
//!
//! `authorization_servers` names core's own issuer (its identity, the deployment's public URL) for a
//! resource one of whose credential routes is bound under a chain naming `keys`, where this build
//! links the issuer: exactly where the route's 401 names core as the place a credential for it is
//! obtained (`native_keys::route_challenge`). Otherwise core knows no issuer for the resource and
//! the member is omitted (RFC 9728 section 2: OPTIONAL).

use std::collections::BTreeMap;

use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::response::IntoResponse;
use busbar_contract::route::{RouteAuth, RouteMethod};
use busbar_kernel::auth::admission_table::{admission_of, Admission};
use busbar_kernel::auth::resource_metadata;
use busbar_kernel::core_routes::CoreRouter;
use busbar_kernel::plane_driver::port::PortSeat;
use busbar_kernel::plane_driver::port_routes::Mounted;

/// One published resource: the audience it is, and whether core's issuer mints for it.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Published {
    pub(crate) resource: String,
    pub(crate) issued: bool,
}

/// Every route a seat states on the data listener (its data, upgrade and line routes).
fn stated(seat: &PortSeat) -> impl Iterator<Item = &Mounted> {
    let routes = seat.driver.routes();
    routes
        .data
        .iter()
        .chain(&routes.upgrade)
        .chain(routes.line.as_ref())
}

/// The routes of `seat` that read a caller's credential: every stated route but a public one.
fn credential_routes(seat: &PortSeat) -> impl Iterator<Item = &Mounted> {
    stated(seat).filter(|route| admission_of(&route.record) != Admission::Public)
}

/// The documents core publishes for `seats`, by listener path. `keys(seat, route)`: whether the
/// route is bound under a chain naming the built-in `keys`. A path some seat's route states itself
/// is the plane's and is skipped; two seats bound to one resource share its document.
pub(crate) fn published(
    seats: &[PortSeat],
    keys: &dyn Fn(&PortSeat, u32) -> bool,
) -> BTreeMap<String, Published> {
    let mut documents: BTreeMap<String, Published> = BTreeMap::new();
    for seat in seats {
        let (Some(public_url), Some(audience)) = (seat.challenge_base(), seat.audience.as_deref())
        else {
            continue;
        };
        let Some(path) = resource_metadata::path(audience, public_url) else {
            continue;
        };
        if credential_routes(seat).next().is_none()
            || seats
                .iter()
                .flat_map(stated)
                .any(|route| *route.pattern == *path)
        {
            continue;
        }
        let issued = credential_routes(seat).any(|route| keys(seat, route.route));
        let entry = documents.entry(path).or_insert_with(|| Published {
            resource: audience.to_owned(),
            issued: false,
        });
        // One path names one resource: a second seat whose public URL differs cannot change it.
        if entry.resource == audience {
            entry.issued |= issued;
        }
    }
    documents
}

/// The lines [`mount_routes`] mounts, for the listener's route table.
pub(crate) fn route_lines(seats: &[PortSeat]) -> Vec<(String, RouteMethod, RouteAuth)> {
    published(seats, &|_, _| false)
        .into_keys()
        .map(|path| (path, RouteMethod::Get, RouteAuth::None))
        .collect()
}

/// Mount the documents on the `listen` slot's core router. `keys` as for [`published`]; `issuer`:
/// core's issuer identity where this build links one and the deployment has a public URL.
pub(crate) fn mount_routes(
    mut router: CoreRouter,
    seats: &[PortSeat],
    keys: &dyn Fn(&PortSeat, u32) -> bool,
    issuer: Option<&str>,
) -> CoreRouter {
    for (path, published) in published(seats, keys) {
        let servers: Vec<&str> = issuer.filter(|_| published.issued).into_iter().collect();
        let body = axum::body::Bytes::from(
            resource_metadata::document(&published.resource, &servers).unwrap_or_default(),
        );
        router = router.route(path, RouteMethod::Get, RouteAuth::None, move || {
            let body = body.clone();
            async move {
                (
                    [
                        (CONTENT_TYPE, "application/json"),
                        (CACHE_CONTROL, "public, max-age=3600"),
                    ],
                    body,
                )
                    .into_response()
            }
        });
    }
    router
}

/// Core's issuer identity for the documents: the deployment's public URL as the issuer names
/// itself (no trailing `/`), where this build links an issuer.
pub(crate) fn issuer(public_url: Option<&str>) -> Option<String> {
    busbar_kernel::issuer::seam::seam()?;
    let identity = public_url?.trim().trim_end_matches('/');
    (!identity.is_empty()).then(|| identity.to_owned())
}
