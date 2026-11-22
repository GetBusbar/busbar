// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Mounting the issuer's routes: once, when the node starts, at FIXED paths. The public endpoints go
//! on the data listener ([`seam_mount`]); the operator approval pages go on the admin listener
//! ([`seam_mount_operator`]). Every handler reads the current generation, so a reload that wakes
//! or stills the issuer needs no remount. While it is dormant, core binds a request to a public
//! path as no route at all ([`seam_no_route`]): it is judged as an unknown path is, so the route
//! table does not tell a caller which paths are the issuer's. The handlers still answer 404 should
//! one be reached. The handlers they reach are the request path, in [`super::routes`].

use busbar_contract::route::{RouteAuth, RouteMethod};
use busbar_kernel::core_routes::CoreRouter;

use super::config::{
    AUTHORIZE_PATH, DEVICE_AUTHORIZATION_PATH, JWKS_PATH, METADATA_PATH, PAR_PATH, REGISTER_PATH,
    REVOCATION_PATH, TOKEN_PATH,
};
use super::operator::{consent_screen, consent_submit, device_decide, device_page};
use super::routes::{authorize, forward};

/// The paths [`seam_mount`] mounts, every one exact.
pub(crate) const PUBLIC_PATHS: [&str; 8] = [
    PAR_PATH,
    METADATA_PATH,
    JWKS_PATH,
    AUTHORIZE_PATH,
    TOKEN_PATH,
    DEVICE_AUTHORIZATION_PATH,
    REVOCATION_PATH,
    REGISTER_PATH,
];

/// Whether a request matched to the public route at `path` is no route in the generation holding
/// `handle` (`busbar_kernel::issuer::seam::IssuerSeam::no_route`): every path of a dormant issuer
/// (or of a generation that built none), every path but its metadata and JWKS until the generation
/// is settled with its protected resources, and the pushed authorization request endpoint unless the
/// FAPI 2.0 posture is on. Core then binds the request as an unknown path, so its answer, the one
/// 401 to a caller that has not authenticated and a 404 to one that has, is an unknown path's.
pub(crate) fn seam_no_route(
    handle: Option<&busbar_kernel::issuer::seam::IssuerHandle>,
    path: &str,
) -> bool {
    if !PUBLIC_PATHS.contains(&path) {
        return false;
    }
    match handle.and_then(|handle| super::issuer::answering(handle, path)) {
        None => true,
        Some(issuer) => path == PAR_PATH && !issuer.identity().fapi2(),
    }
}

/// The public endpoints, on the data listener. The pushed authorization request endpoint is
/// mounted too and answers as no route unless the FAPI 2.0 posture is on.
pub(crate) fn seam_mount(router: CoreRouter) -> CoreRouter {
    router
        .route(PAR_PATH, RouteMethod::Post, RouteAuth::None, forward)
        .route(METADATA_PATH, RouteMethod::Get, RouteAuth::None, forward)
        .route(JWKS_PATH, RouteMethod::Get, RouteAuth::None, forward)
        .route(AUTHORIZE_PATH, RouteMethod::Get, RouteAuth::None, authorize)
        .route(TOKEN_PATH, RouteMethod::Post, RouteAuth::None, forward)
        .route(
            DEVICE_AUTHORIZATION_PATH,
            RouteMethod::Post,
            RouteAuth::None,
            forward,
        )
        .route(REVOCATION_PATH, RouteMethod::Post, RouteAuth::None, forward)
        .route(REGISTER_PATH, RouteMethod::Post, RouteAuth::None, forward)
}

/// The operator approval pages, mounted on the ADMIN listener's router (#140): the contract keeps
/// every `RouteAuth::Admin` route physically off the data listener, and the admin listener is
/// loopback by default precisely so an open admin posture is not public. Each handler reads the
/// current generation and answers as no route while the issuer is dormant or busbar cannot know
/// the admin origin the pages would be published at.
pub(crate) fn seam_mount_operator(router: CoreRouter) -> CoreRouter {
    use crate::config::{OPERATOR_CONSENT_PATH, OPERATOR_DEVICE_PATH};
    router
        .route(
            OPERATOR_DEVICE_PATH,
            RouteMethod::Get,
            RouteAuth::Admin,
            device_page,
        )
        .route(
            OPERATOR_DEVICE_PATH,
            RouteMethod::Post,
            RouteAuth::Admin,
            device_decide,
        )
        .route(
            OPERATOR_CONSENT_PATH,
            RouteMethod::Get,
            RouteAuth::Admin,
            consent_screen,
        )
        .route(
            OPERATOR_CONSENT_PATH,
            RouteMethod::Post,
            RouteAuth::Admin,
            consent_submit,
        )
}
