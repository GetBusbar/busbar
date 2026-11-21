// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Mounting the issuer's routes: once, when the node starts, at FIXED paths. The public endpoints go
//! on the data listener ([`seam_mount`]); the operator approval pages go on the admin listener
//! ([`seam_mount_operator`]). Every handler reads the current generation and answers exactly as no
//! route while the issuer is dormant, so a reload that wakes or stills it needs no remount. The
//! handlers they reach are the request path, in [`super::routes`].

use busbar_contract::route::{RouteAuth, RouteMethod};
use busbar_kernel::core_routes::CoreRouter;

use super::config::{
    AUTHORIZE_PATH, DEVICE_AUTHORIZATION_PATH, JWKS_PATH, METADATA_PATH, PAR_PATH, REGISTER_PATH,
    REVOCATION_PATH, TOKEN_PATH,
};
use super::operator::{consent_screen, consent_submit, device_decide, device_page};
use super::routes::{authorize, forward};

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
