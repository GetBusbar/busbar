// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core's caller-connection browser routes on the `listen` slot (E01 D7 second half, CONNECT-URL), mounted only
//! when some plane instance holds caller connections:
//!
//! - `GET /auth/connect` ([`CONNECT_PATH`]): a keyed core route, so the listener's data chain verifies the visitor
//!   like any caller before the handler runs; the handler is given the verified key and passes its subject to
//!   [`ConnectSeats::visit`], which begins the upstream login only for the subject the `RF_CONNECT_URL` was minted
//!   for.
//! - each configured upstream's `connect_callback` path (`GET`, public: the browser returns from the upstream's
//!   authorization server with no credential of ours): [`ConnectSeats::callback`].

use std::sync::Arc;

use axum::extract::Request;
use axum::Extension;
use busbar_contract::route::{RouteAuth, RouteMethod};
use busbar_kernel::connections::{ConnectLogins, ConnectSeats, CONNECT_PATH};
use busbar_kernel::core_routes::CoreRouter;
use busbar_kernel::governance::GovCtx;
use busbar_ports::auth::AuthPort;

/// Every plane seat's caller connections, as the boot built them.
pub(crate) type Seats = ConnectSeats<super::min3_boot::Records>;

/// The boot's opened auth instances, by configured name: what a caller connection logs in through.
pub(crate) struct AuthLogins(pub(crate) Arc<super::min3_auth::AuthSet>);

impl ConnectLogins for AuthLogins {
    fn port(&self, instance: &str) -> Option<Arc<dyn AuthPort>> {
        self.0
            .get(instance)
            .map(|opened| Arc::clone(&opened.opened.port))
    }
}

/// The lines [`mount_routes`] mounts, for the listener's route table.
pub(crate) fn route_lines(seats: &Seats) -> Vec<(String, RouteMethod, RouteAuth)> {
    if seats.is_empty() {
        return Vec::new();
    }
    std::iter::once((CONNECT_PATH.to_owned(), RouteMethod::Get, RouteAuth::Key))
        .chain(
            seats
                .callbacks()
                .map(|path| (path.to_owned(), RouteMethod::Get, RouteAuth::None)),
        )
        .collect()
}

pub(crate) fn mount_routes(mut router: CoreRouter, seats: &Arc<Seats>) -> CoreRouter {
    if seats.is_empty() {
        return router;
    }
    let visiting = Arc::clone(seats);
    router = router.route(
        CONNECT_PATH,
        RouteMethod::Get,
        RouteAuth::Key,
        move |Extension(gov): Extension<GovCtx>, request: Request| {
            let seats = Arc::clone(&visiting);
            async move {
                // The subject the data chain verified for this request; nothing the request names.
                let visitor = gov.key.as_ref().map_or("", |key| key.id.as_str());
                seats
                    .visit(request.uri().query().unwrap_or(""), visitor)
                    .await
                    .into_response()
            }
        },
    );
    for path in seats.callbacks() {
        let returning = Arc::clone(seats);
        router = router.route(
            path,
            RouteMethod::Get,
            RouteAuth::None,
            move |request: Request| {
                let seats = Arc::clone(&returning);
                async move {
                    seats
                        .callback(request.uri().path(), request.uri().query().unwrap_or(""))
                        .await
                        .into_response()
                }
            },
        );
    }
    router
}
