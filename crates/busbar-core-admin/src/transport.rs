// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::Arc;

use axum::Router;

use busbar_contract::route::{RouteAuth, RouteMethod};
use busbar_kernel::core_routes::CoreRouter;
use busbar_kernel::state::AppHandle;

pub(crate) trait AdminTransport {
    fn name(&self) -> &'static str;

    fn version(&self) -> &'static str;

    fn area(&self) -> &'static str;

    fn router(&self) -> Router<Arc<AppHandle>>;
}

/// Every method an admin surface's routes take: the surface is declared at its prefix for each,
/// under the operator chain (`RouteAuth::Admin`).
const SURFACE_METHODS: [RouteMethod; 5] = [
    RouteMethod::Get,
    RouteMethod::Post,
    RouteMethod::Put,
    RouteMethod::Patch,
    RouteMethod::Delete,
];

pub(crate) fn mount<T: AdminTransport>(router: CoreRouter, transport: &T) -> CoreRouter {
    let prefix = format!(
        "{}/{}/{}",
        crate::v1::contract::API_ROOT,
        transport.version(),
        transport.area()
    );
    tracing::info!(
        transport = transport.name(),
        prefix = %prefix,
        "native API surface mounted"
    );
    router
        .nest(
            &prefix,
            transport.router(),
            &SURFACE_METHODS,
            RouteAuth::Admin,
        )
        // The API root is the admin surface's: an unmatched `/api/...` path is judged by the
        // operator chain and answered 404 in the admin envelope, never by the data chain.
        .claim(
            crate::v1::contract::API_ROOT,
            &SURFACE_METHODS,
            RouteAuth::Admin,
        )
        // The claim declares the line; this answers it. A path under the API root that the
        // surface does not serve reaches no nested router, and the framework's bare 404 (no body)
        // is not the admin envelope.
        .map_router(|router| {
            let not_found = || async {
                busbar_kernel::admin::gate::err_json(
                    &busbar_kernel::admin::gate::ApiError::NotFound,
                )
            };
            router
                .route(crate::v1::contract::API_ROOT, axum::routing::any(not_found))
                .route(
                    &format!("{}/{{*rest}}", crate::v1::contract::API_ROOT),
                    axum::routing::any(not_found),
                )
        })
}

/// Whether a head bound to one of this surface's catch-all lines (the surface's own
/// `{prefix}/{*rest}` and the API root's) names nothing the surface serves: no route of the verb
/// table and no route the codec mounts outside it, at that path under any method, and no admitted
/// plane's admin route for that method and path. Such a request is a route miss known on its head,
/// so its listener answers it there and takes none of its body. `false` for any other line: a line
/// of its own is a route.
#[must_use]
pub fn misses(
    seats: &[busbar_kernel::plane_driver::port::PortSeat],
    line: &str,
    method: &str,
    target: &str,
) -> bool {
    let api_root = crate::v1::contract::API_ROOT;
    let surface = crate::v1::contract::ADMIN_PREFIX;
    if !line
        .strip_suffix("/{*rest}")
        .is_some_and(|prefix| prefix == surface || prefix == api_root)
    {
        return false;
    }
    let path = target.split(['?', '#']).next().unwrap_or(target);
    let Some(rel) = path.strip_prefix(surface) else {
        return true;
    };
    if !rel.is_empty() && !rel.starts_with('/') {
        return true;
    }
    let served = crate::verb::admin_rows().any(|row| shape_matches(row.path, path))
        || crate::v1::json::UNVERBED_PATHS
            .iter()
            .any(|unverbed| shape_matches(unverbed, rel))
        || crate::v1::json::named_map::serves(rel)
        || busbar_kernel::plane_driver::port_admin::serves(seats, method, rel);
    !served
}

/// A concrete path against a `{param}`-templated one: each `{param}` takes one non-empty segment.
fn shape_matches(template: &str, concrete: &str) -> bool {
    let mut want = template.split('/');
    let mut got = concrete.split('/');
    loop {
        match (want.next(), got.next()) {
            (None, None) => return true,
            (Some(w), Some(g)) if w.starts_with('{') && w.ends_with('}') => {
                if g.is_empty() {
                    return false;
                }
            }
            (Some(w), Some(g)) if w == g => {}
            _ => return false,
        }
    }
}

#[cfg(test)]
#[path = "tests/transport_tests.rs"]
mod tests;
