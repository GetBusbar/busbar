// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The router's off-path code: composing a data router for a published `App` snapshot or a
//! prepared listener (its routes, door verbs and fallbacks), preparing a listener, and the auth
//! scope projection a snapshot is built with. It runs once per configuration generation or
//! listener preparation, never per request; the handlers it mounts stay in `crate::router`.

use crate::router::{
    method_not_allowed_handler, mount_plane_route, private_not_found, unchanged_dispatch_layer,
    PreparedListener,
};
use crate::{config, endpoints, ingress, state};

pub(crate) fn base_data_router_scoped(
    plugin_routes: &crate::plugin_routes::PluginRouteTable,
    plane_slots: &std::collections::BTreeMap<
        &'static str,
        std::sync::Arc<dyn std::any::Any + Send + Sync>,
    >,
    doors: Vec<busbar_kernel::plane_routes::PlaneRouteSpec>,
    root_surface: bool,
    logins: crate::auth::login::LoginRoutes,
) -> crate::core_routes::CoreRouter {
    use busbar_contract::route::{RouteAuth, RouteMethod};

    let router = if root_surface {
        let router = crate::core_routes::CoreRouter::new()
            .route("/stats", RouteMethod::Get, RouteAuth::Key, endpoints::stats)
            .route(
                crate::auth::HEALTHZ_PATH,
                RouteMethod::Get,
                RouteAuth::None,
                endpoints::healthz_route,
            )
            .route(
                crate::auth::LIVEZ_PATH,
                RouteMethod::Get,
                RouteAuth::None,
                endpoints::livez,
            )
            .route(
                crate::auth::READYZ_PATH,
                RouteMethod::Get,
                RouteAuth::None,
                endpoints::readyz_route,
            );

        // ASSEMBLED, not judged per request: the generation's bound methods were read once
        // (`LoginRoutes::of`, after the bind). A generation with a bound method serves the hosted
        // flow at GET; one with none answers the no-login page rendered for it then. Only a
        // generation with a bound credential login puts the credential-form seam in front of the
        // headless exchange.
        let router = match logins.browser {
            crate::auth::login::BrowserRoute::Flow => router.route(
                crate::auth::exchange::AUTH_TOKEN_PATH,
                RouteMethod::Get,
                RouteAuth::None,
                crate::auth::login::seam::browser,
            ),
            crate::auth::login::BrowserRoute::NoLogin(page) => router.route(
                crate::auth::exchange::AUTH_TOKEN_PATH,
                RouteMethod::Get,
                RouteAuth::None,
                move |axum::extract::State(handle): axum::extract::State<
                    std::sync::Arc<crate::state::AppHandle>,
                >,
                      req: axum::extract::Request| {
                    crate::auth::login::seam::no_login(handle, req, std::sync::Arc::clone(&page))
                },
            ),
        };
        let router = if logins.credential_form {
            router.route(
                crate::auth::exchange::AUTH_TOKEN_PATH,
                RouteMethod::Post,
                RouteAuth::None,
                crate::auth::exchange::exchange_or_credential_form,
            )
        } else {
            router.route(
                crate::auth::exchange::AUTH_TOKEN_PATH,
                RouteMethod::Post,
                RouteAuth::None,
                crate::auth::exchange::exchange,
            )
        };
        router
            .route(
                crate::auth::delegate::AUTH_DELEGATE_PATH,
                RouteMethod::Post,
                RouteAuth::None,
                crate::auth::delegate::mint,
            )
            .route(
                crate::auth::delegate::AUTH_DELEGATE_ITEM_PATH,
                RouteMethod::Delete,
                RouteAuth::None,
                crate::auth::delegate::revoke,
            )
    } else {
        crate::core_routes::CoreRouter::new()
    };

    let mut router = router;
    for decl in crate::plane_driver::registry::plane_decls() {
        let Some(slot) = plane_slots.get(decl.key) else {
            continue;
        };

        if let Some(routes) = decl.routes {
            for spec in routes(slot.as_ref()) {
                router = mount_plane_route(router, slot.clone(), spec);
            }
        }
    }

    let unslotted: std::sync::Arc<dyn std::any::Any + Send + Sync> = std::sync::Arc::new(());
    let door_paths: std::collections::BTreeSet<String> =
        doors.iter().map(|spec| spec.path.clone()).collect();
    for spec in doors {
        router = mount_plane_route(router, std::sync::Arc::clone(&unslotted), spec);
    }

    for path in door_paths {
        let claimed = router
            .methods_at(&path)
            .into_iter()
            .map(crate::plugin_routes::method_filter_of)
            .reduce(axum::routing::MethodFilter::or);
        if let Some(rest) = claimed.and_then(unclaimed_verbs) {
            router = router.map_router(|r| {
                r.route(&path, axum::routing::on(rest, method_not_allowed_handler))
            });
        }
    }

    // The issuer of core credentials: fixed paths, mounted on every root surface; each handler
    // reads the current generation.
    let router = if root_surface {
        crate::issuer::seam::mount(router)
    } else {
        router
    };

    let router =
        router.map_router(|r| crate::plugin_routes::mount_plugin_routes(r, plugin_routes, false));
    router.map_router(|r| {
        let r = if root_surface {
            r.fallback(ingress::protocol_dispatch)
        } else {
            r.fallback(private_not_found)
        };
        r.method_not_allowed_fallback(method_not_allowed_handler)
    })
}

fn unclaimed_verbs(claimed: axum::routing::MethodFilter) -> Option<axum::routing::MethodFilter> {
    use axum::routing::MethodFilter;
    let all = [
        (MethodFilter::GET, axum::http::Method::GET),
        (MethodFilter::POST, axum::http::Method::POST),
        (MethodFilter::PUT, axum::http::Method::PUT),
        (MethodFilter::PATCH, axum::http::Method::PATCH),
        (MethodFilter::DELETE, axum::http::Method::DELETE),
        (MethodFilter::OPTIONS, axum::http::Method::OPTIONS),
        (MethodFilter::TRACE, axum::http::Method::TRACE),
        (MethodFilter::CONNECT, axum::http::Method::CONNECT),
        (MethodFilter::HEAD, axum::http::Method::HEAD),
    ];
    let get_claimed = claimed_has(claimed, &axum::http::Method::GET);
    all.into_iter()
        .filter(|(_, m)| !claimed_has(claimed, m))
        .filter(|(_, m)| !(get_claimed && *m == axum::http::Method::HEAD))
        .map(|(f, _)| f)
        .reduce(MethodFilter::or)
}

fn claimed_has(filter: axum::routing::MethodFilter, method: &axum::http::Method) -> bool {
    use axum::routing::MethodFilter;
    let one = match *method {
        axum::http::Method::GET => MethodFilter::GET,
        axum::http::Method::POST => MethodFilter::POST,
        axum::http::Method::PUT => MethodFilter::PUT,
        axum::http::Method::PATCH => MethodFilter::PATCH,
        axum::http::Method::DELETE => MethodFilter::DELETE,
        axum::http::Method::OPTIONS => MethodFilter::OPTIONS,
        axum::http::Method::TRACE => MethodFilter::TRACE,
        axum::http::Method::CONNECT => MethodFilter::CONNECT,
        axum::http::Method::HEAD => MethodFilter::HEAD,
        _ => return false,
    };
    filter.or(one) == filter
}

impl PreparedListener {
    /// Prepare the same operator surface as the existing admin listener, retaining the
    /// actual mounted declaration table beside its dispatcher before publication.
    pub fn new_admin(app: &state::App) -> Result<Self, String> {
        let (router, core_routes) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            admin_routes(&app.plugin_routes)
        }))
        .map_err(|_| "candidate operator routes cannot be mounted together".to_string())?;
        Ok(Self {
            physical: None,
            data: None,
            router,
            core_routes,
            refusals: Vec::new(),
            refuse_by_path: None,
            root_surface: false,
            dispatch_layer: unchanged_dispatch_layer,
        })
    }

    pub fn new(
        app: &state::App,
        plugins: &crate::plugin_routes::PluginRouteTable,
        doors: Vec<crate::plane_routes::PlaneRouteSpec>,
        refusals: Vec<crate::plane_routes::PlaneRefusalSpec>,
        refuse_by_path: Option<crate::plane_routes::PlaneRefuseByPathFn>,
        root_surface: bool,
    ) -> Result<Self, String> {
        crate::plane_routes::pair_door_refusals(&doors, &refusals)?;
        let (router, core_routes) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let empty_slots = std::collections::BTreeMap::new();
            base_data_router_scoped(
                plugins,
                if root_surface {
                    &app.plane_slots
                } else {
                    &empty_slots
                },
                doors,
                root_surface,
                crate::auth::login::LoginRoutes::of(app),
            )
            .into_parts()
        }))
        .map_err(|_| "candidate physical routes cannot be mounted together".to_string())?;
        let core_routes = core_routes.with_door_refusals(refusals.clone());
        Ok(Self {
            physical: None,
            data: None,
            router,
            core_routes,
            refusals,
            refuse_by_path,
            root_surface,
            dispatch_layer: unchanged_dispatch_layer,
        })
    }
}

/// The actual admin mount, shared by ordinary and physically prepared listener construction.
pub(crate) fn admin_routes(
    plugins: &crate::plugin_routes::PluginRouteTable,
) -> (
    axum::Router<std::sync::Arc<state::AppHandle>>,
    crate::core_routes::CoreRouteTable,
) {
    use busbar_contract::route::{RouteAuth, RouteMethod};
    let admin = crate::core_routes::CoreRouter::new()
        .route(
            crate::auth::HEALTHZ_PATH,
            RouteMethod::Get,
            RouteAuth::None,
            endpoints::healthz_route,
        )
        .route(
            crate::auth::LIVEZ_PATH,
            RouteMethod::Get,
            RouteAuth::None,
            endpoints::livez,
        )
        .route(
            crate::auth::READYZ_PATH,
            RouteMethod::Get,
            RouteAuth::None,
            endpoints::readyz_route,
        );
    // The authorization server's operator approval pages (#140, the core-issuer approval-listener design r2): admin pages,
    // mounted on every admin listener whether or not the issuer is on (each answers 404 while it is off).
    let admin = crate::issuer::seam::mount_operator(admin);
    let (admin, routes) = crate::admin::seam::mount_admin(admin).into_parts();
    // A path under the API root that nothing mounted serves (`/api/junk`) reaches no nested
    // surface; it is answered in the admin envelope by the router's own fallback, which runs only
    // after every route and nested fallback missed. (A `/api/{*rest}` route instead would outrank
    // the admin surface's nested fallback that serves plane admin routes, and shadow them.)
    (
        crate::plugin_routes::mount_plugin_routes(admin, plugins, true)
            .fallback(crate::router::admin_not_found),
        routes,
    )
}

pub(crate) fn project_auth_scope_caps<M: FromIterator<(String, String)>>(a: &config::AuthCfg) -> M {
    a.chain
        .iter()
        .chain(a.admin_auth.iter())
        .filter_map(|e| {
            e.max_admin_scope
                .as_ref()
                .map(|sc| (e.name.clone(), sc.clone()))
        })
        .collect()
}

/// The admin half of [`crate::router`]'s admin response boundary: an admin API request (an
/// operator action, never a data-plane request) gets its minted request id, its correlation and
/// span, framework plain-text refusals replaced by the admin envelope, and `no-store`.
pub(crate) async fn admin_response(
    handle: std::sync::Arc<state::AppHandle>,
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::http::{header::CONTENT_TYPE, StatusCode};
    // A request an outer admin boundary already named (the root's admin unit dispatching here)
    // keeps that id: one request, one id on every row and envelope it causes.
    let request_id = crate::admin::gate::request_id_in_scope()
        .unwrap_or_else(|| crate::admin::gate::request_id_of(handle.load().next_request_id()));
    // the admin API 1.6 one-surface design, section 7: the caller's own id and trace ride beside the minted id.
    // The admin span is the child of the caller's span; with no randomness it has no id to name,
    // and the answer then carries no traceparent.
    let correlation = crate::admin::gate::Correlation::of(req.headers());
    let span_id = correlation
        .trace
        .as_ref()
        .and_then(|_| busbar_contract::crypto::random::<8>().ok());
    let span = tracing::info_span!(
        "admin_request",
        request_id = %request_id,
        trace_id = correlation.trace.as_ref().map(|t| t.trace_id.as_str()),
        parent_span_id = correlation.trace.as_ref().map(|t| t.parent_id.as_str()),
        span_id = span_id.map(hex::encode).as_deref(),
        client_request_id = correlation.client_request_id.as_deref(),
    );
    // The admin router layer that owns ETags and `Idempotency-Key` (ADMIN-API-1.6 6) reads the
    // handle from here: a layer on a `Router<Arc<AppHandle>>` cannot extract `State`.
    req.extensions_mut().insert(handle.clone());
    let mut response = tracing::Instrument::instrument(
        crate::admin::gate::with_request_id(
            request_id.clone(),
            crate::admin::gate::with_correlation(correlation.clone(), next.run(req)),
        ),
        span,
    )
    .await;
    let plain_text = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.split(';').next() == Some("text/plain"));
    if plain_text {
        response = match response.status() {
            StatusCode::BAD_REQUEST
            | StatusCode::UNSUPPORTED_MEDIA_TYPE
            | StatusCode::UNPROCESSABLE_ENTITY => {
                crate::admin::gate::in_request_scope(&request_id, || {
                    crate::admin::gate::admin_error_envelope(
                        400,
                        "invalid_request",
                        "malformed admin request",
                    )
                })
            }
            StatusCode::PAYLOAD_TOO_LARGE => {
                crate::admin::gate::in_request_scope(&request_id, || {
                    crate::admin::gate::admin_error_envelope(
                        413,
                        busbar_contract::protocol::ERR_TYPE_REQUEST_TOO_LARGE,
                        "admin request body exceeds the configured limit",
                    )
                })
            }
            _ => response,
        };
    }
    if let Ok(value) = axum::http::HeaderValue::from_str(&request_id) {
        response
            .headers_mut()
            .entry(crate::admin::gate::HEADER_REQUEST_ID)
            .or_insert(value);
    }
    correlation.answer(span_id.as_ref(), response.headers_mut());
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}
