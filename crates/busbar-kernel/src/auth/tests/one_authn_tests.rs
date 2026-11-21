// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BA-F-9: one Authenticate implementation. A request that is not an admin request is admitted by
//! the native data chain (`NativeChain`) alone, before the router sees it. The router's auth layer
//! never runs a chain of its own for it: a keyed request that reaches the router with no native
//! admission was admitted by nobody, so it is refused and its handler never runs, whatever the
//! router's own chain would have answered (an open chain included).

use super::*;
use busbar_contract::route::{RouteAuth, RouteMethod};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tower::ServiceExt as _;

const KEYED: &str = "/one-authn/keyed";

/// An app whose router chain is open (no position, no `keys`): the chain the router would have
/// walked admits anyone, so only the missing native admission can refuse.
fn open_app() -> Arc<crate::state::App> {
    let mut app = crate::inbound::native::tests::app();
    Arc::get_mut(&mut app).expect("a fresh app").auth = Arc::new(AuthMiddleware {
        keys_in_chain: false,
        native: false,
        chain: Vec::new(),
        readers: Vec::new(),
        reader_by_carrier: Default::default(),
        carriers: vec![AUTHORIZATION],
        issued: crate::issued::IssuedShapes::default(),
    });
    app
}

#[tokio::test]
async fn a_keyed_route_no_native_chain_admitted_is_refused() {
    let handle = Arc::new(crate::state::AppHandle::new(open_app()));
    let reached = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&reached);
    let (router, routes) = crate::core_routes::CoreRouter::new()
        .route(KEYED, RouteMethod::Post, RouteAuth::Key, move || {
            seen.fetch_add(1, Ordering::SeqCst);
            async { StatusCode::NO_CONTENT }
        })
        .into_parts();
    let router = crate::router::apply_common_layers(router, routes, &handle, 1024, false);
    for credential in [Some("Bearer sk-one-authn-0001"), None] {
        let mut request = Request::builder().method("POST").uri(KEYED);
        if let Some(value) = credential {
            request = request.header(AUTHORIZATION, value);
        }
        let response = router
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "a keyed request no native chain admitted is refused (credential {credential:?})"
        );
    }
    assert_eq!(
        reached.load(Ordering::SeqCst),
        0,
        "the handler of a request admitted by nobody never runs"
    );
}
