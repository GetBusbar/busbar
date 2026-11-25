// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_contract::kinds::codes::endpoint::{EndpointRequest, EndpointResponse};
use busbar_contract::route::{Route, RouteAuth, RouteMethod};
use std::sync::Arc;

struct FakeDispatch {
    label: &'static str,
}
impl PluginHttpDispatch for FakeDispatch {
    fn handle_http(&self, req: &EndpointRequest) -> EndpointResponse {
        EndpointResponse {
            status: 200,
            headers: vec![("x-served-by".into(), self.label.into())],
            body: format!("{} {} {}", self.label, req.method, req.path).into_bytes(),
        }
    }
}

fn expect_err(r: Result<PluginRouteTable, String>) -> String {
    match r {
        Err(e) => e,
        Ok(_) => panic!("expected the registration to be REFUSED, but it succeeded"),
    }
}

fn decl(
    owner: &str,
    kind: RouteKind,
    path: &str,
    method: RouteMethod,
    auth: RouteAuth,
    label: &'static str,
) -> RouteDecl {
    RouteDecl {
        owner: owner.to_string(),
        source_instance: owner.to_string(),
        dispatch_available: true,
        kind,
        route: Route {
            path: path.to_string(),
            method,
            auth,
        },
        scrape: false,
        persistent: false,
        dispatch: Arc::new(FakeDispatch { label }),
    }
}

#[test]
fn collision_is_a_loud_failure_naming_the_owner() {
    let mut decls = vec![
        decl(
            "example",
            RouteKind::Export,
            "/metrics",
            RouteMethod::Get,
            RouteAuth::None,
            "prom",
        ),
        decl(
            "datadog",
            RouteKind::Export,
            "/metrics",
            RouteMethod::Get,
            RouteAuth::None,
            "dd",
        ),
    ];
    for route in &mut decls {
        route.scrape = true;
    }
    let err = expect_err(build_route_table(decls));
    assert_eq!(
        err,
        "BUSBAR-3175: export instance \"datadog\" cannot claim GET /metrics: export instance \
         \"example\" already claims it, and a path and method are served by one owner (patterns \
         that differ only in a parameter's name or in letter case are one path). See \
         https://getbusbar.com/docs/1.6/errors/BUSBAR-3175"
    );
}

#[test]
fn granted_public_route_is_not_hardcoded_to_an_exporter_path() {
    let granted = |path| RouteDecl {
        scrape: true,
        ..decl(
            "neutral",
            RouteKind::Export,
            path,
            RouteMethod::Get,
            RouteAuth::Key,
            "ok",
        )
    };
    let table = build_route_table(vec![granted("/observations")])
        .expect("the trusted consumer declares its own public path");
    assert_eq!(
        table.declared_auth("/observations", &http::Method::GET),
        Some(RouteAuth::Key)
    );
    assert!(build_route_table(vec![granted("/api/admin")]).is_err());
    assert!(build_route_table(vec![granted("/healthz")]).is_err());
    assert!(build_route_table(vec![granted("/livez")]).is_err());
    assert!(build_route_table(vec![granted("/readyz")]).is_err());
    assert!(build_route_table(vec![decl(
        "neutral",
        RouteKind::Export,
        "/observations",
        RouteMethod::Get,
        RouteAuth::Key,
        "refused"
    )])
    .is_err());
}

/// Core reserves only the paths it serves itself, never a protocol's path: a model catalog is a
/// plane's declared route, so core's own table names none (BA-A5).
#[test]
fn core_reserves_no_protocol_path() {
    for path in reserved_exact_paths() {
        assert!(
            !path.starts_with("/v1"),
            "core reserves the protocol path {path}"
        );
    }
}

#[test]
fn same_path_different_method_is_not_a_collision() {
    let decls = vec![
        decl(
            "sr",
            RouteKind::Hook,
            "/hooks/sr/feedback",
            RouteMethod::Get,
            RouteAuth::Key,
            "g",
        ),
        decl(
            "sr",
            RouteKind::Hook,
            "/hooks/sr/feedback",
            RouteMethod::Post,
            RouteAuth::Key,
            "p",
        ),
    ];
    assert!(build_route_table(decls).is_ok());
}

#[test]
fn confinement_rejects_hook_out_of_namespace() {
    assert!(build_route_table(vec![decl(
        "sr",
        RouteKind::Hook,
        "/hooks/sr/feedback",
        RouteMethod::Post,
        RouteAuth::Key,
        "ok",
    )])
    .is_ok());

    assert!(expect_err(build_route_table(vec![decl(
        "sr",
        RouteKind::Hook,
        "/api/v1/admin/keys",
        RouteMethod::Get,
        RouteAuth::Admin,
        "x",
    )]))
    .contains("/api/* admin surface is reserved"));

    assert!(expect_err(build_route_table(vec![decl(
        "sr",
        RouteKind::Hook,
        "/metrics",
        RouteMethod::Get,
        RouteAuth::None,
        "x",
    )]))
    .contains("/hooks/sr/*"));

    assert!(expect_err(build_route_table(vec![decl(
        "sr",
        RouteKind::Hook,
        "/feedback",
        RouteMethod::Post,
        RouteAuth::Key,
        "x",
    )]))
    .contains("/hooks/sr/*"));
}

#[test]
fn confinement_export_metrics_exception_and_reserved_routes() {
    assert!(build_route_table(vec![RouteDecl {
        scrape: true,
        ..decl(
            "example",
            RouteKind::Export,
            "/metrics",
            RouteMethod::Get,
            RouteAuth::None,
            "ok",
        )
    }])
    .is_ok());

    assert!(build_route_table(vec![decl(
        "datadog",
        RouteKind::Export,
        "/exports/datadog/push",
        RouteMethod::Post,
        RouteAuth::Key,
        "ok",
    )])
    .is_ok());

    assert!(expect_err(build_route_table(vec![decl(
        "example",
        RouteKind::Export,
        "/stats",
        RouteMethod::Get,
        RouteAuth::None,
        "x",
    )]))
    .contains("reserved core route"));

    // A2-HTTP: the delegated-credential surface is core's, the collection and every path under it,
    // even for the one sink whose scrape route escapes its namespace.
    for path in ["/auth/delegate", "/auth/delegate/{id}"] {
        let scrape = RouteDecl {
            scrape: true,
            ..decl(
                "example",
                RouteKind::Export,
                path,
                RouteMethod::Get,
                RouteAuth::None,
                "x",
            )
        };
        assert!(expect_err(build_route_table(vec![scrape])).contains("reserved core route"));
    }

    assert!(expect_err(build_route_table(vec![decl(
        "datadog",
        RouteKind::Export,
        "/anywhere",
        RouteMethod::Get,
        RouteAuth::None,
        "x",
    )]))
    .contains("/exports/datadog/*"));
}

#[test]
fn only_the_scrape_sink_claims_metrics_hooks() {
    let hooks = |owner: &str, kind: RouteKind, scrape: bool| RouteDecl {
        scrape,
        ..decl(
            owner,
            kind,
            "/metrics/hooks",
            RouteMethod::Get,
            RouteAuth::Key,
            "x",
        )
    };
    assert!(build_route_table(vec![hooks("example", RouteKind::Export, true)]).is_ok());
    for refused in [
        hooks("datadog", RouteKind::Export, false),
        hooks("sr", RouteKind::Hook, false),
    ] {
        assert!(expect_err(build_route_table(vec![refused])).contains("routes are confined"));
    }
}

#[test]
fn admin_auth_route_is_classified_to_the_admin_plane_only() {
    let table = build_route_table(vec![decl(
        "audit-sink",
        RouteKind::Export,
        "/exports/audit-sink/admin-op",
        RouteMethod::Get,
        RouteAuth::Admin,
        "audit",
    )])
    .unwrap();
    assert!(
        table.mounts_for_plane(false).is_empty(),
        "an auth:admin route is absent from the data plane"
    );
    assert_eq!(
        table.mounts_for_plane(true).len(),
        1,
        "an auth:admin route is on the admin plane"
    );
}

#[test]
fn head_is_looked_up_as_the_declared_get_route() {
    let table = build_route_table(vec![decl(
        "example",
        RouteKind::Export,
        "/exports/example/scrape",
        RouteMethod::Get,
        RouteAuth::None,
        "prom",
    )])
    .unwrap();
    assert_eq!(
        table.declared_auth("/exports/example/scrape", &axum::http::Method::HEAD),
        Some(RouteAuth::None),
        "a HEAD to a declared GET plugin route must resolve to that route's declared auth"
    );
    assert_eq!(
        route_method_of(&axum::http::Method::HEAD),
        Some(RouteMethod::Get),
        "HEAD maps onto the declared GET route (axum already routes HEAD to the GET handler)"
    );

    assert_eq!(route_method_of(&axum::http::Method::OPTIONS), None);
    assert_eq!(route_method_of(&axum::http::Method::TRACE), None);
}

#[test]
fn over_cap_request_headers_are_marked_not_silently_cut() {
    let mut headers = HeaderMap::new();
    for i in 0..100 {
        headers.insert(
            axum::http::HeaderName::try_from(format!("x-custom-{i}")).unwrap(),
            axum::http::HeaderValue::from_static("v"),
        );
    }
    let projected = project_request_headers(&headers);

    assert!(
        projected.len() <= MAX_PLUGIN_HEADERS,
        "the projection stays bounded"
    );
    assert!(
        projected
            .iter()
            .any(|(k, v)| k == PLUGIN_REQUEST_HEADERS_TRUNCATED_MARKER && v == "true"),
        "an over-cap request header set MUST carry the truncation marker, never a silent cut \
         (got: {projected:?})"
    );
}

#[test]
fn under_cap_request_headers_carry_no_marker() {
    let mut headers = HeaderMap::new();
    headers.insert("x-one", axum::http::HeaderValue::from_static("v1"));
    headers.insert("x-two", axum::http::HeaderValue::from_static("v2"));
    let projected = project_request_headers(&headers);

    assert_eq!(projected.len(), 2);
    assert!(
        !projected
            .iter()
            .any(|(k, _)| k == PLUGIN_REQUEST_HEADERS_TRUNCATED_MARKER),
        "no marker when nothing was truncated"
    );
}

#[test]
fn non_text_request_headers_mark_the_projection_incomplete() {
    let mut headers = HeaderMap::new();
    headers.insert("x-readable", axum::http::HeaderValue::from_static("kept"));
    headers.insert(
        "x-unreadable",
        axum::http::HeaderValue::from_bytes(&[0xff]).unwrap(),
    );
    let projected = project_request_headers(&headers);
    assert!(projected
        .iter()
        .any(|(k, v)| k == "x-readable" && v == "kept"));
    assert!(!projected.iter().any(|(k, _)| k == "x-unreadable"));
    assert!(projected
        .iter()
        .any(|(k, v)| { k == PLUGIN_REQUEST_HEADERS_TRUNCATED_MARKER && v == "true" }));

    headers.remove("x-unreadable");
    headers.insert(
        "authorization",
        axum::http::HeaderValue::from_bytes(&[0xff]).unwrap(),
    );
    assert_eq!(
        project_request_headers(&headers),
        vec![("x-readable".to_string(), "kept".to_string())]
    );
}

#[test]
fn over_cap_response_headers_are_rejected_not_silently_truncated() {
    let headers: Vec<(String, String)> = (0..100)
        .map(|i| (format!("x-resp-{i}"), "v".to_string()))
        .collect();
    let resp = EndpointResponse {
        status: 200,
        headers,
        body: b"hello".to_vec(),
    };
    let out = relay_response("some-plugin", "/exports/some-plugin/x", resp);
    assert_eq!(
        out.status(),
        StatusCode::BAD_GATEWAY,
        "an over-cap plugin response must be REJECTED (502), never relayed with a silently \
         truncated header set"
    );
}

#[test]
fn under_cap_response_headers_relay_unchanged() {
    let resp = EndpointResponse {
        status: 201,
        headers: vec![("x-a".into(), "1".into()), ("x-b".into(), "2".into())],
        body: b"ok".to_vec(),
    };
    let out = relay_response("some-plugin", "/exports/some-plugin/x", resp);
    assert_eq!(out.status(), StatusCode::CREATED);
    assert_eq!(out.headers().get("x-a").unwrap(), "1");
    assert_eq!(out.headers().get("x-b").unwrap(), "2");
}

#[test]
fn paths_awaiting_restart_flags_only_newly_declared_unmounted_paths() {
    fn table(paths: &[&str]) -> PluginRouteTable {
        build_route_table(
            paths
                .iter()
                .map(|p| RouteDecl {
                    scrape: true,
                    ..decl(
                        "example",
                        RouteKind::Export,
                        p,
                        RouteMethod::Get,
                        RouteAuth::Key,
                        "x",
                    )
                })
                .collect(),
        )
        .expect("the fixture declares no colliding route")
    }
    fn boot(paths: &[&str]) -> std::collections::HashSet<String> {
        paths.iter().map(|p| p.to_string()).collect()
    }
    let empty = table(&[]);
    let metrics = table(&["/metrics"]);

    assert_eq!(
        paths_awaiting_restart(&metrics, &empty, &boot(&[])),
        vec!["/metrics".to_string()],
    );

    assert!(paths_awaiting_restart(&metrics, &empty, &boot(&["/metrics"])).is_empty());

    assert!(paths_awaiting_restart(&empty, &metrics, &boot(&["/metrics"])).is_empty());

    assert!(paths_awaiting_restart(&metrics, &metrics, &boot(&[])).is_empty());
}

#[tokio::test]
async fn response_body_wipes_when_the_last_http_chunk_retires_or_is_abandoned() {
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicBool, Ordering};

    for consume in [false, true] {
        let payload = b"private-outbound-metric-label".to_vec();
        let at = payload.as_ptr();
        let retired = Arc::new(AtomicBool::new(false));
        let mut owner = ResponseBytes::new(payload);
        owner.retired = Some(retired.clone());
        let mut body = Body::from(Bytes::from_owner(owner));
        if consume {
            let frame = body.frame().await.unwrap().unwrap();
            let chunk = frame.into_data().unwrap();
            assert_eq!(chunk.as_ptr(), at, "relay preserves the guarded allocation");
            assert_eq!(&chunk[..], b"private-outbound-metric-label");
            let last = chunk.clone();
            drop(chunk);
            drop(body);
            assert!(!retired.load(Ordering::SeqCst));
            drop(last);
        } else {
            drop(body);
        }
        assert!(retired.load(Ordering::SeqCst), "live body retired unwiped");
    }
}

/// PLUG-NEEDS r47 (CC-40): only the admitted scrape sink's operator route (`GET`, `RouteAuth::Admin`,
/// opened) at a path core serves on the admin listener answers its text scrape there; a data-plane
/// scrape route, an unopened one, an ungranted instance's operator route and any other path never do.
#[test]
fn only_the_scrape_sinks_operator_route_answers_the_admin_text_scrape() {
    let scrape = |path: &str, auth: RouteAuth, granted: bool, opened: bool| RouteDecl {
        scrape: granted,
        dispatch_available: opened,
        ..decl(
            "metrics",
            RouteKind::Export,
            path,
            RouteMethod::Get,
            auth,
            "sink",
        )
    };
    for path in ["/metrics", "/metrics/hooks"] {
        let table = build_route_table(vec![scrape(path, RouteAuth::Admin, true, true)]).unwrap();
        assert!(table.admin_scrape(path).is_some(), "{path}");
        for auth in [RouteAuth::None, RouteAuth::Key] {
            let table = build_route_table(vec![scrape(path, auth, true, true)]).unwrap();
            assert!(
                table.admin_scrape(path).is_none(),
                "{path}: a data-plane route"
            );
        }
        let unopened =
            build_route_table(vec![scrape(path, RouteAuth::Admin, true, false)]).unwrap();
        assert!(unopened.admin_scrape(path).is_none(), "{path}: unopened");
    }
    let own = build_route_table(vec![scrape(
        "/exports/metrics/scrape",
        RouteAuth::Admin,
        false,
        true,
    )])
    .unwrap();
    assert!(own.admin_scrape("/exports/metrics/scrape").is_none());
    let granted_elsewhere = build_route_table(vec![scrape(
        "/exports/metrics",
        RouteAuth::Admin,
        true,
        true,
    )])
    .unwrap();
    assert!(granted_elsewhere.admin_scrape("/exports/metrics").is_none());
}

/// The sink that answers a handed-off scrape and keeps the headers it was handed.
#[derive(Default)]
struct ScrapeSink {
    headers: std::sync::Mutex<Vec<(String, String)>>,
}

impl PluginHttpDispatch for ScrapeSink {
    fn handle_http(&self, req: &EndpointRequest) -> EndpointResponse {
        *self.headers.lock().unwrap() = req.headers.clone();
        EndpointResponse {
            status: 200,
            headers: vec![("content-type".into(), "text/plain; version=0.0.4".into())],
            body: format!("sink_scrape{{path=\"{}\"}} 1\n", req.path).into_bytes(),
        }
    }
}

/// PLUG-NEEDS r47 (CC-40): core's admin handler hands the text scrape of `/metrics` and
/// `/metrics/hooks` to the admitted scrape sink's operator route, which receives the caller's
/// `Accept` and no other header; with no such route core keeps the scrape (`None`).
#[tokio::test]
async fn admin_text_scrape_hands_the_scrape_to_the_admitted_route_with_accept_only() {
    let sink = Arc::new(ScrapeSink::default());
    let routes = |auth: RouteAuth| {
        build_route_table(
            ["/metrics", "/metrics/hooks"]
                .into_iter()
                .map(|path| RouteDecl {
                    scrape: true,
                    dispatch: sink.clone(),
                    ..decl(
                        "metrics",
                        RouteKind::Export,
                        path,
                        RouteMethod::Get,
                        auth,
                        "x",
                    )
                })
                .collect(),
        )
        .unwrap()
    };
    let accept = axum::http::HeaderValue::from_static("application/openmetrics-text");
    for path in ["/metrics", "/metrics/hooks"] {
        let mut app = crate::inbound::native::tests::app();
        Arc::get_mut(&mut app).expect("a fresh app").plugin_routes =
            Arc::new(routes(RouteAuth::Admin));
        let answer = admin_text_scrape(app, path, Some(&accept))
            .await
            .expect("the admitted scrape route answers");
        assert_eq!(answer.status(), StatusCode::OK);
        let body = axum::body::to_bytes(answer.into_body(), 1 << 16)
            .await
            .unwrap();
        assert_eq!(
            body,
            format!("sink_scrape{{path=\"{path}\"}} 1\n").as_bytes()
        );
        assert_eq!(
            *sink.headers.lock().unwrap(),
            [(
                "accept".to_owned(),
                "application/openmetrics-text".to_owned()
            )],
            "the sink sees the caller's Accept and nothing else"
        );
        for auth in [RouteAuth::None, RouteAuth::Key] {
            let mut app = crate::inbound::native::tests::app();
            Arc::get_mut(&mut app).expect("a fresh app").plugin_routes = Arc::new(routes(auth));
            assert!(
                admin_text_scrape(app, path, Some(&accept)).await.is_none(),
                "{path}: a data-listener scrape route leaves the admin scrape to core"
            );
        }
        assert!(
            admin_text_scrape(crate::inbound::native::tests::app(), path, Some(&accept))
                .await
                .is_none(),
            "{path}: no scrape route, core encodes it"
        );
    }
}

// --- S-PATH-CLAIMS: one path-claim rule at assembly (`build_route_table`, every generation) ---

/// One instance's route: `owner` is the namespace owner, `instance` the configured instance.
fn claimed(
    instance: &str,
    owner: &str,
    path: &str,
    method: RouteMethod,
    auth: RouteAuth,
    scrape: bool,
) -> RouteDecl {
    RouteDecl {
        owner: owner.to_string(),
        source_instance: instance.to_string(),
        scrape,
        ..decl(owner, RouteKind::Export, path, method, auth, "x")
    }
}

/// The scrape-granted sink's free-text route (the only kind whose path is not namespaced).
fn free(instance: &str, path: &str) -> RouteDecl {
    claimed(
        instance,
        instance,
        path,
        RouteMethod::Get,
        RouteAuth::Admin,
        true,
    )
}

/// An overlap is refused under its published code, naming both instances and the path.
fn assert_overlap(err: &str, first: &str, second: &str, path: &str) {
    assert!(err.starts_with("BUSBAR-3175: "), "{err}");
    assert!(err.contains(&format!("{first:?}")), "{err}");
    assert!(err.contains(&format!("{second:?}")), "{err}");
    assert!(err.contains(path), "{err}");
}

/// A path no instance may claim is refused under its published code.
fn assert_unclaimable(decls: Vec<RouteDecl>, why: &str) {
    let err = expect_err(build_route_table(decls));
    assert!(err.starts_with("BUSBAR-3176: "), "{why}: {err}");
}

/// Exact duplicate: two instances claim one path and method.
#[test]
fn path_claim_exact_duplicate_is_refused_naming_both_instances() {
    let err = expect_err(build_route_table(vec![
        free("prom-a", "/observations"),
        free("prom-b", "/observations"),
    ]));
    assert_overlap(&err, "prom-a", "prom-b", "/observations");
}

/// Two listeners: the plugin route table is one map both listeners read, so an operator route
/// and a data route of two instances on one path and method are one claim.
#[test]
fn path_claim_across_the_two_listeners_is_one_claim() {
    let err = expect_err(build_route_table(vec![
        claimed(
            "sink-a",
            "sink-a",
            "/observations",
            RouteMethod::Get,
            RouteAuth::Admin,
            true,
        ),
        claimed(
            "sink-b",
            "sink-b",
            "/observations",
            RouteMethod::Get,
            RouteAuth::Key,
            true,
        ),
    ]));
    assert_overlap(&err, "sink-a", "sink-b", "/observations");
}

/// Patterns that differ only in a parameter's name are one route (axum would refuse to mount both).
#[test]
fn path_claim_patterns_differing_only_in_parameter_names_overlap() {
    let err = expect_err(build_route_table(vec![
        claimed(
            "obs",
            "obs",
            "/exports/obs/{id}",
            RouteMethod::Get,
            RouteAuth::Key,
            false,
        ),
        claimed(
            "obs",
            "obs",
            "/exports/obs/{name}",
            RouteMethod::Get,
            RouteAuth::Key,
            false,
        ),
    ]));
    assert_overlap(&err, "obs", "obs", "/exports/obs/{name}");
}

/// Letter case does not separate two claims.
#[test]
fn path_claim_case_variants_overlap() {
    let err = expect_err(build_route_table(vec![
        free("prom-a", "/observations"),
        free("prom-b", "/Observations"),
    ]));
    assert_overlap(&err, "prom-a", "prom-b", "/Observations");
}

/// A catch-all or a parameter is claimable only under the prefix the instance owns alone.
#[test]
fn path_claim_catch_all_only_under_the_owned_prefix() {
    for path in [
        "/{*rest}",
        "/v1/{*rest}",
        "/v1/models/{id}",
        "/metrics/{*rest}",
    ] {
        assert_unclaimable(vec![free("prom", path)], path);
    }
    assert!(build_route_table(vec![claimed(
        "obs",
        "obs",
        "/exports/obs/{*rest}",
        RouteMethod::Get,
        RouteAuth::Key,
        false,
    )])
    .is_ok());
    assert!(build_route_table(vec![RouteDecl {
        source_instance: "gate".into(),
        ..decl(
            "gate",
            RouteKind::Hook,
            "/hooks/gate/{id}",
            RouteMethod::Post,
            RouteAuth::Key,
            "x",
        )
    }])
    .is_ok());
    // A catch-all is the last segment.
    assert_unclaimable(
        vec![claimed(
            "obs",
            "obs",
            "/exports/obs/{*rest}/tail",
            RouteMethod::Get,
            RouteAuth::Key,
            false,
        )],
        "catch-all before a segment",
    );
}

/// A free route never lands in another instance's namespace (it would shadow that instance's paths).
#[test]
fn path_claim_free_route_cannot_enter_another_instances_namespace() {
    for path in [
        "/exports/other/x",
        "/exports/other",
        "/hooks/other/x",
        "/Hooks/other/x",
        "/exports",
        "/hooks",
    ] {
        assert_unclaimable(vec![free("prom", path)], path);
    }
}

/// Reserved core paths refuse their case, trailing-slash, empty-segment, dot-segment and
/// percent-encoded variants too.
#[test]
fn path_claim_reserved_variants_are_refused() {
    for path in [
        "/Healthz",
        "/healthz/",
        "//healthz",
        "/./healthz",
        "/x/../healthz",
        "/%68ealthz",
        "/STATS",
        "/API",
        "/Api/v1/admin/keys",
        "/auth/Delegate",
        "/AUTH/delegate/x",
        "/",
        "",
        "metrics",
        "/metrics?x=1",
        "/metrics#x",
        "/metrics\\x",
        "/:id",
        "/exports/prom/*rest",
    ] {
        assert_unclaimable(vec![free("prom", path)], path);
    }
}

/// The live assembly of an opened export route set (`with_export_routes`, S8) takes the same rule.
#[test]
fn path_claim_holds_when_export_routes_are_assembled() {
    let hooks = build_route_table(vec![RouteDecl {
        source_instance: "gate".into(),
        ..decl(
            "gate",
            RouteKind::Hook,
            "/hooks/gate/status",
            RouteMethod::Get,
            RouteAuth::Key,
            "x",
        )
    }])
    .unwrap();
    let err = match hooks.with_export_routes(vec![free("prom", "/{*rest}")]) {
        Err(err) => err,
        Ok(_) => panic!("a catch-all outside the owned prefix must be refused"),
    };
    assert!(err.starts_with("BUSBAR-3176: "), "{err}");
    let err = match hooks.with_export_routes(vec![
        free("prom-a", "/observations"),
        free("prom-b", "/OBSERVATIONS"),
    ]) {
        Err(err) => err,
        Ok(_) => panic!("a case-variant overlap must be refused"),
    };
    assert_overlap(&err, "prom-a", "prom-b", "/OBSERVATIONS");
}

const GET_BIT: u32 = 1 << 0;

/// A seated plane instance's mounted data route.
fn plane<'a>(instance: &'a str, pattern: &'a str, methods: u32) -> PlaneRoute<'a> {
    PlaneRoute {
        instance,
        pattern,
        methods,
    }
}

/// The scrape sink's free path served on the data listener (beside the plane routes mounted there).
fn data_free(instance: &str, path: &str) -> RouteDecl {
    claimed(
        instance,
        instance,
        path,
        RouteMethod::Get,
        RouteAuth::Key,
        true,
    )
}

/// A plugin's free path on a plane's route is refused when the route table is assembled (the
/// plane routes are claims in the same one rule), under BUSBAR-3175 naming both, never left to a
/// request or to a panic when the listener mounts both: an equal path (on either listener: the
/// table is one map both listeners read), and on the data listener a plane pattern that reaches
/// the free path (the literal would take that path from the plane).
#[test]
fn path_claim_plugin_free_path_on_a_plane_route_is_refused_at_assembly() {
    for decl in [free("prom", "/v1/models"), data_free("prom", "/v1/models")] {
        let err = expect_err(build_route_table_beside(
            vec![decl],
            &[plane("chat", "/V1/Models", GET_BIT)],
        ));
        assert_overlap(&err, "chat", "prom", "/v1/models");
    }
    for (pattern, path) in [
        ("/v1/models", "/v1/models"),
        ("/v1/{*rest}", "/v1/models"),
        ("/{*rest}", "/observations"),
        ("/{name}", "/observations"),
    ] {
        let err = expect_err(build_route_table_beside(
            vec![data_free("prom", path)],
            &[plane("chat", pattern, GET_BIT)],
        ));
        assert_overlap(&err, "chat", "prom", path);
    }
    // A free path no plane route reaches is the plugin's.
    assert!(build_route_table_beside(
        vec![data_free("prom", "/observations")],
        &[plane("chat", "/v1/{*rest}", GET_BIT)],
    )
    .is_ok());
}

/// A claim that names no method core knows would pass every overlap silently (it meets no other
/// claim's methods): refused at assembly under BUSBAR-3176, never mounted.
#[test]
fn path_claim_with_no_known_method_is_refused_at_assembly() {
    for methods in [0, 1 << 9, GET_BIT | 1 << 9] {
        let err = expect_err(build_route_table_beside(
            vec![data_free("prom", "/observations")],
            &[plane("chat", "/v1/chat", methods)],
        ));
        assert!(err.starts_with("BUSBAR-3176: "), "{methods:#x}: {err}");
        assert!(err.contains("\"chat\""), "{methods:#x}: {err}");
    }
}

/// One instance's parameter beside its own catch-all at the same level (and two catch-alls of
/// one instance there) cannot both be mounted: refused at assembly under BUSBAR-3175, whatever
/// their methods, never by the router's panic at mount. Different instances keep the meaning of
/// `path_claims` (a parameter and a catch-all are distinct shapes).
#[test]
fn path_claim_one_instance_parameter_beside_its_own_catch_all_is_refused_at_assembly() {
    let err = expect_err(build_route_table(vec![
        claimed(
            "obs",
            "obs",
            "/exports/obs/{id}",
            RouteMethod::Get,
            RouteAuth::Key,
            false,
        ),
        claimed(
            "obs",
            "obs",
            "/exports/obs/{*rest}",
            RouteMethod::Get,
            RouteAuth::Key,
            false,
        ),
    ]));
    assert_overlap(&err, "obs", "obs", "/exports/obs/{*rest}");
    let err = expect_err(build_route_table(vec![
        RouteDecl {
            source_instance: "gate".into(),
            ..decl(
                "gate",
                RouteKind::Hook,
                "/hooks/gate/{id}",
                RouteMethod::Post,
                RouteAuth::Key,
                "x",
            )
        },
        RouteDecl {
            source_instance: "gate".into(),
            ..decl(
                "gate",
                RouteKind::Hook,
                "/hooks/gate/{*rest}",
                RouteMethod::Get,
                RouteAuth::Key,
                "x",
            )
        },
    ]));
    assert_overlap(&err, "gate", "gate", "/hooks/gate/{*rest}");
    let err = expect_err(build_route_table(vec![
        claimed(
            "obs",
            "obs",
            "/exports/obs/{*a}",
            RouteMethod::Get,
            RouteAuth::Key,
            false,
        ),
        claimed(
            "obs",
            "obs",
            "/exports/obs/{*b}",
            RouteMethod::Post,
            RouteAuth::Key,
            false,
        ),
    ]));
    assert_overlap(&err, "obs", "obs", "/exports/obs/{*b}");
    // One plane instance's own parameter beside its own catch-all, judged by the same rule.
    let err = expect_err(build_route_table_beside(
        Vec::new(),
        &[
            plane("chat", "/v1/{model}", GET_BIT),
            plane("chat", "/v1/{*rest}", GET_BIT),
        ],
    ));
    assert_overlap(&err, "chat", "chat", "/v1/{*rest}");
    // A literal beside its own parameter at that level mounts (the literal wins): accepted.
    assert!(build_route_table(vec![
        claimed(
            "obs",
            "obs",
            "/exports/obs/{id}",
            RouteMethod::Get,
            RouteAuth::Key,
            false,
        ),
        claimed(
            "obs",
            "obs",
            "/exports/obs/static",
            RouteMethod::Get,
            RouteAuth::Key,
            false,
        ),
    ])
    .is_ok());
}

/// PIN (green before and after S-PATH-CLAIMS: it guards a refusal that already held). Every path
/// the installed issuer mounts is core's (`confine` reads them from the issuer's own
/// mounts, lower-cased): a plugin route there, in any letter case, is refused under BUSBAR-3176;
/// with no issuer linked the same path is claimable.
#[test]
fn pin_path_claim_issuer_paths_are_refused() {
    let issuer = vec!["/.well-known/oauth-authorization-server".to_string()];
    for path in [
        "/.well-known/oauth-authorization-server",
        "/.Well-Known/OAuth-Authorization-Server",
    ] {
        let err = confine(RouteKind::Export, "prom", path, true, &issuer)
            .expect_err("an issuer path is core's");
        assert!(err.starts_with("BUSBAR-3176: "), "{path}: {err}");
        assert!(err.contains("reserved core route"), "{path}: {err}");
    }
    assert!(confine(
        RouteKind::Export,
        "prom",
        "/.well-known/oauth-authorization-server",
        true,
        &[],
    )
    .is_ok());
}

/// B1 (moved from `plane_driver::port_routes`'s tests: `plan` judges only a plane's admin routes,
/// its data and upgrade routes are claims judged at assembly). One plane instance's routes the
/// router cannot both mount (a parameter beside a catch-all, two patterns that are one route but
/// for a parameter's name, two catch-alls at one level, one path and method twice) are refused
/// under BUSBAR-3175 naming BOTH patterns, never left to a panic at mount. Routes that differ by a
/// literal segment, or share a path on disjoint methods, mount and are admitted.
#[test]
fn path_claim_one_plane_instance_routes_the_router_cannot_mount_are_refused_naming_both_patterns() {
    let conflicting: [(&str, &str); 5] = [
        ("/model/{model}/converse", "/model/{*rest}"),
        ("/foo/{name}", "/foo/{names}"),
        ("/src/{file}", "/src/{*filepath}"),
        ("/src/{*a}", "/src/{*b}"),
        ("/same/path", "/same/path"),
    ];
    for (first, second) in conflicting {
        let err = expect_err(build_route_table_beside(
            Vec::new(),
            &[
                plane("chat", first, GET_BIT),
                plane("chat", second, GET_BIT),
            ],
        ));
        assert!(err.starts_with("BUSBAR-3175: "), "{err}");
        assert!(
            err.contains(first) && err.contains(second),
            "the refusal names both patterns: {err}"
        );
    }

    let post = busbar_contract::route::method_bit("POST");
    for routes in [
        vec![
            plane("chat", "/model/{model}/converse", GET_BIT),
            plane("chat", "/model/list", GET_BIT),
            plane("chat", "/model/{model}/invoke", GET_BIT),
        ],
        vec![
            plane("chat", "/same/path", GET_BIT),
            plane("chat", "/same/path", post),
        ],
        vec![
            plane("chat", "/src/{*filepath}", GET_BIT),
            plane("chat", "/src/static", GET_BIT),
        ],
    ] {
        assert!(
            build_route_table_beside(Vec::new(), &routes).is_ok(),
            "a mountable route set is admitted: {routes:?}"
        );
    }
}

/// B2: a plane route inside the prefix a hook or export instance owns alone (`/hooks/<instance>`,
/// `/exports/<instance>`, named by the plane pattern's leading literal segments, letter case
/// folded) is one instance taking a path in another's namespace (the router prefers the literal):
/// refused at assembly under BUSBAR-3175 naming both, whatever the methods. A plane pattern beside
/// the namespace (another instance's name that only starts alike) is not inside it.
#[test]
fn path_claim_plane_route_inside_a_plugin_namespace_is_refused_at_assembly() {
    let export = || {
        claimed(
            "obs",
            "obs",
            "/exports/obs/{*rest}",
            RouteMethod::Get,
            RouteAuth::Key,
            false,
        )
    };
    for pattern in [
        "/exports/obs/x",
        "/Exports/OBS/x",
        "/exports/obs/x/{id}",
        "/exports/obs",
    ] {
        let err = expect_err(build_route_table_beside(
            vec![export()],
            &[plane("chat", pattern, GET_BIT)],
        ));
        assert_overlap(&err, "chat", "obs", pattern);
        assert!(err.contains("/exports/obs/{*rest}"), "{err}");
    }
    let hook = RouteDecl {
        source_instance: "gate".into(),
        ..decl(
            "gate",
            RouteKind::Hook,
            "/hooks/gate/{id}",
            RouteMethod::Post,
            RouteAuth::Key,
            "x",
        )
    };
    let err = expect_err(build_route_table_beside(
        vec![hook],
        &[plane("chat", "/hooks/gate/status", GET_BIT)],
    ));
    assert_overlap(&err, "chat", "gate", "/hooks/gate/status");
    assert!(build_route_table_beside(
        vec![export()],
        &[plane("chat", "/exports/observer/x", GET_BIT)],
    )
    .is_ok());
}

/// B1: the configuration check judges the plane routes the boot judges. The claims of a plane
/// image's describe are its data and upgrade routes (never its admin, line or recovery routes, as
/// `plan` sorts them), and the table the check builds ([`build_route_table_beside_described`])
/// judges the published ones beside the plugin routes, so a configuration the boot refuses is
/// refused by the check too.
#[test]
fn path_claim_described_plane_routes_are_judged_by_the_configuration_check() {
    use busbar_plugin_abi::plane::{ROUTE_ADMIN, ROUTE_LINE, ROUTE_RECOVERY, ROUTE_UPGRADE};
    let info = |route: u32, flags: u32, pattern: &str| busbar_ports::plane::RouteInfo {
        route,
        methods: GET_BIT,
        flags,
        auth: 0,
        pattern: pattern.into(),
        cred_header: None,
        resource_kinds: Default::default(),
    };
    let routes = [
        info(1, 0, "/v1/{model}"),
        info(2, ROUTE_UPGRADE, "/v1/{*rest}"),
        info(3, ROUTE_ADMIN, "/stats/{*rest}"),
        info(4, ROUTE_LINE, "/line"),
        info(5, ROUTE_RECOVERY, "/recover/{*rest}"),
    ];
    let claims = described_plane_routes("chat", &routes);
    assert_eq!(
        claims.iter().map(|claim| claim.pattern).collect::<Vec<_>>(),
        ["/v1/{model}", "/v1/{*rest}"]
    );
    assert!(claims
        .iter()
        .all(|claim| claim.instance == "chat" && claim.methods == GET_BIT));
    let err = expect_err(build_route_table_beside(Vec::new(), &claims));
    assert_overlap(&err, "chat", "chat", "/v1/{*rest}");

    // The published describes are what the check judges (a path no other test claims).
    let _published = DESCRIBED_PUBLISH
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    publish_described_plane_routes(&[plane("probe-b1", "/zz-path-claims-b1/{*rest}", GET_BIT)]);
    let err = expect_err(build_route_table_beside_described(
        vec![data_free("prom", "/zz-path-claims-b1/metrics")],
        &|instance| instance == "probe-b1",
    ));
    assert_overlap(&err, "probe-b1", "prom", "/zz-path-claims-b1/metrics");
}

/// The published described plane routes are one process-wide set: the tests that publish it hold
/// this lock so one never judges the other's set.
static DESCRIBED_PUBLISH: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// C1: the check judges the planes the candidate configuration SEATS, not every admitted image.
/// An admitted plane whose section the document does not write mounts nothing and claims nothing,
/// so its routes never refuse the configuration: not beside a plugin route, not beside another
/// unseated plane's route. The same route of a seated instance is still refused.
#[test]
fn path_claim_an_unseated_admitted_plane_route_never_refuses_the_check() {
    let _published = DESCRIBED_PUBLISH
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    publish_described_plane_routes(&[
        plane("probe-c1-unseated", "/zz-path-claims-c1/{*rest}", GET_BIT),
        plane("probe-c1-unseated-b", "/zz-path-claims-c1/{*rest}", GET_BIT),
        plane("probe-c1-seated", "/zz-path-claims-c1-seated/v1", GET_BIT),
    ]);
    let decls = || vec![data_free("prom", "/zz-path-claims-c1/metrics")];
    assert!(
        build_route_table_beside_described(decls(), &|instance| instance == "probe-c1-seated")
            .is_ok(),
        "an unseated admitted plane's route must not refuse the configuration"
    );
    let err = expect_err(build_route_table_beside_described(decls(), &|instance| {
        instance == "probe-c1-unseated"
    }));
    assert_overlap(
        &err,
        "probe-c1-unseated",
        "prom",
        "/zz-path-claims-c1/metrics",
    );
}

/// P1: a plugin's GET route is served for HEAD too (`route_method_of` maps HEAD to GET), so its claim
/// carries the HEAD bit: a plane route stating HEAD alone on that path is judged against it.
#[test]
fn path_claim_a_plugin_get_claim_claims_head_as_served() {
    let head = busbar_contract::route::method_bit("HEAD");
    let err = expect_err(build_route_table_beside(
        vec![data_free("prom", "/zz-path-claims-p1")],
        &[plane("chat", "/zz-path-claims-p1", head)],
    ));
    assert_overlap(&err, "chat", "prom", "/zz-path-claims-p1");
    // A method the plugin route is not served for still meets nothing.
    let post = busbar_contract::route::method_bit("POST");
    assert!(build_route_table_beside(
        vec![data_free("prom", "/zz-path-claims-p1")],
        &[plane("chat", "/zz-path-claims-p1", post)],
    )
    .is_ok());
}

/// P2: a plane pattern passes the same form check as every plugin route
/// ([`crate::path_claims::claim_form`]): a pattern a request could reach under another spelling
/// (`//`, a trailing `/`, a dot segment, percent-encoding) is refused under BUSBAR-3176.
#[test]
fn path_claim_plane_patterns_pass_the_claim_form() {
    for pattern in [
        "/zz-path-claims-p2//x",
        "/zz-path-claims-p2/",
        "/zz-path-claims-p2/./x",
        "/zz-path-claims-p2/../x",
        "/zz-path-claims-p2/%2e",
        "zz-path-claims-p2",
        "/zz-path-claims-p2/:name",
    ] {
        let err = expect_err(build_route_table_beside(
            Vec::new(),
            &[plane("chat", pattern, GET_BIT)],
        ));
        assert!(err.starts_with("BUSBAR-3176: "), "{pattern}: {err}");
        assert!(err.contains("\"chat\""), "{pattern}: {err}");
    }
    assert!(build_route_table_beside(
        Vec::new(),
        &[plane("chat", "/zz-path-claims-p2/{name}/x", GET_BIT)],
    )
    .is_ok());
}

/// P3: a refusal shows each pattern bounded and escaped, never raw: an overlong pattern is cut, and a
/// quote or control character in it is written escaped, so the text an operator reads is the
/// path's, not a forged line.
#[test]
fn path_claim_refusal_text_bounds_and_escapes_patterns() {
    let long = format!("/zz-path-claims-p3/{}", "a".repeat(600));
    let err = expect_err(build_route_table_beside(
        vec![data_free("prom", &long)],
        &[plane("chat", &long, GET_BIT)],
    ));
    assert!(err.starts_with("BUSBAR-3175: "), "{err}");
    assert!(!err.contains(&long), "an overlong pattern is cut: {err}");
    assert!(err.len() < 1024, "{err}");

    let malformed = format!("/zz-path-claims-p3//{}", "a".repeat(600));
    let err = expect_err(build_route_table_beside(
        Vec::new(),
        &[plane("chat", &malformed, GET_BIT)],
    ));
    assert!(err.starts_with("BUSBAR-3176: "), "{err}");
    assert!(err.len() < 1024, "{err}");

    let quoted = "/zz-path-claims-p3/q\"x";
    let err = expect_err(build_route_table_beside(
        vec![data_free("prom", quoted)],
        &[plane("chat", quoted, GET_BIT)],
    ));
    assert!(err.starts_with("BUSBAR-3175: "), "{err}");
    assert!(!err.contains("q\"x"), "a quote is escaped: {err}");
    assert!(err.contains("q\\\"x"), "{err}");
}

/// P3: one instance makes at most [`MAX_CLAIMS_PER_INSTANCE`] route claims (the overlap rule
/// compares every pair): one more is refused under BUSBAR-3176 naming the instance, before any
/// pair is compared. The bound itself is admitted.
#[test]
fn path_claim_an_instance_makes_at_most_the_bounded_claims() {
    let patterns = |n: usize| -> Vec<String> {
        (0..n)
            .map(|at| format!("/zz-path-claims-p3/n{at}"))
            .collect()
    };
    let over = patterns(MAX_CLAIMS_PER_INSTANCE + 1);
    let claims: Vec<PlaneRoute<'_>> = over
        .iter()
        .map(|pattern| plane("chat", pattern, GET_BIT))
        .collect();
    let err = expect_err(build_route_table_beside(Vec::new(), &claims));
    assert!(err.starts_with("BUSBAR-3176: "), "{err}");
    assert!(err.contains("\"chat\""), "{err}");
    assert!(err.contains(&MAX_CLAIMS_PER_INSTANCE.to_string()), "{err}");
    assert!(
        build_route_table_beside(Vec::new(), &claims[..MAX_CLAIMS_PER_INSTANCE]).is_ok(),
        "the bound itself is admitted"
    );
}
