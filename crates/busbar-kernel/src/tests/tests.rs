// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

use crate::appbuild::{
    inert_durable_keys_banner, open_relay_banner, stateful_plane_ephemeral_store_warn,
};
use crate::preflight::is_real_auth_plugin_ref;
use crate::router::{
    apply_inbound_concurrency_limit, project_auth_scope_caps, reshape_oversized_413, server_timing,
    server_timing_dur_ms, AXUM_BODY_LIMIT_413_MARKER, HEADER_SERVER_TIMING, NO_UPSTREAM_RTT,
};
use axum::Router;
use busbar_contract::json::{self, JsonValueTrait};

#[path = "diag_lines.rs"]
pub(crate) mod diag_lines;

#[cfg(busbar_unit_tests = "c")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_inbound_concurrency_layer_added_only_when_positive() {
    use std::sync::Arc;
    use tokio::sync::{Barrier, Notify};

    async fn run_router(router: Router) -> std::time::Duration {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let url = format!("http://{addr}/park");
        let client = reqwest::Client::new();
        let start = std::time::Instant::now();
        let (a, b) = tokio::join!(client.get(&url).send(), client.get(&url).send());
        a.unwrap();
        b.unwrap();
        let elapsed = start.elapsed();
        server.abort();
        elapsed
    }

    fn make_router(barrier: Arc<Barrier>, _gate: Arc<Notify>) -> Router {
        Router::new().route(
            "/park",
            axum::routing::get(move || {
                let barrier = barrier.clone();
                async move {
                    let _ =
                        tokio::time::timeout(std::time::Duration::from_millis(300), barrier.wait())
                            .await;
                    "ok"
                }
            }),
        )
    }

    let uncapped = apply_inbound_concurrency_limit(
        make_router(Arc::new(Barrier::new(2)), Arc::new(Notify::new())),
        0,
    );
    let uncapped_elapsed = run_router(uncapped).await;

    let capped = apply_inbound_concurrency_limit(
        make_router(Arc::new(Barrier::new(2)), Arc::new(Notify::new())),
        1,
    );
    let capped_elapsed = run_router(capped).await;

    assert!(
        uncapped_elapsed < std::time::Duration::from_millis(250),
        "cap=0 must add NO layer: both requests reach the barrier concurrently and release fast, \
             got {uncapped_elapsed:?}"
    );
    assert!(
        capped_elapsed >= std::time::Duration::from_millis(300),
        "cap=1 must serialize admission: the first request waits out its timeout before the \
             second is admitted, got {capped_elapsed:?}"
    );
}

#[cfg(busbar_unit_tests = "c")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_inbound_over_capacity_sheds_immediately_and_admitted_request_completes() {
    use std::sync::Arc;
    use tokio::sync::Notify;

    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let router = {
        let started = started.clone();
        let release = release.clone();
        Router::new().route(
            "/block",
            axum::routing::get(move || {
                let started = started.clone();
                let release = release.clone();
                async move {
                    started.notify_one();
                    release.notified().await;
                    "ok"
                }
            }),
        )
    };
    let router = apply_inbound_concurrency_limit(router, 1);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let url = format!("http://{addr}/block");

    let url1 = url.clone();
    let req1 = tokio::spawn(async move { reqwest::Client::new().get(&url1).send().await });
    started.notified().await;

    let r2 = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        reqwest::Client::new().get(&url).send(),
    )
    .await
    .expect("an over-capacity inbound request must be answered immediately, never parked")
    .expect("request 2 gets a response");
    assert_eq!(
        r2.status().as_u16(),
        503,
        "an over-capacity inbound request is shed with the at-capacity 503"
    );
    assert_eq!(
        r2.headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("1"),
        "the shed names a concrete backoff"
    );
    assert_eq!(
        r2.text().await.unwrap(),
        r#"{"error":{"type":"overloaded","message":"The gateway is at capacity. Please retry shortly."}}"#,
        "the static shed body is part of the observable contract"
    );

    release.notify_one();
    let r1 = req1.await.unwrap().expect("request 1 completes");
    assert_eq!(r1.status().as_u16(), 200);
    server.abort();
}

/// XC-F11 (BUSBAR-8014, docs/errors/1.6/BUSBAR-8014.md): an empty chain is refused at load, so the
/// open relay that boots is the explicit `auth: { chain: [anonymous] }`, and its ERROR banner names that form,
/// never an "empty" chain no configuration can boot with.
#[cfg(busbar_unit_tests = "c")]
#[test]
fn test_open_relay_banner_names_the_explicit_anonymous_chain() {
    let explicit = open_relay_banner(true).expect("the explicit open relay must banner");
    assert!(
        explicit.contains("OPEN RELAY") && explicit.contains("chain: [anonymous]"),
        "the open-relay banner must name the explicit anonymous chain; got: {explicit}"
    );
    assert!(
        !explicit.contains("auth.chain is empty"),
        "an empty chain is refused at load: the banner must not describe one; got: {explicit}"
    );
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn test_open_relay_banner_silent_when_auth_engaged() {
    assert!(open_relay_banner(false).is_none());
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn test_inert_durable_keys_banner_fires_only_for_durable_keyed_no_token() {
    let b = inert_durable_keys_banner(true, 3, false).expect("durable+keys+no-keys-chain banners");
    assert!(
        b.contains("INERT") && b.contains("3 key") && b.contains("keys"),
        "banner must name the count and the fix (add `keys` to auth.chain); got: {b}"
    );

    assert!(
        inert_durable_keys_banner(true, 3, true).is_none(),
        "`keys` in the chain enforces persisted keys — no inert-keys banner"
    );

    assert!(
        inert_durable_keys_banner(true, 0, false).is_none(),
        "an empty durable store has no keys to leave unenforced"
    );

    assert!(
        inert_durable_keys_banner(false, 5, false).is_none(),
        "the inert-keys banner is scoped to durable stores"
    );
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn test_stateful_plane_ephemeral_store_warn_fires_only_for_ram_plus_stateful() {
    let w = stateful_plane_ephemeral_store_warn(true, true)
        .expect("RAM + the first stateful plane → sharper warn fires");
    assert!(
        w.contains("in-flight tasks will break")
            && w.contains(frozen_str("durable_store_advice").as_str())
            && w.contains("NOT survive a restart"),
        "the warn must name the CONSEQUENCE and the durable-store fix; got: {w}"
    );

    assert!(
        stateful_plane_ephemeral_store_warn(true, true).is_some(),
        "RAM + the second stateful plane → the sharper warn fires"
    );

    assert!(
        stateful_plane_ephemeral_store_warn(true, false).is_none(),
        "a stateless-only deploy must NOT get the sharper warn — noise trains people to \
         ignore warnings"
    );

    assert!(
        stateful_plane_ephemeral_store_warn(false, true).is_none(),
        "a durable store persists stateful-plane task state across restarts — no sharper warn"
    );
}

#[cfg(busbar_unit_tests = "c")]
#[tokio::test]
async fn test_memory_store_cannot_reach_inert_with_keys() {
    use crate::governance::GovState;

    let store = crate::tests::real_store::core().await;
    let gov = GovState::new_with_core(store, None, None).await.unwrap();
    let key_count = gov
        .all_keys_async()
        .await
        .map(|keys| keys.len())
        .unwrap_or(0);
    assert_eq!(key_count, 0, "a fresh RAM store holds no keys");

    assert!(inert_durable_keys_banner(false, key_count, false).is_none());
}

fn residual_planes() -> crate::plane_driver::dispatch::PlaneDispatch {
    crate::plane_driver::dispatch::PlaneDispatch::default()
}

#[cfg(busbar_unit_tests = "c")]
#[tokio::test]
async fn test_fallback_chat_completions_404_is_json_no_amzn_headers() {
    let resp = fallback_error_response(
        &residual_planes(),
        "/v1/chat/completions",
        axum::http::StatusCode::NOT_FOUND,
        busbar_contract::protocol::ERR_TYPE_NOT_FOUND,
        "missing",
    );
    assert_eq!(
        resp.headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|h| h.to_str().ok()),
        Some("application/json") // golden wire-contract literal (kept bare on purpose)
    );

    use http_body_util::BodyExt as _;
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v: json::Value = json::parse_value(&bytes).unwrap();
    assert_eq!(
        v["error"]["type"],
        "not_found_error", // golden wire-contract literal (kept bare on purpose)
        "a chat-completions-path 404 must carry the canonical not_found_error type, not not_found"
    );
    let resp = fallback_error_response(
        &residual_planes(),
        "/v1/chat/completions",
        axum::http::StatusCode::NOT_FOUND,
        busbar_contract::protocol::ERR_TYPE_NOT_FOUND,
        "missing",
    );
    assert!(
        resp.headers().get("x-amzn-requestid").is_none(),
        "a non-Converse-path fallback must NOT carry x-amzn-* headers"
    );
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn test_server_timing_dur_ms() {
    assert!((server_timing_dur_ms(1090, 1000) - 0.090).abs() < 1e-9);

    assert!((server_timing_dur_ms(57, NO_UPSTREAM_RTT) - 0.057).abs() < 1e-9);

    assert_eq!(server_timing_dur_ms(500, 800), 0.0);
}

/// The middleware subtracts the round trip the forward path recorded inside its scope, and a
/// request that recorded none keeps its whole time (the end-to-end proof through the shipped
/// binary is `dist/default/tests/server_timing_excludes_upstream.rs`).
#[cfg(busbar_unit_tests = "c")]
#[tokio::test]
async fn server_timing_subtracts_the_recorded_upstream_round_trip() {
    use tower::ServiceExt as _;
    const UPSTREAM: std::time::Duration = std::time::Duration::from_millis(300);

    async fn dur_of(router: Router) -> f64 {
        let resp = router
            .oneshot(
                axum::http::Request::get("/")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let value = resp.headers()[HEADER_SERVER_TIMING].to_str().unwrap();
        value
            .strip_prefix("busbar;dur=")
            .and_then(|d| d.parse().ok())
            .unwrap_or_else(|| panic!("unexpected Server-Timing: {value}"))
    }

    let forwarded = Router::new()
        .route(
            "/",
            axum::routing::get(|| async {
                let slot = crate::router::upstream_rtt_slot().expect("measured while enabled");
                let started = std::time::Instant::now();
                tokio::time::sleep(UPSTREAM).await;
                crate::router::record_upstream_rtt(&slot, started.elapsed());
            }),
        )
        .layer(axum::middleware::from_fn(server_timing));
    let dur = dur_of(forwarded).await;
    assert!(
        dur < 100.0,
        "the {UPSTREAM:?} upstream round trip is not Busbar's time: dur={dur}"
    );

    let local = Router::new()
        .route(
            "/",
            axum::routing::get(|| async { tokio::time::sleep(UPSTREAM).await }),
        )
        .layer(axum::middleware::from_fn(server_timing));
    let dur = dur_of(local).await;
    assert!(
        dur >= UPSTREAM.as_secs_f64() * 1000.0,
        "no upstream call: the full processing time is reported: dur={dur}"
    );

    assert!(
        crate::router::upstream_rtt_slot().is_none(),
        "outside the middleware nothing is measured"
    );
}

#[cfg(busbar_unit_tests = "c")]
#[tokio::test]
async fn test_oversized_body_413_reshaped_to_json_not_plain_text() {
    use axum::response::IntoResponse;
    use http_body_util::BodyExt as _;

    let axum_native_413 = (
        axum::http::StatusCode::PAYLOAD_TOO_LARGE,
        [(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("text/plain; charset=utf-8"),
        )],
        "length limit exceeded",
    )
        .into_response();

    let reshaped =
        reshape_oversized_413(&residual_planes(), "/v1/chat/completions", axum_native_413).await;
    assert_eq!(reshaped.status(), axum::http::StatusCode::PAYLOAD_TOO_LARGE);
    let ct = reshaped
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|h| h.to_str().ok());
    assert_eq!(
        ct,
        Some("application/json"), // golden wire-contract literal (kept bare on purpose)
        "oversized-body 413 must be reshaped to application/json, not the bare text/plain tell"
    );
    let bytes = reshaped.into_body().collect().await.unwrap().to_bytes();

    let v: json::Value = json::parse_value(&bytes).expect("reshaped 413 body must be valid JSON");
    assert!(
        v.get("error").is_some(),
        "a chat-completions-path 413 must carry an `error` envelope; got {v}"
    );
    assert_ne!(
        String::from_utf8_lossy(&bytes),
        "length limit exceeded",
        "the axum plain-text body must not survive reshaping"
    );
}

#[cfg(busbar_unit_tests = "c")]
#[tokio::test]
async fn native_api_oversized_body_keeps_413_and_the_code_envelope() {
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    let router = axum::Router::new()
        .route(
            "/api/body-cap-probe",
            axum::routing::post(|_body: axum::body::Bytes| async { "buffered" }),
        )
        .layer(axum::extract::DefaultBodyLimit::max(64));
    let response = router
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/api/body-cap-probe")
                .body(axum::body::Body::from(vec![b'x'; 65]))
                .unwrap(),
        )
        .await
        .unwrap();
    let response = reshape_oversized_413(&residual_planes(), "/api/body-cap-probe", response).await;
    assert_eq!(response.status(), axum::http::StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        response.headers()[axum::http::header::CONTENT_TYPE],
        "application/json"
    );
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value: json::Value = json::parse_value(&bytes).unwrap();
    assert_eq!(
        value["error"]["code"],
        busbar_contract::protocol::KIND_REQUEST_TOO_LARGE
    );
    assert_eq!(
        value["error"]["message"],
        "request body exceeds the maximum allowed size"
    );
    assert!(value["error"].get("type").is_none());
}

#[cfg(busbar_unit_tests = "c")]
#[tokio::test]
async fn test_reshape_oversized_413_passthrough() {
    use axum::response::IntoResponse;
    use http_body_util::BodyExt as _;

    let ok = (axum::http::StatusCode::OK, "hello").into_response();
    let passed = reshape_oversized_413(&residual_planes(), "/v1/chat/completions", ok).await;
    assert_eq!(passed.status(), axum::http::StatusCode::OK);
    let bytes = passed.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        &bytes[..],
        b"hello",
        "non-413 body must pass through verbatim"
    );

    let already_json = (
        axum::http::StatusCode::PAYLOAD_TOO_LARGE,
        [(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static(busbar_contract::protocol::APPLICATION_JSON),
        )],
        r#"{"error":{"type":"request_too_large","message":"native"}}"#,
    )
        .into_response();
    let passed =
        reshape_oversized_413(&residual_planes(), "/v1/chat/completions", already_json).await;
    let bytes = passed.into_body().collect().await.unwrap().to_bytes();
    let v: json::Value = json::parse_value(&bytes).unwrap();
    assert_eq!(
        v["error"]["message"], "native",
        "an already-JSON 413 must be passed through, not re-wrapped"
    );
}

#[cfg(busbar_unit_tests = "c")]
#[tokio::test]
async fn test_relayed_upstream_413_not_reshaped() {
    use axum::response::IntoResponse;
    use http_body_util::BodyExt as _;

    let upstream_413 = (
        axum::http::StatusCode::PAYLOAD_TOO_LARGE,
        [(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("text/plain; charset=utf-8"),
        )],
        "upstream says: prompt is too long",
    )
        .into_response();

    let passed =
        reshape_oversized_413(&residual_planes(), "/v1/chat/completions", upstream_413).await;
    assert_eq!(passed.status(), axum::http::StatusCode::PAYLOAD_TOO_LARGE);

    assert_eq!(
        passed
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|h| h.to_str().ok()),
        Some("text/plain; charset=utf-8"), // golden wire-contract literal (kept bare on purpose)
        "a relayed upstream 413 must keep its own content-type, not be reshaped to JSON"
    );
    let bytes = passed.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        &bytes[..],
        b"upstream says: prompt is too long",
        "a relayed upstream 413 body must pass through verbatim, not be clobbered"
    );
}

#[cfg(busbar_unit_tests = "c")]
#[tokio::test]
async fn test_axum_marker_413_is_reshaped_even_as_plain_text() {
    use axum::response::IntoResponse;
    use http_body_util::BodyExt as _;

    let axum_native_413 = (
        axum::http::StatusCode::PAYLOAD_TOO_LARGE,
        [(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("text/plain; charset=utf-8"),
        )],
        std::str::from_utf8(AXUM_BODY_LIMIT_413_MARKER).unwrap(),
    )
        .into_response();

    let reshaped =
        reshape_oversized_413(&residual_planes(), "/v1/chat/completions", axum_native_413).await;
    assert_eq!(
        reshaped
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|h| h.to_str().ok()),
        Some("application/json"), // golden wire-contract literal (kept bare on purpose)
        "axum's own body-limit 413 (sentinel body) must be reshaped to JSON"
    );
    let bytes = reshaped.into_body().collect().await.unwrap().to_bytes();
    let v: json::Value = json::parse_value(&bytes).expect("reshaped 413 body must be valid JSON");
    assert!(v.get("error").is_some());
}

pub(crate) fn tmp_plugin_dir(tag: &str) -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    static PROC_TOKEN: std::sync::OnceLock<u128> = std::sync::OnceLock::new();
    let token = PROC_TOKEN.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    });
    let dir = std::env::temp_dir().join(format!(
        "busbar-boot-plugins-{}-{token:x}-{tag}-{}",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub(crate) fn dropped(name: &str, alias: &str, kind: &str) -> busbar_contract::plugin_rows::Row {
    use busbar_contract::plugin_rows::{NeedLevel, Row, Trust};

    Row {
        file: format!("{name}.tar.gz"),
        key: name.into(),
        name: name.into(),
        alias: alias.into(),
        kind: kind.into(),
        version: "1.0.0".into(),
        abi_version: 1,
        trust: Trust::Allowed {
            reason: "unsigned metadata".into(),
            setting: "allow_untrusted",
        },
        ephemeral: false,
        provenance: busbar_contract::plugin_rows::Provenance::Directory,
        needs_prompt: NeedLevel::No,
        needs_user: NeedLevel::No,
        settings_schema: None,
    }
}

pub(crate) fn skipped_in(
    file: &str,
    name: &str,
    alias: &str,
    reason: &str,
) -> busbar_contract::plugin_rows::Skipped {
    busbar_contract::plugin_rows::Skipped {
        file: file.into(),
        name: name.into(),
        alias: alias.into(),
        reason: reason.into(),
        code: "unsigned",
    }
}

pub(crate) const UNSIGNED_SKIPPED: &str = "manifest carries no signature; refusing to load an \
     unsigned plugin. Set plugins.trust.allow_untrusted=true to permit unsigned plugins.";

#[cfg(busbar_unit_tests = "c")]
#[test]
fn the_preflight_warns_about_a_malformed_floor() {
    use crate::diagnostics::CONFIG_ANTIDOWNGRADE_FLOOR_INVALID;
    use tracing_subscriber::layer::SubscriberExt as _;
    let mut cfg = crate::config::PluginsCfg::default();
    cfg.min_versions.insert("p".into(), "v1".into());
    let directory = tmp_plugin_dir("malformed-floor-warning");
    let path = directory.join("warnings.log");
    let file = std::fs::File::create(&path).expect("warning capture file");
    let subscriber = tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .without_time()
            .with_level(false)
            .with_target(false)
            .with_ansi(false)
            .with_writer(move || file.try_clone().expect("warning capture writer")),
    );

    tracing::subscriber::with_default(subscriber, || cfg.warn_invalid_floors());
    let captured = std::fs::read_to_string(&path).expect("actual diagnostic output");
    assert!(
        captured.contains(&CONFIG_ANTIDOWNGRADE_FLOOR_INVALID.banner().to_string()),
        "{captured}"
    );
    let _ = std::fs::remove_dir_all(directory);
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn is_real_auth_plugin_ref_exempts_keys_always_and_in_process_modules_only_where_answered() {
    let none: fn(&str) -> bool = |_| false;

    let test_modules: fn(&str) -> bool = |module| module == "test-groups-module";
    assert!(!is_real_auth_plugin_ref(config::KEYS_MODULE, test_modules));
    assert!(!is_real_auth_plugin_ref(config::KEYS_MODULE, none));
    assert!(
        !is_real_auth_plugin_ref("test-groups-module", test_modules),
        "exempt where the build's auth axis answers it in process"
    );
    assert!(
        is_real_auth_plugin_ref("test-groups-module", none),
        "must NOT be exempt where nothing answers it in process - a release config naming it must \
         be treated as a real (and therefore unresolvable) plugin ref, not silently waved through"
    );
    assert!(is_real_auth_plugin_ref("test-idp-double", test_modules));
    assert!(is_real_auth_plugin_ref("test-idp-double", none));
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn auth_scope_caps_are_keyed_by_provider_name_not_module() {
    use crate::config::{AuthCfg, AuthChainEntry};
    let entry = |name: &str, module: &str, cap: Option<&str>| AuthChainEntry {
        name: name.to_string(),
        module: module.to_string(),
        max_admin_scope: cap.map(str::to_string),
        token: None,
        settings: busbar_contract::plugin_settings::Settings::default(),
    };
    let mut auth = AuthCfg::default_none();

    auth.admin_auth = vec![
        entry("corp-sso", "test-idp-double", Some("full")),
        entry("vendor-sso", "test-idp-double", Some("read-only")),
        entry("test-idp-double", "some-other-module", Some("none")),
    ];
    let caps: std::collections::HashMap<String, String> = project_auth_scope_caps(&auth);

    assert_eq!(
        caps.get("corp-sso").map(String::as_str),
        Some("full"),
        "the operator's explicit ceiling must be found under the PROVIDER NAME (module-keying \
         silently floored this to read-only)"
    );
    assert_eq!(
        caps.get("vendor-sso").map(String::as_str),
        Some("read-only"),
        "the sibling provider on the same module keeps its OWN, independent ceiling"
    );
    assert_eq!(
        caps.get("test-idp-double").map(String::as_str),
        Some("none"),
        "the provider actually NAMED `test-idp-double` owns that key — not whichever provider happens to run \
         the `test-idp-double` module (module-keying made a last-writer-wins collision here, handing one \
         provider's ceiling to another)"
    );
    assert_eq!(caps.len(), 3, "one entry per NAMED provider: {caps:?}");
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_plane_the_boot_did_not_open_builds_no_slot_and_is_reported_awaiting_restart() {
    use crate::appbuild::plane_is_open_for_build;
    use crate::state::awaiting_restart_added;
    const SECTION: &str = "pending-red";
    let written = std::collections::BTreeSet::from([SECTION]);
    let unwritten = std::collections::BTreeSet::new();
    let pending = [SECTION];
    assert!(plane_is_open_for_build(false, SECTION, &written, &[]));
    assert!(!plane_is_open_for_build(false, SECTION, &written, &pending));
    assert!(!plane_is_open_for_build(
        false, SECTION, &unwritten, &pending
    ));
    assert!(plane_is_open_for_build(true, SECTION, &unwritten, &pending));
    let pending = vec![SECTION.to_string()];
    assert_eq!(awaiting_restart_added(&pending, &[]), pending);
    assert!(awaiting_restart_added(&pending, &pending).is_empty());
}

#[cfg(busbar_unit_tests = "c")]
#[tokio::test]
async fn a_500_on_the_native_api_root_is_the_frozen_internal_envelope() {
    let resp = fallback_error_response(
        &residual_planes(),
        "/api/v1/admin/info",
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        busbar_contract::protocol::KIND_API_ERROR,
        "internal error",
    );
    assert_eq!(resp.status(), axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    use http_body_util::BodyExt as _;
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v: json::Value = json::parse_value(&bytes).unwrap();
    assert_eq!(v["error"]["code"], "internal", "got {v}");
}

pub(crate) fn frozen_text(key: &str) -> busbar_contract::yaml::Value {
    use busbar_contract::yaml::ValueExt as _;
    let doc: busbar_contract::yaml::Value =
        busbar_contract::yaml::from_str(include_str!("fixtures/frozen_customer_text.yaml"))
            .expect("the frozen-text fixture parses");
    doc.get(key)
        .cloned()
        .unwrap_or_else(|| panic!("the frozen-text fixture has no `{key}`"))
}

pub(crate) fn frozen_str(key: &str) -> String {
    let v = frozen_text(key);
    v.as_text()
        .unwrap_or_else(|| panic!("frozen `{key}` is not a string"))
        .to_string()
}

#[cfg(busbar_unit_tests = "c")]
#[tokio::test]
async fn unknown_ingress_error_envelope_is_core_s_own_and_names_no_dialect() {
    let resp = crate::ingress::ingress_error(
        "no-such-protocol",
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        busbar_contract::protocol::KIND_OVERLOADED,
        "everything is on fire",
    );
    assert_eq!(resp.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        resp.headers().get("x-amzn-requestid").is_none(),
        "an unresolved ingress must not carry a dialect's error headers"
    );
    assert_eq!(
        resp.headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|h| h.to_str().ok()),
        Some("application/json")
    );
    assert_eq!(
        resp.headers().len(),
        1,
        "no dialect attached a header of its own: {:?}",
        resp.headers()
    );
    use http_body_util::BodyExt as _;
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v: json::Value = json::parse_value(&bytes).expect("valid JSON envelope");
    assert_eq!(
        v["error"]["type"],
        busbar_contract::protocol::KIND_OVERLOADED,
        "the kernel's envelope states the agnostic kind verbatim"
    );
    assert_eq!(v["error"]["message"], "everything is on fire");
}

/// ROOT-TERM-CUT (DESIGN-REFINE G1/G2/G4): the models plane's root term. Its block holds what 1.5.5
/// wrote at the root: `models:`, each pool as a top-level entry, `rate_card:` (lanes priced by
/// `units.<class>`) and `fees: { per_request }`.
pub(crate) const POOLS: &str = "pools";

/// The models plane's instance name: the key its section, card and fees are carried under.
pub(crate) const LLM: &str = "models";

/// `grammar` with one admitted plane `instance` whose root term is `pools` (G2: a plane's top-level
/// key is its root term; the instance name stays its identity).
pub(crate) fn with_pools_plane(
    grammar: crate::config::Grammar,
    instance: &str,
) -> crate::config::Grammar {
    use crate::config::grammar::{Item, ItemKind, Standing};
    grammar
        .with_items(vec![Item {
            kind: ItemKind::Section,
            name: instance.to_owned(),
            module: format!("stub-{instance}"),
            image: "linked".to_owned(),
            standing: Standing::Counts,
        }])
        .with_section_keys([(POOLS.to_owned(), instance.to_owned())])
}

/// The grammar of a read that admits only the plane `instance`, keyed `pools:`.
pub(crate) fn pools_grammar(instance: &str) -> crate::config::Grammar {
    with_pools_plane(crate::config::Grammar::empty(), instance)
}

/// The plane `instance` as the provider catalog admits it, keeping its members where the plane
/// declares them in its block (D_UPSTREAM_PATH `/models/*`, D_GROUP_PATH `/*`).
pub(crate) fn pools_plane(
    instance: &str,
    protocols: &[&str],
) -> crate::plane_driver::provider_catalog::ProviderPlane {
    crate::plane_driver::provider_catalog::ProviderPlane {
        instance: instance.to_owned(),
        image: format!("stub-{instance}"),
        protocols: protocols.iter().map(|d| (*d).to_owned()).collect(),
        schema: r#"{"type":"object","additionalProperties":false}"#.into(),
        member_paths: vec!["/models/*".to_owned()],
        group_paths: vec!["/*".to_owned()],
        words: busbar_contract::member_set::MemberSetWords {
            set: "pool",
            sets: "pools",
            member: "model",
            members: "models",
        },
        want_keys: vec!["context_max".into()],
        settings_schema: Some(LLM_SETTINGS_SCHEMA.into()),
        caller_carriers: Vec::new(),
    }
}

/// The llm plane as a described plane row (the fallback plane, root term `pools`, scope kind
/// `pool`, its 1.5.5 nouns): what a test binds when it reads a 1.5.5 limit's `pool:` scope key or
/// pins a refusal in the llm plane's words. Core spells no scope kind of its own; a limit's scope
/// key is a word an admitted plane declares (`config::groups::scope_kinds`).
pub(crate) const LLM_DESCRIBED: crate::test_hooks::member_sets::Described =
    crate::test_hooks::member_sets::Described {
        key: LLM,
        fallback: true,
        root_term: POOLS,
        words: busbar_contract::member_set::MemberSetWords {
            set: "pool",
            sets: "pools",
            member: "model",
            members: "models",
        },
        scope_kinds: &["pool"],
        member_paths: &["/models/*"],
        member_set_paths: &["/*"],
    };

/// Publish the llm plane ([`LLM_DESCRIBED`]) as the process's one registered plane, as a boot that
/// admits plane-llm does: its scope kind `pool` is then a limit's scope key.
pub(crate) fn bind_llm_plane() {
    bind_llm_plane_as(LLM);
}

/// [`bind_llm_plane`] under the plane instance `instance`: for a test whose seat is the models plane
/// under its own instance name (so the seat declares the scope kind `pool`).
pub(crate) fn bind_llm_plane_as(instance: &'static str) {
    crate::test_hooks::member_sets::bind(&[crate::test_hooks::member_sets::Described {
        key: instance,
        ..LLM_DESCRIBED
    }]);
}

/// The llm plane's member-set facts as plane-llm states them: members at `/models/*`, member sets
/// at `/*`, its nouns and its want key.
pub(crate) const LLM_SETS: crate::config::member_sets::MemberSetDecl<'static> =
    crate::config::member_sets::MemberSetDecl {
        instance: LLM,
        root_term: POOLS,
        member_paths: &["/models/*"],
        set_paths: &["/*"],
        scope_kinds: &["pool"],
        words: busbar_contract::member_set::MemberSetWords {
            set: "pool",
            sets: "pools",
            member: "model",
            members: "models",
        },
        want_keys: &["context_max"],
    };

/// One member set written as `yaml`, read by the one reader in the llm plane's words (its schema
/// owns `reasoning` on a set member). An entry that writes no `members` reads as an empty set.
pub(crate) fn read_pool(yaml: &str) -> Result<crate::config::member_sets::MemberSetCfg, String> {
    use busbar_contract::yaml::{Value, ValueExt as _};
    let mut entry: Value = busbar_contract::yaml::from_str(yaml).map_err(|why| why.to_string())?;
    if entry.is_null() {
        entry = Value::Map(Vec::new());
    }
    if let Some(pairs) = entry.as_mapping_mut() {
        if !pairs.iter().any(|(key, _)| key.as_str() == Some("members")) {
            pairs.push((Value::from("members"), Value::Null));
        }
    }
    let block = Value::Map(vec![(Value::from("p"), entry)]);
    crate::config::member_sets::read_sets(&block, &LLM_SETS, &|key: &str| key == "reasoning")
        .map_err(|why| why.join("\n"))
        .and_then(|mut sets| sets.remove("p").ok_or_else(|| "no member set".to_owned()))
}

/// One member of a member set written as `yaml`, read by the one reader in the llm plane's words.
pub(crate) fn read_pool_member(
    yaml: &str,
) -> Result<crate::config::member_sets::MemberRef, String> {
    use busbar_contract::yaml::Value;
    let member: Value = busbar_contract::yaml::from_str(yaml).map_err(|why| why.to_string())?;
    let set = Value::Map(vec![(Value::from("members"), Value::Array(vec![member]))]);
    let block = Value::Map(vec![(Value::from("p"), set)]);
    crate::config::member_sets::read_sets(&block, &LLM_SETS, &|key: &str| key == "reasoning")
        .map_err(|why| why.join("\n"))
        .and_then(|mut sets| {
            sets.remove("p")
                .and_then(|set| set.members.into_iter().next())
                .ok_or_else(|| "no member".to_owned())
        })
}

/// The models plane's block as `deploy` carries it (its section, core's words lifted off).
pub(crate) fn pools_block(deploy: &crate::config::DeployCfg) -> busbar_contract::yaml::Value {
    deploy
        .door_sections()
        .remove(LLM)
        .expect("the document writes the models plane's `pools:` block")
}

/// The member keys the llm plane's schema owns on a model.
pub(crate) const LLM_MEMBER_KEYS: [&str; 4] = [
    "upstream_model",
    "default_max_tokens",
    "reasoning",
    "prompt_caching",
];

/// The member `name` of the llm plane's block, read by the one member reader in its words.
pub(crate) fn pools_model(
    deploy: &crate::config::DeployCfg,
    name: &str,
) -> crate::config::member_sets::MemberCfg {
    crate::config::member_sets::read_members(&pools_block(deploy), &LLM_SETS, &|key: &str| {
        LLM_MEMBER_KEYS.contains(&key)
    })
    .unwrap_or_else(|why| panic!("the one member reader reads the block: {why:?}"))
    .remove(name)
    .unwrap_or_else(|| panic!("`pools.models.{name}` is written"))
}

/// The llm plane's settings schema, as much of it as says which member keys are the plane's own: a
/// model owns `upstream_model` (its far-end name), `default_max_tokens`, `reasoning` and
/// `prompt_caching`; a pool member owns `reasoning`.
const LLM_SETTINGS_SCHEMA: &str = r##"{"$defs":{"set":{"properties":{"members":{"items":{"properties":{"reasoning":{}}}}}}},"properties":{"models":{"additionalProperties":{"properties":{"upstream_model":{"x-busbar-role":"upstream-name"},"default_max_tokens":{},"reasoning":{},"prompt_caching":{}}}},"pools":{"additionalProperties":{"$ref":"#/$defs/set"}}},"additionalProperties":{"$ref":"#/$defs/set"}}"##;

/// `telemetry.response_headers`' security headers on one answer's head: HSTS only over TLS
/// (RFC 6797 §7.2) with the configured directives, `nosniff` on every answer, neither replacing a
/// header the answer already carries, each switchable off, and a `101` handover left alone.
#[cfg(busbar_unit_tests = "c")]
#[test]
fn security_headers_stamp_hsts_over_tls_only_and_never_replace_an_answers_own() {
    use crate::config::ResponseHeadersCfg;
    use crate::router::SecurityHeaders;
    use axum::http::{HeaderMap, HeaderValue, StatusCode};

    let stamped = |policy: &SecurityHeaders, status: StatusCode, tls: bool, given: HeaderMap| {
        let mut headers = given;
        policy.stamp(status, &mut headers, tls);
        headers
    };
    let defaults = SecurityHeaders::of(&ResponseHeadersCfg::default());

    let tls = stamped(&defaults, StatusCode::NOT_FOUND, true, HeaderMap::new());
    assert_eq!(tls["strict-transport-security"], "max-age=31536000");
    assert_eq!(tls["x-content-type-options"], "nosniff");
    assert_eq!(tls.len(), 2, "{tls:?}");

    let plain = stamped(&defaults, StatusCode::OK, false, HeaderMap::new());
    assert!(
        plain.get("strict-transport-security").is_none(),
        "{plain:?}"
    );
    assert_eq!(plain["x-content-type-options"], "nosniff");

    let mut own = HeaderMap::new();
    own.insert(
        "strict-transport-security",
        HeaderValue::from_static("max-age=5"),
    );
    own.insert(
        "x-content-type-options",
        HeaderValue::from_static("upstream"),
    );
    let kept = stamped(&defaults, StatusCode::OK, true, own);
    assert_eq!(kept["strict-transport-security"], "max-age=5");
    assert_eq!(kept["x-content-type-options"], "upstream");
    assert_eq!(
        kept.len(),
        2,
        "nothing is appended beside an answer's own: {kept:?}"
    );

    let upgrade = stamped(
        &defaults,
        StatusCode::SWITCHING_PROTOCOLS,
        true,
        HeaderMap::new(),
    );
    assert!(upgrade.is_empty(), "{upgrade:?}");

    let cfg: ResponseHeadersCfg = busbar_contract::yaml::from_str(
        "strict_transport_security: { max_age: 63072000, include_subdomains: true, preload: true }",
    )
    .unwrap();
    let tuned = stamped(
        &SecurityHeaders::of(&cfg),
        StatusCode::OK,
        true,
        HeaderMap::new(),
    );
    assert_eq!(
        tuned["strict-transport-security"],
        "max-age=63072000; includeSubDomains; preload"
    );
    let cfg: ResponseHeadersCfg =
        busbar_contract::yaml::from_str("strict_transport_security: { max_age: 0, preload: true }")
            .unwrap();
    let forget = stamped(
        &SecurityHeaders::of(&cfg),
        StatusCode::OK,
        true,
        HeaderMap::new(),
    );
    assert_eq!(forget["strict-transport-security"], "max-age=0; preload");
    let cfg: ResponseHeadersCfg = busbar_contract::yaml::from_str(&format!(
        "strict_transport_security: {{ max_age: {}, include_subdomains: true, preload: true }}",
        u64::MAX
    ))
    .unwrap();
    let widest = stamped(
        &SecurityHeaders::of(&cfg),
        StatusCode::OK,
        true,
        HeaderMap::new(),
    );
    assert_eq!(
        widest["strict-transport-security"],
        format!("max-age={}; includeSubDomains; preload", u64::MAX).as_str(),
        "the longest value fits the fixed buffer"
    );

    let cfg: ResponseHeadersCfg = busbar_contract::yaml::from_str(
        "strict_transport_security: { enabled: false }\ncontent_type_options: false",
    )
    .unwrap();
    let off = stamped(
        &SecurityHeaders::of(&cfg),
        StatusCode::OK,
        true,
        HeaderMap::new(),
    );
    assert!(off.is_empty(), "both switched off send nothing: {off:?}");
}

/// The text of every event the thread logged, `name=value` per field, with its level.
#[derive(Clone, Default)]
struct Boot(std::sync::Arc<std::sync::Mutex<Vec<(tracing::Level, String)>>>);

struct BootFields<'a>(&'a mut String);

impl tracing::field::Visit for BootFields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        let _ = write!(self.0, " {}={:?}", field.name(), value);
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Boot {
    fn on_event(&self, e: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let mut line = String::new();
        e.record(&mut BootFields(&mut line));
        self.0.lock().unwrap().push((*e.metadata().level(), line));
    }
}

fn boot_log() -> (Boot, tracing::subscriber::DefaultGuard) {
    use tracing_subscriber::layer::SubscriberExt as _;
    let boot = Boot::default();
    let guard = tracing::subscriber::set_default(tracing_subscriber::registry().with(boot.clone()));
    (boot, guard)
}

/// BUSBAR-8017: durable keys that the running auth chain does not verify are announced at ERROR
/// with the code and the key count; with `keys` in the chain, an empty store or an ephemeral
/// store nothing is.
#[cfg(busbar_unit_tests = "c")]
#[test]
fn inert_durable_keys_are_announced_at_error_with_busbar_8017_and_only_then() {
    let (boot, _guard) = boot_log();
    for (durable, keys, in_chain) in [(true, 3, true), (true, 0, false), (false, 5, false)] {
        assert!(!crate::appbuild::announce_inert_durable_keys(
            durable, keys, in_chain
        ));
    }
    assert!(
        boot.0.lock().unwrap().is_empty(),
        "{:?}",
        boot.0.lock().unwrap()
    );
    assert!(crate::appbuild::announce_inert_durable_keys(true, 3, false));
    let lines = boot.0.lock().unwrap().clone();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].0, tracing::Level::ERROR);
    assert!(
        lines[0].1.contains("diag=BUSBAR-8017") && lines[0].1.contains("3 key"),
        "{}",
        lines[0].1
    );
}

/// BUSBAR-8015: store settings holding a secret reference that does not resolve warn (not fail)
/// with the code, the store module and the error; settings that resolve warn nothing.
#[cfg(busbar_unit_tests = "c")]
#[test]
fn store_settings_with_an_unresolvable_secret_ref_warn_busbar_8015_and_resolvable_ones_do_not() {
    use crate::config::secret::{fixed_reference, fixed_value, SecretResolver};
    use busbar_contract::json;
    let (boot, _guard) = boot_log();
    let var = format!("BUSBAR_STORE_8015_{}", std::process::id());
    let settings = |reference: &str| {
        let credential =
            json::to_value(&fixed_reference(reference).authoring(&crate::seal::acquire())).unwrap();
        json::from_value::<busbar_contract::plugin_settings::Settings>(&json::json!({
            "credential": credential,
        }))
        .expect("the fixture store settings are an object")
    };
    let declared = vec!["credential".to_string()];
    assert!(!crate::appbuild::warn_unresolved_store_settings(
        &settings(&var),
        &declared,
        &[],
        "store-8015",
        &fixed_value(&var, b"value"),
    ));
    // A reference that resolves logs its INFO line (plugin_settings: "resolved as a SECRET
    // REFERENCE"), never a warning and never BUSBAR-8015.
    {
        let mut heard = boot.0.lock().unwrap();
        assert!(
            !heard.iter().any(|(level, line)| {
                *level == tracing::Level::WARN
                    || *level == tracing::Level::ERROR
                    || line.contains("BUSBAR-8015")
            }),
            "{heard:?}"
        );
        heard.clear();
    }
    assert!(crate::appbuild::warn_unresolved_store_settings(
        &settings(&var),
        &declared,
        &[],
        "store-8015",
        &SecretResolver::builtins_only(),
    ));
    let lines = boot.0.lock().unwrap().clone();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].0, tracing::Level::WARN);
    assert!(
        lines[0].1.contains("diag=BUSBAR-8015")
            && lines[0].1.contains("store-8015")
            && lines[0].1.contains("credential"),
        "{}",
        lines[0].1
    );
}

/// A request that dispatched no upstream call records `u64::MAX` as its round trip: only that value reads as
/// none (its `Server-Timing` is the whole time), and the largest value below it is a real round trip.
#[cfg(busbar_unit_tests = "c")]
#[test]
fn only_u64_max_reads_as_no_upstream_round_trip() {
    assert_eq!(NO_UPSTREAM_RTT, u64::MAX);
    assert!((server_timing_dur_ms(57, u64::MAX) - 0.057).abs() < 1e-9);
    assert_eq!(
        server_timing_dur_ms(57, u64::MAX - 1),
        0.0,
        "u64::MAX - 1 is a real round trip, longer than the whole time"
    );
}

/// ERR-R_EXPIRED-text: an expired credential answers 401 with code R_EXPIRED and core's own text
/// "the credential has expired", whether an auth image reports its kind code EXPIRED or the generic
/// R_EXPIRED, and whether core decides it itself. With no operator override that text is the
/// answer, never the plugin's words.
#[test]
fn an_expired_credential_answers_401_with_the_credential_has_expired() {
    use crate::refusal::{CoreRefusals, RefusalMap as _};
    use busbar_plugin_sdk::fail::refused::R_EXPIRED;
    use busbar_plugin_sdk::kinds::auth::auth::EXPIRED;
    let map = CoreRefusals::new();
    for r in [
        map.for_auth(1, EXPIRED),
        map.for_auth(1, R_EXPIRED),
        map.for_core(1, R_EXPIRED),
    ] {
        assert_eq!(
            (r.status, r.code, &*r.text),
            (401, R_EXPIRED, "the credential has expired"),
            "{r:?}"
        );
    }
    // The operator's per-route text replaces core's on that route only.
    let mut own = CoreRefusals::new();
    own.set_text(7, R_EXPIRED, "sign in again");
    assert_eq!(&*own.for_auth(7, EXPIRED).text, "sign in again");
    assert_eq!(
        &*own.for_auth(1, EXPIRED).text,
        "the credential has expired"
    );
}
