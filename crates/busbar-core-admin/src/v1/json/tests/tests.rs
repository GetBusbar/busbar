// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

async fn parts(resp: Response) -> (StatusCode, String, serde_json::Value) {
    let status = resp.status();
    let ct = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    use http_body_util::BodyExt;
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes).expect("body is JSON");
    (status, ct, body)
}

#[tokio::test]
async fn err_json_uses_stable_envelope() {
    let (status, ct, body) = parts(err_json(&AdminError::not_found("hook"))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(ct, busbar_contract::protocol::APPLICATION_JSON);
    assert_eq!(body["error"]["code"], "not_found");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|m| !m.is_empty()),
        "message is human text, never empty"
    );
    assert_eq!(
        body["error"].as_object().unwrap().len(),
        6,
        "the envelope is code, reason, message, request_id, retryable and details (ADMIN-API-1.6 section 1.2)"
    );
}

#[tokio::test]
async fn ok_json_serializes_view_with_given_status() {
    #[derive(Serialize)]
    struct View {
        name: &'static str,
        n: u32,
    }
    let (status, ct, body) = parts(ok_json(StatusCode::CREATED, &View { name: "x", n: 7 })).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(ct, busbar_contract::protocol::APPLICATION_JSON);
    assert_eq!(body, json!({"name": "x", "n": 7}));
}

#[tokio::test]
async fn respond_maps_ok_and_err() {
    let ok: Result<serde_json::Value, AdminError> = Ok(json!({"ok": true}));
    let (status, _, body) = parts(respond(StatusCode::OK, ok)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], true);

    let err: Result<serde_json::Value, AdminError> = Err(AdminError::RateLimited);
    let (status, _, body) = parts(respond(StatusCode::OK, err)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"]["code"], "rate_limited");
}

#[test]
fn err_kind_bridges_every_admin_error_variant() {
    use crate::v1::contract::taxonomy::{err_kind_of, ErrKind};
    let declarable = [
        (AdminError::not_found(""), ErrKind::NotFound),
        (AdminError::Validation(String::new()), ErrKind::Validation),
        (
            AdminError::VersionConflict(String::new()),
            ErrKind::VersionConflict,
        ),
        (AdminError::Conflict(String::new()), ErrKind::Conflict),
        (
            AdminError::Forbidden {
                needed: crate::v1::contract::Scope::Full,
            },
            ErrKind::Forbidden,
        ),
    ];
    for (e, kind) in declarable {
        assert_eq!(err_kind_of(&e), Some(kind), "{e:?} lost its ErrKind");
        assert_eq!(
            kind.code(),
            e.code(),
            "{kind:?} code drifted from AdminError"
        );
        assert_eq!(
            kind.status(),
            e.http_status(),
            "{kind:?} status drifted from AdminError"
        );
    }

    for e in [
        AdminError::Unauthorized,
        AdminError::MethodNotAllowed,
        AdminError::RateLimited,
        AdminError::Internal,
    ] {
        assert_eq!(
            err_kind_of(&e),
            None,
            "{e:?} is algorithmic — declaring it per endpoint would be noise AND a drift vector"
        );
    }
}

#[test]
fn the_restart_note_keeps_the_route_sentence_and_names_a_pending_plane() {
    let routes = vec!["/metrics".to_string()];
    let planes = vec!["pending-red".to_string()];
    assert_eq!(named_map::restart_note(&[], &[]), None);
    let route_only = named_map::restart_note(&routes, &[]).expect("a route is pending");
    assert_eq!(
        route_only,
        "stored and applied, EXCEPT the newly declared route(s) /metrics — each plugin route path \
         is registered on the HTTP router once, at process start, and a config apply swaps only \
         the config snapshot, so a route that did not exist at boot keeps answering 404 until the \
         next RESTART (removing one, by contrast, takes effect immediately)"
    );
    let plane_only = named_map::restart_note(&[], &planes).expect("a plane is pending");
    assert!(plane_only.contains("pending-red") && plane_only.contains("RESTART"));
    assert!(!plane_only.contains("/metrics"));
    assert_eq!(
        named_map::restart_note(&routes, &planes),
        Some(format!("{route_only}; {plane_only}"))
    );
}

async fn worker_was_free_during<Fut: std::future::Future<Output = Response>>(
    served: Fut,
) -> (bool, Response) {
    let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ran_during = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sibling = {
        let finished = Arc::clone(&finished);
        let ran_during = Arc::clone(&ran_during);
        tokio::spawn(async move {
            let during = !finished.load(std::sync::atomic::Ordering::SeqCst);
            ran_during.store(during, std::sync::atomic::Ordering::SeqCst);
        })
    };
    let resp = served.await;
    finished.store(true, std::sync::atomic::Ordering::SeqCst);
    sibling.await.expect("the sibling task runs");
    (ran_during.load(std::sync::atomic::Ordering::SeqCst), resp)
}

#[tokio::test(flavor = "current_thread")]
async fn openapi_builds_the_served_document_off_the_async_worker() {
    let (free, resp) = worker_was_free_during(super::handlers::render_openapi()).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        free,
        "GET openapi.json built the document on the async worker"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn openapi_serves_the_one_document_unfiltered() {
    let resp = super::handlers::render_openapi().await;
    assert_eq!(resp.status(), StatusCode::OK);
    use http_body_util::BodyExt;
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        std::str::from_utf8(&bytes).unwrap(),
        super::handlers::openapi_json(),
        "the served document is the generated one, byte for byte"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn openapi_is_answered_with_1_5_5s_head() {
    let resp = super::handlers::committed_openapi_response(super::handlers::openapi_json());
    assert_eq!(resp.status(), StatusCode::OK);
    let names: Vec<&str> = resp.headers().keys().map(|k| k.as_str()).collect();
    assert_eq!(names, ["content-type"], "{:?}", resp.headers());
    assert_eq!(
        resp.headers()[axum::http::header::CONTENT_TYPE],
        busbar_contract::protocol::APPLICATION_JSON
    );
}

/// With no document installed (this test binary installs none: the default distribution installs
/// its own), core-admin serves its kind-level document: valid OpenAPI 3.1 stating only core's own
/// `info` block, with no operation, no schema and none of a composition's words.
#[tokio::test(flavor = "current_thread")]
async fn openapi_with_no_document_installed_serves_the_kind_level_document() {
    assert!(
        !super::handlers::openapi_installed(),
        "core-admin's own tests install no admin API document"
    );
    let resp = super::handlers::render_openapi().await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()[axum::http::header::CONTENT_TYPE],
        busbar_contract::protocol::APPLICATION_JSON
    );
    use http_body_util::BodyExt;
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let doc: serde_json::Value =
        serde_json::from_slice(&bytes).expect("the kind-level document is JSON");
    assert_eq!(doc["openapi"], "3.1.0");
    assert_eq!(doc["info"]["title"], "Busbar Admin API");
    assert_eq!(doc["info"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(doc["paths"], json!({}), "core alone documents no operation");
    assert_eq!(doc["components"]["schemas"], json!({}), "nor any schema");
    let text = std::str::from_utf8(&bytes)
        .expect("the document is UTF-8")
        .to_ascii_lowercase();
    for word in ["pool", "pools", "model", "models"] {
        assert!(
            !text.contains(word),
            "the kind-level document names `{word}`: {text}"
        );
    }
}

thread_local! {
    /// Set on whichever thread resolved the trust policy for the inspect below.
    static TRUST_RESOLVED_HERE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[tokio::test(flavor = "current_thread")]
async fn inspect_plugin_unpacks_the_candidate_off_the_async_worker() {
    TRUST_RESOLVED_HERE.with(|here| here.set(false));
    let resp = super::handlers::inspect_candidate(|| {
        TRUST_RESOLVED_HERE.with(|here| here.set(true));
        Err(AdminError::Validation("the marking root refuses".into()))
    })
    .await;
    let (status, _, body) = parts(resp).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["message"], "the marking root refuses");
    assert!(
        !TRUST_RESOLVED_HERE.with(std::cell::Cell::get),
        "the plugin inspect ran on the async worker"
    );
}

/// The message of a refused admin body decode, after checking it is the 400 `invalid_request`
/// envelope.
async fn bad_body_message<T: serde::de::DeserializeOwned>(body: &[u8], what: &str) -> String {
    let Err(err) = json_body::<T>(body, what) else {
        panic!("a malformed {what} body must be refused");
    };
    let (status, _, body) = parts(*err).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "invalid_request");
    body["error"]["message"]
        .as_str()
        .expect("the refusal carries a message")
        .to_string()
}

#[tokio::test]
async fn bad_body_refusal_names_the_missing_field_and_position() {
    let message =
        bad_body_message::<super::handlers::RegisterGroupReq>(br#"{"name":"oracle-bad"}"#, "group")
            .await;
    assert_eq!(
        message,
        "malformed group body: missing field `config` at line 1 column 21"
    );
}

#[tokio::test]
async fn bad_body_refusal_keeps_the_type_and_drops_the_value() {
    let message =
        bad_body_message::<super::handlers::RollbackReq>(br#"{"version":"zero"}"#, "rollback")
            .await;
    assert_eq!(
        message,
        "malformed rollback body: invalid type: string (values not echoed), expected u64 at line 1 \
         column 17"
    );
    assert!(
        !message.contains("zero"),
        "the value is not echoed: {message}"
    );
}

/// A data error built the way a `Deserialize` impl raises it (no position: line 0).
fn custom_error(message: &str) -> serde_json::Error {
    <serde_json::Error as serde::de::Error>::custom(message)
}

#[test]
fn describe_body_error_renders_every_serde_form() {
    use serde::de::{Error as _, Unexpected};

    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Need {
        a: u64,
    }
    #[derive(Debug, PartialEq, serde::Deserialize)]
    enum Mode {
        Own,
        Passthrough,
    }
    let long = "k".repeat(100);
    let over_cap = "k".repeat(65);
    let at_cap = "k".repeat(64);
    // The well-formed bodies decode: the shapes the error forms below are rendered against.
    assert_eq!(serde_json::from_slice::<Need>(br#"{"a":7}"#).unwrap().a, 7);
    assert_eq!(
        serde_json::from_slice::<Mode>(br#""Own""#).unwrap(),
        Mode::Own
    );
    assert_eq!(
        serde_json::from_slice::<Mode>(br#""Passthrough""#).unwrap(),
        Mode::Passthrough
    );

    // Kept verbatim, with the position: missing field, duplicate field, short unknown field,
    // invalid length, syntax and EOF.
    for (body, head) in [
        (r#"{}"#.to_string(), "missing field `a`"),
        (r#"{"a":1,"a":2}"#.to_string(), "duplicate field `a`"),
        (
            r#"{"zz":1}"#.to_string(),
            "unknown field `zz`, expected `a`",
        ),
        (r#"{"a":1"#.to_string(), "EOF while parsing an object"),
        (r#"{"a":1}x"#.to_string(), "trailing characters"),
        (r#"{"a":}"#.to_string(), "expected value"),
    ] {
        let e = serde_json::from_slice::<Need>(body.as_bytes()).unwrap_err();
        assert!(e.to_string().starts_with(head), "{body}: {e}");
        assert!(e.to_string().contains(" at line 1 column "), "{body}: {e}");
        assert_eq!(describe_body_error(&e), e.to_string(), "{body}");
    }
    let e = serde_json::from_slice::<(u8, u8)>(b"[1]").unwrap_err();
    assert!(
        e.to_string().starts_with("invalid length 1, expected"),
        "{e}"
    );
    assert_eq!(describe_body_error(&e), e.to_string());

    // Unknown field over 64 bytes: the name is dropped, the expected list and position kept.
    let body = format!(r#"{{"{long}":1}}"#);
    let e = serde_json::from_slice::<Need>(body.as_bytes()).unwrap_err();
    let rendered = describe_body_error(&e);
    assert!(
        rendered.starts_with(
            "unknown field (name over 64 bytes, not echoed), expected `a` at line 1 column "
        ),
        "{rendered}"
    );
    assert!(!rendered.contains(&over_cap), "{rendered}");

    // Key-name forms at and over the cap, from the authored copies (no position).
    for (message, want) in [
        (
            format!("unknown field `{long}`, there are no fields"),
            "unknown field (name over 64 bytes, not echoed), there are no fields".to_string(),
        ),
        (
            format!("unknown field `{at_cap}`, there are no fields"),
            format!("unknown field `{at_cap}`, there are no fields"),
        ),
        (
            format!("duplicate field `{long}`"),
            "duplicate field (name over 64 bytes, not echoed)".to_string(),
        ),
        (
            format!("duplicate field `{at_cap}`"),
            format!("duplicate field `{at_cap}`"),
        ),
        (
            format!("duplicate entry with key \"{long}\""),
            "duplicate entry with key (name over 64 bytes, not echoed)".to_string(),
        ),
        (
            format!("duplicate entry with key \"{at_cap}\""),
            format!("duplicate entry with key \"{at_cap}\""),
        ),
    ] {
        assert_eq!(describe_body_error(&custom_error(&message)), want);
    }

    // Unknown variant: the variant is a value.
    let e = serde_json::from_slice::<Mode>(br#""sk-secret""#).unwrap_err();
    let rendered = describe_body_error(&e);
    assert!(
        rendered.starts_with(
            "unknown variant (values not echoed), expected `Own` or `Passthrough` at line 1 column "
        ),
        "{rendered}"
    );
    assert!(!rendered.contains("sk-secret"), "{rendered}");
    assert_eq!(
        describe_body_error(&serde_json::Error::unknown_variant("sk-x", &[])),
        "unknown variant (values not echoed), there are no variants"
    );

    // Invalid type and invalid value: every value kind keeps only its kind word, every value-free
    // kind is kept, anything else is fully redacted.
    let value_kinds = [
        (
            Unexpected::Str("sk-x, expected y"),
            "string (values not echoed)",
        ),
        (Unexpected::Unsigned(7), "integer (values not echoed)"),
        (Unexpected::Signed(-7), "integer (values not echoed)"),
        (Unexpected::Float(1.5), "floating point (values not echoed)"),
        (Unexpected::Bool(true), "boolean (values not echoed)"),
        (Unexpected::Char('q'), "character (values not echoed)"),
        (Unexpected::Other("sk-other"), "(values not echoed)"),
        (Unexpected::Bytes(b"sk"), "byte array"),
        // serde_json renders `Unexpected::Unit` as JSON's own word, `null`, not serde's `unit value`.
        (Unexpected::Unit, "null"),
        (Unexpected::Option, "Option value"),
        (Unexpected::NewtypeStruct, "newtype struct"),
        (Unexpected::Seq, "sequence"),
        (Unexpected::Map, "map"),
        (Unexpected::Enum, "enum"),
        (Unexpected::UnitVariant, "unit variant"),
        (Unexpected::NewtypeVariant, "newtype variant"),
        (Unexpected::TupleVariant, "tuple variant"),
        (Unexpected::StructVariant, "struct variant"),
        (Unexpected::Other("null"), "null"),
    ];
    for (unexpected, want) in value_kinds {
        let e = serde_json::Error::invalid_type(unexpected, &"a map");
        assert_eq!(
            describe_body_error(&e),
            format!("invalid type: {want}, expected a map")
        );
        let e = serde_json::Error::invalid_value(unexpected, &"a map");
        assert_eq!(
            describe_body_error(&e),
            format!("invalid value: {want}, expected a map")
        );
    }
    // No `, expected ` after the marker: the whole rest is dropped.
    assert_eq!(
        describe_body_error(&custom_error("invalid type: sk-secret")),
        "invalid type: (values not echoed)"
    );

    // Real admin bodies at the formerly raw sites: the value goes, the type and position stay.
    for (e, expected, value) in [
        (
            serde_json::from_slice::<super::handlers::RestartReq>(br#"{"confirm":"yes"}"#)
                .err()
                .expect("a string confirm is refused"),
            "expected a boolean",
            "yes",
        ),
        (
            serde_json::from_slice::<super::handlers::PutAuthBody>(
                br#"{"admin_auth":"admin-tokens"}"#,
            )
            .err()
            .expect("a string admin_auth is refused"),
            "expected a sequence",
            "admin-tokens",
        ),
    ] {
        let rendered = describe_body_error(&e);
        assert!(
            rendered.starts_with("invalid type: string (values not echoed), "),
            "{rendered}"
        );
        assert!(rendered.contains(expected), "{rendered}");
        assert!(rendered.contains(" at line 1 column "), "{rendered}");
        assert!(!rendered.contains(value), "{rendered}");
    }

    // Authored custom text passes as written.
    let authored = "plugin settings must be an object (values not echoed)";
    assert_eq!(describe_body_error(&custom_error(authored)), authored);

    // Trust boundary (i): a nested serde error behind an authored `<path>: ` prefix keeps the
    // prefix and drops the value, even when the value contains `, expected `.
    let rendered = describe_body_error(&custom_error(
        "plane.rate_card: invalid type: string \"sk-x, expected y\", expected a map",
    ));
    assert_eq!(
        rendered,
        "plane.rate_card: invalid type: string (values not echoed), expected a map"
    );
    assert!(!rendered.contains("sk-x"), "{rendered}");
    let rendered = describe_body_error(&custom_error(
        "the reserved `x.hooks:` all-x attach must be a list of hook names: invalid type: string \
         \"sk-x\", expected a sequence",
    ));
    assert_eq!(
        rendered,
        "the reserved `x.hooks:` all-x attach must be a list of hook names: invalid type: string \
         (values not echoed), expected a sequence"
    );
    assert!(!rendered.contains("sk-x"), "{rendered}");

    // Trust boundary (ii): authored text that names a caller word passes byte for byte.
    let e = custom_error(
        "on_error keyword 'zzz-word' is not one of the reserved terminals (nothing | weighted | \
         reject | first)",
    );
    assert_eq!(describe_body_error(&e), e.to_string());

    // Trust boundary (iii): the real config-apply decode of a named hook leaves today's text.
    let e = serde_json::from_value::<busbar_kernel::config::HookDefCfg>(
        serde_json::json!({"module":"m","on_error":"zzz-word"}),
    )
    .unwrap_err();
    assert_eq!(describe_body_error(&e), e.to_string());
    assert!(
        e.to_string()
            .starts_with("on_error keyword 'zzz-word' is not one of the reserved terminals"),
        "{e}"
    );
}

#[tokio::test]
async fn admin_body_refusals_from_hooks_and_groups_do_not_reach_keyword_deserializers() {
    assert!(
        json_body::<super::handlers::RegisterHookReq>(
            br#"{"name":"h","config":{"kind":"gate","module":"m","on_error":"zzz-word"}}"#,
            "hook",
        )
        .is_ok(),
        "a hook's on_error is a plain name at this site; validation checks it later"
    );
    let message = bad_body_message::<super::handlers::RegisterGroupReq>(
        br#"{"name":"g","config":{"on_exhausted":"zzz-word"}}"#,
        "group",
    )
    .await;
    assert!(
        message.starts_with("malformed group body: unknown field `on_exhausted`, expected"),
        "{message}"
    );
    assert!(!message.contains("zzz-word"), "{message}");
}

#[tokio::test]
async fn config_body_provider_key_echoes_are_capped() {
    let p = r#"{"protocol":"openai","base_url":"https://x"}"#;
    let long = "k".repeat(100);
    let over_cap = "k".repeat(65);
    for (body, head, capped) in [
        (
            format!(r#"{{"config":{{}},"providers":{{"k1":{p},"k1":{p}}}}}"#),
            "malformed config body: duplicate entry with key \"k1\" at line 1 column ",
            false,
        ),
        (
            format!(r#"{{"config":{{}},"providers":{{"{long}":{p},"{long}":{p}}}}}"#),
            "malformed config body: duplicate entry with key (name over 64 bytes, not echoed) at \
             line 1 column ",
            true,
        ),
        (
            r#"{"config":{},"providers":{"p":{"k1":1,"k1":2}}}"#.to_string(),
            "malformed config body: duplicate field `k1` at line 1 column ",
            false,
        ),
        (
            format!(r#"{{"config":{{}},"providers":{{"p":{{"{long}":1,"{long}":2}}}}}}"#),
            "malformed config body: duplicate field (name over 64 bytes, not echoed) at line 1 \
             column ",
            true,
        ),
    ] {
        let message =
            bad_body_message::<super::handlers::ValidateConfigReq>(body.as_bytes(), "config").await;
        assert!(message.starts_with(head), "{body}: {message}");
        if capped {
            assert!(!message.contains(&over_cap), "{message}");
        }
    }
}

#[test]
fn admin_decode_errors_go_through_the_renderer() {
    const RAW_FORMS: &[&str] = &[
        "body: {e}",
        "patch: {e}",
        "invalid body: {e}",
        "definition body: {e}",
    ];
    for (file, text) in [
        ("handlers.rs", include_str!("../handlers.rs")),
        ("named_map.rs", include_str!("../named_map.rs")),
        ("mod.rs", include_str!("../mod.rs")),
    ] {
        for (n, line) in text.lines().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            for form in RAW_FORMS {
                assert!(
                    !line.contains(form),
                    "{file}:{}: a decode refusal formats the raw serde error; route it through \
                     describe_body_error: {line}",
                    n + 1
                );
            }
        }
    }
    let mod_rs = include_str!("../mod.rs");
    let start = mod_rs
        .find("fn json_body<")
        .expect("json_body is defined in json/mod.rs");
    let end = mod_rs[start..]
        .find("\n}\n")
        .map(|i| start + i)
        .expect("json_body has a body");
    assert!(
        mod_rs[start..end].contains("describe_body_error(&e)"),
        "json_body must render its decode error through describe_body_error"
    );
}

fn if_match(value: &str) -> axum::http::HeaderMap {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        axum::http::header::IF_MATCH,
        axum::http::HeaderValue::from_str(value).unwrap(),
    );
    headers
}

/// `POST /restart` takes the generation ETag every config write takes, and still takes the bare
/// quoted `config_version` it took first.
#[test]
fn restart_if_match_takes_the_generation_etag_and_the_version_form() {
    let etag = "\"dep_0123456789abcdef0123456789abcdef.42\"";
    assert_eq!(
        RestartIfMatch::read(&if_match(etag)).unwrap(),
        Some(RestartIfMatch::Generation(etag.to_string()))
    );
    assert_eq!(
        RestartIfMatch::read(&if_match(&format!("W/{etag}"))).unwrap(),
        Some(RestartIfMatch::Generation(etag.to_string())),
        "a weak prefix compares as the config writes compare it"
    );
    assert_eq!(
        RestartIfMatch::read(&if_match("\"7\"")).unwrap(),
        Some(RestartIfMatch::Version(7))
    );
    assert_eq!(RestartIfMatch::read(&if_match("*")).unwrap(), None);
    assert_eq!(
        RestartIfMatch::read(&axum::http::HeaderMap::new()).unwrap(),
        None
    );
}

#[tokio::test]
async fn malformed_if_match_names_the_generation_etag() {
    for value in ["7", "\"\"", "dep_0123456789abcdef0123456789abcdef.42"] {
        let refused = RestartIfMatch::read(&if_match(value)).expect_err(value);
        let (status, _, body) = parts(*refused).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
        assert_eq!(body["error"]["reason"], "malformed_if_match", "{value}");
        let message = body["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("<deployment_id>.<config_generation>"),
            "{value}: {message}"
        );
    }
    let mut headers = if_match("not-a-tag");
    let refused = if_match_version(&headers).expect_err("unquoted");
    let (status, _, body) = parts(refused).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let message = body["error"]["message"].as_str().unwrap();
    assert!(
        message.contains("<deployment_id>.<config_generation>") && !message.contains("\"42\""),
        "the config-plane refusal names the generation ETag, not a version: {message}"
    );
    headers.clear();
    assert_eq!(if_match_version(&headers).unwrap(), None);
}

/// A plugin's text is scrubbed to 512 chars: 512 survive whole, the 513th is cut. The cap counts
/// chars, not bytes.
#[test]
fn max_chars_admits_512_and_refuses_513() {
    assert_eq!(envelope::scrubbed(&"x".repeat(511)).chars().count(), 511);
    assert_eq!(envelope::scrubbed(&"x".repeat(512)), "x".repeat(512));
    assert_eq!(envelope::scrubbed(&"x".repeat(513)), "x".repeat(512));
    let wide = "\u{e9}".repeat(513);
    assert_eq!(envelope::scrubbed(&wide), "\u{e9}".repeat(512));
}

fn retry_after_field(value: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
    vec![(b"Retry-After".to_vec(), value.as_bytes().to_vec())]
}

/// Core writes a plane's `Retry-After` up to 300 s: 300 is written, 301 is dropped.
#[test]
fn plane_retry_after_max_s_holds_at_its_boundary() {
    assert_eq!(PLANE_RETRY_AFTER_MAX_S, 300);
    assert_eq!(plane_retry_after(&retry_after_field("299")), Some(299));
    assert_eq!(plane_retry_after(&retry_after_field("300")), Some(300));
    assert_eq!(plane_retry_after(&retry_after_field("301")), None);
    for (status, value, written) in [(503, "300", Some("300")), (503, "301", None)] {
        let response = plane_admin_refusal(status, &retry_after_field(value), b"busy");
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            written,
            "a plane's Retry-After of {value}"
        );
    }
}

/// A plane admin request may carry 1 MiB: exactly 1 << 20 bytes pass the body bound (and reach
/// the seats, none of which serves it), one byte more is refused as over the plane admin limit.
#[tokio::test]
async fn plane_admin_body_max_admits_1_mib_and_refuses_one_more_byte() {
    use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};
    assert_eq!(PLANE_ADMIN_BODY_MAX, 1_048_576);
    let admission = ProcessAdmission::new(8);
    let answer = |len: usize| {
        let lease = admission
            .try_enter(AdmissionClass::Operator)
            .expect("the operator class is admitted");
        let mut request = axum::http::Request::new(axum::body::Body::from(vec![b'a'; len]));
        request
            .extensions_mut()
            .insert(busbar_kernel::auth::AuthPrincipal(Some(
                busbar_contract::auth::Principal::from_id("key:vk_x"),
            )));
        request.extensions_mut().insert(lease);
        let (parts, body) = request.into_parts();
        async move { port_admin_response(&[], 1, parts, body).await }
    };
    let (status, _, body) = parts(answer(1 << 20).await).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "1 << 20 bytes pass the body bound and reach the (empty) seats: {body}"
    );
    let (status, _, body) = parts(answer((1 << 20) + 1).await).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("over the plane admin limit")),
        "{body}"
    );
}
