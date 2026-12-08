// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-API-1.6 section 6 over the real root: ETags on every GET, `If-Match` against the durable
//! generation, `Idempotency-Key` replay on any mutation, and `GET /operations/{key}`.

use std::sync::Arc;

use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _};

const CHILD: &str = "BUSBAR_ADMIN_GENERATION_CHILD";
const WITNESS: &str = "actual root generation assertions completed";

struct Served {
    addr: std::net::SocketAddr,
    handle: tokio::task::JoinHandle<()>,
    /// The served deployment's owners, kept for as long as it serves.
    _kept: crate::distribution::rig::native_admin::Kept,
    dir: std::path::PathBuf,
    client: reqwest::Client,
    app: Arc<busbar_kernel::state::App>,
}

impl Served {
    fn url(&self, path: &str) -> String {
        format!("http://{}/api/v1/admin{path}", self.addr)
    }
    fn get(&self, path: &str) -> reqwest::RequestBuilder {
        self.client
            .get(self.url(path))
            .header("authorization", "Bearer admintok")
    }
    fn send(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.client
            .request(method, self.url(path))
            .header("authorization", "Bearer admintok")
            .header("content-type", "application/json")
    }
    fn finish(self) {
        self.handle.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn serve(name: &str, require_if_match: bool) -> Served {
    serve_with_effect(name, require_if_match, None).await
}

async fn serve_with_effect(
    name: &str,
    require_if_match: bool,
    effect: Option<axum::Router>,
) -> Served {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(name);
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([5u8; 32])).unwrap();
    std::fs::write(&operator_token, "admintok").unwrap();
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": ["anonymous"], "admin_auth": [operator], "signing_key": { "file": signing_key },
                  "require_if_match": require_if_match },
        "store": { "module": module, "settings": settings },
        "listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture data listener" },
        "advanced": {  },
        "identity-providers": {},
    });
    document["plugins"] = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    document["groups"] = json::json!({"team":{"limits":[{"budget":20000,"per":"month"}]}});
    let config_path = directory.join("config.json");
    let providers_path = directory.join("providers.json");
    std::fs::write(&config_path, json::to_vec_pretty(&document).unwrap()).unwrap();
    std::fs::write(&providers_path, b"{}").unwrap();
    let served = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .config_paths(Some(config_path), Some(providers_path)),
    )
    .await;
    let app = served.current();
    let (admin_addr, admin_handle, kept) = served.into_parts();
    let (addr, handle) = match effect {
        // A synthetic effect route under the idempotency layer alone (it is no admin route and
        // takes no admin credential), over the served App, on its own socket.
        Some(router) => {
            let router = busbar_core_admin::test_support::with_idempotency(router, app.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            (
                addr,
                tokio::spawn(async move { axum::serve(listener, router).await.unwrap() }),
            )
        }
        None => (admin_addr, admin_handle),
    };
    Served {
        addr,
        handle,
        _kept: kept,
        dir: directory,
        client: reqwest::Client::new(),
        app,
    }
}

#[tokio::test]
async fn failed_reply_after_effect_is_replayed_without_a_second_effect() {
    isolated!(CHILD, WITNESS, witness = "generation");
    use std::sync::atomic::{AtomicUsize, Ordering};

    let effects = Arc::new(AtomicUsize::new(0));
    let handler_effects = effects.clone();
    let router = axum::Router::new().route(
        "/api/v1/admin/counted-effect/{status}",
        axum::routing::post(
            move |axum::extract::Path(status): axum::extract::Path<u16>| {
                let effects = handler_effects.clone();
                async move {
                    effects.fetch_add(1, Ordering::SeqCst);
                    (
                        axum::http::StatusCode::from_u16(status).unwrap(),
                        [("content-type", "application/json")],
                        r#"{"effect":"applied","receipt":"retained"}"#,
                    )
                }
            },
        ),
    );
    let s = serve_with_effect("failed-reply-retained", false, Some(router)).await;
    for (index, status) in [500, 503, 429].into_iter().enumerate() {
        let path = format!("/counted-effect/{status}");
        let key = format!("failed-reply-{status}");
        let first = s
            .send(reqwest::Method::POST, &path)
            .header("idempotency-key", &key)
            .body("original")
            .send()
            .await
            .unwrap();
        assert_eq!(first.status().as_u16(), status);
        let content_type = first.headers()["content-type"].clone();
        let body = first.bytes().await.unwrap();
        let retry = s
            .send(reqwest::Method::POST, &path)
            .header("idempotency-key", &key)
            .body("original")
            .send()
            .await
            .unwrap();
        assert_eq!(retry.status().as_u16(), status);
        assert_eq!(retry.headers().get("idempotent-replayed").unwrap(), "true");
        assert_eq!(retry.headers()["content-type"], content_type);
        assert_eq!(retry.bytes().await.unwrap(), body);
        assert_eq!(effects.load(Ordering::SeqCst), index + 1);
        let mismatch = s
            .send(reqwest::Method::POST, &path)
            .header("idempotency-key", &key)
            .body("different")
            .send()
            .await
            .unwrap();
        assert_eq!(mismatch.status().as_u16(), 409);
        let mismatch = json::parse_value(&mismatch.bytes().await.unwrap()).unwrap();
        assert_eq!(mismatch["error"]["reason"], "idempotency_mismatch");
        assert_eq!(effects.load(Ordering::SeqCst), index + 1);
    }
    s.finish();
    println!("{WITNESS}");
}

#[tokio::test]
async fn every_get_has_etag_and_304() {
    isolated!(CHILD, WITNESS, witness = "generation");
    let s = serve("every-get-has-etag", false).await;
    let whoami = s.get("/whoami").send().await.unwrap();
    let whoami = json::parse_value(&whoami.bytes().await.unwrap()).unwrap();
    assert_eq!(whoami["require_if_match"], false);
    for path in [
        "/info",
        "/kinds/core/instances",
        "/hooks",
        "/groups",
        "/config",
        "/auth",
    ] {
        let first = s.get(path).send().await.unwrap();
        assert_eq!(first.status().as_u16(), 200, "{path}");
        let etag = first
            .headers()
            .get("etag")
            .unwrap_or_else(|| panic!("{path} carries an ETag"))
            .to_str()
            .unwrap()
            .to_string();
        let again = s
            .get(path)
            .header("if-none-match", &etag)
            .send()
            .await
            .unwrap();
        // /info carries live counters; every other read is stable between the two calls.
        if path != "/info" {
            assert_eq!(again.status().as_u16(), 304, "{path} answers If-None-Match");
        }
    }
    let config = s.get("/groups").send().await.unwrap();
    let etag = config.headers()["etag"].to_str().unwrap().to_string();
    assert!(
        etag.starts_with("\"dep_"),
        "config ETag is deployment.generation: {etag}"
    );
    s.finish();
    println!("{WITNESS}");
}

#[tokio::test]
async fn generation_etag_moves_on_write_and_if_match_guards() {
    isolated!(CHILD, WITNESS, witness = "generation");
    let s = serve("generation-if-match", false).await;
    let before = s.get("/groups").send().await.unwrap();
    let etag = before.headers()["etag"].to_str().unwrap().to_string();
    let body = json::json!({"name": "user:ann", "config": {"parent": "team"}}).to_string();
    let wrote = s
        .send(reqwest::Method::POST, "/groups")
        .body(body)
        .send()
        .await
        .unwrap();
    assert!(wrote.status().is_success(), "{}", wrote.status());
    let after = s.get("/groups").send().await.unwrap();
    let moved = after.headers()["etag"].to_str().unwrap().to_string();
    assert_ne!(etag, moved, "a publication moves the generation");
    let stale = s
        .send(reqwest::Method::DELETE, "/overlay/groups")
        .header("if-match", &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status().as_u16(), 409);
    let body = json::parse_value(&stale.bytes().await.unwrap()).unwrap();
    assert_eq!(body["error"]["reason"], "stale_if_match");
    let unquoted = s
        .send(reqwest::Method::DELETE, "/overlay/groups")
        .header("if-match", "7")
        .send()
        .await
        .unwrap();
    assert_eq!(unquoted.status().as_u16(), 400);
    let unchanged = s.get("/groups").send().await.unwrap();
    assert_eq!(unchanged.status().as_u16(), 200);
    assert_eq!(unchanged.headers()["etag"].to_str().unwrap(), moved);
    let groups = json::parse_value(&unchanged.bytes().await.unwrap()).unwrap();
    assert!(
        groups["items"]
            .as_array()
            .expect("the group listing contains items")
            .iter()
            .any(|group| group["name"] == "user:ann"),
        "neither refused deletion removes the API-created group"
    );
    s.finish();
    println!("{WITNESS}");
}

#[tokio::test]
async fn require_if_match_428() {
    isolated!(CHILD, WITNESS, witness = "generation");
    let s = serve("require-if-match", true).await;
    let whoami = s.get("/whoami").send().await.unwrap();
    let whoami = json::parse_value(&whoami.bytes().await.unwrap()).unwrap();
    assert_eq!(whoami["require_if_match"], true);
    let refused = s
        .send(reqwest::Method::DELETE, "/overlay/groups")
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status().as_u16(), 428);
    let body = json::parse_value(&refused.bytes().await.unwrap()).unwrap();
    assert_eq!(body["error"]["code"], "precondition_required");
    assert_eq!(body["error"]["reason"], "if_match_required");
    let etag = s.get("/groups").send().await.unwrap().headers()["etag"]
        .to_str()
        .unwrap()
        .to_string();
    let allowed = s
        .send(reqwest::Method::DELETE, "/overlay/groups")
        .header("if-match", etag)
        .send()
        .await
        .unwrap();
    assert!(allowed.status().is_success(), "{}", allowed.status());
    s.finish();
    println!("{WITNESS}");
}

#[tokio::test]
async fn idempotent_replay_every_mutation() {
    isolated!(CHILD, WITNESS, witness = "generation");
    let s = serve("idempotent-replay", false).await;
    let body = json::json!({"name": "user:zed", "config": {"parent": "team"}}).to_string();
    let first = s
        .send(reqwest::Method::POST, "/groups")
        .header("idempotency-key", "grp-1")
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert!(first.status().is_success(), "{}", first.status());
    assert!(first.headers().get("idempotent-replayed").is_none());
    let first_status = first.status();
    let first_body = first.bytes().await.unwrap();
    let replay = s
        .send(reqwest::Method::POST, "/groups")
        .header("idempotency-key", "grp-1")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), first_status);
    assert_eq!(replay.headers()["idempotent-replayed"], "true");
    assert_eq!(replay.bytes().await.unwrap(), first_body);
    let different = s
        .send(reqwest::Method::POST, "/groups")
        .header("idempotency-key", "grp-1")
        .body(json::json!({"name": "user:other", "config": {"parent": "team"}}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(different.status().as_u16(), 409);
    let refusal = json::parse_value(&different.bytes().await.unwrap()).unwrap();
    assert_eq!(refusal["error"]["reason"], "idempotency_mismatch");
    let operation = s
        .get("/operations/grp-1")
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let operation = json::parse_value(&operation).unwrap();
    assert_eq!(operation["state"], "applied");
    assert_eq!(operation["idempotency_key"], "grp-1");
    let missing = s.get("/operations/never-sent").send().await.unwrap();
    assert_eq!(missing.status().as_u16(), 404);
    s.finish();
    println!("{WITNESS}");
}

/// SW-1: `GET /operations/{key}` serves the caller's own operation and no other. `?principal=`
/// naming the caller is the same read; naming anyone else is refused 403 `forbidden`, reason
/// `foreign_principal`, at every scope (this caller holds `full`): the answer names no scope and
/// sends no scope challenge (no credential would pass), echoes nothing the caller sent, holds no
/// part of any operation, and is the same whether the key is known or not.
#[tokio::test]
async fn another_principals_operation_is_refused_at_every_scope_without_blaming_scope() {
    isolated!(CHILD, WITNESS, witness = "generation");
    let s = serve("foreign-principal", false).await;
    let body = json::json!({"name": "user:own", "config": {"parent": "team"}}).to_string();
    let sent = s
        .send(reqwest::Method::POST, "/groups")
        .header("idempotency-key", "own-op-1")
        .body(body)
        .send()
        .await
        .unwrap();
    assert!(sent.status().is_success(), "{}", sent.status());
    let own = s.get("/operations/own-op-1").send().await.unwrap();
    assert_eq!(own.status().as_u16(), 200);
    let own = json::parse_value(&own.bytes().await.unwrap()).unwrap();
    let actor = own["principal"]
        .as_str()
        .expect("the record names its principal")
        .to_string();

    let named_self = s
        .get("/operations/own-op-1")
        .query(&[("principal", actor.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(
        named_self.status().as_u16(),
        200,
        "naming the caller is the caller's own read"
    );
    let named_self = json::parse_value(&named_self.bytes().await.unwrap()).unwrap();
    assert_eq!(named_self["principal"], actor.as_str());
    assert_eq!(named_self["state"], "applied");

    let mut refusals = Vec::new();
    for key in ["own-op-1", "never-sent"] {
        let refused = s
            .get(&format!("/operations/{key}"))
            .query(&[("principal", "sw1-someone-else")])
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status().as_u16(), 403, "{key}");
        assert!(
            refused.headers().get("www-authenticate").is_none(),
            "{key}: no scope reads another principal's operation, so no scope challenge is sent"
        );
        let text = String::from_utf8(refused.bytes().await.unwrap().to_vec()).unwrap();
        assert!(
            !text.contains("sw1-someone-else") && !text.contains(key),
            "{key}: the refusal echoes caller input: {text}"
        );
        let refused = json::parse_value(text.as_bytes()).unwrap();
        let error = &refused["error"];
        assert_eq!(error["code"], "forbidden", "{text}");
        assert_eq!(error["reason"], "foreign_principal", "{text}");
        assert_eq!(error["retryable"], false, "{text}");
        assert!(
            error["details"]
                .as_object()
                .is_some_and(|details| details.is_empty()),
            "{key}: the refusal names no required scope: {text}"
        );
        let message = error["message"].as_str().expect("a message").to_string();
        assert!(
            !message.contains("scope"),
            "{key}: the refusal blames scope: {message}"
        );
        assert!(
            refused.get("state").is_none() && refused.get("principal").is_none(),
            "{key}: the refusal carries an operation: {text}"
        );
        refusals.push((error["code"].clone(), error["reason"].clone(), message));
    }
    assert_eq!(
        refusals[0], refusals[1],
        "a known and an unknown key are refused alike, so the refusal says nothing of either"
    );
    s.finish();
    println!("{WITNESS}");
}

/// The admin audit row's `config_generation` is the durable configuration generation the change
/// published (what `/info` and the config ETag report), not the per-process `config_version`.
#[tokio::test]
async fn audit_generation_is_the_durable_generation_not_the_process_counter() {
    isolated!(CHILD, WITNESS, witness = "generation");
    let s = serve("audit-generation", false).await;
    let body = json::json!({"name": "user:audited", "config": {"parent": "team"}}).to_string();
    let wrote = s
        .send(reqwest::Method::POST, "/groups")
        .body(body)
        .send()
        .await
        .unwrap();
    assert!(wrote.status().is_success(), "{}", wrote.status());
    let read = |path: &'static str| {
        let request = s.get(path);
        async move { json::parse_value(&request.send().await.unwrap().bytes().await.unwrap()).unwrap() }
    };
    let info = read("/info").await;
    let generation = info["config_generation"]
        .as_u64()
        .unwrap_or_else(|| panic!("/info reports config_generation: {info:?}"));
    let config = read("/config").await;
    let version = config["version"]
        .as_u64()
        .unwrap_or_else(|| panic!("/config reports version: {config:?}"));
    assert_ne!(
        generation, version,
        "the durable generation and the process counter differ here, so the row tells them apart"
    );
    let audit = read("/audit?action=group.create").await;
    let row = audit["items"]
        .as_array()
        .unwrap_or_else(|| panic!("/audit lists items: {audit:?}"))
        .iter()
        .rev()
        .find(|row| row["outcome"] == "applied")
        .unwrap_or_else(|| panic!("the group create is audited: {audit:?}"))
        .clone();
    assert_eq!(
        row["config_generation"].as_str(),
        Some(generation.to_string().as_str()),
        "the audit row carries the durable generation (/info {generation}), not config_version \
         ({version}): {row:?}"
    );
    s.finish();
    println!("{WITNESS}");
}

/// `POST /restart` takes the config ETag every config write takes, and still takes the bare
/// quoted `config_version`. A guard that passes reaches the supervisor check (409 `conflict`,
/// nothing drains in this fixture); a stale one is 409 `version_conflict`.
#[tokio::test]
async fn restart_if_match_takes_the_generation_etag_and_the_version_form() {
    isolated!(CHILD, WITNESS, witness = "generation");
    let s = serve("restart-if-match", false).await;
    let restart = |tag: String| {
        let request = s
            .send(reqwest::Method::POST, "/restart")
            .header("if-match", tag)
            .body("{}");
        async move {
            let response = request.send().await.unwrap();
            let status = response.status().as_u16();
            (
                status,
                json::parse_value(&response.bytes().await.unwrap()).unwrap(),
            )
        }
    };
    let etag = s.get("/groups").send().await.unwrap().headers()["etag"]
        .to_str()
        .unwrap()
        .to_string();
    let config = json::parse_value(
        &s.get("/config")
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    let version = config["version"].as_u64().expect("/config reports version");

    let (status, body) = restart(etag.clone()).await;
    assert_eq!(status, 409, "{body:?}");
    assert_eq!(
        body["error"]["code"], "conflict",
        "the ETag matches: {body:?}"
    );
    let (status, body) = restart(format!("\"{version}\"")).await;
    assert_eq!(status, 409, "{body:?}");
    assert_eq!(
        body["error"]["code"], "conflict",
        "the bare config_version still matches: {body:?}"
    );

    let wrote = s
        .send(reqwest::Method::POST, "/groups")
        .body(json::json!({"name": "user:moved", "config": {"parent": "team"}}).to_string())
        .send()
        .await
        .unwrap();
    assert!(wrote.status().is_success(), "{}", wrote.status());
    let (status, body) = restart(etag).await;
    assert_eq!(status, 409, "{body:?}");
    assert_eq!(
        body["error"]["code"], "version_conflict",
        "stale ETag: {body:?}"
    );
    let (status, body) = restart(format!("\"{version}\"")).await;
    assert_eq!(status, 409, "{body:?}");
    assert_eq!(
        body["error"]["code"], "version_conflict",
        "stale config_version: {body:?}"
    );
    let (status, body) = restart("7".to_string()).await;
    assert_eq!(status, 400, "{body:?}");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("<deployment_id>.<config_generation>")),
        "the refusal names the config ETag: {body:?}"
    );
    s.finish();
    println!("{WITNESS}");
}

#[tokio::test]
async fn original_precondition_replays_original_generation_after_other_publications() {
    isolated!(CHILD, WITNESS, witness = "generation");
    let s = serve("original-precondition-replay", false).await;
    let original = s.get("/groups").send().await.unwrap().headers()["etag"].clone();
    let body = json::json!({"name": "user:retry", "config": {"parent": "team"}}).to_string();
    let first = s
        .send(reqwest::Method::POST, "/groups")
        .header("if-match", original.clone())
        .header("idempotency-key", "original-precondition")
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert!(first.status().is_success(), "{}", first.status());
    let status = first.status();
    let etag = first.headers()["etag"].clone();
    assert_ne!(original, etag);
    let content_type = first.headers()["content-type"].clone();
    let answer = first.bytes().await.unwrap();
    let other = s
        .send(reqwest::Method::POST, "/groups")
        .body(json::json!({"name": "user:later", "config": {"parent": "team"}}).to_string())
        .send()
        .await
        .unwrap();
    assert!(other.status().is_success());
    let current = s.get("/groups").send().await.unwrap().headers()["etag"].clone();
    assert_ne!(current, etag);
    let retry = s
        .send(reqwest::Method::POST, "/groups")
        .header("if-match", original.clone())
        .header("idempotency-key", "original-precondition")
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(retry.status(), status);
    assert_eq!(retry.headers()["idempotent-replayed"], "true");
    assert_eq!(retry.headers()["etag"], etag);
    assert_eq!(retry.headers()["content-type"], content_type);
    assert_eq!(retry.bytes().await.unwrap(), answer);
    let stale = s
        .send(reqwest::Method::POST, "/groups")
        .header("if-match", original.clone())
        .header("idempotency-key", "new-stale-operation")
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status().as_u16(), 409);
    let stale = json::parse_value(&stale.bytes().await.unwrap()).unwrap();
    assert_eq!(stale["error"]["reason"], "stale_if_match");
    let mismatch = s
        .send(reqwest::Method::POST, "/groups")
        .header("if-match", original)
        .header("idempotency-key", "original-precondition")
        .body(json::json!({"name": "user:changed", "config": {"parent": "team"}}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(mismatch.status().as_u16(), 409);
    let mismatch = json::parse_value(&mismatch.bytes().await.unwrap()).unwrap();
    assert_eq!(mismatch["error"]["reason"], "idempotency_mismatch");
    assert_eq!(
        s.get("/groups").send().await.unwrap().headers()["etag"],
        current,
        "replay and both conflicts must publish nothing"
    );
    s.finish();
    println!("{WITNESS}");
}

fn unknown_effect_request(body: &'static str) -> axum::http::Request<axum::body::Body> {
    axum::http::Request::builder()
        .method("POST")
        .uri("/api/v1/admin/unknown-effect")
        .header("idempotency-key", "unknown-effect")
        .body(axum::body::Body::from(body))
        .unwrap()
}

struct GenerationMovesDuringCollection {
    generation: Arc<std::sync::atomic::AtomicU64>,
    sent: bool,
}

impl http_body::Body for GenerationMovesDuringCollection {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        if self.sent {
            return std::task::Poll::Ready(None);
        }
        self.sent = true;
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::task::Poll::Ready(Some(Ok(http_body::Frame::data(
            axum::body::Bytes::from_static(b"original response"),
        ))))
    }
}

#[tokio::test]
async fn response_collection_cannot_change_the_generation_bound_to_its_etag() {
    isolated!(CHILD, WITNESS, witness = "generation");
    use std::sync::atomic::Ordering;
    use tower::ServiceExt as _;
    let s = serve("response-generation-capture", false).await;
    let generation = s.app.config_generation.clone();
    let original_generation = generation.load(Ordering::SeqCst);
    let handler_generation = generation.clone();
    let effect = axum::Router::new().route(
        "/api/v1/admin/config/settings",
        axum::routing::put(move || {
            let generation = handler_generation.clone();
            async move {
                axum::body::Body::new(GenerationMovesDuringCollection {
                    generation,
                    sent: false,
                })
            }
        }),
    );
    let router = busbar_core_admin::test_support::with_idempotency(effect, s.app.clone());
    let request = || {
        axum::http::Request::builder()
            .method("PUT")
            .uri("/api/v1/admin/config/settings")
            .header("idempotency-key", "collection-generation")
            .body(axum::body::Body::empty())
            .unwrap()
    };
    let first = router.clone().oneshot(request()).await.unwrap();
    assert_eq!(first.status(), axum::http::StatusCode::OK);
    let etag = first.headers()["etag"].clone();
    assert!(etag
        .to_str()
        .unwrap()
        .ends_with(&format!(".{original_generation}\"")));
    let bytes = axum::body::to_bytes(first.into_body(), 1024).await.unwrap();
    assert_eq!(generation.load(Ordering::SeqCst), original_generation + 1);
    let replay = router.clone().oneshot(request()).await.unwrap();
    assert_eq!(replay.headers()["etag"], etag);
    assert_eq!(
        axum::body::to_bytes(replay.into_body(), 1024)
            .await
            .unwrap(),
        bytes
    );
    assert_eq!(generation.load(Ordering::SeqCst), original_generation + 1);
    let operation = router
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/admin/operations/collection-generation")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(operation.status(), axum::http::StatusCode::OK);
    let operation = json::parse_value(
        &axum::body::to_bytes(operation.into_body(), 8192)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(operation["config_generation"], original_generation);
    s.finish();
    println!("{WITNESS}");
}

fn unknown_effect_query_request(
    query: &str,
    body: &'static str,
) -> axum::http::Request<axum::body::Body> {
    let mut request = unknown_effect_request(body);
    *request.uri_mut() = format!("/api/v1/admin/unknown-effect?{query}")
        .parse()
        .unwrap();
    request
}

#[tokio::test]
async fn unreadable_retained_intent_refuses_without_an_effect() {
    isolated!(CHILD, WITNESS, witness = "generation");
    use busbar_core_admin::idempotency::durable::{self, Settled};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::ServiceExt as _;

    let s = serve("unknown-effect-unreadable-intent", false).await;
    let store = durable::scoped_store(
        s.app
            .governance
            .as_ref()
            .unwrap()
            .core_store_handle()
            .unwrap(),
    )
    .unwrap();
    let key = ("anonymous".into(), "op:unknown-effect".into());
    let now = busbar_kernel::store::now();
    let claim = durable::claim_held(&store, &key, now).await.unwrap();
    durable::settle(&store, &claim, now, &Settled::Retained(vec![255]))
        .await
        .unwrap();
    let effects = Arc::new(AtomicUsize::new(0));
    let handler_effects = effects.clone();
    let effect = axum::Router::new().route(
        "/api/v1/admin/unknown-effect",
        axum::routing::post(move || {
            let effects = handler_effects.clone();
            async move {
                effects.fetch_add(1, Ordering::SeqCst);
                axum::http::StatusCode::OK
            }
        }),
    );
    let response = busbar_core_admin::test_support::with_idempotency(effect, s.app.clone())
        .oneshot(unknown_effect_request("original"))
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 503);
    assert_eq!(effects.load(Ordering::SeqCst), 0);
    s.finish();
    println!("{WITNESS}");
}

#[tokio::test]
async fn unreadable_reply_retains_the_effect_across_router_reconstruction() {
    isolated!(CHILD, WITNESS, witness = "generation");
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::ServiceExt as _;

    let effects = Arc::new(AtomicUsize::new(0));
    let handler_effects = effects.clone();
    let effect = axum::Router::new().route(
        "/api/v1/admin/unknown-effect",
        axum::routing::post(move || {
            let effects = handler_effects.clone();
            async move {
                effects.fetch_add(1, Ordering::SeqCst);
                // A successful handler reply that cannot fit the middleware's response buffer.
                axum::body::Body::from(vec![b'x'; 16 * 1024 * 1024 + 1])
            }
        }),
    );
    let s = serve("unknown-effect-collection", false).await;
    let first = busbar_core_admin::test_support::with_idempotency(effect.clone(), s.app.clone())
        .oneshot(unknown_effect_query_request("marker=", "original"))
        .await
        .unwrap();
    assert_eq!(first.status().as_u16(), 500);
    assert_eq!(effects.load(Ordering::SeqCst), 1);
    let rebuilt = busbar_core_admin::test_support::with_idempotency(effect, s.app.clone());
    let retry = rebuilt
        .clone()
        .oneshot(unknown_effect_query_request("marker=", "original"))
        .await
        .unwrap();
    assert_eq!(retry.status().as_u16(), 409);
    assert_eq!(retry.headers()["retry-after"], "1");
    let refusal = json::parse_value(
        &axum::body::to_bytes(retry.into_body(), 16 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(refusal["error"]["reason"], "idempotency_in_flight");
    let collision = rebuilt
        .clone()
        .oneshot(unknown_effect_query_request("marker", "=original"))
        .await
        .unwrap();
    assert_eq!(collision.status().as_u16(), 409);
    let refusal = json::parse_value(
        &axum::body::to_bytes(collision.into_body(), 16 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(refusal["error"]["reason"], "idempotency_mismatch");
    let mismatch = rebuilt
        .clone()
        .oneshot(unknown_effect_query_request("marker=", "different"))
        .await
        .unwrap();
    assert_eq!(mismatch.status().as_u16(), 409);
    let refusal = json::parse_value(
        &axum::body::to_bytes(mismatch.into_body(), 16 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(refusal["error"]["reason"], "idempotency_mismatch");
    assert_eq!(effects.load(Ordering::SeqCst), 1);
    let operation = rebuilt
        .oneshot(
            axum::http::Request::builder()
                .uri("/api/v1/admin/operations/unknown-effect")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(operation.status().as_u16(), 200);
    let operation = json::parse_value(
        &axum::body::to_bytes(operation.into_body(), 16 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(operation["state"], "in_flight");
    assert!(operation["response"].is_null());
    assert_eq!(operation["request_sha256"].as_str().unwrap().len(), 64);
    s.finish();
    println!("{WITNESS}");
}

#[tokio::test]
async fn cancellation_after_dispatch_keeps_the_original_action_excluded() {
    isolated!(CHILD, WITNESS, witness = "generation");
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::ServiceExt as _;

    let effects = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(tokio::sync::Notify::new());
    let handler_effects = effects.clone();
    let handler_started = started.clone();
    let effect = axum::Router::new().route(
        "/api/v1/admin/unknown-effect",
        axum::routing::post(move || {
            let effects = handler_effects.clone();
            let started = handler_started.clone();
            async move {
                effects.fetch_add(1, Ordering::SeqCst);
                started.notify_one();
                std::future::pending::<()>().await;
                axum::http::StatusCode::OK
            }
        }),
    );
    let s = serve("unknown-effect-cancellation", false).await;
    let router = busbar_core_admin::test_support::with_idempotency(effect.clone(), s.app.clone());
    let first = tokio::spawn(router.clone().oneshot(unknown_effect_request("original")));
    tokio::time::timeout(std::time::Duration::from_secs(5), started.notified())
        .await
        .expect("the first handler crossed the durable intent boundary");
    let concurrent = router
        .oneshot(unknown_effect_request("original"))
        .await
        .unwrap();
    assert_eq!(concurrent.status().as_u16(), 409);
    assert_eq!(effects.load(Ordering::SeqCst), 1);
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    let rebuilt = busbar_core_admin::test_support::with_idempotency(effect, s.app.clone());
    let retry = rebuilt
        .oneshot(unknown_effect_request("original"))
        .await
        .unwrap();
    assert_eq!(retry.status().as_u16(), 409);
    assert_eq!(effects.load(Ordering::SeqCst), 1);
    s.finish();
    println!("{WITNESS}");
}

#[tokio::test]
async fn idempotency_binding_keeps_query_and_body_boundaries() {
    isolated!(CHILD, WITNESS, witness = "generation");
    let s = serve("idempotent-request-framing", false).await;
    let body = json::json!({"name": "user:framed", "config": {"parent": "team"}}).to_string();
    let first = s
        .send(reqwest::Method::POST, "/groups?marker=")
        .header("idempotency-key", "framed-request")
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert!(first.status().is_success(), "{}", first.status());
    let first_status = first.status();
    let first_body = first.bytes().await.unwrap();

    // Both requests concatenate to the same method/path/query/body bytes without framing.
    let different = s
        .send(reqwest::Method::POST, "/groups?marker")
        .header("idempotency-key", "framed-request")
        .body(format!("={body}"))
        .send()
        .await
        .unwrap();
    assert_eq!(different.status().as_u16(), 409);
    assert!(different.headers().get("idempotent-replayed").is_none());
    let refusal = json::parse_value(&different.bytes().await.unwrap()).unwrap();
    assert_eq!(refusal["error"]["reason"], "idempotency_mismatch");

    let replay = s
        .send(reqwest::Method::POST, "/groups?marker=")
        .header("idempotency-key", "framed-request")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), first_status);
    assert_eq!(replay.headers()["idempotent-replayed"], "true");
    assert_eq!(replay.bytes().await.unwrap(), first_body);
    s.finish();
    println!("{WITNESS}");
}

#[tokio::test]
async fn unsupported_answer_binding_layout_never_replays_or_dispatches() {
    isolated!(CHILD, WITNESS, witness = "generation");
    use busbar_core_admin::idempotency::durable::{self, Settled};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::ServiceExt as _;

    let s = serve("unsupported-answer-layout", false).await;
    let scoped = durable::scoped_store(
        s.app
            .governance
            .as_ref()
            .unwrap()
            .core_store_handle()
            .unwrap(),
    )
    .unwrap();
    let now = busbar_kernel::store::now();
    let key = ("anonymous".into(), "op:unknown-effect".into());
    let claim = durable::claim(&scoped, &key, now).await.unwrap();
    // Layout1 did not distinguish framed from ambiguous concatenated fingerprints.
    let mut old = vec![1];
    old.extend_from_slice(&200u16.to_be_bytes());
    old.extend_from_slice(&now.to_be_bytes());
    old.extend_from_slice(&0u64.to_be_bytes());
    old.extend_from_slice(&[0; 32]);
    old.push(0);
    old.extend_from_slice(b"old answer");
    durable::settle(&scoped, &claim, now, &Settled::Answer(old))
        .await
        .unwrap();
    let effects = Arc::new(AtomicUsize::new(0));
    let handler_effects = effects.clone();
    let effect = axum::Router::new().route(
        "/api/v1/admin/unknown-effect",
        axum::routing::post(move || {
            let effects = handler_effects.clone();
            async move {
                effects.fetch_add(1, Ordering::SeqCst);
                axum::http::StatusCode::OK
            }
        }),
    );
    let response = busbar_core_admin::test_support::with_idempotency(effect, s.app.clone())
        .oneshot(unknown_effect_request("original"))
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 503);
    assert_eq!(effects.load(Ordering::SeqCst), 0);
    s.finish();
    println!("{WITNESS}");
}

/// The idempotency layer buffers at most 16 MiB (16_777_216 bytes) of a request: exactly that many
/// run the effect, one byte more is refused 413 and the effect never runs.
#[tokio::test]
async fn body_cap_admits_16_mib_and_refuses_one_more_byte() {
    isolated!(CHILD, WITNESS, witness = "generation");
    use std::sync::atomic::{AtomicUsize, Ordering};

    let effects = Arc::new(AtomicUsize::new(0));
    let handler_effects = effects.clone();
    let router = axum::Router::new().route(
        "/api/v1/admin/counted-effect/{status}",
        axum::routing::post(
            move |axum::extract::Path(status): axum::extract::Path<u16>| {
                let effects = handler_effects.clone();
                async move {
                    effects.fetch_add(1, Ordering::SeqCst);
                    axum::http::StatusCode::from_u16(status).unwrap()
                }
            },
        ),
    );
    let s = serve_with_effect("body-cap", false, Some(router)).await;
    for (len, key, status, ran) in [
        (16_777_216usize, "body-at-cap", 200u16, 1usize),
        (16_777_217, "body-over-cap", 413, 1),
    ] {
        let response = s
            .send(reqwest::Method::POST, "/counted-effect/200")
            .header("idempotency-key", key)
            .body(vec![b'a'; len])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), status, "a {len}-byte body");
        assert_eq!(effects.load(Ordering::SeqCst), ran, "a {len}-byte body");
    }
    s.finish();
    println!("{WITNESS}");
}

/// A key's claim is held in at most 64 generations: 64 claims, each released, are all granted; the
/// 65th is refused as in flight.
#[tokio::test]
async fn max_generations_admits_64_and_refuses_65() {
    isolated!(CHILD, WITNESS, witness = "generation");
    use busbar_core_admin::idempotency::durable::{self, Refused, Settled};

    let s = serve("max-generations", false).await;
    let store = durable::scoped_store(
        s.app
            .governance
            .as_ref()
            .unwrap()
            .core_store_handle()
            .unwrap(),
    )
    .unwrap();
    let key = ("anonymous".into(), "op:max-generations".into());
    let now = busbar_kernel::store::now();
    for generation in 1..=64 {
        let claim = durable::claim(&store, &key, now)
            .await
            .unwrap_or_else(|refused| panic!("claim {generation} is granted: {refused:?}"));
        durable::settle(&store, &claim, now, &Settled::Released)
            .await
            .unwrap();
    }
    let refused = durable::claim(&store, &key, now).await;
    assert!(
        matches!(refused, Err(Refused::InFlight)),
        "the 65th claim is refused as in flight: {refused:?}"
    );
    s.finish();
    println!("{WITNESS}");
}

/// The UTC day `days` after 1970-01-01, as `YYYY-MM-DD`.
fn utc_day(days: u64) -> String {
    let z = i64::try_from(days).unwrap() + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

/// One `/usage` series read spans at most 366 UTC-day buckets: 366 is not refused for its range,
/// 367 is refused 400 `range_too_large`.
#[tokio::test]
async fn usage_max_buckets_admits_366_and_refuses_367() {
    isolated!(CHILD, WITNESS, witness = "generation");
    let s = serve("usage-max-buckets", false).await;
    let today = busbar_kernel::governance::metering_bucket(busbar_kernel::store::now()) / 86_400;
    let reason_of = |bytes: &[u8]| {
        json::parse_value(bytes)
            .ok()
            .and_then(|body| body["error"]["reason"].as_str().map(str::to_string))
    };
    for (buckets, refused) in [(366u64, false), (367, true)] {
        let from = utc_day(today - (buckets - 1));
        let to = utc_day(today);
        let response = s
            .get(&format!("/usage?from={from}&to={to}"))
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let reason = reason_of(&response.bytes().await.unwrap());
        if refused {
            assert_eq!(status, 400, "{buckets} buckets");
            assert_eq!(reason.as_deref(), Some("range_too_large"));
        } else {
            assert_ne!(
                reason.as_deref(),
                Some("range_too_large"),
                "{buckets} buckets ({status}) are within the cap"
            );
        }
    }
    s.finish();
    println!("{WITNESS}");
}
