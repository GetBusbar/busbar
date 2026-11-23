// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A2 design v2 section 10 at the route: `POST /auth/delegate` mints a delegate of the verified
//! caller beside `/auth/token`, `DELETE /auth/delegate/{id}` revokes one, and every refusal is the
//! one 401 or a stable `BUSBAR-NNNN` code. Built through the shipped root, as
//! `auth_data_gate_tests` builds it.

use crate::root::test_plugins as plugins;
use busbar_contract::json::{self, JsonValueTrait as _};
use std::sync::Arc;

/// The plane term and scope kind the delegated keys here are granted. Core names no plane: the
/// kind is data a plane declares.
const TERM: &str = "plane-a";
const KIND: &str = "plane-a_tool";
const LABEL: (&str, &str) = ("plane-a-delegate", "yes");
const AUDIENCE: &str = "https://api.example.com/resource";

/// The shipped root's deployment over the actual store, with `auth.policy` as given and the
/// native data chain `keys` installed as root installs it.
async fn deployment(name: &str, policy: serde_json::Value) -> Arc<busbar_kernel::state::App> {
    crate::dist_root_install::install();
    let library_path = plugins::application_store_library();
    let module = plugins::native_image(&library_path).name;
    let manifest = plugins::native_manifest("store", &library_path, plugins::FIXTURE_PUBLISHER);
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch(name);
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = plugins::application_store_settings(&directory);
    let operator = plugins::bind_operator();
    let operator_secret = directory.join("operator-token");
    std::fs::write(&operator_secret, "admintok").expect("normal configured operator secret");
    let signing = directory.join("signing-key");
    std::fs::write(&signing, hex::encode([7u8; 32])).expect("write the configured signing key");
    let deploy = busbar_kernel::config::deploy_from_deserializer(serde_json::json!({
        "providers": {},
        "identity-providers": {
            (operator): { "module": operator, "settings": { "sha256": plugins::operator_sha256_of(&operator_secret) } }
        },
        "auth": {
            "chain": ["keys"], "admin_auth": [operator], "signing_key": { "file": signing },
            "key_ttl": "1h",
            "role_bindings": {},
            "policy": policy,
        },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    }), &crate::root::boot::axis_test_grammar())
    .expect("the product deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the product deployment resolves");
    let plugin_config = plugins::trusted_config(&directory);
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let crate::root::min3_boot::fixture::Admitted {
        core: anchor,
        rules,
    } = crate::root::min3_boot::fixture::open(&config, &plugin_config, rules.clone())
        .await
        .expect("the actual Store bootstraps its config authority")
        .admit()
        .await;
    let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(anchor.clone())
        .expect("the actual Store supports conditional config records");
    let (app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        plugins::plaintext_listeners(config),
        plugin_config,
        Some(overlay),
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
        Some(anchor),
        true,
    )
    .await
    .expect("the actual product builds the deployment");
    limits.stage_boot();
    let _book = crate::root::boot::book(&app, &module)
        .await
        .expect("the actual Store binds rate-card history and usage recovery before activation");
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    super::auth_admit_tests::with_data_chain(app, &["keys"]).await
}

/// `delegated_mint` enabled for every key carrying [`LABEL`].
fn enabled() -> serde_json::Value {
    serde_json::json!({
        "delegated_mint": {
            "enabled": true,
            "principals": { "labels": { (LABEL.0): LABEL.1 } },
            "max_ttl": "15m",
        }
    })
}

/// A stored key granted `t1` and `t2` of [`KIND`] and labelled a delegator, and its `bbk_` token:
/// bound to `audience` when one is given.
async fn key(
    gov: &busbar_kernel::governance::GovState,
    name: &str,
    audience: Option<&str>,
) -> (busbar_kernel::governance::VirtualKey, String) {
    busbar_kernel::plane_grants::grant::declare_root_term(TERM, [KIND]);
    let spec = busbar_kernel::governance::NewKeySpec {
        name: name.into(),
        plane_scopes: Some(
            ["t1", "t2"]
                .iter()
                .map(|value| busbar_contract::records::ScopeRef {
                    kind: KIND.into(),
                    value: (*value).into(),
                })
                .collect(),
        ),
        labels: std::collections::BTreeMap::from([(LABEL.0.into(), LABEL.1.into())]),
        ..Default::default()
    };
    let now = busbar_kernel::store::now();
    let (key, token) = match audience {
        Some(audience) => gov
            .mint_signed_for_audience_async(spec, now + 3600, now, audience)
            .await
            .expect("mint an audience-bound key through the actual governance"),
        None => gov
            .mint_signed_async(spec, now + 3600, now)
            .await
            .expect("mint a key through the actual governance"),
    };
    (key, token.expose(&busbar_kernel::seal::lend()).to_string())
}

/// One request through the deployment's router, charged as the listener charges it (its head and
/// its body in the request snapshot): the status and the JSON body (`Null` when empty).
async fn answer(
    app: &Arc<busbar_kernel::state::App>,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: &[u8],
) -> (axum::http::StatusCode, json::Value) {
    use busbar_kernel::inbound::request_snapshot::{ChargedRequestSnapshot, SnapshotInput};
    let mut builder = axum::http::Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    if !body.is_empty() {
        builder = builder.header("content-type", "application/json");
    }
    let mut request = builder
        .body(axum::body::Body::from(body.to_vec()))
        .expect("a well-formed request");
    let snapshot = ChargedRequestSnapshot::capture_header_map(
        SnapshotInput {
            method: request.method().as_str(),
            path: request.uri().path(),
            query: request.uri().query().unwrap_or(""),
            query_present: request.uri().query().is_some(),
            authority: "",
            headers: request.headers(),
            peer: "",
            tls_peer_cert: &[],
            body,
            now_s: busbar_kernel::store::now(),
        },
        &super::auth_admit_tests::lease(),
    )
    .expect("the request is charged");
    request.extensions_mut().insert(snapshot);
    let router = busbar_kernel::build_router(Arc::clone(app));
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tower::ServiceExt::oneshot(router, request),
    )
    .await
    .expect("the delegate route answers within ten seconds")
    .expect("the router answers");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("the answer body reads");
    let value = if bytes.is_empty() {
        json::Value::default()
    } else {
        json::parse_value(&bytes).expect("a JSON answer body")
    };
    (status, value)
}

fn ask(items: &[&str], ttl_secs: u64) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "scopes": { KIND: items },
        "ttl_secs": ttl_secs,
    }))
    .expect("the mint body encodes")
}

/// A key mints a delegate at `POST /auth/delegate` (the token shown once, verifiable by the
/// engine), a stranger and a forged id get 404 at `DELETE /auth/delegate/{id}`, and the root's
/// own revoke answers 204 and refuses the token at once.
#[tokio::test]
async fn a_key_mints_a_delegate_at_auth_delegate_and_revokes_it_by_id() {
    let app = deployment("plane-a-delegate-mint-revoke", enabled()).await;
    let gov = app
        .governance
        .as_ref()
        .expect("the actual Store governs keys");
    let (_, root) = key(gov, "plane-a-root", None).await;
    let (_, stranger) = key(gov, "plane-a-stranger", None).await;

    let (status, body) = answer(&app, "POST", "/auth/delegate", None, &ask(&["t1"], 300)).await;
    assert_eq!(
        status,
        axum::http::StatusCode::UNAUTHORIZED,
        "an unverified caller is the one 401: {body}"
    );

    let before = busbar_kernel::store::now();
    let (status, body) = answer(
        &app,
        "POST",
        "/auth/delegate",
        Some(&root),
        &ask(&["t1"], 300),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    let id = body["id"].as_str().expect("the delegate id").to_owned();
    let token = body["token"]
        .as_str()
        .expect("the delegate token")
        .to_owned();
    let exp = body["exp"].as_u64().expect("the delegate expiry");
    assert!(token.starts_with("bbd_"), "a delegate is a bbd_ token");
    assert!(
        exp > before && exp <= busbar_kernel::store::now() + 300,
        "exp is within the asked TTL"
    );
    assert!(
        body.get("labels").is_none(),
        "a delegate has no labels of its own"
    );
    assert!(
        gov.verify_token_authority(&token, busbar_kernel::store::now(), None)
            .is_some(),
        "the minted delegate verifies on the engine that minted it"
    );

    let (status, body) = answer(
        &app,
        "POST",
        "/auth/delegate",
        Some(&root),
        &ask(&["t9"], 300),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{body}");
    assert_eq!(
        body["code"].as_str(),
        Some("BUSBAR-4051"),
        "a scope the caller does not hold is its stable code"
    );

    let item = format!("/auth/delegate/{id}");
    let (status, _) = answer(&app, "DELETE", &item, Some(&stranger), &[]).await;
    assert_eq!(
        status,
        axum::http::StatusCode::NOT_FOUND,
        "a stranger's revoke is 404: no existence leak"
    );
    let (status, _) = answer(
        &app,
        "DELETE",
        "/auth/delegate/dlg_forged",
        Some(&root),
        &[],
    )
    .await;
    assert_eq!(
        status,
        axum::http::StatusCode::NOT_FOUND,
        "a forged id is 404"
    );
    assert!(
        gov.verify_token_authority(&token, busbar_kernel::store::now(), None)
            .is_some(),
        "the refused revokes left the delegate live"
    );

    let (status, body) = answer(&app, "DELETE", &item, Some(&root), &[]).await;
    assert_eq!(status, axum::http::StatusCode::NO_CONTENT, "{body}");
    assert!(
        gov.verify_token_authority(&token, busbar_kernel::store::now(), None)
            .is_none(),
        "a revoked delegate is refused at once on the node that revoked it"
    );
}

/// The delegate surface judges audiences in the verifier: a key bound to a resource that is not
/// one of the issuer's protected resources (here none is: no issuer is settled) is the one 401
/// at `POST /auth/delegate`, never a mint.
#[tokio::test]
async fn an_audience_bound_key_whose_audience_is_not_protected_is_the_one_401_at_auth_delegate() {
    let app = deployment("plane-a-delegate-unprotected-audience", enabled()).await;
    let gov = app
        .governance
        .as_ref()
        .expect("the actual Store governs keys");
    let (_, bound) = key(gov, "plane-a-bound", Some(AUDIENCE)).await;
    let (status, body) = answer(
        &app,
        "POST",
        "/auth/delegate",
        Some(&bound),
        &ask(&["t1"], 300),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED, "{body}");
    assert!(body.get("token").is_none(), "nothing is minted");
}

/// With `delegated_mint` absent (disabled), a verified key's mint is 403 with its stable code,
/// not an unknown route.
#[tokio::test]
async fn a_mint_with_delegated_mint_disabled_is_403_with_its_stable_code() {
    let app = deployment("plane-a-delegate-disabled", serde_json::json!({})).await;
    let gov = app
        .governance
        .as_ref()
        .expect("the actual Store governs keys");
    let (_, root) = key(gov, "plane-a-disabled-root", None).await;
    let (status, body) = answer(
        &app,
        "POST",
        "/auth/delegate",
        Some(&root),
        &ask(&["t1"], 300),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["code"].as_str(), Some("BUSBAR-4046"), "{body}");
    assert!(body.get("token").is_none(), "nothing is minted");
}
