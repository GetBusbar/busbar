// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::root::test_plugins as plugins;
use crate::test_common as common;
use busbar_contract::json::JsonValueTrait as _;
use std::io::Write;
use std::sync::{Arc, Mutex};

const AUDIENCE: &str = "api://auth-self-groups";

/// One presentation: its name, the headers it carries, and the 4032 reason it must be refused with.
type Case = (&'static str, Vec<(&'static str, String)>, &'static str);

/// What a deployment with no `oauth_as` answers for any DPoP-bound or DPoP-scheme presentation.
const UNVERIFIABLE: &str = "This deployment does not verify DPoP proofs, so a DPoP-bound or \
                            DPoP-scheme presentation cannot be accepted (RFC 9449). Present an \
                            unbound bearer token.";

/// The public origin of the deployment that also serves as an authorization server.
const AUTHORIZATION_SERVER: &str = "https://as.auth-dpop.example";

/// The actual product, with an actual OIDC chain and Store, and no authorization server.
async fn no_authorization_server(tag: &str) -> (Arc<busbar_kernel::state::App>, NativeAuth) {
    let (app, auth) = deployment(tag, None).await;
    // The linked owner builds a handle on every boot, dormant or serving: with no `oauth_as`
    // configured its settled generation serves nothing.
    assert!(
        !busbar_kernel::issuer::seam::serves(app.issuer()),
        "precondition: no actual authorization server is configured"
    );
    (app, auth)
}

/// The same deployment serving as an authorization server at [`AUTHORIZATION_SERVER`]: its
/// `oauth_as`, and the MCP plane instance (`tools:`) whose routes name that origin as their
/// audience, the protected resource the boot settles the issuer with (`root::min3_boot`).
async fn with_authorization_server(tag: &str) -> (Arc<busbar_kernel::state::App>, NativeAuth) {
    let (app, auth) = deployment(tag, Some(AUTHORIZATION_SERVER)).await;
    assert!(
        busbar_kernel::issuer::seam::serves(app.issuer()),
        "precondition: the configured authorization server serves"
    );
    (app, auth)
}

/// The actual product, with an actual OIDC chain and Store, serving as an authorization server at
/// `authorization_server` when one is named.
async fn deployment(
    tag: &str,
    authorization_server: Option<&str>,
) -> (Arc<busbar_kernel::state::App>, NativeAuth) {
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch(&format!(
        "auth-dpop-no-as-{tag}-{}",
        busbar_kernel::door::op_id().counter()
    ));
    let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
    std::fs::write(directory.join("store.tar.gz"), archive)
        .expect("stage the actual store archive");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual store settings are an object"
    );
    let oidc_path = common::plugins::token_verifier_cdylib_path()
        .expect("the freshly built actual OIDC product is required");
    let oidc_module = crate::root::test_plugins::native_image(&oidc_path).name;
    common::credentials::install_auth_plugin(&directory, &oidc_module, true);
    let signing = directory.join("signing-key");
    std::fs::write(&signing, hex::encode([9u8; 32]))
        .expect("write the actual configured signing key");
    // The start stage over the staged images (the dropped-in OIDC image answers its module word),
    // then the operator's binding, as `main` runs them before any configuration is read. 1.6 has
    // no admin API without a credential (BUSBAR-3115), so the deployment holds the operator row
    // as its default admin chain's credential; it is named nowhere on the data chain.
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let operator_secret = directory.join("operator-token");
    std::fs::write(&operator_secret, "admintok").expect("write the actual operator secret");
    let mut document = busbar_contract::json::json!({
        "providers": {},
        // The file a generation is rebuilt from states the plaintext test listener's acceptance,
        // as the fixtures whose configuration is written to disk do (`admin_kinds`).
        "listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture data listener" },
        // The battery's identity provider is a loopback JWKS (docs/configuration.md
        // `outbound.block_private_addresses`).
        "outbound": { "block_private_addresses": false },
        // The data chain reads a credential from `x-api-key` as well as `authorization`: its
        // `keys` member's configured carriers, the product's one way to name a secondary field.
        "identity-providers": {
            "corp": { "module": oidc_module, "settings": common::credentials::settings(AUDIENCE) },
            "keys": { "module": "keys", "settings": { "carriers": ["authorization", "x-api-key"] } },
            (operator): {
                "module": operator,
                "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_secret) }
            }
        },
        "auth": {
            "chain": ["corp", "keys"], "admin_auth": [operator], "signing_key": { "file": signing },
            "key_ttl": "1h",
            "role_bindings": { "corp": { "eng": { "group": "team" } } }
        },
        "groups": { "team": { "child_default": { "limits": [{ "budget": 500, "per": "month" }] } } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    });
    if let Some(origin) = authorization_server {
        document["public_url"] = busbar_contract::json::json!(origin);
        document["oauth_as"] = busbar_contract::json::to_value(
            &busbar_core_oauth2::config::OauthAsCfg::default()
                .authoring(&busbar_kernel::seal::acquire()),
        )
        .expect("the OAuth config serializes");
        // Core protects only the settled `routes.<id>.audience` (CC-53), on the MCP routes.
        document["tools"] = busbar_contract::json::json!({
            "canonical_uri": origin,
            "routes": {
                "2": { "audience": origin },
                "3": { "audience": origin },
                "4": { "audience": origin },
            },
        });
    }
    // The deployment is booted from its configuration file, as `main` boots it: a self-serve
    // exchange provisions the caller's personal group by building a fresh generation over that
    // file (8df037790e, T193), so a deployment with no file can provision nothing. The file states
    // the very document served, its plugin policy included.
    document["plugins"] = crate::root::test_plugins::trusted_config_document(&directory);
    let config_path = directory.join("config.json");
    let providers_path = directory.join("providers.json");
    std::fs::write(
        &config_path,
        busbar_contract::json::to_string(&document).expect("the document serializes"),
    )
    .expect("write the configuration file");
    std::fs::write(&providers_path, b"{}").expect("write the providers file");
    // The deployment booted in the production order (`native_admin`): its Store opened once, the
    // OIDC instance opened by `finish`, and the data chain installed as `App::native_data` by the
    // native admin authority (BA-F-9). A line session is judged by it.
    let served = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .config_paths(Some(config_path), Some(providers_path)),
    )
    .await;
    let app = served.current();
    assert!(
        app.native_data.is_some(),
        "the configured data chain judges every line session"
    );
    (app, NativeAuth { _served: served })
}

/// The served deployment the data chain verifies with, held for as long as its app is used.
struct NativeAuth {
    _served: crate::distribution::rig::native_admin::ServedAdmin,
}

async fn answer(
    router: &axum::Router,
    method: &str,
    uri: &str,
    headers: &[(&str, String)],
) -> (u16, String) {
    let mut request = axum::http::Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    let mut request = request.body(axum::body::Body::empty()).unwrap();
    // The head as the native listener charges it and hands it to a public core route (the token
    // exchange judges it with the data chain, BA-F-9).
    let fields: Vec<(&str, &[u8])> = headers
        .iter()
        .map(|(name, value)| (*name, value.as_bytes()))
        .collect();
    let snapshot = busbar_kernel::inbound::request_snapshot::ChargedRequestSnapshot::capture(
        busbar_kernel::inbound::request_snapshot::SnapshotInput {
            method,
            path: uri,
            query: "",
            query_present: false,
            authority: "",
            headers: fields.iter().copied(),
            peer: "",
            tls_peer_cert: &[],
            body: &[],
            now_s: busbar_kernel::store::now(),
        },
        &super::auth_admit_tests::lease(),
    )
    .expect("the request head is charged");
    request.extensions_mut().insert(snapshot);
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tower::ServiceExt::oneshot(router.clone(), request),
    )
    .await
    .expect("the actual request is bounded")
    .unwrap();
    let status = response.status().as_u16();
    let bytes = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        axum::body::to_bytes(response.into_body(), 64 * 1024),
    )
    .await
    .expect("the actual body is bounded")
    .unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

/// Whether the deployment's native data chain admits `token` (BA-F-9: the one Authenticate).
async fn admitted_by_the_data_chain(app: &Arc<busbar_kernel::state::App>, token: &str) -> bool {
    crate::root::serve::lines::session(
        Arc::clone(app),
        super::auth_admit_tests::lease(),
        "mcp",
        "stdio",
        Some(AUDIENCE),
        Some(token.into()),
    )
    .await
    .is_ok()
}

#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);

impl Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Buf {
    fn take(&self) -> String {
        String::from_utf8(std::mem::take(&mut *self.0.lock().unwrap())).unwrap()
    }
}

/// Capture this (current-thread) test's diagnostics for as long as the guard lives.
fn capture() -> (Buf, tracing::subscriber::DefaultGuard) {
    let buf = Buf::default();
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    tracing::callsite::rebuild_interest_cache();
    (buf, guard)
}

fn assert_refused_record(text: &str, surface: &str, reason: &str, case: &str) {
    assert!(
        text.lines().any(|line| line.contains("diag=BUSBAR-4032")
            && line.contains(&format!("surface={surface}"))
            && line.contains(&format!("reason={reason}"))),
        "{case}: BUSBAR-4032 surface={surface} reason={reason} is recorded; got: {text:?}"
    );
}

fn bound_token(jkt: serde_json::Value) -> String {
    common::credentials::token_with_claims(
        "alice",
        &["eng"],
        AUDIENCE,
        serde_json::json!({ "cnf": { "jkt": jkt } }),
    )
}

#[tokio::test]
async fn without_an_authorization_server_a_dpop_presentation_is_refused_and_explained() {
    let (app, _auth) = no_authorization_server("presentation").await;
    let token = common::credentials::token_for("alice", &["eng"], AUDIENCE);
    let router = busbar_kernel::build_router(Arc::clone(&app));
    let (absent_status, absent_body) = answer(&router, "GET", "/stats", &[]).await;
    assert_eq!(absent_status, 401, "the actual chain requires a credential");
    let (buf, _guard) = capture();
    let (presented_status, presented_body) = answer(
        &router,
        "GET",
        "/stats",
        &[
            ("authorization", format!("DPoP {token}")),
            ("dpop", "a.b.c".to_owned()),
        ],
    )
    .await;
    assert_eq!(presented_status, 401, "a DPoP presentation is refused");
    assert!(
        presented_body.contains(UNVERIFIABLE),
        "the refusal explains itself: {presented_body}"
    );
    assert_ne!(
        presented_body, absent_body,
        "a refused DPoP presentation is not answered as an absent credential"
    );
    assert_refused_record(&buf.take(), "door", "unverifiable", "DPoP scheme");
    assert!(
        admitted_by_the_data_chain(&app, &token).await,
        "a genuinely signed unbound OIDC bearer is admitted"
    );
    let anonymous = answer(&router, "POST", "/auth/token", &[]).await;
    assert_eq!(
        (anonymous.0, anonymous.1.as_str()),
        (401, absent_body.as_str())
    );
}

#[tokio::test]
async fn without_an_authorization_server_a_dpop_bound_token_is_refused_at_the_door() {
    let (app, _auth) = no_authorization_server("door").await;
    let router = busbar_kernel::build_router(Arc::clone(&app));
    let unbound = common::credentials::token_for("alice", &["eng"], AUDIENCE);
    assert!(
        admitted_by_the_data_chain(&app, &unbound).await,
        "precondition: the data chain admits the unbound credential"
    );
    let bound = bound_token(serde_json::json!(
        "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
    ));
    let cases: Vec<Case> = vec![
        (
            "bound bearer",
            vec![("authorization", format!("Bearer {bound}"))],
            "bound_bearer",
        ),
        (
            "bound x-api-key",
            vec![("x-api-key", bound.clone())],
            "bound_bearer",
        ),
        (
            "hidden behind an unbound bearer",
            vec![
                ("authorization", format!("Bearer {unbound}")),
                ("x-api-key", bound.clone()),
            ],
            "bound_bearer",
        ),
        (
            "second x-api-key occurrence",
            vec![("x-api-key", unbound.clone()), ("x-api-key", bound.clone())],
            "bound_bearer",
        ),
        (
            "malformed numeric jkt",
            vec![(
                "authorization",
                format!("Bearer {}", bound_token(serde_json::json!(123))),
            )],
            "bound_bearer",
        ),
        (
            "malformed object jkt",
            vec![("x-api-key", bound_token(serde_json::json!({})))],
            "bound_bearer",
        ),
        (
            "DPoP scheme with a bound x-api-key",
            vec![
                ("authorization", "DPoP anything".to_owned()),
                ("x-api-key", bound.clone()),
            ],
            "unverifiable",
        ),
        (
            "DPoP scheme with an unbound x-api-key",
            vec![
                ("authorization", "DPoP anything".to_owned()),
                ("x-api-key", unbound.clone()),
            ],
            "unverifiable",
        ),
        (
            "DPoP scheme alone",
            vec![("authorization", format!("DPoP {bound}"))],
            "unverifiable",
        ),
    ];
    let (buf, _guard) = capture();
    for (case, headers, reason) in cases {
        let (status, body) = answer(&router, "GET", "/stats", &headers).await;
        assert_eq!(status, 401, "{case}: refused");
        assert!(body.contains(UNVERIFIABLE), "{case}: explained: {body}");
        assert_refused_record(&buf.take(), "door", reason, case);
    }
}

#[tokio::test]
async fn without_an_authorization_server_a_dpop_bound_token_is_never_exchanged() {
    let (app, _auth) = no_authorization_server("exchange").await;
    let gov = app.governance.clone().expect("governance mints keys here");
    let router = busbar_kernel::build_router(app);
    let bound = bound_token(serde_json::json!(
        "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
    ));
    let refused = serde_json::json!({
        "error": "sender_constrained",
        "error_description": UNVERIFIABLE,
    });
    let cases: Vec<Case> = vec![
        (
            "bound bearer",
            vec![("authorization", format!("Bearer {bound}"))],
            "bound_bearer",
        ),
        (
            "bound x-api-key",
            vec![("x-api-key", bound.clone())],
            "bound_bearer",
        ),
        (
            "DPoP scheme with a bound x-api-key",
            vec![
                ("authorization", "DPoP x".to_owned()),
                ("x-api-key", bound.clone()),
            ],
            "unverifiable",
        ),
        (
            "malformed jkt",
            vec![(
                "authorization",
                format!("Bearer {}", bound_token(serde_json::json!(123))),
            )],
            "bound_bearer",
        ),
    ];
    let (buf, _guard) = capture();
    for (case, headers, reason) in cases {
        let (status, body) = answer(&router, "POST", "/auth/token", &headers).await;
        assert_eq!(
            (
                status,
                serde_json::from_str::<serde_json::Value>(&body).ok()
            ),
            (401, Some(refused.clone())),
            "{case}: refused and explained"
        );
        assert_refused_record(&buf.take(), "exchange", reason, case);
        assert!(
            gov.all_keys_async().await.unwrap().is_empty(),
            "{case}: no key is minted"
        );
    }
    let unbound = common::credentials::token_for("alice", &["eng"], AUDIENCE);
    let (status, body) = answer(
        &router,
        "POST",
        "/auth/token",
        &[("authorization", format!("Bearer {unbound}"))],
    )
    .await;
    assert_eq!(status, 200, "an unbound IdP token still exchanges: {body}");
    assert_eq!(gov.all_keys_async().await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_dpop_bound_line_session_credential_is_refused_and_explained() {
    let (app, _auth) = no_authorization_server("session").await;
    a_bound_line_session_credential_is_refused(app).await;
}

/// The same refusal where the deployment serves as an authorization server: a line session
/// carries no proof, so a bound credential is refused whether or not the deployment could
/// verify one. A deployment boots once per process (`native_admin`), so this one is its own.
#[tokio::test]
async fn a_dpop_bound_line_session_credential_is_refused_where_an_authorization_server_serves() {
    let (app, _auth) = with_authorization_server("session-as").await;
    a_bound_line_session_credential_is_refused(app).await;
}

/// `app` refuses a DPoP-bound line session credential, names the binding and the carrier's
/// variable, records it, and still admits an unbound audience-bound credential.
async fn a_bound_line_session_credential_is_refused(app: Arc<busbar_kernel::state::App>) {
    let env = crate::root::serve::lines::env_credential("mcp", "stdio");
    let bound = bound_token(serde_json::json!(
        "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
    ));
    let unbound = common::credentials::token_for("alice", &["eng"], AUDIENCE);
    let configured = busbar_kernel::issuer::seam::serves(app.issuer());
    let (buf, guard) = capture();
    let refused = crate::root::serve::lines::session(
        app.clone(),
        super::auth_admit_tests::lease(),
        "mcp",
        "stdio",
        Some(AUDIENCE),
        Some(bound.as_str().into()),
    )
    .await;
    drop(guard);
    let sentence = refused.err().unwrap_or_else(|| {
        panic!("a bound session credential is refused (oauth_as configured: {configured})")
    });
    assert!(
        sentence.contains("DPoP-bound") && sentence.contains(&env),
        "the refusal names the binding and {env}: {sentence}"
    );
    assert_refused_record(&buf.take(), "session", "unverifiable", "line session");
    assert!(
        crate::root::serve::lines::session(
            app.clone(),
            super::auth_admit_tests::lease(),
            "mcp",
            "stdio",
            Some(AUDIENCE),
            Some(unbound.as_str().into()),
        )
        .await
        .is_ok(),
        "an unbound audience-bound credential still reaches the chain and is admitted \
         (oauth_as configured: {configured})"
    );
}
