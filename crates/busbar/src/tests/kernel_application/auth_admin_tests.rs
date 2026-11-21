// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ADMIN AUTH GATE AS THE PRODUCT SERVES IT. The signed OIDC image (the MIN-3 cdylib
//! `BUSBAR_TEST_AUTH_OIDC_CDYLIB` names) is dropped into the deployment's plugins directory beside
//! the actual Store, the whole deployment boots in the production order and is served on its
//! native listeners (`rig::native_admin::serve`), and every admin request is a real HTTP request
//! to the `admin_listen` native listener, judged by the native admin authority over the opened
//! OIDC instance (`min3_admin_auth::install`).

use crate::distribution::rig::native_admin;
use crate::root::test_plugins as plugins;
use crate::test_common as common;
use busbar_contract::json::JsonValueTrait as _;
use std::sync::Arc;
use std::time::Duration;

/// The module word the engine admits the OIDC image under: the image's own name.
fn oidc_module() -> String {
    let artifact = common::plugins::token_verifier_cdylib_path()
        .expect("the freshly built actual OIDC product is required");
    crate::root::test_plugins::native_image(&artifact).name
}

/// Stage the actual Store and the signed OIDC image in scratch `tag`, configure the one admin
/// identity provider `provider` (the OIDC image, capped at `max_admin_scope`, with `settings`)
/// under `role_bindings`, and serve the deployment on its native listeners.
async fn serve(
    tag: &str,
    provider: &str,
    max_admin_scope: &str,
    settings: serde_json::Map<String, serde_json::Value>,
    role_bindings: serde_json::Value,
) -> native_admin::ServedAdmin {
    let (module, directory, store_settings) = crate::distribution::rig::actual_store(tag);
    assert!(
        store_settings.is_object(),
        "the actual store settings are an object"
    );
    let oidc_module = oidc_module();
    common::credentials::install_auth_plugin(&directory, &oidc_module, true);
    let signing = directory.join("signing-key");
    std::fs::write(&signing, hex::encode([9u8; 32]))
        .expect("write the actual configured signing key");
    // The battery's identity provider is a loopback JWKS: the one allowance 1.6.0 has for a
    // private identity provider is the private-address refusal off (docs/configuration.md
    // `outbound.block_private_addresses`). The data chain is the named open relay, granted
    // nothing (`role_bindings.anonymous` absent: it reaches no kind); an empty chain is
    // refused, and these cases judge the admin gate only. Every case serves on a multi-thread
    // runtime, as the binary does: a synchronous secret read (`auth.signing_key`) waits on it.
    let document = serde_json::json!({
        "providers": {},
        "outbound": { "block_private_addresses": false },
        "identity-providers": {
            (provider): { "module": oidc_module, "max_admin_scope": max_admin_scope, "settings": settings }
        },
        "auth": {
            "chain": ["anonymous"], "admin_auth": [provider], "signing_key": { "file": signing },
            "key_ttl": "1h",
            "role_bindings": role_bindings
        },
        "groups": { "team": { "child_default": { "limits": [{ "budget": 500, "per": "month" }] } } },
        "store": { "module": module, "settings": store_settings },
        "advanced": {  },
    });
    // Read as the product reads a configuration file: its own JSON value, numbers kept numbers.
    let document = busbar_contract::json::parse_value(
        serde_json::to_string(&document)
            .expect("the deployment document renders")
            .as_bytes(),
    )
    .expect("the deployment document is JSON");
    native_admin::serve(native_admin::AdminServing::new(
        document,
        crate::root::test_plugins::trusted_config(&directory),
    ))
    .await
}

/// `Authorization: Bearer <token>`.
fn bearer(token: &str) -> Option<(&'static str, String)> {
    Some(("authorization", format!("Bearer {token}")))
}

/// One real HTTP request to the native listener at `addr` presenting `field` (and a JSON `body`):
/// its status and its body.
async fn call(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    field: Option<(&'static str, String)>,
    body: Option<&'static str>,
) -> (u16, String) {
    let method = reqwest::Method::from_bytes(method.as_bytes()).expect("an HTTP method");
    let mut request = reqwest::Client::new().request(method, format!("http://{addr}{path}"));
    if let Some((name, value)) = field {
        request = request.header(name, value);
    }
    if let Some(body) = body {
        request = request
            .header("content-type", "application/json")
            .body(body);
    }
    let response = tokio::time::timeout(Duration::from_secs(10), request.send())
        .await
        .expect("the actual admin request is bounded")
        .expect("the native listener answers");
    let status = response.status().as_u16();
    let text = tokio::time::timeout(Duration::from_secs(10), response.text())
        .await
        .expect("the actual response body is bounded")
        .expect("the actual response body reads");
    (status, text)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_plugin_full_binding_allows_mutation() {
    const CHILD: &str = "BUSBAR_AUTH_ADMIN_FULL_BINDING_CHILD";
    const WITNESS: &str = "actual root case admin_plugin_full_binding_allows_mutation completed";
    isolated!(CHILD, WITNESS);
    let served = serve(
        "auth-admin-full",
        "test-scope-module",
        "full",
        common::credentials::settings("api://auth-self-groups"),
        serde_json::json!({ "test-scope-module": { "minters": { "admin_scope": "full" } } }),
    )
    .await;
    let token = common::credentials::token_for("alice", &["minters"], "api://auth-self-groups");
    assert!(
        busbar_core_admin::verb::row_of(busbar_core_admin::verb::KernelVerb::PostHooks)
            .is_some_and(|row| row.bound),
        "the actual product binds the mutation verb"
    );
    let (status, _) = call(
        served.addr,
        "POST",
        "/api/v1/admin/hooks",
        bearer(&token),
        Some("{}"),
    )
    .await;
    assert_ne!(status, 401, "full binding must authenticate");
    assert_ne!(
        status, 403,
        "full binding satisfies the actual mutation scope"
    );
    served.stop().await;
    println!("{WITNESS}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_max_admin_scope_caps_binding() {
    const CHILD: &str = "BUSBAR_AUTH_ADMIN_SCOPE_CAP_CHILD";
    const WITNESS: &str = "actual root case admin_max_admin_scope_caps_binding completed";
    isolated!(CHILD, WITNESS);
    let served = serve(
        "auth-admin-capped",
        "test-scope-module",
        "read-only",
        common::credentials::settings("api://auth-self-groups"),
        serde_json::json!({ "test-scope-module": { "ops": { "admin_scope": "full" } } }),
    )
    .await;
    let token = common::credentials::token_for("alice", &["ops"], "api://auth-self-groups");
    assert!(
        busbar_core_admin::verb::row_of(busbar_core_admin::verb::KernelVerb::PostHooks)
            .is_some_and(|row| row.bound),
        "the actual product binds the mutation verb"
    );
    let (status, _) = call(
        served.addr,
        "POST",
        "/api/v1/admin/hooks",
        bearer(&token),
        Some("{}"),
    )
    .await;
    assert_eq!(
        status, 403,
        "a read-only ceiling caps a full binding below the actual Full mutation scope"
    );
    served.stop().await;
    println!("{WITNESS}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_plugin_readonly_binding_get_ok_post_403() {
    const CHILD: &str = "BUSBAR_AUTH_ADMIN_READONLY_BINDING_CHILD";
    const WITNESS: &str =
        "actual root case admin_plugin_readonly_binding_get_ok_post_403 completed";
    isolated!(CHILD, WITNESS);
    let served = serve(
        "auth-admin-readonly",
        "test-scope-module",
        "read-only",
        common::credentials::settings("api://auth-self-groups"),
        serde_json::json!({ "test-scope-module": { "viewers": { "admin_scope": "read-only" } } }),
    )
    .await;
    let token = common::credentials::token_for("alice", &["viewers"], "api://auth-self-groups");
    let (get, _) = call(
        served.addr,
        "GET",
        "/api/v1/admin/keys",
        bearer(&token),
        None,
    )
    .await;
    assert_ne!(
        get, 403,
        "read-only binding satisfies the actual ReadOnly scope"
    );
    assert_ne!(get, 401, "the real OIDC credential authenticates");
    assert_eq!(get, 200, "the actual key-list handler answers");
    let (post, body) = call(
        served.addr,
        "POST",
        "/api/v1/admin/hooks",
        bearer(&token),
        Some("{}"),
    )
    .await;
    assert_eq!(post, 403, "read-only binding cannot mutate");
    assert!(
        body.contains("\"forbidden\""),
        "the frozen forbidden envelope remains: {body}"
    );
    served.stop().await;
    println!("{WITNESS}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn roleless_external_admin_principal_denied() {
    const CHILD: &str = "BUSBAR_AUTH_ADMIN_ROLELESS_CHILD";
    const WITNESS: &str = "actual root case roleless_external_admin_principal_denied completed";
    isolated!(CHILD, WITNESS);
    let served = serve(
        "auth-admin-roleless",
        "ext-admin",
        "full",
        common::credentials::settings("api://auth-self-groups"),
        serde_json::json!({}),
    )
    .await;
    let token = common::credentials::token_for("admin", &[], "api://auth-self-groups");
    let (status, _) = call(
        served.addr,
        "GET",
        "/api/v1/admin/keys",
        bearer(&token),
        None,
    )
    .await;
    assert_eq!(
        status, 403,
        "a genuinely identified roleless external principal earns no admin grant"
    );
    served.stop().await;
    println!("{WITNESS}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forbidden_admin_requests_audit_once_per_window() {
    const CHILD: &str = "BUSBAR_AUTH_ADMIN_FORBIDDEN_AUDIT_CHILD";
    const WITNESS: &str =
        "actual root case forbidden_admin_requests_audit_once_per_window completed";
    isolated!(CHILD, WITNESS);
    let served = serve(
        "auth-admin-audit-window",
        "test-scope-module",
        "full",
        common::credentials::settings("api://auth-self-groups"),
        serde_json::json!({}),
    )
    .await;
    let unique = format!(
        "unbound-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let principal_id = common::credentials::principal_id(&unique);
    let token =
        common::credentials::token_for(&unique, &[unique.as_str()], "api://auth-self-groups");
    for _ in 0..50 {
        let (status, _) = call(
            served.addr,
            "GET",
            "/api/v1/admin/keys",
            bearer(&token),
            None,
        )
        .await;
        assert_eq!(
            status, 403,
            "an authenticated unbound role is forbidden even on an actual ReadOnly GET"
        );
    }
    let n = busbar_kernel::audit::auditlog::AUDIT_LOG
        .list_filtered(0, busbar_kernel::audit_ring::MAX_AUDIT_ENTRIES, None, None)
        .iter()
        .filter(|entry| entry.action == "admin.forbidden" && entry.principal == principal_id)
        .count();
    assert!(
        (1..=2).contains(&n),
        "50 forbidden requests from one actual principal produce1..=2 window-bounded audit rows, got {n}"
    );
    served.stop().await;
    println!("{WITNESS}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_admin_gate_admits_only_the_listed_verbs() {
    const CHILD: &str = "BUSBAR_AUTH_ADMIN_LISTED_VERBS_CHILD";
    const WITNESS: &str = "actual root case the_admin_gate_admits_only_the_listed_verbs completed";
    isolated!(CHILD, WITNESS);
    let served = serve(
        "auth-admin-named",
        "test-scope-module",
        "full",
        common::credentials::settings("api://auth-self-groups"),
        serde_json::json!({ "test-scope-module": { "ops": { "verbs": ["post_config_apply"] } } }),
    )
    .await;
    let token = common::credentials::token_for("ops", &["ops"], "api://auth-self-groups");
    assert!(
        [
            busbar_core_admin::verb::KernelVerb::PostConfigApply,
            busbar_core_admin::verb::KernelVerb::PostKeys,
            busbar_core_admin::verb::KernelVerb::GetKeys,
        ]
        .into_iter()
        .all(|verb| busbar_core_admin::verb::row_of(verb).is_some_and(|row| row.bound)),
        "the actual closed product table binds the named and unlisted verbs"
    );
    let (listed, _) = call(
        served.addr,
        "POST",
        "/api/v1/admin/config/apply",
        bearer(&token),
        Some("{}"),
    )
    .await;
    assert_ne!(listed, 401, "the actual named role authenticates");
    assert_ne!(listed, 403, "the actual named verb passes authorization");
    for (method, needed) in [("POST", "full"), ("GET", "read-only")] {
        let (refused, body) = call(
            served.addr,
            method,
            "/api/v1/admin/keys",
            bearer(&token),
            Some("{}"),
        )
        .await;
        assert_eq!(
            refused, 403,
            "{method}: the actual role's list does not name this verb"
        );
        assert_eq!(
            body,
            format!(
                "{{\"error\":{{\"code\":\"forbidden\",\"message\":\"this endpoint requires the `{needed}` admin scope\"}}}}"
            ),
            "the actual refusal keeps the existing scope envelope byte for byte"
        );
    }
    served.stop().await;
    println!("{WITNESS}");
}

#[test]
fn actual_operator_requests_keep_credentials_out_of_core_logs() {
    use std::io::Write;
    use std::sync::Mutex;
    const EXPECTED: &str = "configured-operator-secret-46da";
    const BEARER: &str = "secret-bearer-value-7f3a";
    const HEADER: &str = "secret-header-value-91cc";

    #[derive(Clone, Default)]
    struct LogBytes(Arc<Mutex<Vec<u8>>>);
    impl Write for LogBytes {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let logs = LogBytes::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(async {
            crate::dist_root_install::install();
            let library_path = crate::root::test_plugins::application_store_library();
            let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest("store", &library_path, crate::root::test_plugins::FIXTURE_PUBLISHER);
            let library = std::fs::read(library_path).expect("the actual store library reads");
            let directory = plugins::scratch("auth-admin-logs");
            let archive = plugins::signed(&crate::dist_root_install::release_key(), manifest, &library);
            std::fs::write(directory.join("store.tar.gz"), archive)
                .expect("stage the actual store archive");
            let settings = crate::root::test_plugins::application_store_settings(&directory);
            assert!(
                settings.is_object(),
                "the actual store settings are an object"
            );
            let operator = crate::root::test_plugins::bind_operator();
            assert!(!operator.is_empty(), "the actual root registers its operator product");
            let credential = directory.join("operator-credential");
            std::fs::write(&credential, EXPECTED).expect("write the normal operator secret file");
            let signing = directory.join("signing-key");
            std::fs::write(&signing, hex::encode([9u8; 32]))
                .expect("write the actual configured signing key");
            let deploy = busbar_kernel::config::deploy_from_deserializer(serde_json::json!({
                "providers": {},
                "identity-providers": {
                    (operator): { "module": operator, "token": { "file": credential } }
                },
                "auth": {
                    "chain": [], "admin_auth": [operator], "signing_key": { "file": signing },
                    "key_ttl": "1h",
                    "role_bindings": {}
                },
                "groups": { "team": { "child_default": { "limits": [{ "budget": 500, "per": "month" }] } } },
                "store": { "module": module, "settings": settings },
                "advanced": {  },
            }), &crate::root::boot::axis_test_grammar())
            .expect("the product deployment parses");
            let config = busbar_kernel::config::resolve(&deploy, &Default::default())
                .expect("the product deployment resolves");
            let plugin_config = crate::root::test_plugins::trusted_config(&directory);
            let rules = Arc::new(crate::root::door_steps::Rules::default())
                as Arc<dyn busbar_kernel::appbuild::RootRules>;
            let crate::root::min3_boot::fixture::Fixture { backend: anchor, rules,
        owners: _owners, } = crate::root::min3_boot::fixture::open(&config, &plugin_config, rules).await.expect("the actual Store bootstraps its config authority");
            let anchor = crate::root::real_store::core_over(anchor).await;
            let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(anchor.clone())
            .expect("the actual Store supports conditional config records");
            let (app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
                crate::root::test_plugins::plaintext_listeners(config),
                plugin_config,
                Some(overlay.clone()),
                Default::default(),
                Default::default(),
                (None, None),
                None,
                &rules,
                Some(anchor),
                true,
            ).await
            .expect("the actual product builds the session deployment");
            limits.stage_boot();
            let _book = crate::root::boot::book(&app, &module).await
                .expect("the actual Store binds rate-card history and usage recovery before activation");
            limits.keep().await.expect("the product limits commit");
            if let Some(rotate) = rotate {
                rotate.await;
            }
            let app = Arc::new(app);
            let router = busbar_kernel::build_router(app);
            for (bearer, header, expected_status) in [(EXPECTED, None, 200), (BEARER, Some(HEADER), 401)] {
                let mut request = axum::http::Request::builder()
                    .uri("/api/v1/admin/keys")
                    .header("authorization", format!("Bearer {bearer}"));
                if let Some(header) = header {
                    request = request.header("authorization", format!("Bearer {}", header));
                }
                let response = tokio::time::timeout(std::time::Duration::from_secs(10),
                    tower::ServiceExt::oneshot(router.clone(), request.body(axum::body::Body::empty()).unwrap()))
                    .await.expect("the actual operator request is bounded").unwrap();
                assert_eq!(response.status().as_u16(), expected_status);
                tokio::time::timeout(std::time::Duration::from_secs(10),
                    axum::body::to_bytes(response.into_body(), 64 * 1024))
                    .await.expect("the actual operator response body is bounded").unwrap();
            }
            tracing::debug!("actual-operator-core-redaction-capture-live");
        });
    });
    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(
        text.contains("actual-operator-core-redaction-capture-live"),
        "{text}"
    );
    for secret in [EXPECTED, BEARER, HEADER] {
        assert!(
            !text.contains(secret),
            "a credential reached a core log line: {text}"
        );
    }
}

/// The verifier's network need is core's key-set refresh on the request path: the instance opens
/// holding the issuer's empty (valid) key set, so the admin request's token, signed under a key
/// that set does not hold, answers KEYS_STALE and core refreshes through the held issuer before
/// asking again. The served deployment runs on one worker: `/healthz` on the same admin listener
/// answers while that refresh is held.
#[test]
fn a_slow_admin_door_does_not_stall_healthz() {
    use base64::Engine as _;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::Instant;
    const CHILD: &str = "BUSBAR_AUTH_ADMIN_SLOW_DOOR_CHILD";
    const WITNESS: &str = "actual root case a_slow_admin_door_does_not_stall_healthz completed";
    isolated!(CHILD, WITNESS);
    let mut oidc_settings = common::credentials::settings("api://auth-admin-pending");
    // READY sees an empty (valid) key set. Only VERIFY's missing-key rotation
    // needs the second fetch, so a background refresh cannot satisfy this gate.
    let certificate = busbar_contract::crypto::testing::rcgen::generate_simple_self_signed(vec![
        "127.0.0.1".into(),
    ])
    .unwrap();
    let signing_key =
        busbar_contract::crypto::ecdsa_p256::from_pkcs8(&certificate.signing_key.serialize_der())
            .unwrap();
    let point = &signing_key.public_key();
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let jwks = busbar_contract::json::json!({"keys": [{
        "kty": "EC", "crv": "P-256", "kid": "held-verifier", "alg": "ES256", "use": "sig",
        "x": b64.encode(&point[1..33]), "y": b64.encode(&point[33..65]),
    }]})
    .to_string();
    let tls = busbar_contract::crypto::tls::server_config(|b| {
        b.with_no_client_auth().with_single_cert(
            vec![certificate.cert.der().clone()],
            rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
                certificate.signing_key.serialize_der(),
            )),
        )
    })
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the actual TLS issuer");
    listener.set_nonblocking(true).unwrap();
    oidc_settings.insert(
        "ca_cert_pem".into(),
        serde_json::json!(certificate.cert.pem()),
    );
    oidc_settings.insert("jwks_ttl_secs".into(), serde_json::json!(3600));
    oidc_settings.insert("jwks_min_refetch_secs".into(), serde_json::json!(1));
    oidc_settings.insert(
        "jwks_url".into(),
        serde_json::json!(format!("https://{}/jwks", listener.local_addr().unwrap())),
    );
    let valid = common::credentials::token_for("alice", &["minters"], "api://auth-admin-pending");
    let claims = valid.split('.').nth(1).unwrap();
    let header = b64.encode(br#"{"alg":"ES256","typ":"JWT","kid":"held-verifier"}"#);
    let signed = format!("{header}.{claims}");
    let mut signature = signing_key.sign_fixed(signed.as_bytes()).unwrap().to_vec();
    signature[0] ^= 1;
    let token = format!("{signed}.{}", b64.encode(signature));

    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let peer_armed = armed.clone();

    std::thread::scope(|peers| {
        // READY may connect during the deployment's boot. VERIFY is expected
        // only after the served deployment is up and its request is submitted.
        let (verify_tx, verify_rx) = std::sync::mpsc::channel::<Instant>();
        let wire = peers.spawn(move || {
            struct Wire {
                socket: std::net::TcpStream,
                read: u64,
                written: u64,
            }
            impl Read for Wire {
                fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
                    let count = self.socket.read(bytes)?;
                    self.read += count as u64;
                    assert!(self.read < 64 * 1024, "client wire overflow is a failure");
                    Ok(count)
                }
            }
            impl Write for Wire {
                fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                    let count = self.socket.write(bytes)?;
                    self.written += count as u64;
                    assert!(self.written <= 64 * 1024, "issuer wire overflow is a failure");
                    Ok(count)
                }
                fn flush(&mut self) -> std::io::Result<()> { self.socket.flush() }
            }
            let mut verify_started = None;
            loop {
                let socket = loop {
                    match verify_rx.try_recv() {
                        Ok(started) => verify_started = Some(started),
                        Err(std::sync::mpsc::TryRecvError::Empty) => {}
                        // The scope owner unwound before VERIFY; do not leave
                        // a peer waiting forever while scoped threads join.
                        Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                            return (Duration::ZERO, 0, 0);
                        }
                    }
                    match listener.accept() {
                        Ok((socket, _)) => break socket,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            if let Some(started) = verify_started {
                                assert!(started.elapsed() < Duration::from_secs(10),
                                    "the actual verifier must connect");
                            }
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(error) => panic!("actual issuer accept failed: {error}"),
                    }
                };
                socket.set_nonblocking(false).unwrap();
                socket.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                socket.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
                let connection = rustls::ServerConnection::new(tls.clone()).unwrap();
                let mut stream = rustls::StreamOwned::new(connection,
                    Wire { socket, read: 0, written: 0 });
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).expect("read actual TLS JWKS request");
                    request.push(byte[0]);
                    assert!(request.len() <= 8192, "bounded actual JWKS request");
                }
                assert!(request.starts_with(b"GET /jwks HTTP/1.1\r\n"));
                let gated = peer_armed.load(std::sync::atomic::Ordering::Acquire);
                let held = if gated {
                    let entered = Instant::now();
                    entered_tx.send(entered).unwrap();
                    release_rx.recv_timeout(Duration::from_secs(10))
                        .expect("release actual pending VERIFY after the unrelated probe");
                    if let Some(remaining) = Duration::from_millis(800).checked_sub(entered.elapsed()) {
                        std::thread::sleep(remaining);
                    }
                    entered.elapsed()
                } else { Duration::ZERO };
                let body = if gated { jwks.as_str() } else { r#"{"keys":[]}"# };
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
                stream.flush().unwrap();
                stream.conn.send_close_notify();
                let _ = stream.flush();
                if gated { return (held, stream.sock.read, stream.sock.written); }
            }
        });
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("the one-worker runtime");
        let served = runtime.block_on(serve(
            "auth-admin-pending",
            "test-scope-module",
            "full",
            oidc_settings,
            serde_json::json!({ "test-scope-module": { "minters": { "admin_scope": "full" } } }),
        ));
        let addr = served.addr;
        armed.store(true, std::sync::atomic::Ordering::Release);

        std::thread::sleep(Duration::from_millis(1100));
        verify_tx
            .send(Instant::now())
            .expect("arm the actual VERIFY deadline");
        let admin = runtime.spawn(async move {
            call(addr, "GET", "/api/v1/admin/keys", bearer(&token), None)
                .await
                .0
        });
        entered_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the actual admin verifier reaches its real TLS/JWKS need");
        let pending_before = !admin.is_finished();
        let (health_tx, health_rx) = std::sync::mpsc::channel();
        let start = Instant::now();
        runtime.spawn(async move {
            let (status, _) = call(addr, "GET", "/healthz", None, None).await;
            health_tx.send(status).unwrap();
        });
        let health = health_rx.recv_timeout(Duration::from_secs(2));
        let elapsed = start.elapsed();
        let pending_after = !admin.is_finished();
        release_tx
            .send(())
            .expect("release the owned external wire peer");
        let status = runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), admin)
                .await
                .expect("the released real admin request finishes")
                .expect("the request task joins")
        });
        let (held, client_bytes, issuer_bytes) = wire.join().expect("the owned wire peer joins");
        assert!(
            matches!(health, Ok(200 | 503)),
            "/healthz returns a health verdict while actual admin verification awaits: {health:?}"
        );
        assert!(
            elapsed < Duration::from_millis(400),
            "/healthz stalled for {elapsed:?}"
        );
        assert_eq!(
            status, 401,
            "the genuine invalid signature is refused after JWKS completes"
        );
        assert!(
            pending_before && pending_after,
            "health must run during real verifier Pending"
        );
        assert!(
            held >= Duration::from_millis(800),
            "the actual network need stayed held"
        );
        assert!(
            client_bytes > 1 && issuer_bytes > 0,
            "actual TLS bytes crossed both directions"
        );
        runtime.block_on(served.stop());
    });
    println!("{WITNESS}");
}

/// Bearer is the only admin carrier (UD-17, owner ruling: Bearer only with a clear refusal): the
/// external verifier judges the credential an `Authorization: Bearer` field presents, and the
/// retired `x-admin-token` field reaches no verifier, whatever it carries.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_admin_verifier_receives_bearer_and_admin_header_candidates() {
    const CHILD: &str = "BUSBAR_AUTH_ADMIN_CANDIDATES_CHILD";
    const WITNESS: &str = "actual root case external_admin_verifier_receives_bearer_and_admin_header_candidates completed";
    isolated!(CHILD, WITNESS);
    let served = serve(
        "auth-admin-candidates",
        "test-scope-module",
        "full",
        common::credentials::settings("api://auth-self-groups"),
        serde_json::json!({ "test-scope-module": { "minters": { "admin_scope": "full" } } }),
    )
    .await;
    let token = common::credentials::token_for("alice", &["minters"], "api://auth-self-groups");
    for (header, valid) in [("authorization", 200), ("x-admin-token", 401)] {
        for (candidate, expected) in [(token.as_str(), valid), ("not-a-jwt", 401)] {
            let value = if header == "authorization" {
                format!("Bearer {candidate}")
            } else {
                candidate.to_string()
            };
            let (status, _) = call(
                served.addr,
                "GET",
                "/api/v1/admin/keys",
                Some((header, value)),
                None,
            )
            .await;
            assert_eq!(
                status, expected,
                "{header}: actual external verifier judges the selected candidate"
            );
        }
    }
    served.stop().await;
    println!("{WITNESS}");
}

#[tokio::test]
async fn every_request_is_verified_by_the_door_and_the_kernel_caches_no_verdict() {
    use busbar_contract::auth::{BeginLogin, LoginKind};
    use busbar_contract::auth_calls::{
        AuthCalls, IssuedShape, LoginCallback, LoginSettled, VerifyAnswer, VerifyRequest, Verifying,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct CountActualCalls {
        actual: Arc<dyn AuthCalls>,
        verifies: Arc<AtomicUsize>,
        probes: Arc<AtomicUsize>,
    }
    impl AuthCalls for CountActualCalls {
        fn name(&self) -> &str {
            self.actual.name()
        }
        fn facts(&self) -> u32 {
            self.actual.facts()
        }
        fn credential_kinds(&self) -> Vec<String> {
            self.actual.credential_kinds()
        }
        fn issued_shape(&self) -> Option<IssuedShape> {
            self.actual.issued_shape()
        }
        fn inbound_points(&self) -> busbar_contract::route::AuthPoints {
            self.actual.inbound_points()
        }
        fn carriers(&self) -> Arc<[String]> {
            self.actual.carriers()
        }
        fn verify_now(&self, request: &VerifyRequest) -> Option<VerifyAnswer> {
            self.probes.fetch_add(1, Ordering::SeqCst);
            self.actual.verify_now(request)
        }
        fn verify(&self, request: VerifyRequest) -> Box<dyn Verifying> {
            self.verifies.fetch_add(1, Ordering::SeqCst);
            self.actual.verify(request)
        }
        fn refresh(&self) -> Result<u64, String> {
            self.actual.refresh()
        }
        fn login_kind(&self) -> Option<LoginKind> {
            self.actual.login_kind()
        }
        fn begin_login(&self, request: BeginLogin) -> LoginSettled {
            self.actual.begin_login(request)
        }
        fn complete_login(&self, request: LoginCallback) -> LoginSettled {
            self.actual.complete_login(request)
        }
    }
    crate::dist_root_install::install();
    let library_path = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let library = std::fs::read(library_path).expect("the actual store library reads");
    let directory = plugins::scratch("auth-admin-no-kernel-cache");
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
    let deploy = busbar_kernel::config::deploy_from_deserializer(serde_json::json!({
        "providers": {},
        "identity-providers": {
            "test-scope-module": { "module": oidc_module, "max_admin_scope": "full", "settings": common::credentials::settings("api://auth-self-groups") }
        },
        "auth": {
            "chain": [], "admin_auth": ["test-scope-module"], "signing_key": { "file": signing },
            "key_ttl": "1h",
            "role_bindings": { "test-scope-module": { "minters": { "admin_scope": "full" } } }
        },
        "groups": { "team": { "child_default": { "limits": [{ "budget": 500, "per": "month" }] } } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
    }), &crate::root::boot::axis_test_grammar())
    .expect("the product deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the product deployment resolves");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    // The OIDC image declares its principal format (`oidc-v2`): a new namespace admitting it is
    // initialized with its continuity receipt, as the marked initializer writes it.
    let fresh = crate::root::test_plugins::provision_fresh_application_store(
        &config,
        &plugin_config,
        &directory,
    )
    .await
    .expect("the actual Store is provisioned");
    let crate::root::min3_boot::fixture::Admitted {
        core: anchor,
        rules,
    } = fresh
        .initialize_principal_format(&config, &plugin_config)
        .await
        .expect("the actual Store bootstraps its config authority");
    let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(anchor.clone())
        .expect("the actual Store supports conditional config records");
    let (app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(config),
        plugin_config,
        Some(overlay.clone()),
        Default::default(),
        Default::default(),
        (None, None),
        None,
        &rules,
        Some(anchor),
        true,
    )
    .await
    .expect("the actual product builds the session deployment");
    limits.stage_boot();
    let _book = crate::root::boot::book(&app, &module)
        .await
        .expect("the actual Store binds rate-card history and usage recovery before activation");
    limits.keep().await.expect("the product limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let mut app = Arc::new(app);
    let verifies = Arc::new(AtomicUsize::new(0));
    let probes = Arc::new(AtomicUsize::new(0));
    let module = Arc::get_mut(
        &mut Arc::get_mut(&mut app)
            .expect("ordinary new App is unshared")
            .admin_modules,
    )
    .expect("ordinary new admin chain is unshared")
    .modules
    .get_mut("test-scope-module")
    .expect("the configured actual OIDC instance exists");
    module.calls = Arc::new(CountActualCalls {
        actual: module.calls.clone(),
        verifies: verifies.clone(),
        probes: probes.clone(),
    });
    let token = common::credentials::token_for("alice", &["minters"], "api://auth-self-groups");
    let router = busbar_kernel::build_router(app);
    for _ in 0..2 {
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tower::ServiceExt::oneshot(
                router.clone(),
                axum::http::Request::builder()
                    .uri("/api/v1/admin/keys")
                    .header("authorization", format!("Bearer {token}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            ),
        )
        .await
        .expect("the actual repeated credential request is bounded")
        .unwrap();
        assert_eq!(
            response.status().as_u16(),
            200,
            "the real signed credential is accepted"
        );
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            axum::body::to_bytes(response.into_body(), 64 * 1024),
        )
        .await
        .expect("the actual repeated response body is bounded")
        .unwrap();
    }
    assert_eq!(
        verifies.load(Ordering::SeqCst),
        2,
        "one actual door verify per identical request"
    );
    assert_eq!(
        probes.load(Ordering::SeqCst),
        0,
        "request paths use actual awaited verification"
    );
}
