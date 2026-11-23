// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::{self, JsonValueTrait as _};

use crate::test_common as common;

const AUDIENCE: &str = "api://admin-delegated-authority";

/// The principal the served admin chain says `token` is (`GET /whoami`, which any identified admin
/// credential may read whatever verbs it holds), asserting the instance `provider` identified it.
/// Asked of the native admin listener, so the native admin authority judges it as at boot.
async fn served_actor(
    client: &reqwest::Client,
    addr: std::net::SocketAddr,
    token: &str,
    provider: &str,
) -> String {
    let response = client
        .get(format!("http://{addr}/api/v1/admin/whoami"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status().as_u16(),
        200,
        "the served admin chain identifies the {provider} credential"
    );
    let who = json::parse_value(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(who["credential"]["kind"], "identity_provider");
    assert_eq!(
        who["credential"]["provider"], provider,
        "the configured instance that verified the credential identified it"
    );
    who["principal"]
        .as_str()
        .expect("whoami names the caller's principal")
        .to_owned()
}

#[tokio::test]
async fn test_admin_v1_idempotency_key_is_principal_scoped() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_65782045F262";
    const WITNESS: &str =
        "actual root case test_admin_v1_idempotency_key_is_principal_scoped completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_idempotency_key_is_principal_scoped-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let oidc_path = common::plugins::token_verifier_cdylib_path()
        .expect("the freshly built actual OIDC product is required");
    let oidc_module = crate::root::test_plugins::native_image(&oidc_path).name;
    common::credentials::install_auth_plugin(&directory, &oidc_module, true);
    let delegated_token = common::credentials::token_for("admins", &["admins"], AUDIENCE);
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture data listener" },
        "admin_listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture listener" },
        // The identity providers' key set is a loopback JWKS (docs/configuration.md
        // `outbound.block_private_addresses`).
        "outbound": { "block_private_addresses": false },
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    document["identity-providers"]["test-scope-module"] = json::json!({
        "module": oidc_module,
        "settings": common::credentials::settings(AUDIENCE),
        "max_admin_scope": "full",
    });
    document["auth"]["admin_auth"] = json::json!(["test-scope-module", operator]);
    document["auth"]["role_bindings"] = json::json!({
        "test-scope-module": { "admins": { "admin_scope": "full" } },
    });
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        ),
    )
    .await;
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let mint = |tok: &str| {
        client
            .post(format!("http://{addr}/api/v1/admin/keys"))
            .header("authorization", format!("Bearer {}", tok))
            .header("content-type", "application/json")
            .header("idempotency-key", "shared-value")
            .body(json::json!({"name": "k"}).to_string())
            .send()
    };

    let a = json::parse_value(&mint("admintok").await.unwrap().bytes().await.unwrap()).unwrap();

    let b =
        json::parse_value(&mint(&delegated_token).await.unwrap().bytes().await.unwrap()).unwrap();

    assert!(a["id"].is_str() && b["id"].is_str());
    assert_ne!(
        a["id"], b["id"],
        "a second principal's identical Idempotency-Key must mint a NEW key, not replay A's"
    );
    assert_ne!(
        a["token"], b["token"],
        "B must never receive A's once-shown token via a cross-principal replay"
    );

    let a2 = json::parse_value(&mint("admintok").await.unwrap().bytes().await.unwrap()).unwrap();
    assert_eq!(a2["id"], a["id"], "A's own retry replays A's response");

    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_put_auth_dry_run_guard() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_3BEDAEDA0A8F";
    const WITNESS: &str = "actual root case test_admin_v1_put_auth_dry_run_guard completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) =
        crate::distribution::rig::actual_store("test_admin_v1_put_auth_dry_run_guard-actual-store");
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let oidc_path = common::plugins::token_verifier_cdylib_path()
        .expect("the freshly built actual OIDC product is required");
    let oidc_module = crate::root::test_plugins::native_image(&oidc_path).name;
    common::credentials::install_auth_plugin(&directory, &oidc_module, true);
    let delegated_token = common::credentials::token_for("admins", &["admins"], AUDIENCE);
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture data listener" },
        "admin_listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture listener" },
        // The identity providers' key set is a loopback JWKS (docs/configuration.md
        // `outbound.block_private_addresses`).
        "outbound": { "block_private_addresses": false },
        // Match the admin-only boot's explicit data posture on disk too: no credential and no
        // data grant. A later admin-auth rebuild reads this file, before fixture normalization.
        "auth": { "chain": ["anonymous"], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    document["identity-providers"]["test-scope-module"] = json::json!({
        "module": oidc_module,
        "settings": common::credentials::settings(AUDIENCE),
        "max_admin_scope": "full",
    });
    document["auth"]["admin_auth"] = json::json!(["test-scope-module", operator]);
    document["auth"]["role_bindings"] = json::json!({
        "test-scope-module": { "admins": { "admin_scope": "full" } },
    });
    // An `admin_auth` change builds its generation on config.yaml (an ephemeral process has no
    // disk base and refuses it), so the deployment is started from its files, as in production.
    document["plugins"] = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let config_path = directory.join("config.json");
    let providers_path = directory.join("providers.json");
    std::fs::write(&config_path, json::to_vec_pretty(&document).unwrap()).unwrap();
    std::fs::write(&providers_path, b"{}").unwrap();
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .config_paths(Some(config_path), Some(providers_path)),
    )
    .await;
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let put = |tok: &str, body: json::Value| {
        client
            .put(format!("http://{addr}/api/v1/admin/admin-auth"))
            .header("authorization", format!("Bearer {}", tok))
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
    };

    let r = put("admintok", json::json!({"admin_auth": ["saml"]}))
        .await
        .unwrap();
    assert_eq!(
        r.status().as_u16(),
        400,
        "unknown module is invalid_request"
    );

    let r = client
        .put(format!("http://{addr}/api/v1/admin/admin-auth"))
        .header("authorization", "Bearer admintok")
        .header("content-type", "application/json")
        .header("if-match", "\"999\"")
        .body(json::json!({"admin_auth": [crate::distribution::rig::native_admin::bind_operator(&crate::root::test_plugins::trusted_config(&directory))]}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 409, "stale If-Match conflicts");

    let r = put(
        "admintok",
        json::json!({"admin_auth": ["test-scope-module"]}),
    )
    .await
    .unwrap();
    assert_eq!(
        r.status().as_u16(),
        409,
        "a chain that locks the caller out is refused"
    );
    let body = json::parse_value(&r.bytes().await.unwrap()).unwrap();
    assert_eq!(body["error"]["code"], "conflict");
    let r = client
        .get(format!("http://{addr}/api/v1/admin/info"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200, "nothing changed on the refusal");

    let r = put(
        &delegated_token,
        json::json!({"admin_auth": ["test-scope-module"]}),
    )
    .await
    .unwrap();
    let status = r.status().as_u16();
    let bytes = r.bytes().await.unwrap();
    assert_eq!(
        status,
        200,
        "the surviving caller's change applies: {}",
        String::from_utf8_lossy(&bytes)
    );
    let body = json::parse_value(&bytes).unwrap();
    assert_eq!(body["applied"], true);

    let r = client
        .get(format!("http://{addr}/api/v1/admin/info"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status().as_u16(),
        401,
        "the dropped module's credential stops working immediately"
    );

    let r = client
        .get(format!("http://{addr}/api/v1/admin/info"))
        .header("authorization", format!("Bearer {}", &delegated_token))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);

    let body = client
        .get(format!("http://{addr}/api/v1/admin/admin-auth"))
        .header("authorization", format!("Bearer {}", &delegated_token))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let body = json::parse_value(&body).unwrap();
    assert_eq!(body["configured"], true);
    assert_eq!(
        body["modules"],
        json::json!(["test-scope-module"]),
        "GET admin-auth mirrors the PUT'd chain verbatim"
    );

    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_put_auth_accepts_a_renamed_operator_provider() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_6AD89D35735E";
    const WITNESS: &str =
        "actual root case test_admin_v1_put_auth_accepts_a_renamed_operator_provider completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_put_auth_accepts_a_renamed_operator_provider-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture data listener" },
        "admin_listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture listener" },
        // The identity providers' key set is a loopback JWKS (docs/configuration.md
        // `outbound.block_private_addresses`).
        "outbound": { "block_private_addresses": false },
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    document["identity-providers"]["ops"] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    // An `admin_auth` change builds its generation on config.yaml (an ephemeral process has no
    // disk base and refuses it), so the deployment is started from its files, as in production.
    document["plugins"] = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let config_path = directory.join("config.json");
    let providers_path = directory.join("providers.json");
    std::fs::write(&config_path, json::to_vec_pretty(&document).unwrap()).unwrap();
    std::fs::write(&providers_path, b"{}").unwrap();
    let (addr, handle, _book) = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .config_paths(Some(config_path), Some(providers_path)),
    )
    .await
    .into_parts();
    let client = reqwest::Client::new();
    let put = |chain: json::Value| {
        client
            .put(format!("http://{addr}/api/v1/admin/admin-auth"))
            .header("authorization", "Bearer admintok")
            .header("content-type", "application/json")
            .body(json::json!({ "admin_auth": chain }).to_string())
            .send()
    };
    let r = put(json::json!(["ops"])).await.unwrap();
    let status = r.status().as_u16();
    let body = r.text().await.unwrap();
    assert_eq!(
        status, 200,
        "a provider backed by the operator module applies: {body}"
    );
    let r = client
        .get(format!("http://{addr}/api/v1/admin/info"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status().as_u16(),
        200,
        "the operator token admits through `ops`"
    );
    let r = put(json::json!(["saml"])).await.unwrap();
    assert_eq!(
        r.status().as_u16(),
        400,
        "a name no admin module answers is refused"
    );
    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_equal_subjects_from_distinct_issuers_cannot_replay_secrets() {
    const CHILD: &str = "BUSBAR_ADMIN_ISSUER_A14_20261105";
    const WITNESS: &str = "actual root case test_admin_v1_equal_subjects_from_distinct_issuers_cannot_replay_secrets completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_equal_subjects_from_distinct_issuers_cannot_replay_secrets-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let oidc_path = common::plugins::token_verifier_cdylib_path()
        .expect("the freshly built actual OIDC product is required");
    let oidc_module = crate::root::test_plugins::native_image(&oidc_path).name;
    common::credentials::install_auth_plugin(&directory, &oidc_module, true);
    let token_a = common::credentials::token_for("same-subject", &["admins"], AUDIENCE);
    let issuer_b = "https://issuer-b.e2e.invalid";
    let token_b = common::credentials::token_with_claims(
        "same-subject",
        &["admins"],
        AUDIENCE,
        serde_json::json!({"iss": issuer_b}),
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture data listener" },
        "admin_listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture listener" },
        // The identity providers' key set is a loopback JWKS (docs/configuration.md
        // `outbound.block_private_addresses`).
        "outbound": { "block_private_addresses": false },
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    document["identity-providers"]["test-scope-module"] = json::json!({
        "module": oidc_module,
        "settings": common::credentials::settings(AUDIENCE),
        "max_admin_scope": "full",
    });
    let mut settings_b = common::credentials::settings(AUDIENCE);
    settings_b.insert("issuer".into(), serde_json::json!(issuer_b));
    document["identity-providers"]["second-issuer"] = json::json!({
        "module": oidc_module, "settings": settings_b, "max_admin_scope": "full",
    });
    document["auth"]["admin_auth"] = json::json!(["test-scope-module", "second-issuer", operator]);
    document["auth"]["role_bindings"] = json::json!({
        "test-scope-module": { "admins": { "admin_scope": "full" } },
        "second-issuer": { "admins": { "admin_scope": "full" } },
    });
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        ),
    )
    .await;
    let served = prepared.serve(app).await;
    // These are separately configured instances of the actual loaded OIDC module, each judged by
    // the served generation's native admin authority over a charged request, as the admin
    // listener judges it.
    let identify = |token: String| {
        let kept: &crate::distribution::rig::native_admin::Kept = &served;
        async move {
            let door = crate::distribution::rig::native_admin::admin_door(
                kept,
                "POST",
                "/api/v1/admin/keys",
                &token,
            )
            .await;
            assert!(busbar_kernel::auth::admin_door_admits(
                &door,
                "POST",
                "/api/v1/admin/keys"
            ));
            busbar_kernel::auth::effect::actor(&door)
                .unwrap()
                .to_owned()
        }
    };
    let actor_a = identify(token_a.clone()).await;
    let actor_b = identify(token_b.clone()).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    // The same two credentials asked of the native admin listener: each is identified by its own
    // configured instance, and the served chain keeps their principals apart.
    let served_a = served_actor(&client, addr, &token_a, "test-scope-module").await;
    let served_b = served_actor(&client, addr, &token_b, "second-issuer").await;
    assert_ne!(
        served_a, served_b,
        "the served admin chain keeps the two verified issuers' principals distinct"
    );
    let mint = |tok: &str| {
        client
            .post(format!("http://{addr}/api/v1/admin/keys"))
            .header("authorization", format!("Bearer {}", tok))
            .header("content-type", "application/json")
            .header("idempotency-key", "shared-value")
            .body(json::json!({"name": "k"}).to_string())
            .send()
    };

    let a = json::parse_value(&mint(&token_a).await.unwrap().bytes().await.unwrap()).unwrap();

    let b = json::parse_value(&mint(&token_b).await.unwrap().bytes().await.unwrap()).unwrap();

    assert!(a["id"].is_str() && b["id"].is_str());
    assert_ne!(
        a["id"], b["id"],
        "a second principal's identical Idempotency-Key must mint a NEW key, not replay A's"
    );
    assert_ne!(
        a["token"], b["token"],
        "B must never receive A's once-shown token via a cross-principal replay"
    );

    let a2 = json::parse_value(&mint(&token_a).await.unwrap().bytes().await.unwrap()).unwrap();
    assert_eq!(a2["id"], a["id"], "A's own retry replays A's response");

    assert_ne!(
        actor_a, actor_b,
        "separate verified issuers must retain different durable actor identities"
    );
    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_distinct_issuer_connectors_obey_verbs_and_revoke_independently() {
    const CHILD: &str = "BUSBAR_ADMIN_ISSUER_AB_VERBS_20261106";
    const WITNESS: &str = "actual root case test_admin_v1_distinct_issuer_connectors_obey_verbs_and_revoke_independently completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_distinct_issuer_connectors_obey_verbs_and_revoke_independently-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let oidc_path = common::plugins::token_verifier_cdylib_path()
        .expect("the freshly built actual OIDC product is required");
    let oidc_module = crate::root::test_plugins::native_image(&oidc_path).name;
    common::credentials::install_auth_plugin(&directory, &oidc_module, true);
    let token_a = common::credentials::token_for("same-subject", &["admins"], AUDIENCE);
    let issuer_b = "https://issuer-b.e2e.invalid";
    let token_b = common::credentials::token_with_claims(
        "same-subject",
        &["admins"],
        AUDIENCE,
        serde_json::json!({"iss": issuer_b}),
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture data listener" },
        "admin_listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture listener" },
        // The identity providers' key set is a loopback JWKS (docs/configuration.md
        // `outbound.block_private_addresses`).
        "outbound": { "block_private_addresses": false },
        "auth": { "chain": ["test-scope-module"], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    document["identity-providers"]["test-scope-module"] = json::json!({
        "module": oidc_module,
        "settings": common::credentials::settings(AUDIENCE),
        "max_admin_scope": "full",
    });
    let mut settings_b = common::credentials::settings(AUDIENCE);
    settings_b.insert("issuer".into(), serde_json::json!(issuer_b));
    document["identity-providers"]["second-issuer"] = json::json!({
        "module": oidc_module, "settings": settings_b, "max_admin_scope": "full",
    });
    document["auth"]["admin_auth"] = json::json!(["test-scope-module", "second-issuer", operator]);
    document["auth"]["role_bindings"] = json::json!({
        "test-scope-module": { "admins": { "verbs": ["get_info"] } },
        "second-issuer": { "admins": { "verbs": ["get_info"] } },
    });
    // An `admin_auth` change builds its generation on config.yaml (an ephemeral process has no
    // disk base and refuses it), so the deployment is started from its files, as in production.
    document["plugins"] = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let config_path = directory.join("config.json");
    let providers_path = directory.join("providers.json");
    std::fs::write(&config_path, json::to_vec_pretty(&document).unwrap()).unwrap();
    std::fs::write(&providers_path, b"{}").unwrap();
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .config_paths(Some(config_path), Some(providers_path)),
    )
    .await;
    let served = prepared.serve(app).await;
    // These are separately configured instances of the actual loaded OIDC module, each judged by
    // the served generation's native admin authority over a charged request, as the admin
    // listener judges it.
    let identify = |token: String| {
        let kept: &crate::distribution::rig::native_admin::Kept = &served;
        async move {
            let door = crate::distribution::rig::native_admin::admin_door(
                kept,
                "GET",
                "/api/v1/admin/info",
                &token,
            )
            .await;
            assert!(busbar_kernel::auth::admin_door_admits(
                &door,
                "GET",
                "/api/v1/admin/info"
            ));
            busbar_kernel::auth::effect::actor(&door)
                .unwrap()
                .to_owned()
        }
    };
    let actor_a = identify(token_a.clone()).await;
    let actor_b = identify(token_b.clone()).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    // The same two credentials asked of the native admin listener: each is identified by its own
    // configured instance, and the served chain keeps their principals apart.
    let served_a = served_actor(&client, addr, &token_a, "test-scope-module").await;
    let served_b = served_actor(&client, addr, &token_b, "second-issuer").await;
    assert_ne!(
        served_a, served_b,
        "the served admin chain keeps the two verified issuers' principals distinct"
    );
    assert_ne!(
        actor_a, actor_b,
        "the two actual verified issuers retain distinct actors"
    );
    let mut cells = Vec::new();
    for (connector, token) in [("A", &token_a), ("B", &token_b)] {
        let allowed = client
            .get(format!("http://{addr}/api/v1/admin/info"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        cells.push(json::json!({"connector":connector,"check":"named-verb-allowed","method":"GET","path":"/api/v1/admin/info","status":allowed.status().as_u16()}));
        assert_eq!(
            allowed.status().as_u16(),
            200,
            "issuer {connector} can use its one named verb"
        );
        let denied_read = client
            .get(format!("http://{addr}/api/v1/admin/keys"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        cells.push(json::json!({"connector":connector,"check":"ungranted-read-denied","method":"GET","path":"/api/v1/admin/keys","status":denied_read.status().as_u16()}));
        assert_eq!(
            denied_read.status().as_u16(),
            403,
            "issuer {connector} does not inherit every read-only verb"
        );
        let denied_mint = client
            .post(format!("http://{addr}/api/v1/admin/keys"))
            .bearer_auth(token)
            .json(&json::json!({"name":"must-not-mint"}))
            .send()
            .await
            .unwrap();
        cells.push(json::json!({"connector":connector,"check":"mint-denied","method":"POST","path":"/api/v1/admin/keys","status":denied_mint.status().as_u16()}));
        assert_eq!(
            denied_mint.status().as_u16(),
            403,
            "issuer {connector} cannot mint a key"
        );
        let denied_escalation = client
            .put(format!("http://{addr}/api/v1/admin/admin-auth"))
            .bearer_auth(token)
            .json(&json::json!({"admin_auth":[operator]}))
            .send()
            .await
            .unwrap();
        cells.push(json::json!({"connector":connector,"check":"policy-escalation-denied","method":"PUT","path":"/api/v1/admin/admin-auth","status":denied_escalation.status().as_u16()}));
        assert_eq!(
            denied_escalation.status().as_u16(),
            403,
            "issuer {connector} cannot replace its own authorization policy"
        );
    }

    // Provider A stays in the data chain so its role binding remains valid.
    // This revokes admin access only; the test issues no data request.
    // The setup operator is used only for the actual configuration revocation.
    // A and B above and below always present separately issued OIDC JWTs.
    let revoked = client
        .put(format!("http://{addr}/api/v1/admin/admin-auth"))
        .header("authorization", "Bearer admintok")
        .json(&json::json!({"admin_auth":["second-issuer",operator]}))
        .send()
        .await
        .unwrap();
    let revoked_status = revoked.status().as_u16();
    let revoked_bytes = revoked.bytes().await.unwrap();
    assert_eq!(
        revoked_status,
        200,
        "operator removes only connector A's issuer from the actual admin chain: {}",
        String::from_utf8_lossy(&revoked_bytes)
    );
    cells.push(json::json!({"check":"operator-revokes-only-A-issuer","method":"PUT","path":"/api/v1/admin/admin-auth","status":revoked_status}));
    let body = json::parse_value(&revoked_bytes).unwrap();
    assert_eq!(body["applied"], true);
    for attempt in 0..2 {
        let a = client
            .get(format!("http://{addr}/api/v1/admin/info"))
            .bearer_auth(&token_a)
            .send()
            .await
            .unwrap();
        cells.push(json::json!({"connector":"A","check":"revoked-still-signed-token-refused","attempt":attempt,"method":"GET","path":"/api/v1/admin/info","status":a.status().as_u16()}));
        assert_eq!(
            a.status().as_u16(),
            401,
            "revoked issuer A cannot replay its still-signed token, attempt {attempt}"
        );
        let b = client
            .get(format!("http://{addr}/api/v1/admin/info"))
            .bearer_auth(&token_b)
            .send()
            .await
            .unwrap();
        cells.push(json::json!({"connector":"B","check":"continues-without-token-reissue","attempt":attempt,"method":"GET","path":"/api/v1/admin/info","status":b.status().as_u16()}));
        assert_eq!(
            b.status().as_u16(),
            200,
            "issuer B continues without reissue after A is revoked, attempt {attempt}"
        );
        let b_denied = client
            .get(format!("http://{addr}/api/v1/admin/keys"))
            .bearer_auth(&token_b)
            .send()
            .await
            .unwrap();
        cells.push(json::json!({"connector":"B","check":"named-verb-ceiling-remains","attempt":attempt,"method":"GET","path":"/api/v1/admin/keys","status":b_denied.status().as_u16()}));
        assert_eq!(
            b_denied.status().as_u16(),
            403,
            "B retains its named-verb ceiling after A is revoked"
        );
    }
    let configured = client
        .get(format!("http://{addr}/api/v1/admin/admin-auth"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let configured = json::parse_value(&configured).unwrap();
    assert_eq!(
        configured["modules"],
        json::json!(["second-issuer", operator])
    );
    println!(
        "{}",
        json::json!({"schema":"busbar.admin-issuer-ab-scoped-proof/1","actor_a":actor_a,"actor_b":actor_b,"same_sub_distinct_issuers":true,"cells":cells,"revocation":"issuerA removed from admin_auth only; stays in data chain; no data request or external IdP JWT revocation claimed","bootstrap_operator_used_as_connector":false,"tls_scope":"separate protocol proof"})
    );
    handle.abort();
    println!("{WITNESS}");
}
