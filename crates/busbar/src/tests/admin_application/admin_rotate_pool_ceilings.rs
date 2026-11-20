// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::{self, JsonValueTrait as _};

use crate::test_common as common;

const AUDIENCE: &str = "api://admin-rotate-pool-ceiling";

#[tokio::test]
async fn proof_role_pool_ceiling_refuses_an_over_ceiling_rotate() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_17BAAC11B9F3";
    const WITNESS: &str =
        "actual root case proof_role_pool_ceiling_refuses_an_over_ceiling_rotate completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "proof_role_pool_ceiling_refuses_an_over_ceiling_rotate-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let oidc_path = common::plugins::token_verifier_cdylib_path()
        .expect("the freshly built actual OIDC product is required");
    let oidc_module = crate::root::test_plugins::native_image(&oidc_path).name;
    common::credentials::install_auth_plugin(&directory, &oidc_module, true);
    let delegated_token =
        common::credentials::token_for("delegated-admin", &["app-admin"], AUDIENCE);
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::root::test_plugins::bind_operator_with_plugins(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        // The IdP is a loopback JWKS: 1.6.0 admits a private identity provider only with the
        // private-address refusal off (docs/configuration.md `outbound.block_private_addresses`).
        "outbound": { "block_private_addresses": false },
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
        "test-scope-module": { "app-admin": { "admin_scope": "full" } },
    });
    document["auth"]["policy"] =
        json::json!({"mint_ceilings":{"app-admin":{"allowed_pools":["pool-ok"]}}});
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        ),
    )
    .await;
    let gov = app.governance.as_ref().expect("actual governance").clone();
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let request = json::json!({"name":"svc"});
    let created = json::parse_value(
        &client
            .post(format!("http://{addr}/api/v1/admin/keys"))
            .header("authorization", "Bearer admintok")
            .json(&request)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    let id = created["id"]
        .as_str()
        .expect("the actual operator minted the existing key")
        .to_string();
    let before = gov
        .core_store()
        .unwrap()
        .identity()
        .get_key(&id)
        .await
        .unwrap()
        .unwrap()
        .generation_hash;
    let response = client
        .post(format!("http://{addr}/api/v1/admin/keys/{id}/rotate"))
        .header("authorization", format!("Bearer {}", &delegated_token))
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body = json::parse_value(&response.bytes().await.unwrap_or_default()).unwrap_or_default();
    handle.abort();
    let after = gov
        .core_store()
        .unwrap()
        .identity()
        .get_key(&id)
        .await
        .unwrap()
        .unwrap()
        .generation_hash;
    let moved = before != after;
    assert_eq!(
        status, 400,
        "rotating an all-pools key past the role's pool ceiling must be refused: {body}"
    );
    assert_eq!(body["error"]["code"], "invalid_request", "{body}");
    assert!(
        body.get("token").is_none(),
        "a refused rotate shows no token"
    );
    assert!(
        !moved,
        "a refused rotate leaves the key's credential as it was"
    );
    println!("{WITNESS}");
}

#[tokio::test]
async fn proof_role_pool_ceiling_rotates_an_in_ceiling_key() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_48C8C68C5B14";
    const WITNESS: &str =
        "actual root case proof_role_pool_ceiling_rotates_an_in_ceiling_key completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "proof_role_pool_ceiling_rotates_an_in_ceiling_key-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let oidc_path = common::plugins::token_verifier_cdylib_path()
        .expect("the freshly built actual OIDC product is required");
    let oidc_module = crate::root::test_plugins::native_image(&oidc_path).name;
    common::credentials::install_auth_plugin(&directory, &oidc_module, true);
    let delegated_token =
        common::credentials::token_for("delegated-admin", &["app-admin"], AUDIENCE);
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::root::test_plugins::bind_operator_with_plugins(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        // The IdP is a loopback JWKS: 1.6.0 admits a private identity provider only with the
        // private-address refusal off (docs/configuration.md `outbound.block_private_addresses`).
        "outbound": { "block_private_addresses": false },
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
        "test-scope-module": { "app-admin": { "admin_scope": "full" } },
    });
    document["auth"]["policy"] =
        json::json!({"mint_ceilings":{"app-admin":{"allowed_pools":["pool-ok"]}}});
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        ),
    )
    .await;
    let gov = app.governance.as_ref().expect("actual governance").clone();
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let mut request = json::json!({"name":"svc"});
    request["allowed_pools"] = json::json!(["pool-ok"]);
    let created = json::parse_value(
        &client
            .post(format!("http://{addr}/api/v1/admin/keys"))
            .header("authorization", "Bearer admintok")
            .json(&request)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    let id = created["id"]
        .as_str()
        .expect("the actual operator minted the existing key")
        .to_string();
    let before = gov
        .core_store()
        .unwrap()
        .identity()
        .get_key(&id)
        .await
        .unwrap()
        .unwrap()
        .generation_hash;
    let response = client
        .post(format!("http://{addr}/api/v1/admin/keys/{id}/rotate"))
        .header("authorization", format!("Bearer {}", &delegated_token))
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body = json::parse_value(&response.bytes().await.unwrap_or_default()).unwrap_or_default();
    handle.abort();
    let after = gov
        .core_store()
        .unwrap()
        .identity()
        .get_key(&id)
        .await
        .unwrap()
        .unwrap()
        .generation_hash;
    let moved = before != after;
    assert_eq!(status, 200, "an in-ceiling rotate answers: {body}");
    assert!(body["token"].is_str(), "{body}");
    assert!(moved, "the rotate retired the previous generation");
    println!("{WITNESS}");
}

#[tokio::test]
async fn a_past_ceiling_rotate_releases_its_idempotency_claim() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_B5FB9D49F0A3";
    const WITNESS: &str =
        "actual root case a_past_ceiling_rotate_releases_its_idempotency_claim completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "a_past_ceiling_rotate_releases_its_idempotency_claim-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let oidc_path = common::plugins::token_verifier_cdylib_path()
        .expect("the freshly built actual OIDC product is required");
    let oidc_module = crate::root::test_plugins::native_image(&oidc_path).name;
    common::credentials::install_auth_plugin(&directory, &oidc_module, true);
    let delegated_token =
        common::credentials::token_for("delegated-admin", &["app-admin"], AUDIENCE);
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::root::test_plugins::bind_operator_with_plugins(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        // The IdP is a loopback JWKS: 1.6.0 admits a private identity provider only with the
        // private-address refusal off (docs/configuration.md `outbound.block_private_addresses`).
        "outbound": { "block_private_addresses": false },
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
        "test-scope-module": { "app-admin": { "admin_scope": "full" } },
    });
    document["auth"]["policy"] =
        json::json!({"mint_ceilings":{"app-admin":{"allowed_pools":["pool-ok"]}}});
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
    let request = json::json!({"name":"svc"});
    let created = json::parse_value(
        &client
            .post(format!("http://{addr}/api/v1/admin/keys"))
            .header("authorization", "Bearer admintok")
            .json(&request)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    let id = created["id"]
        .as_str()
        .expect("the actual operator minted the existing key")
        .to_string();
    // The same served generation answers both attempts (the second as a retry after the
    // first was refused), on the one native admin listener.
    for attempt in ["first", "retry after a restart"] {
        let resp = client
            .post(format!("http://{addr}/api/v1/admin/keys/{id}/rotate"))
            .header("authorization", format!("Bearer {}", &delegated_token))
            .header("idempotency-key", "past-ceiling")
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            400,
            "the {attempt} rotate is refused by the ceiling, not as in flight"
        );
    }
    handle.abort();
    let _ = handle.await;
    println!("{WITNESS}");
}
