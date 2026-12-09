// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonContainerTrait as _;
use busbar_contract::json::{self, JsonValueTrait as _};

#[tokio::test]
async fn test_signed_mint_verify_then_delete_denies() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_C4B4049668C7";
    const WITNESS: &str = "actual root case test_signed_mint_verify_then_delete_denies completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_signed_mint_verify_then_delete_denies-actual-store",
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
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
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
    let url = format!("http://{addr}/api/v1/admin/keys");

    let created = json::parse_value(
        &client
            .post(&url)
            .header("authorization", "Bearer admintok")
            .json(&json::json!({"name": "verifiable"}))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    let id = created["id"].as_str().unwrap().to_string();
    let token = created["token"].as_str().unwrap().to_string();

    let now = busbar_kernel::store::now();
    let resolved = gov
        .verify_token(&token, now, None)
        .expect("a fresh token verifies");
    assert_eq!(
        resolved.id, id,
        "verify resolves the minted subject's binding"
    );
    assert!(!gov.is_revoked(&id), "a fresh subject is not revoked");

    let del = client
        .delete(format!("{url}/{id}"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(del.status().as_u16(), 204, "delete is a 204");
    assert!(gov.is_revoked(&id), "delete denylists the subject");
    assert!(
        gov.verify_token(&token, now, None).is_none(),
        "a deleted key's token no longer verifies"
    );

    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_signed_revoke_denylists_without_deleting() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_3495907C2B90";
    const WITNESS: &str =
        "actual root case test_signed_revoke_denylists_without_deleting completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_signed_revoke_denylists_without_deleting-actual-store",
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
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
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
    let url = format!("http://{addr}/api/v1/admin/keys");

    let created = json::parse_value(
        &client
            .post(&url)
            .header("authorization", "Bearer admintok")
            .json(&json::json!({"name": "revokable"}))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    let id = created["id"].as_str().unwrap().to_string();
    let token = created["token"].as_str().unwrap().to_string();
    let now = busbar_kernel::store::now();
    assert!(
        gov.verify_token(&token, now, None).is_some(),
        "verifies before revoke"
    );

    let r = client
        .post(format!("{url}/{id}/revoke"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200, "revoke is a 200");
    let body = json::parse_value(&r.bytes().await.unwrap()).unwrap();
    assert_eq!(body["revoked"], id.as_str());

    let read = client
        .get(format!("{url}/{id}"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(read.status().as_u16(), 200, "the binding is still readable");
    assert_eq!(
        json::parse_value(&read.bytes().await.unwrap()).unwrap()["id"],
        id
    );

    assert!(gov.is_revoked(&id), "the subject is denylisted");
    assert!(
        gov.verify_token(&token, now, None).is_none(),
        "a revoked subject's token no longer verifies"
    );

    let again = client
        .post(format!("{url}/{id}/revoke"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(again.status().as_u16(), 200, "revoke is idempotent");

    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_key_state_distinguishes_disable_revoke_and_tombstone() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_667D80813EEB";
    const WITNESS: &str =
        "actual root case test_key_state_distinguishes_disable_revoke_and_tombstone completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_key_state_distinguishes_disable_revoke_and_tombstone-actual-store",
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
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let (addr, handle, _book) =
        crate::distribution::rig::actual_root(document, &directory, &module).await;
    let client = reqwest::Client::new();
    let url = format!("http://{addr}/api/v1/admin/keys");

    let mint = |name: &'static str| {
        let client = client.clone();
        let url = url.clone();
        async move {
            let created = json::parse_value(
                &client
                    .post(&url)
                    .header("authorization", "Bearer admintok")
                    .json(&json::json!({"name": name}))
                    .send()
                    .await
                    .unwrap()
                    .bytes()
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(
                created["state"], "active",
                "a freshly minted key's own response is state:active"
            );
            created["id"].as_str().unwrap().to_string()
        }
    };
    let disabled_id = mint("paused").await;
    let revoked_id = mint("revoked").await;
    let tombstoned_id = mint("tombstoned").await;

    let patched = json::parse_value(
        &client
            .patch(format!("{url}/{disabled_id}"))
            .header("authorization", "Bearer admintok")
            .json(&json::json!({"enabled": false}))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(patched["enabled"], false);
    assert_eq!(
        patched["state"], "disabled",
        "PATCH's own response already carries the distinguishing state"
    );

    let revoked = json::parse_value(
        &client
            .post(format!("{url}/{revoked_id}/revoke"))
            .header("authorization", "Bearer admintok")
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(revoked["revoked"], revoked_id.as_str());

    let del = client
        .delete(format!("{url}/{tombstoned_id}"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(del.status().as_u16(), 204);

    let get_state = |id: String| {
        let client = client.clone();
        let url = url.clone();
        async move {
            let body = json::parse_value(
                &client
                    .get(format!("{url}/{id}"))
                    .header("authorization", "Bearer admintok")
                    .send()
                    .await
                    .unwrap()
                    .bytes()
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(
                body["enabled"], false,
                "id={id}: all three cases still collapse `enabled` to false — that's the bug \
                 `state` exists to fix, not something this test should regress"
            );
            body["state"].as_str().unwrap().to_string()
        }
    };
    let disabled_state = get_state(disabled_id).await;
    let revoked_state = get_state(revoked_id).await;
    let tombstoned_state = get_state(tombstoned_id).await;

    assert_eq!(disabled_state, "disabled");
    assert_eq!(revoked_state, "revoked");
    assert_eq!(tombstoned_state, "tombstoned");

    assert_ne!(disabled_state, revoked_state);
    assert_ne!(revoked_state, tombstoned_state);
    assert_ne!(disabled_state, tombstoned_state);

    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_list_keys_include_tombstoned() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_96EC8682672B";
    const WITNESS: &str = "actual root case test_list_keys_include_tombstoned completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) =
        crate::distribution::rig::actual_store("test_list_keys_include_tombstoned-actual-store");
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
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let (addr, handle, _book) =
        crate::distribution::rig::actual_root(document, &directory, &module).await;
    let client = reqwest::Client::new();
    let url = format!("http://{addr}/api/v1/admin/keys");

    let created = json::parse_value(
        &client
            .post(&url)
            .header("authorization", "Bearer admintok")
            .json(&json::json!({"name": "will-be-tombstoned"}))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    let id = created["id"].as_str().unwrap().to_string();

    let del = client
        .delete(format!("{url}/{id}"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(del.status().as_u16(), 204);

    let plain = json::parse_value(
        &client
            .get(&url)
            .header("authorization", "Bearer admintok")
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    let plain_ids: Vec<&str> = plain["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["id"].as_str().unwrap())
        .collect();
    assert!(
        !plain_ids.contains(&id.as_str()),
        "a plain GET /keys must still omit tombstoned rows by default"
    );

    let included = json::parse_value(
        &client
            .get(format!("{url}?include=tombstoned"))
            .header("authorization", "Bearer admintok")
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    let row = included["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["id"] == id.as_str())
        .expect("?include=tombstoned must surface the tombstoned row");
    assert_eq!(row["state"], "tombstoned");

    let bad = client
        .get(format!("{url}?include=bogus"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status().as_u16(), 400);

    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_signed_mint_group_none_and_pool_acl_matrix() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_C8B9252CE342";
    const WITNESS: &str =
        "actual root case test_signed_mint_group_none_and_pool_acl_matrix completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_signed_mint_group_none_and_pool_acl_matrix-actual-store",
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
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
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
    let url = format!("http://{addr}/api/v1/admin/keys");

    let no_group = json::parse_value(
        &client
            .post(&url)
            .header("authorization", "Bearer admintok")
            .json(&json::json!({"name": "groupless"}))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        no_group["group"].is_null(),
        "an omitted group is null: {no_group}"
    );

    let all_pools_id = no_group["id"].as_str().unwrap().to_string();
    let binding = gov.lookup_by_sub(&all_pools_id).expect("binding present");
    assert_eq!(
        binding.allowed_scopes,
        Some(Vec::new()),
        "omitted allowed_pools = deny by default: scoped and empty, never unscoped"
    );
    assert!(binding.group.is_none(), "no group bound");

    let none_pools = json::parse_value(
        &client
            .post(&url)
            .header("authorization", "Bearer admintok")
            .json(&json::json!({"name": "nopools", "allowed_pools": []}))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        none_pools["allowed_pools"],
        json::json!([]),
        "an explicit [] echoes as an empty pool list: {none_pools}"
    );

    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn a_repeated_key_post_keys_replays_the_first_response_byte_for_byte() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_64E2E402D2BB";
    const WITNESS: &str = "actual root case a_repeated_key_post_keys_replays_the_first_response_byte_for_byte completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "a_repeated_key_post_keys_replays_the_first_response_byte_for_byte-actual-store",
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
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let (addr, handle, _book) =
        crate::distribution::rig::actual_root(document, &directory, &module).await;
    let client = reqwest::Client::new();
    let mint = || {
        client
            .post(format!("http://{addr}/api/v1/admin/keys"))
            .header("authorization", "Bearer admintok")
            .header("content-type", "application/json")
            .header("idempotency-key", "memory-271")
            .body(json::json!({"name": "k"}).to_string())
            .send()
    };

    let first = mint().await.unwrap();
    assert_eq!(first.status().as_u16(), 201);
    let first_body = first.bytes().await.unwrap();
    let second = mint().await.unwrap();
    assert_eq!(second.status().as_u16(), 201);
    let second_body = second.bytes().await.unwrap();
    assert_eq!(
        first_body, second_body,
        "a replay returns the first response byte for byte"
    );

    handle.abort();
    println!("{WITNESS}");
}

/// ADMIN-OPS-IDEMPOTENT (CONSOLE-API-GAPS #9): an `Idempotency-Key` the caller sent but that is
/// malformed (empty, not ASCII, outside the one alphabet) is refused before anything is done. It
/// was ignored, so the mint ran unbound and the caller's retry minted a second live key.
#[tokio::test]
async fn a_malformed_idempotency_key_is_refused_before_any_mint_or_rotate() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_9C41D0E7A2F3";
    const WITNESS: &str = "actual root case a_malformed_idempotency_key_is_refused_before_any_mint_or_rotate completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "a_malformed_idempotency_key_is_refused_before_any_mint_or_rotate-actual-store",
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
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let (addr, handle, _book) =
        crate::distribution::rig::actual_root(document, &directory, &module).await;
    let client = reqwest::Client::new();
    let keys_url = format!("http://{addr}/api/v1/admin/keys");
    let live_keys = async || {
        let listed = json::parse_value(
            &client
                .get(&keys_url)
                .header("authorization", "Bearer admintok")
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap(),
        )
        .unwrap();
        listed["items"].as_array().map_or(0, |items| items.len())
    };
    let header = |bytes: &'static [u8]| reqwest::header::HeaderValue::from_bytes(bytes).unwrap();
    let malformed: [&'static [u8]; 3] = [b"", b"caf\xc3\xa9-retry", b"two words"];

    for bytes in malformed {
        for attempt in 0..2 {
            let response = client
                .post(&keys_url)
                .header("authorization", "Bearer admintok")
                .header("content-type", "application/json")
                .header("idempotency-key", header(bytes))
                .body(json::json!({"name": "malformed"}).to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(
                response.status().as_u16(),
                400,
                "mint attempt {attempt} with Idempotency-Key {bytes:?}"
            );
            let refused = json::parse_value(&response.bytes().await.unwrap()).unwrap();
            assert_eq!(
                refused["error"]["reason"].as_str(),
                Some("malformed_idempotency_key"),
                "{refused}"
            );
        }
    }
    assert_eq!(
        live_keys().await,
        0,
        "no malformed-key request minted anything"
    );

    let minted = client
        .post(&keys_url)
        .header("authorization", "Bearer admintok")
        .header("content-type", "application/json")
        .body(json::json!({"name": "target"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(minted.status().as_u16(), 201);
    let minted = json::parse_value(&minted.bytes().await.unwrap()).unwrap();
    let id = minted["id"].as_str().unwrap().to_string();
    let etag = async || {
        client
            .get(format!("{keys_url}/{id}"))
            .header("authorization", "Bearer admintok")
            .send()
            .await
            .unwrap()
            .headers()
            .get("etag")
            .map(|v| v.to_str().unwrap().to_string())
    };
    let before = etag().await;
    assert!(before.is_some(), "a key read carries its ETag");
    for bytes in malformed {
        let response = client
            .post(format!("{keys_url}/{id}/rotate"))
            .header("authorization", "Bearer admintok")
            .header("idempotency-key", header(bytes))
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status().as_u16(),
            400,
            "rotate with Idempotency-Key {bytes:?}"
        );
        let refused = json::parse_value(&response.bytes().await.unwrap()).unwrap();
        assert_eq!(
            refused["error"]["reason"].as_str(),
            Some("malformed_idempotency_key"),
            "{refused}"
        );
    }
    assert_eq!(
        etag().await,
        before,
        "no malformed-key rotate rotated the key"
    );
    assert_eq!(live_keys().await, 1);

    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn a_mint_refuses_the_retired_flag_and_an_undeclared_issued_kind_and_reads_carry_no_secret() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_F7E3EDC8E09B";
    const WITNESS: &str = "actual root case a_mint_refuses_the_retired_flag_and_an_undeclared_issued_kind_and_reads_carry_no_secret completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "a_mint_refuses_the_retired_flag_and_an_undeclared_issued_kind_and_reads_carry_no_secret-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    // The reference I/O auth image (BUSBAR_TEST_REF_AUTH_IO_CDYLIB) is the admitted auth image that
    // declares the issued kind `ref-io-key` with its shape (20-character public id `RIO...`, 32-character
    // secret); core mints by that declared shape, whatever image declares it.
    let _issuer = crate::root::test_plugins::stage_dropped_in(
        &directory,
        "auth",
        "BUSBAR_TEST_REF_AUTH_IO_CDYLIB",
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
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let (addr, handle, _book) =
        crate::distribution::rig::actual_root(document, &directory, &module).await;
    let client = reqwest::Client::new();

    // The 1.5.5 flag is gone: the closed mint body refuses it, and writes nothing.
    let retired = client
        .post(format!("http://{addr}/api/v1/admin/keys"))
        .header("authorization", "Bearer admintok")
        .json(&json::json!({"name": "acme-key", "issue_aws_credential": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(retired.status().as_u16(), 400);

    // An issued kind no admitted auth plugin declares is refused and writes nothing.
    let undeclared = client
        .post(format!("http://{addr}/api/v1/admin/keys"))
        .header("authorization", "Bearer admintok")
        .json(&json::json!({"name": "acme-key", "issue": ["no-such-kind"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(undeclared.status().as_u16(), 400);
    let body = json::parse_value(&undeclared.bytes().await.unwrap()).unwrap();
    assert!(
        body["issued"].is_null() && body["token"].is_null(),
        "{body}"
    );

    // The fixture kind is declared by the admitted fixture auth image: the mint answers the pair once.
    let created = client
        .post(format!("http://{addr}/api/v1/admin/keys"))
        .header("authorization", "Bearer admintok")
        .json(&json::json!({"name": "acme-issued", "issue": ["ref-io-key"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status().as_u16(), 201);
    let body = json::parse_value(&created.bytes().await.unwrap()).unwrap();
    let issued = &body["issued"][0];
    assert_eq!(issued["kind"].as_str(), Some("ref-io-key"), "{body}");
    assert!(
        issued["public_id"]
            .as_str()
            .is_some_and(|s| s.starts_with("RIO") && s.len() == 20),
        "{body}"
    );
    assert_eq!(issued["secret"].as_str().map(str::len), Some(32), "{body}");

    let plain = json::parse_value(
        &client
            .post(format!("http://{addr}/api/v1/admin/keys"))
            .header("authorization", "Bearer admintok")
            .json(&json::json!({"name": "plain"}))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        plain["aws_secret_access_key"].is_null() && plain["aws_access_key_id"].is_null(),
        "a bearer-only key must not carry AWS fields: {plain}"
    );

    let listed = json::parse_value(
        &client
            .get(format!("http://{addr}/api/v1/admin/keys"))
            .header("authorization", "Bearer admintok")
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    let listed_str = listed.to_string();
    assert!(
        !listed_str.contains("secret\":"),
        "the AWS secret access key must NEVER appear in a read response: {listed_str}"
    );
    for k in listed["items"].as_array().unwrap() {
        assert!(k["issued"].is_null(), "list must not leak the AWS secret");
        assert!(
            k["generation_hash"].is_null(),
            "list must not leak generation_hash"
        );
    }

    handle.abort();
    println!("{WITNESS}");
}

/// G13: a recoverable credential is stored sealed under the at-rest key `auth.signing_key`
/// derives; a node with no `auth.signing_key` refuses every mint `409 conflict` (`no_signing_key`)
/// before any write: after two refused mints the key list is still empty.
#[tokio::test]
async fn a_mint_with_no_signing_key_answers_409_no_signing_key_and_writes_nothing() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_3D6A0F81C25E";
    const WITNESS: &str = "actual root case a_mint_with_no_signing_key_answers_409_no_signing_key_and_writes_nothing completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "a_mint_with_no_signing_key_answers_409_no_signing_key_and_writes_nothing-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let operator_token = directory.join("operator-token");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    // No `auth.signing_key`: nothing can be signed, and no at-rest key can be derived.
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator] },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let (addr, handle, _book) =
        crate::distribution::rig::actual_root(document, &directory, &module).await;
    let client = reqwest::Client::new();
    let keys_url = format!("http://{addr}/api/v1/admin/keys");

    for body in [
        json::json!({"name": "plain"}),
        json::json!({"name": "again"}),
    ] {
        let refused = client
            .post(&keys_url)
            .header("authorization", "Bearer admintok")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status().as_u16(), 409, "{body}");
        let refused = json::parse_value(&refused.bytes().await.unwrap()).unwrap();
        assert_eq!(
            refused["error"]["code"].as_str(),
            Some("conflict"),
            "{body}: {refused}"
        );
        assert_eq!(
            refused["error"]["reason"].as_str(),
            Some("no_signing_key"),
            "{body}: {refused}"
        );
        assert!(
            refused["token"].is_null() && refused["issued"].is_null(),
            "a refusal carries no token and no credential: {refused}"
        );
    }

    let listed = json::parse_value(
        &client
            .get(&keys_url)
            .header("authorization", "Bearer admintok")
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        listed["items"].as_array().map(|items| items.len()),
        Some(0),
        "a refused mint writes nothing: {listed}"
    );

    handle.abort();
    println!("{WITNESS}");
}

/// CHANGELOG 1.6.0 (the issued-credential mint): a mint that names an issued kind needs
/// `auth.signing_key`; without one `POST /api/v1/admin/keys` answers `409 conflict` and writes nothing.
#[tokio::test]
async fn an_issued_kind_mint_without_a_signing_key_answers_409_and_writes_nothing() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_5C1D9A7E3B20";
    const WITNESS: &str = "actual root case an_issued_kind_mint_without_a_signing_key_answers_409_and_writes_nothing completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "an_issued_kind_mint_without_a_signing_key_answers_409_and_writes_nothing-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let _issuer = crate::root::test_plugins::stage_dropped_in(
        &directory,
        "auth",
        "BUSBAR_TEST_REF_AUTH_IO_CDYLIB",
    );
    let operator_token = directory.join("operator-token");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator] },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let (addr, handle, _book) =
        crate::distribution::rig::actual_root(document, &directory, &module).await;
    let client = reqwest::Client::new();

    let refused = client
        .post(format!("http://{addr}/api/v1/admin/keys"))
        .header("authorization", "Bearer admintok")
        .json(&json::json!({"name": "acme-issued", "issue": ["ref-io-key"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status().as_u16(), 409);
    let body = json::parse_value(&refused.bytes().await.unwrap()).unwrap();
    assert!(
        body["issued"].is_null() && body["token"].is_null(),
        "nothing is minted: {body}"
    );

    let listed = json::parse_value(
        &client
            .get(format!("http://{addr}/api/v1/admin/keys"))
            .header("authorization", "Bearer admintok")
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        listed["items"].as_array().map(|items| items.len()),
        Some(0),
        "the refused mint wrote no key: {listed}"
    );

    handle.abort();
    println!("{WITNESS}");
}

/// Every file under `root`, read whole (a file that cannot be read is skipped).
fn every_file_under(root: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).expect("the directory reads") {
            let path = entry.expect("a directory entry").path();
            if path.is_dir() {
                pending.push(path);
            } else if let Ok(bytes) = std::fs::read(&path) {
                found.push((path, bytes));
            }
        }
    }
    found
}

/// Whether `haystack` holds `needle` anywhere.
fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// THREAT_MODEL.md:135 (T3, narrowed: "A key must never reach a log, a host it is not for, or any
/// client but the one it is issued to"), for store files and encoded credential records: a minted
/// virtual key's token and an issued credential's secret are answered once, to the minting client,
/// and are in no file the actual Store keeps (its SQLite database and journal included), neither as
/// they were answered nor hex-encoded; the scan is shown to reach the stored records, which name
/// the minted key's id (G13: a recoverable credential is stored sealed under the at-rest key).
#[tokio::test]
async fn a_minted_token_and_an_issued_secret_are_in_no_store_file_plain_or_hex_encoded() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_5D0C7A41E2B9";
    const WITNESS: &str = "actual root case a_minted_token_and_an_issued_secret_are_in_no_store_file_plain_or_hex_encoded completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "a_minted_token_and_an_issued_secret_are_in_no_store_file_plain_or_hex_encoded-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    // The reference I/O auth image declares the issued kind `ref-io-key` (20-character public id
    // `RIO...`, 32-character secret).
    let _issuer = crate::root::test_plugins::stage_dropped_in(
        &directory,
        "auth",
        "BUSBAR_TEST_REF_AUTH_IO_CDYLIB",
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
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let (addr, handle, _book) =
        crate::distribution::rig::actual_root(document, &directory, &module).await;
    let client = reqwest::Client::new();
    let keys_url = format!("http://{addr}/api/v1/admin/keys");

    let plain = client
        .post(&keys_url)
        .header("authorization", "Bearer admintok")
        .json(&json::json!({"name": "stored-plain"}))
        .send()
        .await
        .unwrap();
    assert_eq!(plain.status().as_u16(), 201);
    let plain = json::parse_value(&plain.bytes().await.unwrap()).unwrap();
    let id = plain["id"]
        .as_str()
        .expect("the minted key's id")
        .to_string();
    let token = plain["token"]
        .as_str()
        .expect("the minted key's token, answered once")
        .to_string();

    let issued = client
        .post(&keys_url)
        .header("authorization", "Bearer admintok")
        .json(&json::json!({"name": "stored-issued", "issue": ["ref-io-key"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(issued.status().as_u16(), 201);
    let issued = json::parse_value(&issued.bytes().await.unwrap()).unwrap();
    let secret = issued["issued"][0]["secret"]
        .as_str()
        .expect("the issued credential's secret, answered once")
        .to_string();
    assert_eq!(secret.len(), 32, "{issued}");

    let files = every_file_under(&directory);
    assert!(
        files
            .iter()
            .any(|(path, bytes)| path.starts_with(&directory) && holds(bytes, id.as_bytes())),
        "the scan reaches the stored records: some Store file names the minted key's id {id}"
    );
    for (what, value) in [("token", &token), ("issued secret", &secret)] {
        let forms = [
            value.as_bytes().to_vec(),
            hex::encode(value.as_bytes()).into_bytes(),
            hex::encode(value.as_bytes()).to_uppercase().into_bytes(),
        ];
        for (path, bytes) in &files {
            for form in &forms {
                assert!(
                    !holds(bytes, form),
                    "the {what} is in {} ({} bytes of it as stored)",
                    path.display(),
                    form.len()
                );
            }
        }
    }

    handle.abort();
    println!("{WITNESS}");
}
