// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonContainerTrait as _;

use busbar_contract::json::{self, JsonValueTrait as _};
use busbar_kernel::governance::NewKeySpec;

#[tokio::test]
async fn test_delete_existing_key_returns_200() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_DB7ED1773FD3";
    const WITNESS: &str = "actual root case test_delete_existing_key_returns_200 completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) =
        crate::distribution::rig::actual_store("test_delete_existing_key_returns_200-actual-store");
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
        "models": {},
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
    let (key, _secret) = app
        .governance
        .as_ref()
        .expect("the actual application has governance")
        .mint_signed_async(
            NewKeySpec {
                name: "k".to_string(),
                allowed_pools: None,
                group: None,
                labels: Default::default(),
                ..Default::default()
            },
            2_000_000_000,
            0,
        )
        .await
        .unwrap();
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let resp = client
        .delete(format!("http://{addr}/api/v1/admin/keys/{}", key.id))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status().as_u16(),
        204,
        "existing key deletes with 204 No Content"
    );
    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_delete_missing_key_returns_404() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_C32A2F49886E";
    const WITNESS: &str = "actual root case test_delete_missing_key_returns_404 completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) =
        crate::distribution::rig::actual_store("test_delete_missing_key_returns_404-actual-store");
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
        "models": {},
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
    let resp = client
        .delete(format!("http://{addr}/api/v1/admin/keys/vk_does_not_exist"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status().as_u16(),
        404,
        "deleting a non-existent key must 404, not a spurious 200"
    );
    let body = json::parse_value(&resp.bytes().await.unwrap()).unwrap();
    assert_eq!(body["error"]["message"], "key not found");
    assert_eq!(body["error"]["code"], "not_found");
    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_delete_key_is_not_idempotent_204() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_5B04494322AC";
    const WITNESS: &str = "actual root case test_delete_key_is_not_idempotent_204 completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_delete_key_is_not_idempotent_204-actual-store",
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
        "models": {},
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
    let (key, _secret) = app
        .governance
        .as_ref()
        .expect("the actual application has governance")
        .mint_signed_async(
            NewKeySpec {
                name: "k".to_string(),
                allowed_pools: None,
                group: None,
                labels: Default::default(),
                ..Default::default()
            },
            2_000_000_000,
            0,
        )
        .await
        .unwrap();
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let url = format!("http://{addr}/api/v1/admin/keys/{}", key.id);
    let first = client
        .delete(&url)
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(first.status().as_u16(), 204);
    let second = client
        .delete(&url)
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(second.status().as_u16(), 404, "second delete must 404");
    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_concurrent_delete_returns_exactly_one_204() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_A0DFD53CBD93";
    const WITNESS: &str =
        "actual root case test_concurrent_delete_returns_exactly_one_204 completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_concurrent_delete_returns_exactly_one_204-actual-store",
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
        "models": {},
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
    let (key, _secret) = app
        .governance
        .as_ref()
        .expect("the actual application has governance")
        .mint_signed_async(
            NewKeySpec {
                name: "k".to_string(),
                allowed_pools: None,
                group: None,
                labels: Default::default(),
                ..Default::default()
            },
            2_000_000_000,
            0,
        )
        .await
        .unwrap();
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let url = format!("http://{addr}/api/v1/admin/keys/{}", key.id);

    let mut tasks = Vec::new();
    for _ in 0..8 {
        let url = url.clone();
        tasks.push(tokio::spawn(async move {
            let client = reqwest::Client::new();
            client
                .delete(&url)
                .header("authorization", "Bearer admintok")
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }));
    }
    let mut ok = 0;
    let mut not_found = 0;
    for t in tasks {
        match t.await.unwrap() {
            204 => ok += 1,
            404 => not_found += 1,
            other => panic!("unexpected status {other} from concurrent delete"),
        }
    }
    assert_eq!(
        ok, 1,
        "exactly one concurrent delete must report a 204 revocation"
    );
    assert_eq!(
        not_found, 7,
        "every losing concurrent delete must report 404"
    );
    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_patch_after_delete_404s_and_does_not_recreate_key() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_6E3B3F7388B5";
    const WITNESS: &str =
        "actual root case test_patch_after_delete_404s_and_does_not_recreate_key completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_patch_after_delete_404s_and_does_not_recreate_key-actual-store",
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
        "models": {},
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
    let (key, _secret) = app
        .governance
        .as_ref()
        .expect("the actual application has governance")
        .mint_signed_async(
            NewKeySpec {
                name: "k".to_string(),
                allowed_pools: None,
                group: None,
                labels: Default::default(),
                ..Default::default()
            },
            2_000_000_000,
            0,
        )
        .await
        .unwrap();
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let key_url = format!("http://{addr}/api/v1/admin/keys/{}", key.id);

    let del = client
        .delete(&key_url)
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(del.status().as_u16(), 204, "the key is revoked");

    let patched = client
        .patch(&key_url)
        .header("authorization", "Bearer admintok")
        .json(&json::json!({"enabled": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        patched.status().as_u16(),
        404,
        "PATCH on a deleted key must 404, not resurrect it"
    );

    let usage = client
        .get(format!("{key_url}/usage"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(
        usage.status().as_u16(),
        404,
        "the revoked key must remain absent after the PATCH"
    );
    let listed = client
        .get(format!("http://{addr}/api/v1/admin/keys"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let listed = json::parse_value(&listed).unwrap();
    assert_eq!(
        listed["items"].as_array().unwrap().len(),
        0,
        "PATCH must not have re-inserted the deleted key: {listed}"
    );
    handle.abort();
    println!("{WITNESS}");
}
