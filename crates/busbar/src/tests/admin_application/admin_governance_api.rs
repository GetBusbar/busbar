// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonContainerTrait as _;

use busbar_contract::json::{self, JsonValueTrait as _};

#[tokio::test]
async fn test_1_5_2_admin_path_bypasses_governance_and_mints() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_D8D9A6536B47";
    const WITNESS: &str =
        "actual root case test_1_5_2_admin_path_bypasses_governance_and_mints completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_1_5_2_admin_path_bypasses_governance_and_mints-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([7u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": ["keys"], "admin_auth": [operator], "signing_key": { "file": signing_key } },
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
    let (_key, _secret) = app
        .governance
        .as_ref()
        .expect("actual governance")
        .mint_signed_async(
            busbar_kernel::governance::NewKeySpec {
                name: "vk".to_string(),
                plane_scopes: Some(vec![busbar_contract::records::ScopeRef::of("pool", "pa")]),
                group: None,
                labels: Default::default(),
                ..Default::default()
            },
            2_000_000_000,
            1_000_000_000,
        )
        .await
        .expect("the actual configured signer and Store mint the pre-existing key");
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let r = reqwest::Client::new()
        .post(format!("http://{addr}/api/v1/admin/keys"))
        .header("authorization", "Bearer admintok")
        .header("content-type", "application/json")
        .body(json::json!({"name": "minted-via-admin"}).to_string())
        .send()
        .await
        .unwrap();
    assert!(
        r.status().is_success(),
        "admin token must authenticate the admin API and mint (got {})",
        r.status()
    );

    let bad = reqwest::Client::new()
        .post(format!("http://{addr}/api/v1/admin/keys"))
        .header("authorization", "Bearer nope")
        .header("content-type", "application/json")
        .body(json::json!({"name": "x"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(
        bad.status().as_u16(),
        401,
        "a wrong admin token must be rejected"
    );
    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_governance_admin_api() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_4AFD6C880DD7";
    const WITNESS: &str = "actual root case test_governance_admin_api completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) =
        crate::distribution::rig::actual_store("test_governance_admin_api-actual-store");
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
        "auth": { "chain": ["keys"], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    assert_eq!(
        document["store"]["module"].as_str(),
        Some(module.as_str()),
        "the document configures the Store staged for it"
    );
    let served = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        ),
    )
    .await;
    let data_addr = served.data_addr;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let base = format!("http://{addr}");
    let data_base = format!("http://{data_addr}");

    let r = client
        .post(format!("{base}/api/v1/admin/keys"))
        .json(&json::json!({"name": "x"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 401, "no admin token → unauthorized");

    let r = client
        .post(format!("{base}/api/v1/admin/keys"))
        .bearer_auth("admintok")
        .json(&json::json!({"name": "team-a", "allowed_pools": ["allowedpool"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 201, "admin create → 201");
    let created = json::parse_value(&r.bytes().await.unwrap()).unwrap();
    let id = created["id"].as_str().unwrap().to_string();

    let secret = created["token"].as_str().unwrap().to_string();
    assert!(secret.starts_with("bbk_"), "signed token returned once");
    assert!(
        created.get("generation_hash").is_none(),
        "hash never returned"
    );
    assert!(created.get("secret").is_none(), "no legacy secret in 1.5.0");

    let r = client
        .get(format!("{base}/api/v1/admin/keys"))
        .bearer_auth("admintok")
        .send()
        .await
        .unwrap();
    let listed = json::parse_value(&r.bytes().await.unwrap()).unwrap();
    assert_eq!(listed["items"].as_array().unwrap().len(), 1);
    assert!(listed["items"][0].get("generation_hash").is_none());

    let r = client
        .get(format!("{base}/api/v1/admin/keys/{id}/usage"))
        .bearer_auth("admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);

    let r = client
        .post(format!("{data_base}/allowedpool/v1/messages"))
        .bearer_auth(&secret)
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status().as_u16(),
        404,
        "minted key authenticates + ACL passes"
    );

    let r = client
        .delete(format!("{base}/api/v1/admin/keys/{id}"))
        .bearer_auth("admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 204);
    let r = client
        .get(format!("{base}/api/v1/admin/keys"))
        .bearer_auth("admintok")
        .send()
        .await
        .unwrap();
    let listed = json::parse_value(&r.bytes().await.unwrap()).unwrap();
    assert_eq!(listed["items"].as_array().unwrap().len(), 0, "deleted");

    handle.abort();
    println!("{WITNESS}");
}
