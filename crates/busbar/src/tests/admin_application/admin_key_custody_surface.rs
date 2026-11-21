// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::{self, JsonValueTrait as _};
use busbar_kernel::audit_ring;

#[tokio::test]
async fn test_admin_v1_auth_read_keys_chain_reports_closed() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_A84111105DC5";
    const WITNESS: &str =
        "actual root case test_admin_v1_auth_read_keys_chain_reports_closed completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_auth_read_keys_chain_reports_closed-actual-store",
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
    let mw = &app.auth;
    assert!(
        !mw.is_open(),
        "the admission predicate stays closed under chain: [keys]"
    );
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let body = reqwest::Client::new()
        .get(format!("http://{addr}/api/v1/admin/auth"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(
        body, r#"{"chain":["keys"],"upstream_credentials":"own","open":false}"#,
        "GET /auth must report the effective closed keys chain"
    );
    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_get_single_key() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_547AE3245472";
    const WITNESS: &str = "actual root case test_admin_v1_get_single_key completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) =
        crate::distribution::rig::actual_store("test_admin_v1_get_single_key-actual-store");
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
    let store = app
        .governance
        .as_ref()
        .expect("actual governance")
        .core_store_handle()
        .unwrap();
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let created = client
        .post(format!("http://{addr}/api/v1/admin/keys"))
        .header("authorization", "Bearer admintok")
        .json(&json::json!({"name":"svc"}))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let created = json::parse_value(&created).unwrap();
    let minted = store
        .identity()
        .get_key(created["id"].as_str().expect("the real mint returns an id"))
        .await
        .expect("the actual Store reads")
        .expect("the actual mint persisted its key");
    let minted_secret = created["token"]
        .as_str()
        .expect("the real mint returns its token once")
        .to_string();
    let resp = client
        .get(format!("http://{addr}/api/v1/admin/keys/{}", minted.id))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let text = resp.text().await.unwrap();
    let body = json::parse_value(text.as_bytes()).unwrap();
    assert_eq!(body["id"], minted.id);
    assert_eq!(body["name"], "svc");
    assert!(
        body.get("generation_hash").is_none(),
        "never expose the hash"
    );
    assert!(
        !text.contains(&minted_secret),
        "never expose the secret on a read"
    );

    let missing = client
        .get(format!("http://{addr}/api/v1/admin/keys/vk_doesnotexist"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status().as_u16(), 404);

    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn a_mint_naming_an_issued_kind_no_auth_plugin_declares_is_refused_and_writes_nothing() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_857B905D7FF9";
    const WITNESS: &str = "actual root case a_mint_naming_an_issued_kind_no_auth_plugin_declares_is_refused_and_writes_nothing completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store("a_mint_naming_an_issued_kind_no_auth_plugin_declares_is_refused_and_writes_nothing-actual-store");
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
    let store = app
        .governance
        .as_ref()
        .expect("actual governance")
        .core_store_handle()
        .unwrap();
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let baseline_seq = busbar_kernel::audit::auditlog::AUDIT_LOG
        .list_filtered(0, 1, None, None)
        .first()
        .map(|e| e.seq)
        .unwrap_or(0);

    let refused = client
        .post(format!("http://{addr}/api/v1/admin/keys"))
        .header("authorization", "Bearer admintok")
        .json(&json::json!({"name": "no-at-rest", "issue": ["sigv4"]}))
        .send()
        .await
        .unwrap();
    // No admitted auth plugin declares `sigv4` here (`auth.chain` is empty), so the kind is judged
    // against the declaration and refused before any key is written.
    assert_eq!(refused.status().as_u16(), 400);
    let body = json::parse_value(&refused.bytes().await.unwrap()).unwrap();
    let message = body["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("no admitted auth plugin declares"),
        "{body}"
    );
    assert!(
        store.identity().list_keys().await.unwrap().is_empty(),
        "a key was written"
    );
    assert!(store
        .identity()
        .list_credentials_since(0)
        .await
        .unwrap()
        .is_empty());
    assert!(
        busbar_kernel::audit::auditlog::AUDIT_LOG
            .list_filtered(0, audit_ring::MAX_AUDIT_ENTRIES, None, Some("key:-"))
            .into_iter()
            .any(|e| e.seq > baseline_seq
                && e.action == "key.create"
                && e.outcome == audit_ring::OUTCOME_REJECTED),
        "the refusal is audited"
    );

    let plain = client
        .post(format!("http://{addr}/api/v1/admin/keys"))
        .header("authorization", "Bearer admintok")
        .json(&json::json!({"name": "bearer-only"}))
        .send()
        .await
        .unwrap();
    assert_eq!(plain.status().as_u16(), 201);
    handle.abort();
    println!("{WITNESS}");
}
