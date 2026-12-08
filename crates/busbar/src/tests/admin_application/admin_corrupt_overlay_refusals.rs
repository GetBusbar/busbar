// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonValueTrait as _;

use busbar_contract::json;
use busbar_contract::Secret;
use busbar_kernel::audit_ring;
use busbar_kernel::persistence::scoped::ScopedStore;

const OVERLAY_SCHEMA: &str = "busbar.config.overlay.v1";

#[tokio::test]
async fn test_admin_v1_config_settings_reset_refuses_when_overlay_is_corrupt() {
    const CHILD: &str = "BUSBAR_ADMIN_CORRUPT_OVERLAY_CHILD";
    const WITNESS: &str = "actual root corrupt overlay assertions completed";
    isolated!(CHILD, WITNESS, witness = "overlay");
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_config_settings_reset_refuses_when_overlay_is_corrupt-actual-store",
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
        "auth": { "chain": ["anonymous"], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["plugins"] = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let dir = directory.clone();
    let config_path = dir.join("config.json");
    let providers_path = dir.join("providers.json");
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
    let calls = ScopedStore::host_private(
        prepared.core(),
        "busbar.config.overlay",
        [OVERLAY_SCHEMA.to_string()],
    )
    .unwrap();
    let served = prepared.serve(app).await;
    let overlay = served
        .current()
        .overlay_path
        .clone()
        .expect("the served App writes through its Store overlay");
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();

    let admin = |r: reqwest::RequestBuilder| r.header("authorization", "Bearer admintok");

    let baseline_seq = busbar_kernel::audit::auditlog::AUDIT_LOG
        .list_filtered(0, 1, None, None)
        .first()
        .map(|e| e.seq)
        .unwrap_or(0);

    admin(client.put(format!("http://{addr}/api/v1/admin/config/settings")))
        .header("content-type", "application/json")
        .body(json::json!({ "routing": { "default_policy_timeout_ms": 42 } }).to_string())
        .send()
        .await
        .unwrap();
    assert!(
        busbar_kernel::config::overlay::read_async(&overlay)
            .await
            .and_then(|d| d.root)
            .is_some(),
        "root override present before corrupting the overlay"
    );

    let corrupted = Secret::new(b"{ not json".to_vec());
    calls
        .put(OVERLAY_SCHEMA, b"head", corrupted)
        .await
        .expect("the actual Store persists the corrupted head");
    assert!(
        overlay.read_bytes_async().await.is_err(),
        "the actual Store-backed carrier now refuses its corrupt head"
    );

    let reset = admin(client.delete(format!("http://{addr}/api/v1/admin/overlay/root")))
        .send()
        .await
        .unwrap();
    let status = reset.status().as_u16();
    let body = reset.text().await.unwrap_or_default();
    assert_eq!(
        status, 400,
        "a reset probe over a corrupt overlay must refuse, not report a false no-op: {body}"
    );
    assert!(
        body.contains("BUSBAR-3003"),
        "the reset refusal over a corrupt overlay names its published code BUSBAR-3003: {body}"
    );

    let rows: Vec<_> = busbar_kernel::audit::auditlog::AUDIT_LOG
        .list_filtered(0, audit_ring::MAX_AUDIT_ENTRIES, None, Some("overlay:root"))
        .into_iter()
        .filter(|e| e.seq > baseline_seq)
        .collect();
    assert!(
        rows.iter()
            .any(|e| e.action == "overlay.reset" && e.outcome == audit_ring::OUTCOME_REJECTED),
        "the corrupt-overlay reset must be audited as REJECTED, never APPLIED: {rows:?}"
    );
    assert!(
        !rows
            .iter()
            .any(|e| e.action == "overlay.reset" && e.outcome == audit_ring::OUTCOME_APPLIED),
        "a corrupt-overlay reset must never be recorded as a successful apply: {rows:?}"
    );

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_config_settings_reset_refuses_when_overlay_is_too_new() {
    const CHILD: &str = "BUSBAR_ADMIN_CORRUPT_OVERLAY_CHILD";
    const WITNESS: &str = "actual root corrupt overlay assertions completed";
    isolated!(CHILD, WITNESS, witness = "overlay");
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_config_settings_reset_refuses_when_overlay_is_too_new-actual-store",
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
        "auth": { "chain": ["anonymous"], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["plugins"] = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let dir = directory.clone();
    let config_path = dir.join("config.json");
    let providers_path = dir.join("providers.json");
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
    let calls = ScopedStore::host_private(
        prepared.core(),
        "busbar.config.overlay",
        [OVERLAY_SCHEMA.to_string()],
    )
    .unwrap();
    let served = prepared.serve(app).await;
    let overlay = served
        .current()
        .overlay_path
        .clone()
        .expect("the served App writes through its Store overlay");
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();

    let admin = |r: reqwest::RequestBuilder| r.header("authorization", "Bearer admintok");

    admin(client.put(format!("http://{addr}/api/v1/admin/config/settings")))
        .header("content-type", "application/json")
        .body(json::json!({ "routing": { "default_policy_timeout_ms": 42 } }).to_string())
        .send()
        .await
        .unwrap();
    let mut doc = json::parse_value(
        &overlay
            .read_bytes_async()
            .await
            .unwrap()
            .expect("the actual overlay has a generation"),
    )
    .unwrap();
    doc["version"] = json::json!(busbar_kernel::config::overlay::OVERLAY_VERSION + 1);
    let payload = json::to_vec(&doc).unwrap();
    assert!(
        payload.len() <= busbar_contract::bounded::MAX_RECORD_BYTES,
        "the existing one-chunk test generation stays bounded"
    );
    let head = calls
        .get(OVERLAY_SCHEMA, b"head")
        .await
        .unwrap()
        .expect("the actual head exists");
    let mut head = json::parse_value(head.expose(&busbar_kernel::seal::lend())).unwrap();
    let records = calls.page(OVERLAY_SCHEMA, &[], None).await.unwrap().rows;
    let chunks: Vec<_> = records
        .into_iter()
        .filter(|(key, _)| key.as_slice() != b"head")
        .collect();
    assert_eq!(
        chunks.len(),
        1,
        "the actual first overlay generation has exactly one payload chunk"
    );
    let value = Secret::new(payload.clone());
    calls
        .put(OVERLAY_SCHEMA, &chunks[0].0, value)
        .await
        .unwrap();
    head["length"] = json::json!(payload.len());
    head["digest"] =
        json::json!(hex::decode(busbar_contract::redacted::sha256_hex(&payload)).unwrap());
    let value = Secret::new(json::to_vec(&head).unwrap());
    calls.put(OVERLAY_SCHEMA, b"head", value).await.unwrap();
    assert!(overlay
        .read_required_async()
        .await
        .expect_err("the actual carrier refuses the newer document")
        .contains("newer"));

    let reset = admin(client.delete(format!("http://{addr}/api/v1/admin/overlay/root")))
        .send()
        .await
        .unwrap();
    let status = reset.status().as_u16();
    let body = reset.text().await.unwrap_or_default();
    assert_eq!(
        status, 400,
        "a reset probe over a too-new overlay must refuse: {body}"
    );
    assert!(
        body.contains("BUSBAR-3004"),
        "the reset refusal over a newer overlay names its published code BUSBAR-3004: {body}"
    );

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
    println!("{WITNESS}");
}
