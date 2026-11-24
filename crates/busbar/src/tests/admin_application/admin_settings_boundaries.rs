// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonContainerTrait as _;
use busbar_contract::json::{self, JsonValueTrait as _};

#[tokio::test]
async fn test_admin_v1_config_settings_boot_scoped_limits_flagged_reload_to_apply() {
    const CHILD: &str = "BUSBAR_ADMIN_SETTINGS_BOUNDARY_CHILD";
    const WITNESS: &str = "actual root settings boundary assertions completed";
    isolated!(CHILD, WITNESS, witness = "settings");
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_config_settings_boot_scoped_limits_flagged_reload_to_apply-actual-store",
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
    let config_path = directory.join("config.json");
    std::fs::write(
        &config_path,
        json::to_vec_pretty(&document).expect("serialize actual base config"),
    )
    .expect("write the actual immutable base configuration");
    let providers_path = directory.join("providers.json");
    std::fs::write(&providers_path, b"{}").expect("write the actual empty provider definitions");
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

    let admin = |r: reqwest::RequestBuilder| r.header("authorization", "Bearer admintok");

    let put = admin(client.put(format!("http://{addr}/api/v1/admin/config/settings")))
        .header("content-type", "application/json")
        .body(
            json::json!({
                "limits": { "idle_conns_per_host": 16 }
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(put.status().as_u16(), 200, "{:?}", put.text().await);
    let body = json::parse_value(&put.bytes().await.unwrap()).unwrap();
    let flagged: Vec<&str> = body["reload_to_apply"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        flagged.contains(&"limits.idle_conns_per_host"),
        "a boot-scoped UpstreamClients field must be flagged reload-to-apply, not silently \
         'applied live': {flagged:?}"
    );

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_config_settings_max_inbound_concurrent_flagged_reload_to_apply() {
    const CHILD: &str = "BUSBAR_ADMIN_SETTINGS_BOUNDARY_CHILD";
    const WITNESS: &str = "actual root settings boundary assertions completed";
    isolated!(CHILD, WITNESS, witness = "settings");
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_config_settings_max_inbound_concurrent_flagged_reload_to_apply-actual-store",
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
    let config_path = directory.join("config.json");
    std::fs::write(
        &config_path,
        json::to_vec_pretty(&document).expect("serialize actual base config"),
    )
    .expect("write the actual immutable base configuration");
    let providers_path = directory.join("providers.json");
    std::fs::write(&providers_path, b"{}").expect("write the actual empty provider definitions");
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

    let admin = |r: reqwest::RequestBuilder| r.header("authorization", "Bearer admintok");

    let put = admin(client.put(format!("http://{addr}/api/v1/admin/config/settings")))
        .header("content-type", "application/json")
        .body(
            json::json!({
                "limits": { "max_inbound_concurrent": 512 }
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(put.status().as_u16(), 200, "{:?}", put.text().await);
    let body = json::parse_value(&put.bytes().await.unwrap()).unwrap();
    let flagged: Vec<&str> = body["reload_to_apply"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        flagged.contains(&"limits.max_inbound_concurrent"),
        "the router-level GlobalConcurrencyLimitLayer is boot-frozen and must be flagged \
         reload-to-apply, not silently 'applied live': {flagged:?}"
    );

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_config_settings_boot_scoped_observability_flagged_reload_to_apply() {
    const CHILD: &str = "BUSBAR_ADMIN_SETTINGS_BOUNDARY_CHILD";
    const WITNESS: &str = "actual root settings boundary assertions completed";
    isolated!(CHILD, WITNESS, witness = "settings");
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store("test_admin_v1_config_settings_boot_scoped_observability_flagged_reload_to_apply-actual-store");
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
    let config_path = directory.join("config.json");
    std::fs::write(
        &config_path,
        json::to_vec_pretty(&document).expect("serialize actual base config"),
    )
    .expect("write the actual immutable base configuration");
    let providers_path = directory.join("providers.json");
    std::fs::write(&providers_path, b"{}").expect("write the actual empty provider definitions");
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

    let admin = |r: reqwest::RequestBuilder| r.header("authorization", "Bearer admintok");

    let put = admin(client.put(format!("http://{addr}/api/v1/admin/config/settings")))
        .header("content-type", "application/json")
        .body(
            json::json!({
                "advanced": {
                    "response_headers": { "server_timing": true }
                }
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(put.status().as_u16(), 200, "{:?}", put.text().await);
    let body = json::parse_value(&put.bytes().await.unwrap()).unwrap();
    let flagged: Vec<&str> = body["reload_to_apply"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        flagged.contains(&"advanced.response_headers"),
        "router-baked middleware state response-header toggles must be flagged \
         reload-to-apply: {flagged:?}"
    );

    let put = admin(client.put(format!("http://{addr}/api/v1/admin/config/settings")))
        .header("content-type", "application/json")
        .body(json::json!({ "observability": { "otlp_url": "https://o:4317" } }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(
        put.status().as_u16(),
        400,
        "the DELETED observability section must be rejected, never silently ignored"
    );

    // `advanced.response_headers.route_policy` is the opt-in `x-busbar-route-policy` /
    // `x-busbar-route-target` toggle 1.6.0 keeps (UD-34, docs/configuration.md "Response headers
    // moved"): it is a known key, applied at boot like `server_timing`, so it is accepted and a
    // change to it from the booted value is flagged reload-to-apply. Only an effective change
    // from the booted value is flagged (dfd43a5d1a): the opt-in is turned ON, off being the
    // booted default.
    let put = admin(client.put(format!("http://{addr}/api/v1/admin/config/settings")))
        .header("content-type", "application/json")
        .body(
            json::json!({ "advanced": { "response_headers": { "route_policy": true } } })
                .to_string(),
        )
        .send()
        .await
        .unwrap();
    let status = put.status().as_u16();
    let text = put.text().await.unwrap();
    assert_eq!(
        status, 200,
        "the route_policy toggle is a known key: {text}"
    );
    let body = json::parse_value(text.as_bytes()).expect("the settings answer is JSON");
    let flagged = body["reload_to_apply"].as_array().expect("reload flags");
    assert!(
        flagged
            .iter()
            .any(|field| field.as_str() == Some("advanced.response_headers")),
        "the boot-scoped toggle is flagged reload-to-apply: {text}"
    );

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_config_settings_stale_if_match_conflicts() {
    const CHILD: &str = "BUSBAR_ADMIN_SETTINGS_BOUNDARY_CHILD";
    const WITNESS: &str = "actual root settings boundary assertions completed";
    isolated!(CHILD, WITNESS, witness = "settings");
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_config_settings_stale_if_match_conflicts-actual-store",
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
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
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
    let config_path = directory.join("config.json");
    std::fs::write(
        &config_path,
        json::to_vec_pretty(&document).expect("serialize actual base config"),
    )
    .expect("write the actual immutable base configuration");
    let providers_path = directory.join("providers.json");
    std::fs::write(&providers_path, b"{}").expect("write the actual empty provider definitions");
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

    let admin = |r: reqwest::RequestBuilder| r.header("authorization", "Bearer admintok");

    let stale = admin(client.put(format!("http://{addr}/api/v1/admin/config/settings")))
        .header("content-type", "application/json")
        .header("if-match", "\"999999\"")
        .body(json::json!({ "routing": { "default_policy_timeout_ms": 1 } }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status().as_u16(), 409, "stale If-Match is a conflict");
    let body = json::parse_value(&stale.bytes().await.unwrap()).unwrap();
    assert_eq!(body["error"]["code"], "version_conflict");

    let get = admin(client.get(format!("http://{addr}/api/v1/admin/config/settings")))
        .send()
        .await
        .unwrap();
    assert!(
        get.headers().get("etag").is_some(),
        "GET /config/settings carries the config-plane ETag"
    );

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_config_settings_unknown_field_400() {
    const CHILD: &str = "BUSBAR_ADMIN_SETTINGS_BOUNDARY_CHILD";
    const WITNESS: &str = "actual root settings boundary assertions completed";
    isolated!(CHILD, WITNESS, witness = "settings");
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_config_settings_unknown_field_400-actual-store",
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
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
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
    let config_path = directory.join("config.json");
    std::fs::write(
        &config_path,
        json::to_vec_pretty(&document).expect("serialize actual base config"),
    )
    .expect("write the actual immutable base configuration");
    let providers_path = directory.join("providers.json");
    std::fs::write(&providers_path, b"{}").expect("write the actual empty provider definitions");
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

    let admin = |r: reqwest::RequestBuilder| r.header("authorization", "Bearer admintok");

    let bad = admin(client.put(format!("http://{addr}/api/v1/admin/config/settings")))
        .header("content-type", "application/json")
        .body(json::json!({ "lissten": "0.0.0.0:9000" }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status().as_u16(), 400, "a typo'd field is rejected");
    let body = json::parse_value(&bad.bytes().await.unwrap()).unwrap();
    assert_eq!(body["error"]["code"], "invalid_request");

    // The root card and fee are no root settings: the plane's block owns them
    // (`pools.rate_card`, `pools.fees`), so a settings PUT naming either is refused, the remedy
    // naming where they are edited now; nothing reaches the overlay.
    for retired in [
        json::json!({ "per_request_fee": 1 }),
        json::json!({ "rate_card": { "m0": { "units": { "input": 1 } } } }),
    ] {
        let refused = admin(client.put(format!("http://{addr}/api/v1/admin/config/settings")))
            .header("content-type", "application/json")
            .body(retired.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(
            refused.status().as_u16(),
            400,
            "a root card or fee setting is refused: {retired}"
        );
        let body = json::parse_value(&refused.bytes().await.unwrap()).unwrap();
        assert_eq!(
            body["error"]["code"], "invalid_request",
            "{retired}: {body}"
        );
        assert!(
            body.to_string().contains("pools.rate_card"),
            "the refusal names where the card is edited now: {body}"
        );
    }

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
    println!("{WITNESS}");
}
