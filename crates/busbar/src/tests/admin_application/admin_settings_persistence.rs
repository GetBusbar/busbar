// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonContainerTrait as _;
use busbar_contract::json::{self, JsonValueTrait as _};
use std::sync::Arc;

use crate::test_common as common;

const AUDIENCE: &str = "api://admin-settings-audit";

#[tokio::test]
async fn test_admin_v1_config_settings_round_trip_survives_reload() {
    const CHILD: &str = "BUSBAR_ADMIN_SETTINGS_PERSISTENCE_CHILD";
    const WITNESS: &str = "actual root settings persistence assertions completed";
    isolated!(CHILD, WITNESS, witness = "settings");
    // The served node says why it ends a connection with nothing written (its warn lines).
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .try_init();
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_config_settings_round_trip_survives_reload-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let oidc_path = common::plugins::token_verifier_cdylib_path()
        .expect("the actual built OIDC product is required");
    let oidc_module = crate::root::test_plugins::native_image(&oidc_path).name;
    common::credentials::install_auth_plugin(&directory, &oidc_module, true);
    let audit_token = common::credentials::token_for(
        "audit-settings-roundtrip",
        &["audit-settings-roundtrip"],
        AUDIENCE,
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
        // The identity provider's key set is a loopback JWKS (docs/configuration.md
        // `outbound.block_private_addresses`).
        "outbound": { "block_private_addresses": false },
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
    document["identity-providers"]["test-scope-module"] = json::json!({
        "module": oidc_module, "settings": common::credentials::settings(AUDIENCE), "max_admin_scope": "full",
    });
    document["auth"]["admin_auth"] = json::json!(["test-scope-module", operator]);
    document["auth"]["role_bindings"] = json::json!({
        "test-scope-module": { "audit-settings-roundtrip": { "admin_scope": "full" } },
    });
    let dir = directory.clone();
    let upstream_key = directory.join("provider-key");
    std::fs::write(&upstream_key, "unused-upstream-credential").expect("write provider input");
    let protocol = crate::dist_root_install::llm_dialects()
        .into_iter()
        .find(|protocol| *protocol == "openai")
        .expect("the actual linked OpenAI dialect is required");
    let definitions = std::collections::HashMap::from([(
        "test-provider".to_string(),
        json::from_value::<busbar_kernel::config::ProviderDef>(&json::json!({
            "protocol": protocol, "base_url": "http://127.0.0.1:1/",
        }))
        .expect("actual provider definition"),
    )]);
    document["providers"] =
        json::json!({ "test-provider": { "api_key": { "file": upstream_key } } });
    document["pools"] = json::json!({"models": { "m0": { "provider": "test-provider", "max_concurrent": 4 } }, "p": { "members": [{ "model": "m0" }] }});
    document["groups"] =
        json::json!({ "team": { "limits": [{ "budget": 20000, "per": "month" }] } });
    let config_path = dir.join("config.json");
    let providers_path = dir.join("providers.json");
    std::fs::write(
        &config_path,
        json::to_vec_pretty(&document).expect("serialize actual base config"),
    )
    .expect("write the actual base configuration");
    std::fs::write(
        &providers_path,
        json::to_vec_pretty(&definitions).expect("serialize actual provider definitions"),
    )
    .expect("write the actual provider definitions");
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .providers(definitions)
        .config_paths(Some(config_path), Some(providers_path)),
    )
    .await;
    let served = prepared.serve(app).await;
    let overlay = served
        .current()
        .overlay_path
        .clone()
        .expect("the served App writes through its Store overlay");
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();

    let admin = |r: reqwest::RequestBuilder| r.header("authorization", "Bearer admintok");

    let before = json::parse_value(
        &admin(client.get(format!("http://{addr}/api/v1/admin/config/settings")))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    let v_before = before["config_version"].as_u64().unwrap_or_else(|| {
        panic!("GET /api/v1/admin/config/settings names its config_version: {before:?}")
    });

    let put = client
        .put(format!("http://{addr}/api/v1/admin/config/settings"))
        .header("authorization", format!("Bearer {}", &audit_token))
        .header("content-type", "application/json")
        .body(
            json::json!({
                "routing": { "default_policy_timeout_ms": 7 },
                "health": { "default_probe_interval_secs": 45 },
                "limits": { "tls_handshake_timeout_secs": 30 }
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(put.status().as_u16(), 200, "{:?}", put.text().await);
    let body = json::parse_value(
        &admin(client.get(format!("http://{addr}/api/v1/admin/config/settings")))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["settings"]["routing"]["default_policy_timeout_ms"], 7);
    assert_eq!(body["settings"]["limits"]["tls_handshake_timeout_secs"], 30);
    assert_eq!(
        body["settings"]["health"]["default_probe_interval_secs"], 45,
        "health round-trips"
    );

    let doc = busbar_kernel::config::overlay::read_async(&overlay)
        .await
        .expect("overlay written");
    let root = doc.root.expect("root section present");
    assert_eq!(
        root.routing
            .as_ref()
            .and_then(|r| r.default_policy_timeout_ms),
        Some(7)
    );

    let after = json::parse_value(
        &admin(client.get(format!("http://{addr}/api/v1/admin/config/settings")))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        after["config_version"].as_u64().unwrap() > v_before,
        "the PUT bumped the config version"
    );

    {
        let config_path = dir.join("config.json");
        let providers_path = dir.join("providers.json");
        // The served generation's own rules read the disk, as a reload reads it.
        let rules = _book.current().root_rules.clone();
        let mut loaded = busbar_kernel::load_config_from_disk_with_store(
            &config_path,
            Some(&providers_path),
            false,
            busbar_kernel::config::EnvSubst::Strict,
            rules.as_ref(),
            Some(overlay.clone()),
        )
        .await
        .expect("disk reload");
        assert_eq!(
            loaded.deploy.routing.default_policy_timeout_ms,
            busbar_kernel::config::DEFAULT_POLICY_TIMEOUT_MS,
            "base config.json sets no policy timeout (the override lives only in the overlay)"
        );
        if let Some(doc) = loaded.overlay_doc.as_ref() {
            busbar_kernel::config::overlay::apply_root_to_deploy(&mut loaded.deploy, doc)
                .expect("the overlay applies");
        }
        assert_eq!(
            loaded.deploy.routing.default_policy_timeout_ms, 7,
            "the root overlay re-merges onto base at boot (survives a restart)"
        );
    }

    let audit = json::parse_value(
        &admin(client.get(format!(
            "http://{addr}/api/v1/admin/audit?action=config.settings"
        )))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(
        audit["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["resource"] == "config:settings"
                && e["outcome"] == "applied"
                && e["principal"] == common::credentials::principal_id("audit-settings-roundtrip")),
        "the applied PUT is audited"
    );

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_config_settings_process_level_flagged_reload_to_apply() {
    const CHILD: &str = "BUSBAR_ADMIN_SETTINGS_PERSISTENCE_CHILD";
    const WITNESS: &str = "actual root settings persistence assertions completed";
    isolated!(CHILD, WITNESS, witness = "settings");
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_config_settings_process_level_flagged_reload_to_apply-actual-store",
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
    let upstream_key = directory.join("provider-key");
    std::fs::write(&upstream_key, "unused-upstream-credential").expect("write provider input");
    let protocol = crate::dist_root_install::llm_dialects()
        .into_iter()
        .find(|protocol| *protocol == "openai")
        .expect("the actual linked OpenAI dialect is required");
    let definitions = std::collections::HashMap::from([(
        "test-provider".to_string(),
        json::from_value::<busbar_kernel::config::ProviderDef>(&json::json!({
            "protocol": protocol, "base_url": "http://127.0.0.1:1/",
        }))
        .expect("actual provider definition"),
    )]);
    document["providers"] =
        json::json!({ "test-provider": { "api_key": { "file": upstream_key } } });
    document["pools"] = json::json!({"models": { "m0": { "provider": "test-provider", "max_concurrent": 4 } }, "p": { "members": [{ "model": "m0" }] }});
    document["groups"] =
        json::json!({ "team": { "limits": [{ "budget": 20000, "per": "month" }] } });
    let config_path = dir.join("config.json");
    let providers_path = dir.join("providers.json");
    std::fs::write(
        &config_path,
        json::to_vec_pretty(&document).expect("serialize actual base config"),
    )
    .expect("write the actual base configuration");
    std::fs::write(
        &providers_path,
        json::to_vec_pretty(&definitions).expect("serialize actual provider definitions"),
    )
    .expect("write the actual provider definitions");
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .providers(definitions)
        .config_paths(Some(config_path), Some(providers_path)),
    )
    .await;
    let served = prepared.serve(app).await;
    let overlay = served
        .current()
        .overlay_path
        .clone()
        .expect("the served App writes through its Store overlay");
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();

    let admin = |r: reqwest::RequestBuilder| r.header("authorization", "Bearer admintok");

    let put = admin(client.put(format!("http://{addr}/api/v1/admin/config/settings")))
        .header("content-type", "application/json")
        .body(
            json::json!({
                "listen": "127.0.0.1:0",
                "store": {"module": module, "settings": settings},
                "store": { "module": module, "settings": settings },
                "tls": { "cert": { "file": "/etc/busbar/tls/cert.pem" }, "key": { "file": "/etc/busbar/tls/key.pem" } },
                "admin_listen": "127.0.0.1:0",
                "admin_tls": {
                    "cert": { "file": "/etc/busbar/tls/admin-cert.pem" },
                    "key": { "file": "/etc/busbar/tls/admin-key.pem" },
                    "client_ca": { "file": "/etc/busbar/tls/admin-ca.pem" }
                },
                "routing": { "default_policy_timeout_ms": 3 }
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
        flagged.contains(&"listen") && flagged.contains(&"store"),
        "process-level binds flagged reload-to-apply: {flagged:?}"
    );

    for field in ["tls", "admin_tls", "admin_listen"] {
        assert!(
            flagged.contains(&field),
            "{field} is read at boot, so a change to it is flagged reload-to-apply: {flagged:?}"
        );
    }
    assert!(
        !flagged
            .iter()
            .any(|f| *f == "routing" || f.starts_with("routing.")),
        "a live-swappable field is NOT flagged: {flagged:?}"
    );
    assert!(
        body["note"].as_str().unwrap().contains("reload"),
        "the note explains the reload-to-apply split"
    );

    let doc = busbar_kernel::config::overlay::read_async(&overlay)
        .await
        .expect("overlay written");
    assert_eq!(
        doc.root.unwrap().listen.as_deref(),
        Some("127.0.0.1:0"),
        "the reload-to-apply field is still durably persisted"
    );
    let root = busbar_kernel::config::overlay::read_async(&overlay)
        .await
        .expect("overlay written")
        .root
        .unwrap();
    assert!(
        root.tls.is_some() && root.admin_tls.is_some(),
        "the tls / admin_tls changes are durably stored too, for the next boot"
    );

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_config_settings_partial_update_preserves_prior() {
    const CHILD: &str = "BUSBAR_ADMIN_SETTINGS_PERSISTENCE_CHILD";
    const WITNESS: &str = "actual root settings persistence assertions completed";
    isolated!(CHILD, WITNESS, witness = "settings");
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_config_settings_partial_update_preserves_prior-actual-store",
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
    let upstream_key = directory.join("provider-key");
    std::fs::write(&upstream_key, "unused-upstream-credential").expect("write provider input");
    let protocol = crate::dist_root_install::llm_dialects()
        .into_iter()
        .find(|protocol| *protocol == "openai")
        .expect("the actual linked OpenAI dialect is required");
    let definitions = std::collections::HashMap::from([(
        "test-provider".to_string(),
        json::from_value::<busbar_kernel::config::ProviderDef>(&json::json!({
            "protocol": protocol, "base_url": "http://127.0.0.1:1/",
        }))
        .expect("actual provider definition"),
    )]);
    document["providers"] =
        json::json!({ "test-provider": { "api_key": { "file": upstream_key } } });
    document["pools"] = json::json!({"models": { "m0": { "provider": "test-provider", "max_concurrent": 4 } }, "p": { "members": [{ "model": "m0" }] }});
    document["groups"] =
        json::json!({ "team": { "limits": [{ "budget": 20000, "per": "month" }] } });
    let config_path = dir.join("config.json");
    let providers_path = dir.join("providers.json");
    std::fs::write(
        &config_path,
        json::to_vec_pretty(&document).expect("serialize actual base config"),
    )
    .expect("write the actual base configuration");
    std::fs::write(
        &providers_path,
        json::to_vec_pretty(&definitions).expect("serialize actual provider definitions"),
    )
    .expect("write the actual provider definitions");
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .providers(definitions)
        .config_paths(Some(config_path), Some(providers_path)),
    )
    .await;
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();

    let admin = |r: reqwest::RequestBuilder| r.header("authorization", "Bearer admintok");

    let first = admin(client.put(format!("http://{addr}/api/v1/admin/config/settings")))
        .header("content-type", "application/json")
        .body(json::json!({ "health": { "default_probe_interval_secs": 9 } }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(first.status().as_u16(), 200, "{:?}", first.text().await);
    let second = admin(client.put(format!("http://{addr}/api/v1/admin/config/settings")))
        .header("content-type", "application/json")
        .body(json::json!({ "routing": { "default_policy_timeout_ms": 5 } }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(second.status().as_u16(), 200, "{:?}", second.text().await);
    let body = json::parse_value(
        &admin(client.get(format!("http://{addr}/api/v1/admin/config/settings")))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        body["settings"]["routing"]["default_policy_timeout_ms"], 5,
        "new field set"
    );
    assert_eq!(
        body["settings"]["health"]["default_probe_interval_secs"], 9,
        "the earlier health override is preserved by the partial update"
    );

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_config_settings_put_refuses_retired_persist_without_store_effect() {
    const CHILD: &str = "BUSBAR_ADMIN_SETTINGS_PERSISTENCE_CHILD";
    const WITNESS: &str = "actual root settings persistence assertions completed";
    isolated!(CHILD, WITNESS, witness = "settings");
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store("test_admin_v1_config_settings_put_refuses_retired_persist_without_store_effect-actual-store");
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
    let upstream_key = directory.join("provider-key");
    std::fs::write(&upstream_key, "unused-upstream-credential").expect("write provider input");
    let protocol = crate::dist_root_install::llm_dialects()
        .into_iter()
        .find(|protocol| *protocol == "openai")
        .expect("the actual linked OpenAI dialect is required");
    let definitions = std::collections::HashMap::from([(
        "test-provider".to_string(),
        json::from_value::<busbar_kernel::config::ProviderDef>(&json::json!({
            "protocol": protocol, "base_url": "http://127.0.0.1:1/",
        }))
        .expect("actual provider definition"),
    )]);
    document["providers"] =
        json::json!({ "test-provider": { "api_key": { "file": upstream_key } } });
    document["pools"] = json::json!({"models": { "m0": { "provider": "test-provider", "max_concurrent": 4 } }, "p": { "members": [{ "model": "m0" }] }});
    document["groups"] =
        json::json!({ "team": { "limits": [{ "budget": 20000, "per": "month" }] } });
    let config_path = dir.join("config.json");
    let providers_path = dir.join("providers.json");
    std::fs::write(
        &config_path,
        json::to_vec_pretty(&document).expect("serialize actual base config"),
    )
    .expect("write the actual base configuration");
    std::fs::write(
        &providers_path,
        json::to_vec_pretty(&definitions).expect("serialize actual provider definitions"),
    )
    .expect("write the actual provider definitions");
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .providers(definitions)
        .config_paths(Some(config_path), Some(providers_path)),
    )
    .await;
    let served = prepared.serve(app).await;
    let overlay = served
        .current()
        .overlay_path
        .clone()
        .expect("the served App writes through its Store overlay");
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();

    let admin = |r: reqwest::RequestBuilder| r.header("authorization", "Bearer admintok");

    let before = json::to_value(
        &busbar_kernel::config::overlay::read_async(&overlay)
            .await
            .map(|doc| {
                json::to_value(&doc.authoring(&busbar_kernel::seal::acquire()))
                    .expect("the overlay authoring view serializes")
            }),
    )
    .unwrap();
    for value in [
        json::json!(true),
        json::json!(false),
        json::json!(null),
        json::json!("yes"),
    ] {
        for body in [
            json::json!({"routing": {"default_policy_timeout_ms": 7}, "persist": value}),
            json::json!({"document_patch": {"set": {"/routing/default_policy_timeout_ms": 7}}, "persist": value}),
        ] {
            let put = admin(client.put(format!("http://{addr}/api/v1/admin/config/settings")))
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(put.status().as_u16(), 400, "{:?}", put.text().await);
            assert_eq!(
                json::to_value(
                    &busbar_kernel::config::overlay::read_async(&overlay)
                        .await
                        .map(
                            |doc| json::to_value(&doc.authoring(&busbar_kernel::seal::acquire()))
                                .expect("the overlay authoring view serializes")
                        )
                )
                .unwrap(),
                before,
                "a retired request field must be refused before any Store mutation"
            );
        }
    }

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_config_settings_read_redacts_every_settings_bag() {
    const CHILD: &str = "BUSBAR_ADMIN_SETTINGS_PERSISTENCE_CHILD";
    const WITNESS: &str = "actual root settings persistence assertions completed";
    isolated!(CHILD, WITNESS, witness = "settings");
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_config_settings_read_redacts_every_settings_bag-actual-store",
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
    let upstream_key = directory.join("provider-key");
    std::fs::write(&upstream_key, "unused-upstream-credential").expect("write provider input");
    let protocol = crate::dist_root_install::llm_dialects()
        .into_iter()
        .find(|protocol| *protocol == "openai")
        .expect("the actual linked OpenAI dialect is required");
    let definitions = std::collections::HashMap::from([(
        "test-provider".to_string(),
        json::from_value::<busbar_kernel::config::ProviderDef>(&json::json!({
            "protocol": protocol, "base_url": "http://127.0.0.1:1/",
        }))
        .expect("actual provider definition"),
    )]);
    document["providers"] =
        json::json!({ "test-provider": { "api_key": { "file": upstream_key } } });
    document["pools"] = json::json!({"models": { "m0": { "provider": "test-provider", "max_concurrent": 4 } }, "p": { "members": [{ "model": "m0" }] }});
    document["groups"] =
        json::json!({ "team": { "limits": [{ "budget": 20000, "per": "month" }] } });
    let config_path = dir.join("config.json");
    let providers_path = dir.join("providers.json");
    std::fs::write(
        &config_path,
        json::to_vec_pretty(&document).expect("serialize actual base config"),
    )
    .expect("write the actual base configuration");
    std::fs::write(
        &providers_path,
        json::to_vec_pretty(&definitions).expect("serialize actual provider definitions"),
    )
    .expect("write the actual provider definitions");
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .providers(definitions)
        .config_paths(Some(config_path), Some(providers_path)),
    )
    .await;
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();

    let admin = |r: reqwest::RequestBuilder| r.header("authorization", "Bearer admintok");
    // The Store is a protected boot instance: its settings are edited in the file and applied by a
    // restart, so a PUT that changes them is refused (BUSBAR-8105). The write here restates the
    // boot Store exactly, and the read must still project its undeclared settings as positions.
    let boot_store_settings = settings.clone();
    let boot_store_path = boot_store_settings["db_path"].as_str().unwrap().to_owned();

    let put = admin(client.put(format!("http://{addr}/api/v1/admin/config/settings")))
        .header("content-type", "application/json")
        .body(
            json::json!({
                "store": {
                    "module": module,
                    "settings": boot_store_settings
                }
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(put.status().as_u16(), 200, "{:?}", put.text().await);

    let body = admin(client.get(format!("http://{addr}/api/v1/admin/config/settings")))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !body.contains(&boot_store_path),
        "the store setting reached a READ-ONLY-scope read: {body}"
    );
    let json = json::parse_value(body.as_bytes()).unwrap();
    let store = &json["settings"]["store"];
    assert_eq!(
        store["module"], module,
        "the non-secret shape still introspects: {json}"
    );
    // ACCEPTED DIFFERENCE (coordinator ruling ADM-14 Q2, AGREED.md coordinator entry, the owner's
    // standing guidance that 1.6 security improvements are taken): /config/settings serves every
    // secret position as {set, secret_ref} (v1/secret_rule.rs). The 1.5.5 assertion was
    // `settings_keys == ["db_path"]` with no `settings` member; it moved to the position shape, which
    // still shows what is configured and, being stricter, never a value or a hash.
    assert_eq!(
        store["settings"],
        json::json!({ "db_path": { "set": true, "secret_ref": null } }),
        "the bag is projected as {{set, secret_ref}} positions, so `what is configured` survives: {json}"
    );
    assert!(
        store.get("settings_keys").is_none(),
        "the 1.5.5 key-name projection is replaced by the position shape: {json}"
    );

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
    println!("{WITNESS}");
}

/// UPG-A30c: on an in-memory (Ephemeral) Store a restart-only setting can never take effect: the
/// restart that would apply it is the same event that erases it. Both forms of
/// `PUT /config/settings` refuse it with 409 `conflict` before any Store write or swap; a live
/// setting still applies.
#[tokio::test]
async fn test_admin_v1_config_settings_restart_only_refused_on_ephemeral_store() {
    const CHILD: &str = "BUSBAR_ADMIN_SETTINGS_EPHEMERAL_RESTART_CHILD";
    const WITNESS: &str = "ephemeral restart-only settings assertions completed";
    if super::config_document_patch::ran_in_child(CHILD, WITNESS) {
        return;
    }
    let fixture = super::config_document_patch::ephemeral_admin(
        "admin-settings-ephemeral-restart",
        |rules| rules,
    )
    .await;
    let client = crate::root::test_plugins::operator_client();
    let endpoint = format!("http://{}/api/v1/admin/config/settings", fixture.addr);
    let set = json::Map::from_iter([(
        "/advanced/response_headers/server_timing",
        &json::json!(true),
    )]);
    // The config ETag is `"<deployment_id>.<generation>"`: read the live tag the way a client does.
    let live_etag = || async {
        client.get(&endpoint).send().await.unwrap().headers()["etag"]
            .to_str()
            .unwrap()
            .to_string()
    };
    for (form, body, named) in [
        (
            "typed",
            json::json!({"advanced": {"response_headers": {"server_timing": true}}}),
            "advanced.response_headers",
        ),
        (
            "document",
            json::json!({"document_patch": {"set": set, "remove": []}}),
            "/advanced/response_headers",
        ),
    ] {
        let before = fixture.handle.load();
        let response = client
            .put(&endpoint)
            .header("If-Match", live_etag().await)
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let refusal = json::parse_value(&response.bytes().await.unwrap()).unwrap();
        assert_eq!(
            status, 409,
            "{form}: a restart-only change on an in-memory Store is refused: {refusal}"
        );
        assert_eq!(refusal["error"]["code"], "conflict", "{form}: {refusal}");
        let message = refusal["error"]["message"].as_str().unwrap_or_default();
        assert!(
            message.contains(named)
                && message.contains("in-memory")
                && message.contains("BUSBAR-8016"),
            "{form}: the refusal names the entry and the in-memory Store: {refusal}"
        );
        assert!(
            Arc::ptr_eq(&before, &fixture.handle.load()),
            "{form}: no generation installed"
        );
        assert!(
            busbar_kernel::config::overlay::read_async(&fixture.overlay)
                .await
                .is_none_or(|doc| doc.root.is_none() && doc.document_patch.is_none()),
            "{form}: nothing was written to the overlay"
        );
    }
    let before = fixture.handle.load();
    let response = client
        .put(&endpoint)
        .header("If-Match", live_etag().await)
        .json(&json::json!({"routing": {"default_policy_timeout_ms": 3}}))
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body = json::parse_value(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(status, 200, "control: a live setting applies: {body}");
    assert!(
        !Arc::ptr_eq(&before, &fixture.handle.load()),
        "control: the live setting installed a generation"
    );
    drop(fixture);
    println!("{WITNESS}");
}

/// ADMIN-OIDC-DROP (P095-26 ruling 2): a native admin request whose verifier gives no verdict
/// (the OIDC image cannot reach its key set) is refused at Authenticate with an internal reason.
/// That refusal is recorded and answered (503 `authentication_unavailable`), never a connection
/// closed with nothing written (the client used to see hyper `IncompleteMessage`).
#[tokio::test]
async fn native_admin_refusal_with_no_verdict_is_answered_not_dropped() {
    const CHILD: &str = "BUSBAR_ADMIN_NO_VERDICT_ANSWERED_CHILD";
    const WITNESS: &str = "actual root no-verdict admin refusal answered";
    isolated!(CHILD, WITNESS, witness = "no-verdict");
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .try_init();
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "native_admin_refusal_with_no_verdict_is_answered_not_dropped-actual-store",
    );
    let oidc_path = common::plugins::token_verifier_cdylib_path()
        .expect("the actual built OIDC product is required");
    let oidc_module = crate::root::test_plugins::native_image(&oidc_path).name;
    common::credentials::install_auth_plugin(&directory, &oidc_module, true);
    let token = common::credentials::token_for("no-verdict", &["no-verdict"], AUDIENCE);
    // A key-set endpoint nothing listens on: the image opens (its key fetch at open is best
    // effort) and has no key set to judge any token with.
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind a port")
        .local_addr()
        .expect("its address");
    let mut oidc = common::credentials::settings(AUDIENCE);
    oidc.insert(
        "jwks_url".to_owned(),
        serde_json::Value::String(format!("https://{closed}/keys")),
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
    document["plugins"] = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    document["identity-providers"]["test-scope-module"] = json::json!({
        "module": oidc_module, "settings": oidc, "max_admin_scope": "full",
    });
    document["auth"]["admin_auth"] = json::json!(["test-scope-module", operator]);
    document["auth"]["role_bindings"] = json::json!({
        "test-scope-module": { "no-verdict": { "admin_scope": "full" } },
    });
    let upstream_key = directory.join("provider-key");
    std::fs::write(&upstream_key, "unused-upstream-credential").expect("write provider input");
    let protocol = crate::dist_root_install::provider_dialects()
        .into_iter()
        .find(|protocol| *protocol == "openai")
        .expect("the actual linked OpenAI dialect is required");
    let definitions = std::collections::HashMap::from([(
        "test-provider".to_string(),
        json::from_value::<busbar_kernel::config::ProviderDef>(&json::json!({
            "protocol": protocol, "base_url": "http://127.0.0.1:1/",
        }))
        .expect("actual provider definition"),
    )]);
    document["providers"] =
        json::json!({ "test-provider": { "api_key": { "file": upstream_key } } });
    document["pools"] = json::json!({"models": { "m0": { "provider": "test-provider", "max_concurrent": 4 } }, "p": { "members": [{ "model": "m0" }] }});
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .providers(definitions),
    )
    .await;
    let served = prepared.serve(app).await;
    let (addr, handle, _kept) = served.into_parts();
    let client = reqwest::Client::new();

    for (method, body) in [
        (reqwest::Method::GET, None),
        (
            reqwest::Method::PUT,
            Some(json::json!({ "routing": { "default_policy_timeout_ms": 7 } }).to_string()),
        ),
    ] {
        let mut request = client
            .request(
                method.clone(),
                format!("http://{addr}/api/v1/admin/config/settings"),
            )
            .header("authorization", format!("Bearer {token}"));
        if let Some(body) = body {
            request = request
                .header("content-type", "application/json")
                .body(body);
        }
        let response = request.send().await.unwrap_or_else(|error| {
            panic!("{method} with an unverifiable bearer is answered, not dropped: {error:?}")
        });
        let status = response.status().as_u16();
        assert_eq!(
            status,
            503,
            "{method}: a verifier with no verdict is answered 503: {:?}",
            response.text().await
        );
    }
    // The operator's credential is still judged and served on the same deployment.
    let operator_read = client
        .get(format!("http://{addr}/api/v1/admin/config/settings"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .expect("the operator read is answered");
    assert_eq!(operator_read.status().as_u16(), 200);

    handle.abort();
    let _ = std::fs::remove_dir_all(&directory);
    println!("{WITNESS}");
}
