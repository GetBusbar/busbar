// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonContainerTrait as _;

use busbar_contract::json::{self, JsonValueTrait as _};

#[tokio::test]
async fn test_admin_v1_mutation_rate_limit_config_class() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_558CB60B439F";
    const WITNESS: &str =
        "actual root case test_admin_v1_mutation_rate_limit_config_class completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_mutation_rate_limit_config_class-actual-store",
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
    let plugin_document = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "plugins": plugin_document,
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let (addr, handle, _book) =
        crate::distribution::rig::actual_root(document, &directory, &module).await;
    let client = reqwest::Client::new();

    let mut limited_at = None;
    for i in 1..=22 {
        let resp = client
            .post(format!("http://{addr}/api/v1/admin/config/rollback"))
            .header("authorization", "Bearer admintok")
            .header("content-type", "application/json")
            .body(json::json!({"version": 424242}).to_string())
            .send()
            .await
            .unwrap();
        match resp.status().as_u16() {
            404 => continue,
            429 => {
                assert!(i >= 11, "the budget is 10/min; limited too early at {i}");
                let body = json::parse_value(&resp.bytes().await.unwrap()).unwrap();
                assert_eq!(body["error"]["code"], "rate_limited");
                limited_at = Some(i);
                break;
            }
            other => panic!("unexpected status {other} at attempt {i}"),
        }
    }
    assert!(
        limited_at.is_some(),
        "the limiter never fired in 22 attempts"
    );

    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_put_auth_refuses_clearing_a_protected_chain() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_DCB6C72E958E";
    const WITNESS: &str =
        "actual root case test_admin_v1_put_auth_refuses_clearing_a_protected_chain completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_put_auth_refuses_clearing_a_protected_chain-actual-store",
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
    let plugin_document = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "plugins": plugin_document,
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let (addr, handle, _book) =
        crate::distribution::rig::actual_root(document, &directory, &module).await;
    let client = reqwest::Client::new();

    let r = client
        .put(format!("http://{addr}/api/v1/admin/admin-auth"))
        .header("authorization", "Bearer admintok")
        .header("content-type", "application/json")
        .body(json::json!({"admin_auth": []}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status().as_u16(),
        409,
        "protected admin authority cannot be removed through the API"
    );
    let body = json::parse_value(&r.bytes().await.unwrap()).unwrap();
    assert_eq!(body["error"]["code"], "conflict", "{body}");

    let r = client
        .get(format!("http://{addr}/api/v1/admin/info"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status().as_u16(),
        401,
        "the protected posture remains in force"
    );

    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_config_validate_dry_run() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_3FEB39F9633C";
    const WITNESS: &str = "actual root case test_admin_v1_config_validate_dry_run completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_config_validate_dry_run-actual-store",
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
    let plugin_document = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "plugins": plugin_document,
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let auth = document["auth"].clone();
    let identity_providers = document["identity-providers"].clone();
    let (addr, handle, _book) =
        crate::distribution::rig::actual_root(document, &directory, &module).await;
    let client = reqwest::Client::new();
    let url = format!("http://{addr}/api/v1/admin/config/validate");

    let bad = client
        .post(&url)
        .header("authorization", "Bearer admintok")
        .header("content-type", "application/json")
        .body("{\"config\": \"not-an-object\"}")
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status().as_u16(), 400);
    let body = json::parse_value(&bad.bytes().await.unwrap()).unwrap();
    assert_eq!(body["error"]["code"], "invalid_request");

    let proposed = json::json!({
        "config": {
            "auth": auth,
            "identity-providers": identity_providers,
            "listen_insecure_transport": {"accept": ["plaintext"], "reason": "test fixture data listener"},
            "providers": { "acme": { "api_key": { "env": "ACME_KEY" } } },
            "store": {"module": module, "settings": settings},
            "plugins": plugin_document
        },
        "providers": {}
    });
    let resp = client
        .post(&url)
        .header("authorization", "Bearer admintok")
        .header("content-type", "application/json")
        .body(proposed.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let v = json::parse_value(&resp.bytes().await.unwrap()).unwrap();
    assert_eq!(v["ok"], false, "config with a dangling provider is invalid");
    let errors = v["errors"].as_array().unwrap();
    assert!(!errors.is_empty(), "invalid config must report errors");
    assert!(
        errors
            .iter()
            .any(|e| e.as_str().unwrap_or("").contains("acme")),
        "the dangling provider is named in an error: {errors:?}"
    );

    let proposed = json::json!({
        "config": {
            "auth": auth,
            "identity-providers": identity_providers,
            "listen_insecure_transport": {"accept": ["plaintext"], "reason": "test fixture data listener"},
            "secrets": { "acme-vault": { "module": "acme-vault", "settings": {} } },
            "providers": {},
            "store": {"module": module, "settings": settings},
            "plugins": plugin_document
        },
        "providers": {}
    });
    let resp = client
        .post(&url)
        .header("authorization", "Bearer admintok")
        .header("content-type", "application/json")
        .body(proposed.to_string())
        .send()
        .await
        .unwrap();
    let st = resp.status().as_u16();
    let v = json::parse_value(&resp.bytes().await.unwrap()).unwrap();
    assert_eq!(st, 400, "{v}");
    assert_eq!(
        v["code"], "BUSBAR-8105",
        "validate refuses what apply refuses: an unadmitted secret module is a read-time refusal: {v}"
    );
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("secrets.acme-vault.module: 'acme-vault' is not an admitted secret image"),
        "the refusal names secrets.acme-vault.module as not an admitted secret image: {v}"
    );

    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_config_validate_accepts_1_6_0_additive_top_level_keys() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_1ED796C75838";
    const WITNESS: &str = "actual root case test_admin_v1_config_validate_accepts_1_6_0_additive_top_level_keys completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_config_validate_accepts_1_6_0_additive_top_level_keys-actual-store",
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
    let plugin_document = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "plugins": plugin_document,
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let auth = document["auth"].clone();
    let identity_providers = document["identity-providers"].clone();
    let (addr, handle, _book) =
        crate::distribution::rig::actual_root(document, &directory, &module).await;
    let client = reqwest::Client::new();
    let url = format!("http://{addr}/api/v1/admin/config/validate");

    let proposed = json::json!({
        "config": {
            "issuer": null,
            "providers": {},
            "auth": auth,
            "identity-providers": identity_providers,
            "listen_insecure_transport": {"accept": ["plaintext"], "reason": "test fixture data listener"},
            "store": {"module": module, "settings": settings},
            "plugins": plugin_document
        },
        "providers": {}
    });
    let resp = client
        .post(&url)
        .header("authorization", "Bearer admintok")
        .header("content-type", "application/json")
        .body(proposed.to_string())
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let body = json::parse_value(&resp.bytes().await.unwrap()).unwrap();
    assert_eq!(
        status, 200,
        "a 1.6.0-additive top-level key must not be refused as a malformed request: {body}"
    );
    assert_eq!(
        body["ok"], true,
        "an otherwise-empty config with a null issuer: should validate clean: {body}"
    );

    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_config_apply_accepts_the_boot_shape_and_refuses_an_unknown_key() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_8B8A06D9A315";
    const WITNESS: &str = "actual root case test_admin_v1_config_apply_accepts_the_boot_shape_and_refuses_an_unknown_key completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_config_apply_accepts_the_boot_shape_and_refuses_an_unknown_key-actual-store",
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
    let plugin_document = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "auth": crate::distribution::rig::native_admin::operator_auth(operator, &signing_key),
        "store": { "module": module, "settings": settings },
        "plugins": plugin_document,
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    // `POST /config/apply` applies a FULL configuration (docs/admin-api.md). The operator credential
    // is bound at process start (owner's ruling, 18 Nov 2026), so every body restates the boot's
    // `auth` and `identity-providers`: one that left them out would remove the operator credential,
    // which is refused as a whole.
    let auth = document["auth"].clone();
    let identity_providers = document["identity-providers"].clone();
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
    let url = format!("http://{addr}/api/v1/admin/config/apply");
    let apply = |config: json::Value| {
        client
            .post(&url)
            .header("authorization", "Bearer admintok")
            .header("content-type", "application/json")
            .body(json::json!({"config": config, "providers": {}}).to_string())
            .send()
    };

    let lifted = apply(json::json!({
        "issuer": null,
        "listen_insecure_transport": {"accept": ["plaintext"], "reason": "test fixture data listener"},
        "providers": {},
        "listen_insecure_transport": {"accept": ["plaintext"], "reason": "test fixture data listener"},
        "auth": auth,
        "identity-providers": identity_providers,
        "store": {"module": module, "settings": settings},
        "plugins": plugin_document
    }))
    .await
    .unwrap();
    let status = lifted.status().as_u16();
    let body = lifted.text().await.unwrap();
    assert_eq!(status, 200, "a key the boot pre-pass lifts applies: {body}");

    let unknown = apply(json::json!({
        "not_a_config_key": true,
        "providers": {},
        "listen_insecure_transport": {"accept": ["plaintext"], "reason": "test fixture data listener"},
        "auth": auth,
        "identity-providers": identity_providers,
        "store": {"module": module, "settings": settings},
        "plugins": plugin_document
    }))
    .await
    .unwrap();
    let status = unknown.status().as_u16();
    let body = unknown.text().await.unwrap();
    assert_eq!(status, 400, "a key boot does not know is refused: {body}");
    assert!(body.contains("not_a_config_key"), "{body}");

    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_overlay_reset_unknown_section_400() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_66CED302ADA9";
    const WITNESS: &str =
        "actual root case test_admin_v1_overlay_reset_unknown_section_400 completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_overlay_reset_unknown_section_400-actual-store",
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
    let plugin_document = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "plugins": plugin_document,
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let (addr, handle, _book) =
        crate::distribution::rig::actual_root(document, &directory, &module).await;
    let client = reqwest::Client::new();

    for bad in ["auth", "plugins", "Groups", "keys"] {
        let r = client
            .delete(format!("http://{addr}/api/v1/admin/overlay/{bad}"))
            .header("authorization", "Bearer admintok")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 400, "`{bad}` is not a valid section");
        assert_eq!(
            json::parse_value(&r.bytes().await.unwrap()).unwrap()["error"]["code"],
            "invalid_request"
        );
    }

    handle.abort();
    println!("{WITNESS}");
}

/// PLUGIN-FAULT-POLICY N3 point 3 (charter rule 8: dropped-in and compiled-in are the same to core): a deployment
/// with a transport DROPPED INTO its plugin folder boots, and `POST /config/apply` takes a `plugins.breakers`
/// block naming that transport (its instance is its admitted image: a transport has no config section), judged by
/// the walk's one enumerator of configured plugin instances, as boot and `--validate` judge it. A block naming no
/// configured instance is still refused, naming it, under BUSBAR-3110.
#[tokio::test]
async fn test_admin_v1_config_apply_takes_a_breaker_block_naming_a_dropped_in_transport() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_3110B4EAC0DE";
    const WITNESS: &str = "actual root case test_admin_v1_config_apply_takes_a_breaker_block_naming_a_dropped_in_transport completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_config_apply_takes_a_breaker_block_naming_a_dropped_in_transport-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    // The transport is a separately installed plugin, staged beside the Store as the fixture publisher.
    let transport = crate::root::test_plugins::stage_dropped_in(
        &directory,
        "transport",
        "BUSBAR_TEST_TRANSPORT_WS_CDYLIB",
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let plugin_document = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "auth": crate::distribution::rig::native_admin::operator_auth(operator, &signing_key),
        "store": { "module": module, "settings": settings },
        "plugins": plugin_document,
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let auth = document["auth"].clone();
    let identity_providers = document["identity-providers"].clone();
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
    let url = format!("http://{addr}/api/v1/admin/config/apply");
    let apply = |instance: &str| {
        let mut plugins = plugin_document.clone();
        plugins["breakers"] = json::json!({});
        plugins["breakers"][instance] = json::json!({ "base_cooldown_secs": 4 });
        let config = json::json!({
            "providers": {},
            "listen_insecure_transport": {"accept": ["plaintext"], "reason": "test fixture data listener"},
            "auth": auth,
            "identity-providers": identity_providers,
            "store": {"module": module, "settings": settings},
            "plugins": plugins,
        });
        client
            .post(&url)
            .header("authorization", "Bearer admintok")
            .header("content-type", "application/json")
            .body(json::json!({"config": config, "providers": {}}).to_string())
            .send()
    };

    let dropped_in = apply(&transport).await.unwrap();
    let status = dropped_in.status().as_u16();
    let body = dropped_in.text().await.unwrap();
    assert_eq!(
        status, 200,
        "a block naming the dropped-in transport `{transport}` applies: {body}"
    );

    let unknown = apply("nosuch").await.unwrap();
    let status = unknown.status().as_u16();
    let body = unknown.text().await.unwrap();
    assert_ne!(
        status, 200,
        "a block naming no configured instance is refused: {body}"
    );
    assert!(
        body.contains("plugins.breakers.nosuch") && body.contains("BUSBAR-3110"),
        "{body}"
    );

    handle.abort();
    println!("{WITNESS}");
}

/// The served deployment's own root rules with `check_publication` refusing while `refuse` is set: an
/// apply that passes every judgement, its breaker blocks included, and is refused at its publication.
/// Every other rule is forwarded unchanged.
struct RefusedPublication {
    inner: std::sync::Arc<dyn busbar_kernel::appbuild::RootRules>,
    refuse: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

const REFUSED_PUBLICATION: &str = "test fixture: this publication is refused";

impl busbar_kernel::appbuild::RootRules for RefusedPublication {
    fn restart_reader(&self) -> Option<&dyn busbar_kernel::appbuild::RootRules> {
        self.inner.restart_reader()
    }
    fn prepare_read(
        &self,
        input: &busbar_kernel::config::grammar::PhaseOneIn<'_>,
    ) -> Result<
        busbar_kernel::config::grammar::PreparedConfigRead,
        busbar_kernel::config::GrammarRefusal,
    > {
        self.inner.prepare_read(input)
    }
    fn prepare_candidate<'a>(
        &'a self,
        cfg: &'a busbar_kernel::config::RootCfg,
        plugins: &'a busbar_kernel::config::PluginsCfg,
    ) -> busbar_plugin_abi::host_side::caller::BoxFut<
        'a,
        Result<Option<busbar_kernel::appbuild::CandidatePreparation>, String>,
    > {
        self.inner.prepare_candidate(cfg, plugins)
    }
    fn grammar(
        &self,
        input: &busbar_kernel::config::grammar::PhaseOneIn<'_>,
    ) -> Result<busbar_kernel::config::Grammar, busbar_kernel::config::GrammarRefusal> {
        self.inner.grammar(input)
    }
    fn secret_resolver<'a>(
        &'a self,
        cfg: &'a busbar_kernel::config::RootCfg,
        plugins: &'a busbar_kernel::config::PluginsCfg,
    ) -> busbar_plugin_abi::host_side::caller::BoxFut<
        'a,
        Result<std::sync::Arc<busbar_kernel::config::secret::SecretResolver>, String>,
    > {
        self.inner.secret_resolver(cfg, plugins)
    }
    fn check(&self, cfg: &busbar_kernel::config::RootCfg) -> Result<(), String> {
        self.inner.check(cfg)
    }
    fn held_document(
        &self,
        path: &std::path::Path,
    ) -> Option<busbar_contract::secure::SecureString> {
        self.inner.held_document(path)
    }
    fn check_built(&self, app: &mut busbar_kernel::state::App) -> Result<(), String> {
        self.inner.check_built(app)
    }
    fn check_publication(&self, app: &busbar_kernel::state::App) -> Result<(), String> {
        if self.refuse.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(REFUSED_PUBLICATION.to_owned());
        }
        self.inner.check_publication(app)
    }
    fn mounted_plugin_paths(
        &self,
        app: &busbar_kernel::state::App,
    ) -> Option<std::collections::HashSet<String>> {
        self.inner.mounted_plugin_paths(app)
    }
    fn planes_awaiting_restart(&self, cfg: &busbar_kernel::config::RootCfg) -> Vec<&'static str> {
        self.inner.planes_awaiting_restart(cfg)
    }
    fn destinations_applied(&self, destinations: &busbar_kernel::config::Destinations) {
        self.inner.destinations_applied(destinations)
    }
    fn claim_ticket_admission(
        &self,
        identity: &busbar_kernel::host_services::VerifiedTicketIdentity,
    ) -> busbar_kernel::host_services::TicketClaimDisposition {
        self.inner.claim_ticket_admission(identity)
    }
    fn unloaded_plane_refusal(&self, keys: &[&str]) -> Option<String> {
        self.inner.unloaded_plane_refusal(keys)
    }
    fn fee_debt_owner(
        &self,
    ) -> Option<std::sync::Weak<dyn busbar_kernel::governance::fee_debt::FeeDebtAssociate>> {
        self.inner.fee_debt_owner()
    }
}

/// PLUGIN-FAULT-POLICY N3 point 3 (security doctor): a refused apply changes nothing. The judged breaker
/// cells of an apply come into force only when it is published, the point the rest of its generation swaps
/// in: an apply whose `plugins.breakers` block names the dropped-in transport, judged and prepared, then
/// refused at its publication, leaves the previous settings in force (here the transport kind's default, the
/// boot naming no block); the same apply published brings the block into force.
#[tokio::test]
async fn test_admin_v1_config_apply_refused_after_the_breaker_judge_leaves_the_breaker_settings() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_3110C0DEFA11";
    const WITNESS: &str = "actual root case test_admin_v1_config_apply_refused_after_the_breaker_judge_leaves_the_breaker_settings completed";
    isolated!(CHILD, WITNESS);
    use busbar_plugin_abi::types::KindCode;
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_config_apply_refused_after_the_breaker_judge_leaves_the_breaker_settings-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let transport = crate::root::test_plugins::stage_dropped_in(
        &directory,
        "transport",
        "BUSBAR_TEST_TRANSPORT_WS_CDYLIB",
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let plugin_document = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "auth": crate::distribution::rig::native_admin::operator_auth(operator, &signing_key),
        "store": { "module": module, "settings": settings },
        "plugins": plugin_document,
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let auth = document["auth"].clone();
    let identity_providers = document["identity-providers"].clone();
    let refuse = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let armed = std::sync::Arc::clone(&refuse);
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .wrap_rules(move |inner| {
            std::sync::Arc::new(RefusedPublication {
                inner,
                refuse: armed,
            }) as std::sync::Arc<dyn busbar_kernel::appbuild::RootRules>
        }),
    )
    .await;
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let slots = std::sync::Arc::clone(
        crate::root::min3_boot::fixture::resources()
            .expect("the test process's resources")
            .slots(),
    );
    let in_force = || {
        slots
            .breaker_cfg(KindCode::Transport, &transport)
            .base_cooldown_secs
    };
    let before = in_force();
    assert_ne!(before, 4, "the boot names no block for the transport");
    let client = reqwest::Client::new();
    let url = format!("http://{addr}/api/v1/admin/config/apply");
    let apply = || {
        let mut plugins = plugin_document.clone();
        plugins["breakers"] = json::json!({});
        plugins["breakers"][transport.as_str()] = json::json!({ "base_cooldown_secs": 4 });
        let config = json::json!({
            "providers": {},
            "listen_insecure_transport": {"accept": ["plaintext"], "reason": "test fixture data listener"},
            "auth": auth,
            "identity-providers": identity_providers,
            "store": {"module": module, "settings": settings},
            "plugins": plugins,
        });
        client
            .post(&url)
            .header("authorization", "Bearer admintok")
            .header("content-type", "application/json")
            .body(json::json!({"config": config, "providers": {}}).to_string())
            .send()
    };

    refuse.store(true, std::sync::atomic::Ordering::SeqCst);
    let refused = apply().await.unwrap();
    let status = refused.status().as_u16();
    let body = refused.text().await.unwrap();
    assert_ne!(status, 200, "the publication is refused: {body}");
    assert_eq!(
        in_force(),
        before,
        "a refused apply leaves the previous breaker settings in force: {body}"
    );

    refuse.store(false, std::sync::atomic::Ordering::SeqCst);
    let published = apply().await.unwrap();
    let status = published.status().as_u16();
    let body = published.text().await.unwrap();
    assert_eq!(status, 200, "the same apply publishes: {body}");
    assert_eq!(
        in_force(),
        4,
        "the published apply brings the transport's block into force"
    );

    handle.abort();
    println!("{WITNESS}");
}

/// PLUGIN-FAULT-POLICY N3 point 5, designer 2A-sec N2: the value read back is the value that RUNS. A node booted
/// with `plugins.breakers` blocks for the Store (a bootstrap kind, leased before the serving generation), the
/// operator's identity provider (a serving-walk kind) and a dropped-in transport: each leased instance's OWN cell
/// (not the source a new lease reads) is judged by its block after boot; an apply that changes the three blocks is
/// published and each running instance's cell is judged by the new block, the instances the apply did not re-lease
/// included.
#[tokio::test]
async fn test_admin_v1_breaker_blocks_reach_the_leased_cells_after_boot_and_apply() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_3110CE11B007";
    const WITNESS: &str = "actual root case test_admin_v1_breaker_blocks_reach_the_leased_cells_after_boot_and_apply completed";
    isolated!(CHILD, WITNESS);
    use busbar_plugin_abi::types::KindCode;
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_breaker_blocks_reach_the_leased_cells_after_boot_and_apply-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let transport = crate::root::test_plugins::stage_dropped_in(
        &directory,
        "transport",
        "BUSBAR_TEST_TRANSPORT_WS_CDYLIB",
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let plugin_document = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let store = busbar_kernel::appbuild::STORE_INSTANCE;
    // One block per instance: the Store, the operator's identity provider, the transport.
    let plugins_with = |base: [u64; 3]| {
        let mut plugins = plugin_document.clone();
        plugins["breakers"] = json::json!({});
        plugins["breakers"][store] = json::json!({ "base_cooldown_secs": base[0] });
        plugins["breakers"][operator] = json::json!({ "base_cooldown_secs": base[1] });
        plugins["breakers"][transport.as_str()] = json::json!({ "base_cooldown_secs": base[2] });
        plugins
    };
    let mut document = json::json!({
        "providers": {},
        "auth": crate::distribution::rig::native_admin::operator_auth(operator, &signing_key),
        "store": { "module": module, "settings": settings },
        "plugins": plugins_with([5, 6, 7]),
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let auth = document["auth"].clone();
    let identity_providers = document["identity-providers"].clone();
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        ),
    )
    .await;
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let slots = std::sync::Arc::clone(
        crate::root::min3_boot::fixture::resources()
            .expect("the test process's resources")
            .slots(),
    );
    // Each leased instance's own cell, never the source a new lease reads.
    let running = |kind: KindCode, name: &str| {
        let cells = slots.running_breaker_cfgs(kind, name);
        assert!(!cells.is_empty(), "{kind:?} `{name}` is leased");
        cells
            .iter()
            .map(|cfg| cfg.base_cooldown_secs)
            .collect::<Vec<_>>()
    };
    let instances = [
        (KindCode::Store, store),
        (KindCode::Auth, operator),
        (KindCode::Transport, transport.as_str()),
    ];
    for ((kind, name), base) in instances.iter().zip([5, 6, 7]) {
        let cells = running(*kind, *name);
        assert!(
            cells.iter().all(|&secs| secs == base),
            "after boot, {kind:?} `{name}` runs its block ({base} s): {cells:?}"
        );
    }

    let config = json::json!({
        "providers": {},
        "listen_insecure_transport": {"accept": ["plaintext"], "reason": "test fixture data listener"},
        "auth": auth,
        "identity-providers": identity_providers,
        "store": {"module": module, "settings": settings},
        "plugins": plugins_with([8, 9, 10]),
    });
    let applied = reqwest::Client::new()
        .post(format!("http://{addr}/api/v1/admin/config/apply"))
        .header("authorization", "Bearer admintok")
        .header("content-type", "application/json")
        .body(json::json!({"config": config, "providers": {}}).to_string())
        .send()
        .await
        .unwrap();
    let status = applied.status().as_u16();
    let body = applied.text().await.unwrap();
    assert_eq!(status, 200, "the changed blocks apply: {body}");
    for ((kind, name), base) in instances.iter().zip([8, 9, 10]) {
        let cells = running(*kind, *name);
        assert!(
            cells.iter().all(|&secs| secs == base),
            "after the apply, {kind:?} `{name}` runs its changed block ({base} s): {cells:?}"
        );
    }

    handle.abort();
    println!("{WITNESS}");
}
