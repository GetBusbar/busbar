// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::{self, JsonContainerTrait, JsonValueTrait, Map, Value};

fn assert_pending(body: &Value, path: &str) {
    assert!(
        body["reload_to_apply"]
            .as_array()
            .expect("restart requirements")
            .iter()
            .any(|value| value.as_str() == Some(path)),
        "missing {path}: {body}"
    );
}

/// GET one admin path as the operator, parsed.
async fn read(client: &reqwest::Client, addr: std::net::SocketAddr, path: &str) -> Value {
    let bytes = client
        .get(format!("http://{addr}/api/v1/admin{path}"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    busbar_contract::json::parse_value(&bytes).unwrap()
}

/// One pool's live members: the `core/routing` view `pools` (ADMIN-API-1.6 §5.5; `/pools/{name}` is
/// removed, §0.2), each positional row keyed back by its field names.
async fn pool_members(
    client: &reqwest::Client,
    addr: std::net::SocketAddr,
    pool: &str,
) -> Vec<Value> {
    let view = read(
        client,
        addr,
        &format!("/kinds/core/instances/routing/views/pools?filter=pool:{pool}"),
    )
    .await;
    let names: Vec<String> = view["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["name"].as_str().unwrap().to_owned())
        .collect();
    view["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            let mut keyed = Map::new();
            for (name, cell) in names.iter().zip(row.as_array().unwrap().iter()) {
                keyed.insert(name, cell.clone());
            }
            Value::from(keyed)
        })
        .collect()
}

#[tokio::test]
async fn test_admin_v1_config_apply_body_swaps_and_carries_health() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_6DF4B04AB8AF";
    const WITNESS: &str =
        "actual root case test_admin_v1_config_apply_body_swaps_and_carries_health completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_config_apply_body_swaps_and_carries_health-actual-store",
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
        "auth": { "chain": ["anonymous"], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "plugins": plugin_document,
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    // `POST /config/apply` applies a FULL configuration: the operator credential is bound at process
    // start, so every body restates the boot's `auth` and `identity-providers` (a body without them
    // would remove it, which is refused whole: BUSBAR-8107).
    let auth = document["auth"].clone();
    let identity_providers = document["identity-providers"].clone();
    let dir = directory.clone();
    let upstream_key = directory.join("provider-key");
    std::fs::write(&upstream_key, "unused-upstream-credential")
        .expect("write actual provider input");
    let protocol = crate::dist_root_install::llm_dialects()
        .into_iter()
        .find(|protocol| *protocol == "openai")
        .expect("the actual linked OpenAI provider dialect");
    let definitions = std::collections::HashMap::from([(
        "test-provider".to_string(),
        busbar_contract::json::from_value::<busbar_kernel::config::ProviderDef>(
            &busbar_contract::json::json!({
                "protocol": protocol, "base_url": "http://127.0.0.1:1/",
            }),
        )
        .expect("actual provider definition"),
    )]);
    document["providers"] = json::json!({"test-provider":{"api_key":{"file":upstream_key}}});
    document["pools"] = json::json!({"models": {"m0":{"provider":"test-provider","max_concurrent":4}}, "p":{"members":[{"model":"m0"}]}});
    let config_path = dir.join("config.json");
    let providers_path = dir.join("providers.json");
    std::fs::write(
        &providers_path,
        busbar_contract::json::to_vec_pretty(&definitions).unwrap(),
    )
    .unwrap();
    std::fs::write(&config_path, json::to_vec_pretty(&document).unwrap()).unwrap();
    let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .providers(definitions.clone())
        .config_paths(Some(config_path.clone()), Some(providers_path)),
    )
    .await;
    let deploy = prepared.deploy();
    busbar_kernel::config::readback::ConfiguredView::capture_documents(
        &mut app,
        &deploy,
        &definitions,
    );
    assert!(
        app.config_pending_restart.is_empty(),
        "a fresh boot has no unapplied settings"
    );

    assert!(
        app.store.record_hard_down_all_cells(
            0,
            "tripped before configuration change",
            busbar_kernel::store::now()
        ),
        "the actual destination-wide failure trips the configured m0 lane"
    );
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let admin = |req: reqwest::RequestBuilder| {
        req.header("authorization", "Bearer admintok")
            .header("content-type", "application/json")
    };

    let mut body = json::json!({
        "providers": {
            "test-provider": {"protocol": protocol, "base_url": "http://127.0.0.1:1/"}
        },
        "config": {
            "listen": "127.0.0.1:0",
            "store": {"module": module, "settings": settings},
            "plugins": plugin_document,
            "auth": auth,
            "identity-providers": identity_providers,
            "providers": {"test-provider": {"api_key": {"file": upstream_key}}},
            "pools": {
                "models": {
                    "m0": {"provider": "test-provider", "max_concurrent": 4},
                    "m-applied": {"provider": "test-provider", "max_concurrent": 4}
                },
                "apply-pool": {"members": [{"model": "m0"}, {"model": "m-applied"}]}
            }
        }
    });
    body["config"]["listen"] = "127.0.0.1:19092".into();
    let resp = admin(client.post(format!("http://{addr}/api/v1/admin/config/apply")))
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200, "{:?}", resp.text().await);

    let applied = busbar_contract::json::parse_value(&resp.bytes().await.unwrap()).unwrap();
    assert_pending(&applied, "/listen");
    let members = pool_members(&client, addr, "apply-pool").await;
    let m0 = members.iter().find(|m| m["model"] == "m0").unwrap();
    let ma = members.iter().find(|m| m["model"] == "m-applied").unwrap();
    assert_eq!(m0["usable"], false, "carried trip: {m0}");
    assert_eq!(ma["usable"], true, "fresh lane: {ma}");

    let stale = admin(client.post(format!("http://{addr}/api/v1/admin/config/apply")))
        .header("if-match", "\"0\"")
        .body(
            json::json!({
                "config": {"listen": "127.0.0.1:0", "store": {"module": module, "settings": settings},
            "plugins": plugin_document, "providers": {}},
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status().as_u16(), 409);

    let malformed = admin(client.post(format!("http://{addr}/api/v1/admin/config/apply")))
        .header("if-match", "\"not-a-version\"")
        .body(
            json::json!({
                "config": {"listen": "127.0.0.1:0", "store": {"module": module, "settings": settings},
            "plugins": plugin_document, "providers": {}},
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(malformed.status().as_u16(), 400);

    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_config_reload_swaps_disk_truth_and_carries_health() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_A3165A37F512";
    const WITNESS: &str = "actual root case test_admin_v1_config_reload_swaps_disk_truth_and_carries_health completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_config_reload_swaps_disk_truth_and_carries_health-actual-store",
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
        "auth": { "chain": ["anonymous"], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "plugins": plugin_document,
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let identity = busbar_contract::crypto::testing::rcgen::generate_simple_self_signed(vec![
        "127.0.0.1".into(),
    ])
    .expect("valid TLS identity for reference-change configuration");
    let certificate_a = directory.join("listener-a.pem");
    let certificate_b = directory.join("listener-b.pem");
    let listener_key = directory.join("listener-key.pem");
    std::fs::write(&certificate_a, identity.cert.pem()).unwrap();
    std::fs::write(&certificate_b, identity.cert.pem()).unwrap();
    std::fs::write(&listener_key, identity.signing_key.serialize_pem()).unwrap();
    document["tls"]["cert"]["file"] = certificate_a.to_string_lossy().as_ref().into();
    document["tls"]["key"]["file"] = listener_key.to_string_lossy().as_ref().into();
    let dir = directory.clone();
    let upstream_key = directory.join("provider-key");
    std::fs::write(&upstream_key, "unused-upstream-credential")
        .expect("write actual provider input");
    let protocol = crate::dist_root_install::llm_dialects()
        .into_iter()
        .find(|protocol| *protocol == "openai")
        .expect("the actual linked OpenAI provider dialect");
    let definitions = std::collections::HashMap::from([(
        "test-provider".to_string(),
        busbar_contract::json::from_value::<busbar_kernel::config::ProviderDef>(
            &busbar_contract::json::json!({
                "protocol": protocol, "base_url": "http://127.0.0.1:1/",
            }),
        )
        .expect("actual provider definition"),
    )]);
    document["providers"] = json::json!({"test-provider":{"api_key":{"file":upstream_key}}});
    document["pools"] = json::json!({"models": {"m0":{"provider":"test-provider","max_concurrent":4}}, "p":{"members":[{"model":"m0"}]}});
    let config_path = dir.join("config.json");
    let providers_path = dir.join("providers.json");
    std::fs::write(
        &providers_path,
        busbar_contract::json::to_vec_pretty(&definitions).unwrap(),
    )
    .unwrap();
    let mut disk = document.clone();
    disk["listen"] = "127.0.0.1:19091".into();
    disk["tls"]["cert"]["file"] = certificate_b.to_string_lossy().as_ref().into();

    let mut models = document["pools"]["models"].clone();
    models["m-new"] = json::json!({"provider":"test-provider","max_concurrent":4});
    disk["pools"] = json::json!({"models": models, "reload-pool":{"members":[{"model":"m0"},{"model":"m-new"}]}});
    std::fs::write(&config_path, json::to_vec_pretty(&disk).unwrap()).unwrap();
    let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .providers(definitions.clone())
        .config_paths(Some(config_path.clone()), Some(providers_path)),
    )
    .await;
    let deploy = prepared.deploy();
    busbar_kernel::config::readback::ConfiguredView::capture_documents(
        &mut app,
        &deploy,
        &definitions,
    );
    // The listen address boot applied, read before the deployment is served.
    let listen = deploy.listen.clone();
    assert!(
        app.config_pending_restart.is_empty(),
        "a fresh boot has no unapplied settings"
    );

    assert!(
        app.store.record_hard_down_all_cells(
            0,
            "tripped before configuration change",
            busbar_kernel::store::now()
        ),
        "the actual destination-wide failure trips the configured m0 lane"
    );
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let admin = |req: reqwest::RequestBuilder| req.header("authorization", "Bearer admintok");

    let resp = admin(client.post(format!("http://{addr}/api/v1/admin/config/reload")))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200, "{:?}", resp.text().await);
    let reload = busbar_contract::json::parse_value(&resp.bytes().await.unwrap()).unwrap();
    assert!(
        reload["reload_to_apply"]
            .as_array()
            .unwrap()
            .iter()
            .any(|path| path.as_str() == Some("/listen")),
        "disk listener changes remain unapplied until process restart: {reload}"
    );
    assert_pending(&reload, "/tls");
    // Reverting a desired setting does not clear conservative pending state until boot.
    disk["listen"] = listen.as_str().into();
    std::fs::write(&config_path, disk.to_string()).unwrap();
    let repeated = admin(client.post(format!("http://{addr}/api/v1/admin/config/reload")))
        .send()
        .await
        .unwrap();
    assert_eq!(repeated.status().as_u16(), 200);
    let repeated = busbar_contract::json::parse_value(&repeated.bytes().await.unwrap()).unwrap();
    assert!(
        repeated["reload_to_apply"]
            .as_array()
            .unwrap()
            .iter()
            .any(|path| path.as_str() == Some("/listen")),
        "a second reload cannot reset the boot-applied listener baseline: {repeated}"
    );
    // `/models` is removed in 1.6.0 (ADMIN-API-1.6 §0.2): the models are the LLM plane instance's
    // own configuration, its `pools` block's `models`.
    let plane = read(&client, addr, "/kinds/llm/instances/llm").await;
    let names: Vec<&str> = plane["config"]["pools"]["models"]
        .as_object()
        .unwrap_or_else(|| panic!("the plane block carries its models: {plane}"))
        .iter()
        .map(|(name, _)| name)
        .collect();
    assert!(
        names.contains(&"m-new"),
        "the reloaded topology is live: {names:?}"
    );

    let members = pool_members(&client, addr, "reload-pool").await;
    let m0 = members
        .iter()
        .find(|m| m["model"] == "m0")
        .expect("m0 present");
    let m_new = members
        .iter()
        .find(|m| m["model"] == "m-new")
        .expect("m-new present");
    assert_eq!(
        m0["usable"], false,
        "m0's pre-reload trip must survive by identity: {m0}"
    );
    assert_eq!(
        m_new["usable"], true,
        "the new lane starts healthy: {m_new}"
    );

    let invalid = json::json!({
        "listen":"127.0.0.1:0",
        "store":{"module":module,"settings":settings},
        "providers":{},
        "pools":{"models":{"broken":{"provider":"nope","max_concurrent":1}}},
    });
    std::fs::write(&config_path, json::to_vec_pretty(&invalid).unwrap()).unwrap();
    let pending_before_failure = read(&client, addr, "/config").await;
    let before = admin(client.get(format!("http://{addr}/api/v1/admin/info")))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let before = busbar_contract::json::parse_value(&before).unwrap();
    let bad = admin(client.post(format!("http://{addr}/api/v1/admin/config/reload")))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status().as_u16(), 400, "invalid disk config rejects");
    let after = admin(client.get(format!("http://{addr}/api/v1/admin/info")))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let after = busbar_contract::json::parse_value(&after).unwrap();
    assert_eq!(
        before["config_version"], after["config_version"],
        "a rejected reload changes nothing"
    );

    let pending_after_failure = read(&client, addr, "/config").await;
    assert_eq!(
        pending_before_failure["reload_to_apply"], pending_after_failure["reload_to_apply"],
        "failed reload preserves pending requirements of the serving generation"
    );
    for path in ["/listen", "/tls"] {
        assert_pending(&pending_after_failure, path);
    }

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
    println!("{WITNESS}");
}

/// `config_digest` (CONSOLE-API-GAPS #11): `GET /info` and `GET /config` state one digest of the
/// effective configuration; a reload of the same configuration keeps it, a changed secret value
/// behind the same reference keeps it, and a changed section moves it.
#[tokio::test]
async fn config_digest_is_stable_across_same_config_reload_and_moves_on_a_section_change() {
    const CHILD: &str = "BUSBAR_ADMIN_CONFIG_DIGEST_STABLE";
    const WITNESS: &str = "actual root case config_digest_is_stable_across_same_config_reload_and_moves_on_a_section_change completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) =
        crate::distribution::rig::actual_store("config_digest_is_stable-actual-store");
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
        "listen": "127.0.0.1:0",
        "providers": {},
        "auth": { "chain": ["anonymous"], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "plugins": plugin_document,
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    const SECRET_A: &str = "digest-witness-upstream-secret-a";
    const SECRET_B: &str = "digest-witness-upstream-secret-b";
    let upstream_key = directory.join("provider-key");
    std::fs::write(&upstream_key, SECRET_A).expect("write actual provider input");
    let protocol = crate::dist_root_install::provider_dialects()
        .into_iter()
        .find(|protocol| *protocol == "openai")
        .expect("the actual linked OpenAI provider dialect");
    let definitions = std::collections::HashMap::from([(
        "test-provider".to_string(),
        busbar_contract::json::from_value::<busbar_kernel::config::ProviderDef>(
            &busbar_contract::json::json!({
                "protocol": protocol, "base_url": "http://127.0.0.1:1/",
            }),
        )
        .expect("actual provider definition"),
    )]);
    document["providers"] = json::json!({"test-provider":{"api_key":{"file":upstream_key}}});
    document["pools"] = json::json!({"models": {"m0":{"provider":"test-provider","max_concurrent":4}}, "p":{"members":[{"model":"m0"}]}});
    let config_path = directory.join("config.json");
    let providers_path = directory.join("providers.json");
    std::fs::write(
        &providers_path,
        // Keep the authored catalog identical at boot and reload. Serializing ProviderDef
        // adds an explicit empty error_map, which resolution preserves as a plane option.
        json::to_vec_pretty(&json::json!({
            "test-provider": {"protocol": protocol, "base_url": "http://127.0.0.1:1/"}
        }))
        .unwrap(),
    )
    .unwrap();
    let mut disk = document.clone();
    std::fs::write(&config_path, json::to_vec_pretty(&disk).unwrap()).unwrap();
    let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .providers(definitions.clone())
        .config_paths(Some(config_path.clone()), Some(providers_path)),
    )
    .await;
    let deploy = prepared.deploy();
    busbar_kernel::config::readback::ConfiguredView::capture_documents(
        &mut app,
        &deploy,
        &definitions,
    );
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    async fn reload(client: &reqwest::Client, addr: std::net::SocketAddr) {
        let resp = client
            .post(format!("http://{addr}/api/v1/admin/config/reload"))
            .header("authorization", "Bearer admintok")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200, "{:?}", resp.text().await);
    }
    // One digest per generation, the same on both reads, never carrying a secret value.
    async fn digest(client: &reqwest::Client, addr: std::net::SocketAddr) -> String {
        let info = read(client, addr, "/info").await;
        let config = read(client, addr, "/config").await;
        for body in [&info, &config] {
            let text = body.to_string();
            assert!(
                !text.contains(SECRET_A) && !text.contains(SECRET_B),
                "a read never carries a secret value: {text}"
            );
        }
        let digest = info["config_digest"]
            .as_str()
            .unwrap_or_else(|| panic!("/info states config_digest: {info}"))
            .to_owned();
        assert!(
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "config_digest is lowercase hex SHA-256: {digest}"
        );
        assert_eq!(
            config["config_digest"].as_str(),
            Some(digest.as_str()),
            "GET /config states the digest GET /info states: {config}"
        );
        for secret in [SECRET_A, SECRET_B] {
            assert_ne!(
                digest,
                hex::encode(busbar_contract::digest::sha256(secret.as_bytes())),
                "the digest is not a secret's hash"
            );
        }
        digest
    }

    let booted = digest(&client, addr).await;
    let booted_config = read(&client, addr, "/config").await;
    reload(&client, addr).await;
    let reloaded_config = read(&client, addr, "/config").await;
    assert_eq!(
        digest(&client, addr).await,
        booted,
        "a reload of the same configuration keeps the digest: booted {booted_config}, reloaded {reloaded_config}"
    );

    std::fs::write(&upstream_key, SECRET_B).expect("rotate the provider input");
    reload(&client, addr).await;
    assert_eq!(
        digest(&client, addr).await,
        booted,
        "a new secret value behind the same reference keeps the digest"
    );

    let mut models = disk["pools"]["models"].clone();
    models["m-new"] = json::json!({"provider":"test-provider","max_concurrent":4});
    disk["pools"] =
        json::json!({"models": models, "p":{"members":[{"model":"m0"},{"model":"m-new"}]}});
    std::fs::write(&config_path, json::to_vec_pretty(&disk).unwrap()).unwrap();
    reload(&client, addr).await;
    let changed = digest(&client, addr).await;
    assert_ne!(changed, booted, "a changed pools section moves the digest");

    handle.abort();
    println!("{WITNESS}");
}

/// `readiness` (CONSOLE-API-GAPS #11): `GET /info` states the readiness `GET /readyz` judges, from
/// the same source: ready exactly when the probe answers 200, and with the only upstream down, not
/// ready for no usable lanes (BUSBAR-5053) since the time the lane went down.
#[tokio::test]
async fn info_readiness_equals_readyz_with_the_upstream_down() {
    const CHILD: &str = "BUSBAR_ADMIN_INFO_READINESS_READYZ";
    const WITNESS: &str =
        "actual root case info_readiness_equals_readyz_with_the_upstream_down completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) =
        crate::distribution::rig::actual_store("info_readiness_equals_readyz-actual-store");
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
    let upstream_key = directory.join("provider-key");
    std::fs::write(&upstream_key, "readiness-witness-upstream-secret")
        .expect("write actual provider input");
    let protocol = crate::dist_root_install::provider_dialects()
        .into_iter()
        .find(|protocol| *protocol == "openai")
        .expect("the actual linked OpenAI provider dialect");
    let definitions = std::collections::HashMap::from([(
        "test-provider".to_string(),
        busbar_contract::json::from_value::<busbar_kernel::config::ProviderDef>(
            &busbar_contract::json::json!({
                "protocol": protocol, "base_url": "http://127.0.0.1:1/",
            }),
        )
        .expect("actual provider definition"),
    )]);
    document["providers"] = json::json!({"test-provider":{"api_key":{"file":upstream_key}}});
    document["pools"] = json::json!({"models": {"m0":{"provider":"test-provider","max_concurrent":4}}, "p":{"members":[{"model":"m0"}]}});
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .providers(definitions),
    )
    .await;
    let served = prepared.serve(app).await;
    let (addr, handle, kept) = served.into_parts();
    let client = reqwest::Client::new();

    // `/readyz`'s status and `/info`'s readiness, read back to back on one generation.
    async fn judged(client: &reqwest::Client, addr: std::net::SocketAddr) -> (u16, Value) {
        let readyz = client
            .get(format!("http://{addr}/readyz"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16();
        let info = read(client, addr, "/info").await;
        let readiness = info["readiness"].clone();
        let reasons = readiness["reasons"]
            .as_array()
            .unwrap_or_else(|| panic!("/info states readiness.reasons: {info}"));
        for reason in reasons.iter() {
            let code = reason["code"].as_str().unwrap_or("");
            assert!(
                code.strip_prefix("BUSBAR-")
                    .is_some_and(|n| n.len() == 4 && n.bytes().all(|b| b.is_ascii_digit())),
                "a readiness reason names a catalogued BUSBAR code: {reason}"
            );
            assert!(
                reason["since_ms"].as_u64().is_some_and(|since| since > 0),
                "a readiness reason states when it began: {reason}"
            );
        }
        assert_eq!(
            readiness["ready"].as_bool(),
            Some(readyz == 200),
            "/info readiness.ready is /readyz answering 200: readyz {readyz}, {readiness}"
        );
        assert_eq!(
            reasons.is_empty(),
            readyz == 200,
            "/info names a reason exactly when /readyz refuses: readyz {readyz}, {readiness}"
        );
        (readyz, readiness)
    }

    let (_, before) = judged(&client, addr).await;
    let down_at = busbar_kernel::store::now();
    kept.hard_down_every_lane(down_at);
    let (readyz, after) = judged(&client, addr).await;
    assert_eq!(readyz, 503, "/readyz refuses with the only upstream down");
    let lanes_down = after["reasons"]
        .as_array()
        .expect("reasons")
        .iter()
        .find(|reason| reason["code"].as_str() == Some("BUSBAR-5053"))
        .cloned()
        .unwrap_or_else(|| panic!("/info names no usable lanes (BUSBAR-5053): {after}"));
    assert_eq!(
        lanes_down["since_ms"].as_u64(),
        Some(down_at * 1000),
        "no usable lanes holds since the lane went down: {after}"
    );
    for reason in before["reasons"].as_array().expect("reasons").iter() {
        assert!(
            after["reasons"].as_array().expect("reasons").contains(reason),
            "a reason that held before the outage still holds, with the same start: {before} -> {after}"
        );
    }

    handle.abort();
    println!("{WITNESS}");
}
