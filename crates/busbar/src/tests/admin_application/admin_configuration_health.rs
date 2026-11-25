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
            let cells = row.as_array().expect("the pool row is an array");
            assert_eq!(
                cells.len(),
                names.len(),
                "pool row matches its fields: {row}"
            );
            let mut keyed = Map::new();
            for (name, cell) in names.iter().zip(cells.iter()) {
                keyed.insert(name, cell.clone());
            }
            Value::from(keyed)
        })
        .collect()
}

/// A loopback upstream that refuses every request's credential (401, the OpenAI error body).
fn refusing_upstream() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the loopback upstream");
    let url = format!(
        "http://127.0.0.1:{}/",
        listener.local_addr().expect("its address").port()
    );
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            std::thread::spawn(move || {
                if crate::test_common::upstream::read_request(&mut conn).is_none() {
                    return;
                }
                crate::test_common::upstream::respond(
                    &mut conn,
                    401,
                    &r#"{"error":{"message":"Incorrect API key provided","type":"invalid_request_error","code":"invalid_api_key"}}"#,
                );
            });
        }
    });
    url
}

/// The llm plane's card for the one lane `m0` the deployment serves: a served call is priced.
fn priced_m0() -> Value {
    priced(&["m0"])
}

/// The llm plane's acceptance of its plaintext loopback upstream (TRANSPORT-SECURITY-POLICY s4:
/// `<kind>.<name>.insecure_transport`; absent = verified TLS only): without it the walk refuses
/// the dial before a byte is sent, so the upstream's refusal never reaches the breaker.
fn loopback_plaintext() -> Value {
    json::json!({"accept": "plaintext", "reason": "loopback refusing upstream"})
}

/// The llm plane's card pricing every one of `models`. A present card is AUTHORITATIVE and
/// COMPLETE (config_validate: a configured model with no rate entry is refused), so a
/// configuration that adds a model prices it too.
fn priced(models: &[&str]) -> Value {
    let rate = crate::distribution::rig::native_admin::the_rest_free(
        busbar_kernel::config::RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 1000),
            (busbar_contract::test_units::UNIT_OUTPUT, 1000),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 1000),
        ]),
    );
    json::to_value(
        &models
            .iter()
            .map(|model| ((*model).to_string(), rate.clone()))
            .collect::<std::collections::BTreeMap<_, _>>(),
    )
    .expect("serialize the card")
}

/// One served chat call on `pool` through the deployment's data listener, as a key granted `pool`
/// minted over its admin surface, whose upstream refuses the credential: the breaker serving
/// records into puts the lane hard-down (D228 LANE-HEALTH-FROM-SERVING), as `native_stats_lanes`.
async fn refused_on_serving(
    client: &reqwest::Client,
    served: &crate::distribution::rig::native_admin::ServedAdmin,
    pool: &str,
) {
    let created = client
        .post(format!("http://{}/api/v1/admin/keys", served.addr))
        .bearer_auth("admintok")
        .json(&json::json!({"name": "refused-on-serving", "allowed_pools": [pool]}))
        .send()
        .await
        .expect("the admin surface answers the mint");
    assert_eq!(created.status().as_u16(), 201, "the admin mint answers 201");
    let created = json::parse_value(&created.bytes().await.expect("the mint body reads"))
        .expect("the mint answer is a JSON document");
    let bearer = created["token"]
        .as_str()
        .unwrap_or_else(|| panic!("the mint returns its token once: {created}"));
    let chat = client
        .post(format!("http://{}/v1/chat/completions", served.data_addr))
        .bearer_auth(bearer)
        .json(&json::json!({
            "model": pool,
            "messages": [{"role": "user", "content": "ping"}],
        }))
        .send()
        .await
        .expect("the data listener answers the chat call");
    let status = chat.status().as_u16();
    let body = chat.text().await.expect("the chat answer reads");
    assert_ne!(
        status, 200,
        "the refused credential is not a success: {body}"
    );
    crate::native_listener_fixture::retired(served.node()).await;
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
        "auth": crate::distribution::rig::native_admin::operator_auth(operator, &signing_key),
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
    let refused = refusing_upstream();
    let definitions = std::collections::HashMap::from([(
        "test-provider".to_string(),
        busbar_contract::json::from_value::<busbar_kernel::config::ProviderDef>(
            &busbar_contract::json::json!({
                "protocol": protocol, "base_url": refused,
            }),
        )
        .expect("actual provider definition"),
    )]);
    document["providers"] = json::json!({"test-provider":{"api_key":{"file":upstream_key}}});
    document["pools"] = json::json!({"models": {"m0":{"provider":"test-provider","max_concurrent":4}}, "p":{"members":[{"model":"m0"}]}});
    document["pools"]["rate_card"] = priced_m0();
    document["pools"]["insecure_transport"] = loopback_plaintext();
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

    let served = prepared.serve(app).await;
    let client = reqwest::Client::new();
    // m0 is hard-down on the breaker serving records into before the configuration changes.
    refused_on_serving(&client, &served, "p").await;
    let (addr, handle, _book) = served.into_parts();
    let admin = |req: reqwest::RequestBuilder| {
        req.header("authorization", "Bearer admintok")
            .header("content-type", "application/json")
    };

    let mut body = json::json!({
        "providers": {
            "test-provider": {"protocol": protocol, "base_url": refused}
        },
        "config": {
            "listen": "127.0.0.1:0",
            "store": {"module": module, "settings": settings},
            "plugins": plugin_document,
            "auth": auth,
            "identity-providers": identity_providers,
            "providers": {"test-provider": {"api_key": {"file": upstream_key}}},
            "pools": {
                "rate_card": priced(&["m0", "m-applied"]),
                "insecure_transport": loopback_plaintext(),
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
    let m0 = members.iter().find(|m| m["member"] == "m0").unwrap();
    let ma = members.iter().find(|m| m["member"] == "m-applied").unwrap();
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
        // Only an UNQUOTED value is malformed (400); a quoted unknown tag is a stale ETag (409).
        .header("if-match", "not-a-version")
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
        "auth": crate::distribution::rig::native_admin::operator_auth(operator, &signing_key),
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
    let refused = refusing_upstream();
    let definitions = std::collections::HashMap::from([(
        "test-provider".to_string(),
        busbar_contract::json::from_value::<busbar_kernel::config::ProviderDef>(
            &busbar_contract::json::json!({
                "protocol": protocol, "base_url": refused,
            }),
        )
        .expect("actual provider definition"),
    )]);
    document["providers"] = json::json!({"test-provider":{"api_key":{"file":upstream_key}}});
    document["pools"] = json::json!({"models": {"m0":{"provider":"test-provider","max_concurrent":4}}, "p":{"members":[{"model":"m0"}]}});
    document["pools"]["rate_card"] = priced_m0();
    document["pools"]["insecure_transport"] = loopback_plaintext();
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
    disk["pools"]["rate_card"] = priced(&["m0", "m-new"]);
    disk["pools"]["insecure_transport"] = loopback_plaintext();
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

    let served = prepared.serve(app).await;
    let client = reqwest::Client::new();
    // m0 is hard-down on the breaker serving records into before the configuration changes.
    refused_on_serving(&client, &served, "p").await;
    let (addr, handle, _book) = served.into_parts();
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
    // Reverting a desired setting to the value boot applied clears its marker (the baseline stays
    // boot's); a setting still changed from boot stays pending.
    disk["listen"] = listen.as_str().into();
    std::fs::write(&config_path, disk.to_string()).unwrap();
    let repeated = admin(client.post(format!("http://{addr}/api/v1/admin/config/reload")))
        .send()
        .await
        .unwrap();
    assert_eq!(repeated.status().as_u16(), 200);
    let repeated = busbar_contract::json::parse_value(&repeated.bytes().await.unwrap()).unwrap();
    assert!(
        !repeated["reload_to_apply"]
            .as_array()
            .unwrap()
            .iter()
            .any(|path| path.as_str() == Some("/listen")),
        "a listener reverted to the boot value is no longer pending: {repeated}"
    );
    assert_pending(&repeated, "/tls");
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
        .find(|m| m["member"] == "m0")
        .expect("m0 present");
    let m_new = members
        .iter()
        .find(|m| m["member"] == "m-new")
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
    // The serving generation's pending requirements, every setting path included, are read on the
    // effective `/config/tree` (`config_document::configuration_and_restart`, the set reload and
    // apply answer with). `GET /config`'s `reload_to_apply` is documented as the unopened plane
    // sections only (`EffectiveConfigView::reload_to_apply`), so it never carries `/tls`.
    let pending_before_failure = read(&client, addr, "/config/tree").await;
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
    // `/info` carries the durable `config_generation`, not the per-process `config_version`
    // (docs/admin-api.md "The two config counters"; deleted from /info in 64e0e89dd0). Only a
    // successful publication moves the generation `/info` reports.
    assert_eq!(
        before["config_generation"]
            .as_u64()
            .expect("/info reports the configuration generation before reload"),
        after["config_generation"]
            .as_u64()
            .expect("/info reports the configuration generation after reload"),
        "a rejected reload changes nothing"
    );

    let pending_after_failure = read(&client, addr, "/config/tree").await;
    assert_eq!(
        pending_before_failure["reload_to_apply"], pending_after_failure["reload_to_apply"],
        "failed reload preserves pending requirements of the serving generation"
    );
    // `/tls` is still changed from boot; `/listen` was reverted to its boot value above, so it is
    // not pending before the failed reload and the failed reload does not bring it back.
    assert_pending(&pending_after_failure, "/tls");
    assert!(
        !pending_after_failure["reload_to_apply"]
            .as_array()
            .expect("restart requirements")
            .iter()
            .any(|path| path.as_str() == Some("/listen")),
        "a reverted listener stays unpending across a failed reload: {pending_after_failure}"
    );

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
    let protocol = crate::dist_root_install::provider_protocols()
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
        "auth": crate::distribution::rig::native_admin::operator_auth(operator, &signing_key),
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
    let protocol = crate::dist_root_install::provider_protocols()
        .into_iter()
        .find(|protocol| *protocol == "openai")
        .expect("the actual linked OpenAI provider dialect");
    let refused = refusing_upstream();
    let definitions = std::collections::HashMap::from([(
        "test-provider".to_string(),
        busbar_contract::json::from_value::<busbar_kernel::config::ProviderDef>(
            &busbar_contract::json::json!({
                "protocol": protocol, "base_url": refused,
            }),
        )
        .expect("actual provider definition"),
    )]);
    document["providers"] = json::json!({"test-provider":{"api_key":{"file":upstream_key}}});
    document["pools"] = json::json!({"models": {"m0":{"provider":"test-provider","max_concurrent":4}}, "p":{"members":[{"model":"m0"}]}});
    document["pools"]["rate_card"] = priced_m0();
    document["pools"]["insecure_transport"] = loopback_plaintext();
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .providers(definitions),
    )
    .await;
    let served = prepared.serve(app).await;
    let addr = served.addr;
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
    // The only upstream goes down on the breaker serving records into, within these two readings.
    let refused_from = busbar_kernel::store::now();
    refused_on_serving(&client, &served, "p").await;
    let refused_by = busbar_kernel::store::now();
    let (readyz, after) = judged(&client, addr).await;
    assert_eq!(readyz, 503, "/readyz refuses with the only upstream down");
    let lanes_down = after["reasons"]
        .as_array()
        .expect("reasons")
        .iter()
        .find(|reason| reason["code"].as_str() == Some("BUSBAR-5053"))
        .cloned()
        .unwrap_or_else(|| panic!("/info names no usable lanes (BUSBAR-5053): {after}"));
    let since = lanes_down["since_ms"].as_u64();
    assert!(
        since.is_some_and(|since| (refused_from * 1000..=refused_by * 1000).contains(&since)),
        "no usable lanes holds since the lane went down (between {refused_from}s and \
         {refused_by}s): {after}"
    );
    for reason in before["reasons"].as_array().expect("reasons").iter() {
        assert!(
            after["reasons"].as_array().expect("reasons").contains(reason),
            "a reason that held before the outage still holds, with the same start: {before} -> {after}"
        );
    }

    let (_, handle, _book) = served.into_parts();
    handle.abort();
    println!("{WITNESS}");
}
