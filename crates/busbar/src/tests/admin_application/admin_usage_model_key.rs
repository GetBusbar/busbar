// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonContainerTrait as _;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use busbar_contract::json::{self, JsonValueTrait as _};

#[tokio::test]
async fn test_admin_v1_usage_meters_by_model_and_key() {
    const CHILD: &str = "BUSBAR_ADMIN_MODEL_USAGE_CHILD";
    const WITNESS: &str = "actual root model usage assertions completed";
    if std::env::var_os(CHILD).is_none() {
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let name = std::thread::current()
            .name()
            .expect("the test runner names its test thread")
            .to_string();
        let mut child = Child(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &name, "--nocapture"])
                .env(CHILD, "1")
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("start the isolated actual-root test"),
        );
        let until = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                use std::io::Read;
                let mut output = String::new();
                child
                    .0
                    .stdout
                    .take()
                    .unwrap()
                    .read_to_string(&mut output)
                    .unwrap();
                assert!(
                    status.success(),
                    "the actual-root model usage witness failed: {status}: {output}"
                );
                assert!(
                    output.contains(WITNESS),
                    "the exact child did not complete its assertions: {output}"
                );
                return;
            }
            assert!(
                Instant::now() < until,
                "the actual-root model usage witness timed out"
            );
            std::thread::park_timeout(Duration::from_millis(5));
        }
    }
    let rate = busbar_kernel::config::RateEntryCfg {
        input_utok: 500.0,
        output_utok: 500.0,
        cache_read_utok: 500.0,
        cache_write_utok: Some(500.0),
        ..Default::default()
    };
    let rate_card: std::collections::BTreeMap<String, busbar_kernel::config::RateEntryCfg> = [
        ("model-1".to_string(), rate.clone()),
        ("model-2".to_string(), rate),
    ]
    .into_iter()
    .collect();
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_usage_meters_by_model_and_key-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = busbar_kernel::config::operator_provider();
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
    // ROOT-TERM-CUT: the card and the per-request fee are the LLM plane's own, in its `pools` block.
    document["pools"]["rate_card"] =
        json::to_value(&rate_card).expect("serialize the original token rates");
    document["pools"]["fees"] = json::json!({"per_request": 1});
    // The shared usage fixture edits its own document type; this file's document is the JSON facade's
    // since 0327903243 (#162), so it goes through the fixture's facade entry.
    let provider_defs = super::admin_usage_history::complete_usage_fixture_facade(
        &mut document,
        &directory,
        &[("model-1", "vendor-a"), ("model-2", "acme")],
    );
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        &document,
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the actual admin deployment parses");
    let config = busbar_kernel::config::resolve(&deploy, &provider_defs)
        .expect("the actual admin deployment resolves");
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let crate::root::min3_boot::fixture::Admitted {
        core: anchor,
        rules,
    } = crate::root::min3_boot::fixture::open(&config, &plugin_config, rules.clone())
        .await
        .expect("the actual Store opens the configuration authority")
        .admit()
        .await;
    let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(anchor.clone())
        .expect("the actual Store supports conditional configuration records");
    let (app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
        crate::root::test_plugins::plaintext_listeners(config),
        plugin_config,
        Some(overlay),
        HashSet::new(),
        HashSet::new(),
        (None, None),
        None,
        &rules,
        Some(anchor),
        true,
    )
    .await
    .expect("the real root composes the configured Store and admin application");
    limits.stage_boot();
    let _book = crate::root::boot::book(&app, &module)
        .await
        .expect("the actual Store binds the process rate-card history and usage recovery");
    limits.keep().await.expect("the actual limits commit");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    let gov = app.governance.as_ref().expect("actual governance").clone();
    let core = gov.core_store().expect("the actual Store remains admitted");
    let store = core.identity();
    let router =
        busbar_kernel::build_router(crate::root::real_store::hydrated(Arc::new(app)).await);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let client = reqwest::Client::new();
    let now = busbar_kernel::store::now();
    let created = client
        .post(format!("http://{addr}/api/v1/admin/keys"))
        .header("authorization", "Bearer admintok")
        .json(&json::json!({"name":"team-a"}))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let created = json::parse_value(&created).unwrap();
    let minted = store
        .get_key(created["id"].as_str().expect("actual mint id"))
        .await
        .unwrap()
        .expect("actual persisted key");
    let minted_secret = created["token"]
        .as_str()
        .expect("actual once-returned token")
        .to_string();
    let usage = busbar_contract::billing::TokenUsage {
        input: 700,
        output: 200,
        cache_read: Some(100),
        cache_creation: None,
        ..Default::default()
    };

    // A priced llm unit is metered on the plane's qualified lane, and the usage read keys it there.
    let model_1 = super::admin_usage_history::llm_lane("model-1");
    let model_2 = super::admin_usage_history::llm_lane("model-2");
    gov.record_metering(&minted.id, &model_1, "vendor-a", Some(&usage), now);
    gov.record_metering(&minted.id, &model_1, "vendor-a", Some(&usage), now);
    gov.record_metering(&minted.id, &model_2, "acme", None, now);
    gov.flush_metering().await;

    let body = client
        .get(format!("http://{addr}/api/v1/admin/usage"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let body = json::parse_value(&body).unwrap();

    assert_eq!(
        body.get("currency").and_then(|c| c.as_str()),
        Some("USD"),
        "usage response carries currency:USD"
    );
    assert!(body["as_of"].as_u64().unwrap() >= now);
    let (start, end) = (
        body["window"]["start"].as_u64().unwrap(),
        body["window"]["end"].as_u64().unwrap(),
    );
    assert_eq!(end - start, 86_400, "one UTC-day metering bucket");
    assert!((start..end).contains(&now));

    assert_eq!(body["total"]["requests"], 3);
    assert_eq!(body["total"]["classes"]["input"]["count"], 1400);
    assert_eq!(body["total"]["classes"]["output"]["count"], 400);
    assert_eq!(body["total"]["classes"]["cache_read"]["count"], 200);
    assert_eq!(
        body["total"]["classes"]["cache_write"]["count"].as_u64(),
        None,
        "a class with no count is not listed"
    );
    assert!(
        body["total"]["tokens_input"].is_null(),
        "no token field on the wire"
    );
    assert_eq!(body["total"]["spend_micros"], 1_030_000);

    let by_member = body["by_member"].as_array().unwrap();
    assert_eq!(by_member.len(), 2, "{by_member:?}");
    let x = by_member
        .iter()
        .find(|m| m["member"] == model_1.as_str())
        .unwrap();
    assert_eq!(x["provider"], "vendor-a");
    assert_eq!(x["requests"], 2);
    assert_eq!(x["classes"]["input"]["count"], 1400);

    assert_eq!(x["spend_micros"], 1_020_000);
    let z = by_member
        .iter()
        .find(|m| m["member"] == model_2.as_str())
        .unwrap();
    assert_eq!(
        z["requests"], 1,
        "a flat (zero-token) response still counts"
    );
    assert_eq!(
        z["spend_micros"], 10_000,
        "1 req x 1 cent = 10_000 micro-units"
    );

    let by_key = body["by_key"].as_array().unwrap();
    assert_eq!(by_key.len(), 1);
    assert_eq!(by_key[0]["id"], minted.id);
    assert_eq!(by_key[0]["name"], "team-a");
    assert_eq!(by_key[0]["requests"], 3);
    let text = body.to_string();
    assert!(
        !text.contains(&minted_secret),
        "usage must not leak the key secret"
    );

    handle.abort();
    println!("{WITNESS}");
}
