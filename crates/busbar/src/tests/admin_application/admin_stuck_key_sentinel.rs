// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::Arc;

use busbar_contract::json::{self, JsonValueTrait as _};

use crate::root::test_plugins as plugins;

#[tokio::test]
async fn a_stuck_mint_or_rotate_is_refused_in_flight_however_old_its_sentinel() {
    const CHILD: &str = "BUSBAR_ADMIN_SENTINEL_F1310C33";
    const WITNESS: &str = "actual hook case a_stuck_mint_or_rotate_is_refused_in_flight_however_old_its_sentinel completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    crate::dist_root_install::install();
    let store_library = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&store_library).name;
    let manifest =
        crate::root::test_plugins::native_manifest("store", &store_library, "third-party");
    let directory = plugins::scratch(
        "a_stuck_mint_or_rotate_is_refused_in_flight_however_old_its_sentinel-actual-store",
    );
    let archive = plugins::signed(
        &plugins::key(0x33),
        manifest,
        &std::fs::read(store_library).expect("the actual Store artifact reads"),
    );
    let archive_sha256 = plugins::sha256(&archive);
    std::fs::write(directory.join("store.tar.gz"), archive).expect("stage the actual Store");
    let settings = crate::root::test_plugins::application_store_settings(&directory);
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
    let mut document = serde_json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = serde_json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let mut plugin_config = busbar_kernel::config::PluginsCfg {
        enabled: true,
        dir: directory.to_string_lossy().into_owned(),
        fetch: vec![busbar_kernel::config::PluginFetch::Url(
            busbar_kernel::config::UrlFetch {
                url: "https://plugins.invalid/store.tar.gz".into(),
                sha256: Some(archive_sha256),
            },
        )],
        ..Default::default()
    };
    plugin_config
        .trust
        .publishers
        .push(busbar_kernel::config::PluginPublisher {
            name: "third-party".into(),
            plugins: vec![module.clone()],
            keys: vec![busbar_kernel::config::PluginPublisherKey {
                public_key: hex::encode(plugins::key(0x33).verifying_key().as_bytes()),
                revoked: false,
            }],
        });
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(document, plugin_config),
    )
    .await;
    let gov = app
        .governance
        .as_ref()
        .expect("the actual Store governance is present")
        .clone();
    let cache = Arc::new(busbar_core_admin::keys::KeyReplayCache::new());
    // The served surface answers from this very cache, so the sentinels below are the ones it meets.
    assert!(crate::root::units_admin::TEST_REPLAYS
        .set(Arc::clone(&cache))
        .is_ok());
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let keys_url = format!("http://{addr}/api/v1/admin/keys");

    let created = client
        .post(&keys_url)
        .header("authorization", "Bearer admintok")
        .json(&json::json!({"name": "rotated"}))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let created = json::parse_value(&created).unwrap();
    let id = created["id"].as_str().unwrap().to_string();
    let generation = async || {
        gov.all_keys_async()
            .await
            .unwrap()
            .into_iter()
            .find(|k| k.id == id)
            .map(|k| k.generation_hash)
    };
    let before = generation().await;

    for key in [
        ("admin".to_string(), "create:10:stuck-mint".to_string()),
        (
            "admin".to_string(),
            format!("rotate:{}:{id}:12:stuck-rotate", id.len()),
        ),
    ] {
        match cache.probe(key, 1) {
            busbar_core_admin::idempotency::Probe::Reserved(r) => r.leak(),
            _ => panic!("a fresh cache reserves the first sighting"),
        }
    }

    let mint = client
        .post(&keys_url)
        .header("authorization", "Bearer admintok")
        .header("content-type", "application/json")
        .header("idempotency-key", "stuck-mint")
        .body(json::json!({"name": "k"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(
        mint.status().as_u16(),
        409,
        "the retry of a mint still in flight is refused, not minted a second time"
    );
    let rotate = client
        .post(format!("{keys_url}/{id}/rotate"))
        .header("authorization", "Bearer admintok")
        .header("idempotency-key", "stuck-rotate")
        .send()
        .await
        .unwrap();
    assert_eq!(
        rotate.status().as_u16(),
        409,
        "the retry of a rotate still in flight is refused, not rotated a second time"
    );
    assert_eq!(
        gov.all_keys_async().await.unwrap().len(),
        1,
        "the retried mint minted nothing"
    );
    assert_eq!(
        generation().await,
        before,
        "the retried rotate issued no new credential"
    );

    handle.abort();
    println!("{WITNESS}");
}
