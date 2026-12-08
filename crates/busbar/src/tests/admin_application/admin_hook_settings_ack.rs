// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::{self, JsonValueTrait as _};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::root::test_plugins as plugins;

#[tokio::test]
async fn test_admin_v1_hook_settings_patch_commit_on_ack_and_schema() {
    const CHILD: &str = "BUSBAR_ADMIN_SETTINGS_F1310C31";
    const WITNESS: &str =
        "actual hook case test_admin_v1_hook_settings_patch_commit_on_ack_and_schema completed";
    isolated!(CHILD, WITNESS, own_dispatcher);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    crate::dist_root_install::install();
    let store_library = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&store_library).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &store_library,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let directory =
        plugins::scratch("test_admin_v1_hook_settings_patch_commit_on_ack_and_schema-actual-store");
    let archive = plugins::signed(
        &crate::dist_root_install::release_key(),
        manifest,
        &std::fs::read(store_library).expect("the actual Store artifact reads"),
    );
    std::fs::write(directory.join("store.tar.gz"), archive).expect("stage the actual Store");
    let settings: json::Value = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let hook_path = std::path::PathBuf::from(
        std::env::var_os("BUSBAR_TEST_HOOK_WEBREQUEST_CDYLIB")
            .expect("BUSBAR_TEST_HOOK_WEBREQUEST_CDYLIB names the actual webrequest hook image"),
    );
    let hook_manifest = crate::root::test_plugins::native_manifest(
        "hook",
        &hook_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let archive = plugins::signed(
        &crate::dist_root_install::release_key(),
        hook_manifest,
        &std::fs::read(hook_path).unwrap(),
    );
    std::fs::write(directory.join("hook.tar.gz"), archive)
        .expect("stage actual signed hook product");
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "listen_insecure_transport": {"accept": ["plaintext"], "reason": "test fixture data listener"},
        "auth": { "chain": ["anonymous"], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["plugins"] = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::sha256(&std::fs::read(&operator_token).unwrap()) },
    });
    // A hook write builds a fresh generation over the files the busbar started from.
    let config_path = directory.join("config.json");
    let providers_path = directory.join("providers.json");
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
    assert!(
        app.plugin_registry.resolve("webrequest").is_some(),
        "the actual signed hook is admitted and resolves through its alias"
    );
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();

    let admin = |req: reqwest::RequestBuilder| {
        req.header("authorization", "Bearer admintok")
            .header("content-type", "application/json")
    };

    // The admin hook wire carries no plaintext acceptance. Use a TLS destination for both
    // generations; this settings/schema case never invokes the hook's receiver.
    let created = admin(client.post(format!("http://{addr}/api/v1/admin/hooks")))
        .body(
            json::json!({
                "name": "cfg-hook",
                "config": {"kind": "gate", "module": "webrequest", "settings": {"url": "https://127.0.0.1:1/"}}
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    let created_status = created.status().as_u16();
    assert_eq!(
        created_status,
        201,
        "hook register answered: {:?}",
        created.text().await
    );

    // No configure push precedes the PATCH: the kernel no longer opens a hook into the App or pushes a
    // configuration to it (engine dad4e6ebd1: hook status answers the desired side only, the native
    // bindings are the only hook path), so the settings commit is the PATCH itself.
    //
    // A settings bag in the 1.x shape (`timeout_ms` inside `settings`) is not canonical: the image's open
    // converts it to core's `limits.timeout_ms`, which only a converting (first-boot) open may answer, so an
    // admin PATCH of it is refused and commits nothing. In 1.6 `timeout_ms` is the hook instance's own key.
    let legacy = admin(client.patch(format!(
        "http://{addr}/api/v1/admin/hooks/cfg-hook/settings"
    )))
    .body(json::json!({"settings": {"url": "https://127.0.0.1:1/", "timeout_ms": 40}}).to_string())
    .send()
    .await
    .unwrap();
    assert_eq!(legacy.status().as_u16(), 400, "{:?}", legacy.text().await);
    let patched = admin(client.patch(format!(
        "http://{addr}/api/v1/admin/hooks/cfg-hook/settings"
    )))
    .body(json::json!({"settings": {"url": "https://127.0.0.1:2/"}}).to_string())
    .send()
    .await
    .unwrap();
    assert_eq!(patched.status().as_u16(), 200, "{:?}", patched.text().await);
    let got: json::Value = admin(client.get(format!("http://{addr}/api/v1/admin/hooks/cfg-hook")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(
        got["settings_keys"],
        json::json!(["url"]),
        "committed settings visible as KEY NAMES: {got}"
    );
    assert!(
        got.get("settings").is_none(),
        "the raw settings bag must never be on this wire: {got}"
    );

    let generation = patched.headers()[reqwest::header::ETAG].clone();
    for path in ["/hooks/cfg-hook/status", "/hooks?include=health%2Cstatus"] {
        let live = admin(client.get(format!("http://{addr}/api/v1/admin{path}")))
            .header(reqwest::header::IF_NONE_MATCH, generation.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(live.status().as_u16(), 200, "{path}");
        assert!(live.headers()[reqwest::header::ETAG]
            .to_str()
            .unwrap()
            .starts_with("W/"));
    }

    let schema: json::Value =
        admin(client.get(format!("http://{addr}/api/v1/admin/hooks/cfg-hook/schema")))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
    assert_eq!(
        schema["schema"]["properties"]["timeout_ms"]["type"],
        json::json!(["integer", "null"]),
        "describe schema extracted, single nest: {schema}"
    );
    let timeout = &schema["schema"]["properties"]["timeout_ms"];
    assert_eq!(timeout["minimum"], 0);
    assert_eq!(timeout["maximum"], json::json!(u64::MAX));
    assert_eq!(timeout["x-busbar-integer-token"], "unsigned");

    handle.abort();
    println!("{WITNESS}");
}

/// The `settings_push` conflict (`PATCH /hooks/{name}/settings`): a settings change whose
/// configuration generation moved between its read and its transaction (another configuration
/// write committed in between) is refused with `409`, `code: conflict`, `reason: settings_push`,
/// `retryable: false`, and changes nothing. The other write is held at its overlay commit, under
/// the configuration lock, while the settings change is sent; it is released once the change has
/// had time to read the generation the held write is about to replace.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admin_reason_settings_push_a_generation_moved_during_the_settings_change_is_a_409() {
    const CHILD: &str = "BUSBAR_ADMIN_SETTINGS_PUSH_CONFLICT";
    const WITNESS: &str = "actual hook case settings_push conflict completed";
    isolated!(CHILD, WITNESS, own_dispatcher);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    crate::dist_root_install::install();
    let store_library = crate::root::test_plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&store_library).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &store_library,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let directory = plugins::scratch("admin-settings-push-conflict-actual-store");
    let archive = plugins::signed(
        &crate::dist_root_install::release_key(),
        manifest,
        &std::fs::read(store_library).expect("the actual Store artifact reads"),
    );
    std::fs::write(directory.join("store.tar.gz"), archive).expect("stage the actual Store");
    let settings: json::Value = crate::root::test_plugins::application_store_settings(&directory);
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let hook_path = std::path::PathBuf::from(
        std::env::var_os("BUSBAR_TEST_HOOK_WEBREQUEST_CDYLIB")
            .expect("BUSBAR_TEST_HOOK_WEBREQUEST_CDYLIB names the actual webrequest hook image"),
    );
    let hook_manifest = crate::root::test_plugins::native_manifest(
        "hook",
        &hook_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let archive = plugins::signed(
        &crate::dist_root_install::release_key(),
        hook_manifest,
        &std::fs::read(hook_path).unwrap(),
    );
    std::fs::write(directory.join("hook.tar.gz"), archive)
        .expect("stage actual signed hook product");
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "listen_insecure_transport": {"accept": ["plaintext"], "reason": "test fixture data listener"},
        "auth": { "chain": ["anonymous"], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["plugins"] = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::sha256(&std::fs::read(&operator_token).unwrap()) },
    });
    let config_path = directory.join("config.json");
    let providers_path = directory.join("providers.json");
    std::fs::write(&config_path, json::to_vec_pretty(&document).unwrap()).unwrap();
    std::fs::write(&providers_path, b"{}").unwrap();
    let pause = Arc::new(HeadPause::default());
    let layer = Arc::clone(&pause);
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .config_paths(Some(config_path), Some(providers_path))
        .decorate_store(move |backend| {
            Arc::new(PausedHead {
                inner: backend,
                pause: Arc::clone(&layer),
            }) as busbar_contract::persistence::axis::OpenedBackend
        }),
    )
    .await;
    let served = prepared.serve(app).await;
    let (addr, server, _book) = served.into_parts();
    let client = reqwest::Client::new();

    let created = client
        .post(format!("http://{addr}/api/v1/admin/hooks"))
        .header("authorization", "Bearer admintok")
        .header("content-type", "application/json")
        .body(
            json::json!({
                "name": "cfg-hook",
                "config": {"kind": "gate", "module": "webrequest", "settings": {"url": "https://127.0.0.1:1/"}}
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    let created_status = created.status().as_u16();
    assert_eq!(
        created_status,
        201,
        "hook register answered: {:?}",
        created.text().await
    );

    let mut refused = None;
    for attempt in 0..6u32 {
        pause.armed.store(true, Ordering::SeqCst);
        let held = tokio::spawn(patch_settings(client.clone(), addr, 100 + 2 * attempt));
        tokio::time::timeout(Duration::from_secs(20), pause.entered.notified())
            .await
            .expect("the held settings write reached its overlay commit");
        let raced = tokio::spawn(patch_settings(client.clone(), addr, 101 + 2 * attempt));
        tokio::time::sleep(Duration::from_millis(250 << attempt)).await;
        pause.release.notify_one();
        let (status, body) = held.await.unwrap();
        assert_eq!(status, 200, "the held write commits: {body}");
        let (status, body) = raced.await.unwrap();
        if status == 409 {
            refused = Some(body);
            break;
        }
        // The raced change read the generation only after the held write was published: it
        // applies, and the race is retried with a longer hold.
        assert_eq!(status, 200, "{body}");
    }
    let body = refused.expect("a settings change raced by a configuration write is refused");
    let body = json::parse_value(body.as_bytes()).expect("an error envelope");
    assert_eq!(body["error"]["code"].as_str(), Some("conflict"), "{body}");
    assert_eq!(
        body["error"]["reason"].as_str(),
        Some("settings_push"),
        "{body}"
    );
    assert_eq!(body["error"]["retryable"].as_bool(), Some(false), "{body}");
    assert!(
        body["error"]["message"].as_str().is_some_and(
            |message| message.contains("config changed during the settings change; retry")
        ),
        "{body}"
    );
    server.abort();
    println!("{WITNESS}");
}

/// One `PATCH /hooks/cfg-hook/settings` to `https://127.0.0.1:{port}/`: its status and body.
async fn patch_settings(
    client: reqwest::Client,
    addr: std::net::SocketAddr,
    port: u32,
) -> (u16, String) {
    let response = client
        .patch(format!(
            "http://{addr}/api/v1/admin/hooks/cfg-hook/settings"
        ))
        .header("authorization", "Bearer admintok")
        .header("content-type", "application/json")
        .body(json::json!({"settings": {"url": format!("https://127.0.0.1:{port}/")}}).to_string())
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    (status, response.text().await.unwrap_or_default())
}

/// Hold the next overlay publication (a commit writing the overlay `head`) once armed, until
/// released.
#[derive(Default)]
struct HeadPause {
    armed: AtomicBool,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

/// The opened Store with [`HeadPause`] in front of its commits.
struct PausedHead {
    inner: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
    pause: Arc<HeadPause>,
}

impl busbar_contract::persistence::PersistenceBackend for PausedHead {
    fn info(&self) -> busbar_contract::persistence::BackendInfo {
        self.inner.info()
    }
    fn clock(
        &self,
        dataset: busbar_contract::persistence::DatasetId,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ClockObservation>
    {
        self.inner.clock(dataset)
    }
    fn read(
        &self,
        request: Arc<busbar_contract::persistence::Read>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ReadResult> {
        self.inner.read(request)
    }
    fn scan(
        &self,
        request: Arc<busbar_contract::persistence::Scan>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Page> {
        self.inner.scan(request)
    }
    fn commit(
        &self,
        candidate: busbar_contract::persistence::PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Decision> {
        Box::pin(async move {
            let head = candidate.candidate().mutations.iter().any(|mutation| {
                matches!(
                    mutation,
                    busbar_contract::persistence::Mutation::Put { address, .. }
                        if address.key.ends_with(b"head")
                )
            });
            if head && self.pause.armed.swap(false, Ordering::SeqCst) {
                self.pause.entered.notify_one();
                self.pause.release.notified().await;
            }
            self.inner.commit(candidate, key).await
        })
    }
}
