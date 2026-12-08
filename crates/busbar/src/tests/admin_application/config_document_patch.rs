// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Real configured Store and HTTP coverage for the additive document-edit mode.

use crate::root::test_plugins as plugins;
use axum::http::StatusCode;
use busbar_contract::json::JsonContainerTrait as _;
use busbar_contract::json::{self, JsonValueTrait as _, Value};
use busbar_kernel::config::overlay::OverlayStore;
use std::sync::Arc;
use std::time::{Duration, Instant};

const BASE_CAP: usize = 4_000_123;
const PATCH_CAP: usize = 5_000_123;
const TYPED_CAP: usize = 6_000_123;

fn patch(path: &str, value: Value) -> Value {
    let mut set = json::Map::new();
    set.insert(path, value);
    json::json!({"document_patch": {"set": set, "remove": []}})
}

async fn put(
    client: &reqwest::Client,
    endpoint: &str,
    etag: &str,
    body: &Value,
) -> reqwest::Response {
    client
        .put(endpoint)
        .header("If-Match", etag)
        .json(body)
        .send()
        .await
        .expect("the actual admin endpoint responds")
}

/// The config ETag the endpoint serves now: every config write must send it back in `If-Match`.
async fn current_etag(client: &reqwest::Client, endpoint: &str) -> String {
    let response = client.get(endpoint).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response
        .headers()
        .get("etag")
        .expect("a config read carries its ETag")
        .to_str()
        .unwrap()
        .to_owned()
}

/// A client for a fresh full-scope admin key the operator mints (one CRUD mutation of the
/// operator's budget): its own principal with its own mutation budgets. The admin gate spends a
/// principal's Config budget (10/min, fixed, docs/admin-api.md) before routing, so one principal
/// cannot carry every config write one phase sends; the OpenAPI census spreads its probes the same way.
async fn minted_admin_client(
    operator: &reqwest::Client,
    addr: std::net::SocketAddr,
    name: &str,
) -> reqwest::Client {
    let response = operator
        .post(format!("http://{addr}/api/v1/admin/keys"))
        .json(&json::json!({"name": name, "admin": {"scope": "full"}}))
        .send()
        .await
        .unwrap();
    let status = response.status();
    let text = response.text().await.unwrap();
    assert_eq!(
        status,
        StatusCode::CREATED,
        "the operator mints admin key {name}: {text}"
    );
    let minted = json::parse_value(text.as_bytes()).expect("the minted key is JSON");
    let token = minted["token"]
        .as_str()
        .expect("the mint returns the admin key's credential once");
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .expect("the minted admin key's client builds")
}

async fn get(client: &reqwest::Client, endpoint: &str) -> Value {
    let response = client.get(endpoint).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    json::parse_value(&response.bytes().await.unwrap()).unwrap()
}

/// The LLM plane's instance name; its block is written under its root term `pools:`.
const LLM: &str = "llm";

/// The `batch` pool's members as a loaded document's LLM plane block writes them (ROOT-TERM-CUT:
/// the pools are the plane's own configuration, carried raw in its block).
fn work_members(deploy: &busbar_kernel::config::DeployCfg) -> Vec<serde_json::Value> {
    let block = deploy
        .door_sections()
        .remove(LLM)
        .expect("the llm plane's `pools` block is written");
    let block: serde_json::Value =
        busbar_contract::yaml::from_value(block).expect("the plane block reads as a tree");
    block["batch"]["members"]
        .as_array()
        .expect("`pools.batch.members` is written")
        .clone()
}

/// The `batch` pool as the running generation's LLM plane instance reads back its `pools` block:
/// the topology core's removed `pools.authored` view used to show.
async fn plane_work_pool(client: &reqwest::Client, addr: std::net::SocketAddr) -> Value {
    let plane = get(
        client,
        &format!("http://{addr}/api/v1/admin/kinds/{LLM}/instances/{LLM}"),
    )
    .await;
    plane["config"]["pools"]["batch"].clone()
}

fn configured_cap(body: &Value) -> usize {
    body["configuration"]["values"]["sections"]["limits"]["request_body_max_bytes"]
        .as_u64()
        .expect("generation readback includes the configured body cap") as usize
}

#[tokio::test]
async fn document_patch_is_durable_conditional_and_preserves_hidden_base_configuration() {
    const CHILD: &str = "BUSBAR_ADMIN_DOCUMENT_PATCH_CHILD";
    const WITNESS: &str = "actual Store document patch assertions completed";
    if std::env::var_os(CHILD).is_none() {
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let name = std::thread::current().name().unwrap().to_owned();
        // Each actual node retains the production 10/minute Config budget. Split independent
        // refusal scenarios into fresh processes so all assertions run without clock-bound waits.
        for phase in [
            "persistence",
            "locking",
            "sequences",
            "source-drift",
            "source-init-absent",
            "source-init-null",
            "source-root-drift",
        ] {
            let mut child = Child(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", &name, "--nocapture"])
                    .env(CHILD, phase)
                    .env_remove("BUSBAR_WORKER_THREADS")
                    .stdout(std::process::Stdio::piped())
                    .spawn()
                    .expect("start the isolated actual-root document patch test"),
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
                        "actual-root child failed: {status}: {output}"
                    );
                    assert!(
                        output.contains(WITNESS)
                            || busbar_plugin_loader::test_host::dropped_in_plugins_skipped(&output),
                        "exact child did not complete its assertions"
                    );
                    break;
                }
                assert!(
                    Instant::now() < until,
                    "actual-root document patch child timed out"
                );
                std::thread::park_timeout(Duration::from_millis(5));
            }
        }
        return;
    }

    let phase = std::env::var(CHILD).unwrap();
    assert!([
        "persistence",
        "locking",
        "sequences",
        "source-drift",
        "source-init-absent",
        "source-init-null",
        "source-root-drift"
    ]
    .contains(&phase.as_str()));
    crate::dist_root_install::install();
    let directory = plugins::scratch("admin-document-patch");
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _scratch = Scratch(directory.clone());
    let library_path = plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        plugins::FIXTURE_PUBLISHER,
    );
    let archive = plugins::signed(
        &crate::dist_root_install::release_key(),
        manifest,
        &std::fs::read(library_path).unwrap(),
    );
    std::fs::write(directory.join("store.tar.gz"), archive).unwrap();
    let signing_key = directory.join("hidden-signing-reference");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).unwrap();
    let plugin_config = plugins::trusted_config(&directory);
    let operator = crate::distribution::rig::native_admin::bind_operator(&plugin_config);
    // The data chain is the deliberate anonymous posture the native boot asks for (an empty chain
    // is refused): admin requests are judged by `admin_auth` alone. The file states it, so every
    // reload and candidate reads the very document that serves.
    let mut document = serde_json::json!({
        "providers": {},
        "listen_insecure_transport": {"accept": ["plaintext"], "reason": "test fixture data listener"},
        "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
        // `keys` beside the operator: the settings door's edits go through a full-scope admin key the
        // operator mints, its own principal with its own Config budget (`minted_admin_client`).
        "auth": {"chain": ["anonymous"], "admin_auth": [operator, "keys"], "signing_key": {"file": signing_key}},
        "store": {"module": module, "settings": plugins::application_store_settings(&directory)},
        "plugins": plugins::config_document(&plugin_config),
        "limits": {"request_body_max_bytes": BASE_CAP},
        "advanced": {},
    });
    if phase == "sequences" || phase.starts_with("source-") {
        let key = directory.join("hidden-provider-key");
        std::fs::write(&key, "unused-provider-key").unwrap();
        document["providers"] = serde_json::json!({"spare": {"api_key": {"file": key}}});
        document["pools"] = serde_json::json!({
            "models": {
                "a": {"provider": "spare"}, "b": {"provider": "spare"},
                "c": {"provider": "spare"}, "d": {"provider": "spare"},
            },
            "batch": {
                "members": [{"model": "a", "weight": 1}, {"model": "b", "weight": 2, "tags": ["hidden-routing-tag"]}],
                "hooks": ["weighted"],
            },
        });
    }
    if phase == "source-init-absent" {
        document["pools"]["batch"]
            .as_object_mut()
            .unwrap()
            .remove("hooks");
    } else if phase == "source-init-null" {
        document["pools"]["batch"]["hooks"] = serde_json::Value::Null;
    }
    let config_path = directory.join("config.yaml");
    let providers_path = directory.join("providers.yaml");
    // JSON text is a YAML subset; avoid serde_json arbitrary_precision's serializer-private
    // Number map when producing the operator file through a different data format.
    let base_bytes = serde_json::to_vec_pretty(&document).unwrap();
    std::fs::write(&config_path, &base_bytes).unwrap();
    let catalog_base = if phase == "sequences" || phase.starts_with("source-") {
        "spare:\n  protocol: openai\n  base_url: http://127.0.0.1:1/\n"
    } else {
        "spare:\n  protocol: openai\n  base_url: https://base.example.com\n"
    };
    std::fs::write(&providers_path, catalog_base).unwrap();
    let mut deploy = busbar_kernel::config::deploy_from_yaml_str(
        std::str::from_utf8(&base_bytes).unwrap(),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the untouched operator file must independently pass the actual boot reader");
    deploy.document_source_fingerprints = Some(
        busbar_kernel::config::document_patch::SourceFingerprints::from_sources(
            std::str::from_utf8(&base_bytes).unwrap(),
            catalog_base,
        ),
    );
    let defs = busbar_kernel::config::providers::catalog_from_str(
        catalog_base,
        &crate::root::boot::axis_test_grammar(),
    )
    .unwrap();
    // The deployment boots in the production order and serves on its native listeners, so every
    // operator request is judged by the native admin authority (ADMIN-SERVED-HARNESS).
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(document.clone(), plugin_config)
            .providers(defs.clone())
            .config_paths(Some(config_path.clone()), Some(providers_path.clone()))
            .edit(move |app| {
                // This fixture models the executable with no explicit CLI/environment catalog override.
                app.providers_override = None;
                busbar_kernel::config::readback::ConfiguredView::capture_documents(
                    app, &deploy, &defs,
                );
            }),
    )
    .await;
    let served = prepared.serve(app).await;
    let rules = Arc::clone(&served.current().root_rules);
    let overlay = served
        .current()
        .overlay_path
        .clone()
        .expect("the actual Store supports conditional config persistence");
    let handle = Arc::clone(served.handle());
    let (addr, server, _kept) = served.into_parts();
    // Exercise the response projection through the same synchronous callback seam used by doors.
    if phase == "persistence" {
        handle.on_apply(Box::new(|app| {
            use busbar_kernel::state::activation::RefreshFailure;
            assert_eq!(app.plane_refresh.snapshot().phase, "observing");
            app.plane_refresh.record(
                "held-plane",
                "held-section",
                7,
                Some(RefreshFailure::BootstrapHeld),
            );
            app.plane_refresh.record(
                "failed-plane",
                "failed-section",
                9,
                Some(RefreshFailure::RefreshFailed),
            );
            app.plane_refresh
                .record("installed-plane", "installed-section", 11, None);
        }));
    }
    let boot_snapshot = handle.load();
    let client = crate::root::test_plugins::operator_client();
    let endpoint = format!("http://{addr}/api/v1/admin/config/settings");
    let before = get(&client, &endpoint).await;
    let initial_etag = current_etag(&client, &endpoint).await;
    assert_eq!(configured_cap(&before), BASE_CAP);
    assert_eq!(before["settings"], json::json!({}));
    assert!(!json::to_string(&before)
        .unwrap()
        .contains("hidden-signing-reference"));

    if phase == "source-init-absent" || phase == "source-init-null" || phase == "source-root-drift"
    {
        document["pools"]["batch"]["hooks"] = serde_json::json!(["fastest"]);
        let external = serde_json::to_vec_pretty(&document).unwrap();
        std::fs::write(&config_path, &external).unwrap();
        let stable = handle.load();
        let stable_bytes = overlay.read_bytes_async().await.unwrap();
        let requests = if phase == "source-root-drift" {
            vec![
                patch("/pools/batch/hooks", json::json!(["weighted"])),
                patch("/pools/batch/hooks", json::Value::new()),
                json::json!({"document_patch": {"remove": ["/pools/batch/hooks"]}}),
                patch(
                    "/pools",
                    json::json!({"batch": {"members": ["a"], "hooks": ["weighted"]}}),
                ),
                json::json!({"document_patch": {}, "reset_document_paths": ["/pools/batch/hooks"]}),
            ]
        } else {
            vec![patch("/pools/batch/hooks", json::json!(["weighted"]))]
        };
        for request in requests {
            let response = put(&client, &endpoint, &initial_etag, &request).await;
            let status = response.status();
            let text = response.text().await.unwrap();
            assert_eq!(
                status,
                StatusCode::CONFLICT,
                "source root drift must refuse {phase}: {text}"
            );
            assert!(Arc::ptr_eq(&stable, &handle.load()));
            assert_eq!(overlay.read_bytes_async().await.unwrap(), stable_bytes);
        }
        let reload = client
            .post(format!("http://{addr}/api/v1/admin/config/reload"))
            .send()
            .await
            .unwrap();
        let status = reload.status();
        let text = reload.text().await.unwrap();
        assert_eq!(status, StatusCode::OK, "source root recovery: {text}");
        let response = put(
            &client,
            &endpoint,
            &current_etag(&client, &endpoint).await,
            &patch("/pools/batch/hooks", json::json!(["weighted"])),
        )
        .await;
        let status = response.status();
        let text = response.text().await.unwrap();
        assert_eq!(
            status,
            StatusCode::OK,
            "source root write after reload: {text}"
        );
        let loaded = busbar_kernel::load_config_from_disk_with_store(
            &config_path,
            None,
            false,
            busbar_kernel::config::EnvSubst::Strict,
            &*rules,
            handle.load().overlay_path.clone(),
        )
        .await
        .unwrap();
        assert_eq!(
            work_members(&loaded.deploy)[1]["tags"],
            serde_json::json!(["hidden-routing-tag"])
        );
        assert_eq!(std::fs::read(&config_path).unwrap(), external);
        server.abort();
        let _ = server.await;
        println!("{WITNESS}");
        return;
    }

    if phase == "source-drift" {
        // An outside writer can change an authored index without changing the installed ETag.
        // Refuse before mutation against the exact source the candidate would consume.
        document["pools"]["batch"]["members"]
            .as_array_mut()
            .unwrap()
            .swap(0, 1);
        let external = serde_json::to_vec_pretty(&document).unwrap();
        std::fs::write(&config_path, &external).unwrap();
        let stable = handle.load();
        let stable_bytes = overlay.read_bytes_async().await.unwrap();
        let response = put(
            &client,
            &endpoint,
            &initial_etag,
            &patch("/pools/batch/members/0/weight", json::json!(19)),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let refusal = json::parse_value(&response.bytes().await.unwrap()).unwrap();
        assert!(!refusal.to_string().contains("hidden-routing-tag"));
        assert!(Arc::ptr_eq(&stable, &handle.load()));
        assert_eq!(overlay.read_bytes_async().await.unwrap(), stable_bytes);
        let reload = client
            .post(format!("http://{addr}/api/v1/admin/config/reload"))
            .send()
            .await
            .unwrap();
        let status = reload.status();
        let text = reload.text().await.unwrap();
        assert_eq!(status, StatusCode::OK, "source drift reload: {text}");
        let refreshed = plane_work_pool(&client, addr).await;
        assert_eq!(refreshed["members"][0]["model"], "b", "{refreshed}");
        for weight in [19, 23] {
            let response = put(
                &client,
                &endpoint,
                &current_etag(&client, &endpoint).await,
                &patch("/pools/batch/members/0/weight", json::json!(weight)),
            )
            .await;
            let status = response.status();
            let text = response.text().await.unwrap();
            assert_eq!(
                status,
                StatusCode::OK,
                "unchanged-source repeated edit: {text}"
            );
        }
        let loaded = busbar_kernel::load_config_from_disk_with_store(
            &config_path,
            None,
            false,
            busbar_kernel::config::EnvSubst::Strict,
            &*rules,
            handle.load().overlay_path.clone(),
        )
        .await
        .unwrap();
        let members = work_members(&loaded.deploy);
        assert_eq!(members[0]["model"], "b");
        assert_eq!(members[0]["weight"], 23);
        assert_eq!(
            members[0]["tags"],
            serde_json::json!(["hidden-routing-tag"])
        );
        assert_eq!(std::fs::read(&config_path).unwrap(), external);
        server.abort();
        let _ = server.await;
        println!("{WITNESS}");
        return;
    }

    if phase == "sequences" {
        assert_eq!(
            plane_work_pool(&client, addr).await["members"][1]["model"],
            "b"
        );
        for (request, expected) in [
            (
                patch(
                    "/pools/batch/members/-",
                    json::json!({"model": "c", "weight": 3}),
                ),
                vec!["a", "b", "c"],
            ),
            (
                json::json!({"document_patch": {"set": {"/pools/batch/members/2/weight": 7, "/pools/batch/members/-": {"model": "d"}}}}),
                vec!["a", "b", "c", "d"],
            ),
            (
                json::json!({"document_patch": {"set": {"/pools/batch/hooks/0": {"strategy": "fastest"}}, "remove": ["/pools/batch/members/0"]}}),
                vec!["b", "c", "d"],
            ),
            (
                patch("/pools/batch/members/0/weight", json::json!(9)),
                vec!["b", "c", "d"],
            ),
        ] {
            let response = put(
                &client,
                &endpoint,
                &current_etag(&client, &endpoint).await,
                &request,
            )
            .await;
            let status = response.status();
            let etag = response
                .headers()
                .get("etag")
                .map(|etag| etag.to_str().unwrap().to_owned());
            let body = json::parse_value(&response.bytes().await.unwrap()).unwrap();
            // The status first: a refused write carries no ETag, and its body names why.
            assert_eq!(
                status,
                StatusCode::OK,
                "sequence response to {request}: {body}"
            );
            let etag = etag.unwrap_or_else(|| panic!("a committed write carries its ETag: {body}"));
            assert_eq!(etag, current_etag(&client, &endpoint).await);
            assert_eq!(
                body["configuration"]["config_version"],
                body["config_version"]
            );
            let view = plane_work_pool(&client, addr).await;
            let members = view["members"].as_array().unwrap();
            assert_eq!(members.len(), expected.len(), "{view}");
            for (member, model) in members.iter().zip(expected) {
                assert_eq!(member["model"], model, "{view}");
            }
            assert!(!body.to_string().contains("hidden-routing-tag"));
        }
        let stable = handle.load();
        let stable_bytes = overlay.read_bytes_async().await.unwrap();
        let stale = put(
            &client,
            &endpoint,
            &initial_etag,
            &patch("/pools/batch/members/0/weight", json::json!(12)),
        )
        .await;
        assert_eq!(stale.status(), StatusCode::CONFLICT);
        let invalid = put(
            &client,
            &endpoint,
            &current_etag(&client, &endpoint).await,
            &json::json!({"document_patch": {"set": {
                "/pools/batch/members/-": {"model": "a"}, "/pools/batch/members/99/weight": 13,
            }}}),
        )
        .await;
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
        assert!(Arc::ptr_eq(&stable, &handle.load()));
        assert_eq!(overlay.read_bytes_async().await.unwrap(), stable_bytes);
        let reload = client
            .post(format!("http://{addr}/api/v1/admin/config/reload"))
            .send()
            .await
            .unwrap();
        let status = reload.status();
        let text = reload.text().await.unwrap();
        assert_eq!(status, StatusCode::OK, "sequence reload: {text}");
        let current = get(&client, &endpoint).await;
        let view = plane_work_pool(&client, addr).await;
        assert_eq!(view["members"][0]["model"], "b");
        assert_eq!(view["members"][0]["weight"], 9);
        assert_eq!(view["members"][1]["weight"], 7);
        assert_eq!(view["hooks"][0], json::json!({"strategy": "fastest"}));
        assert!(!current.to_string().contains("hidden-routing-tag"));
        let loaded = busbar_kernel::load_config_from_disk_with_store(
            &config_path,
            None,
            false,
            busbar_kernel::config::EnvSubst::Strict,
            &*rules,
            handle.load().overlay_path.clone(),
        )
        .await
        .unwrap();
        let members = work_members(&loaded.deploy);
        assert_eq!(
            members
                .iter()
                .map(|member| member["model"].as_str().unwrap())
                .collect::<Vec<_>>(),
            vec!["b", "c", "d"]
        );
        assert_eq!(
            members[0]["tags"],
            serde_json::json!(["hidden-routing-tag"])
        );
        assert_eq!(members[0]["weight"], 9);
        assert_eq!(members[1]["weight"], 7);
        assert_eq!(std::fs::read(&config_path).unwrap(), base_bytes);
        server.abort();
        let _ = server.await;
        println!("{WITNESS}");
        return;
    }

    // Exact additive wire form, using the boot schema's path and value.
    let request = json::json!({"document_patch": {
        "set": {"/limits/request_body_max_bytes": 5000123, "/listen": "127.0.0.1:19093"}, "remove": [],
    }, "providers_patch": {"set": {"/spare/base_url": "https://patched.example.com"}}});
    let response = put(&client, &endpoint, &initial_etag, &request).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json::parse_value(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(body["persisted"], true);
    if phase == "persistence" {
        let report = &body["configuration"]["plane_refresh"];
        assert_eq!(report["scope"], "synchronous_plane_refresh");
        assert_eq!(report["phase"], "observed");
        assert_eq!(
            report["planes"],
            json::json!([
                {"plane":"held-plane", "section":"held-section", "generation":7, "outcome":"retained", "failure":"bootstrap_held"},
                {"plane":"failed-plane", "section":"failed-section", "generation":9, "outcome":"retained", "failure":"refresh_failed"},
                {"plane":"installed-plane", "section":"installed-section", "generation":11, "outcome":"installed", "failure":null}
            ])
        );
        assert_eq!(
            body["reload_to_apply"],
            body["configuration"]["reload_to_apply"]
        );
        assert_eq!(
            body["reload_to_apply"],
            json::json!(["/listen", "held-section"])
        );
        assert_eq!(boot_snapshot.plane_refresh.snapshot().phase, "unobserved");
        let installed = handle.load();
        let cloned = (*installed).clone();
        assert_eq!(cloned.plane_refresh.snapshot().phase, "unobserved");
        assert!(cloned.plane_refresh.snapshot().planes.is_empty());
        assert_eq!(installed.plane_refresh.snapshot().planes.len(), 3);
    }

    assert_eq!(body["configuration"]["state"], "restart_pending");
    assert_eq!(
        body["configuration"]["values"]["sections"]["provider_catalog"]["names"],
        json::json!(["spare"])
    );
    assert_eq!(configured_cap(&body), PATCH_CAP);
    assert!(overlay
        .read_required_async()
        .await
        .unwrap()
        .unwrap()
        .document_patch
        .is_some());
    assert_eq!(std::fs::read(&config_path).unwrap(), base_bytes);
    assert_eq!(
        busbar_kernel::config::limits::installed()
            .unwrap()
            .request_body_max_bytes,
        PATCH_CAP
    );
    let after = get(&client, &endpoint).await;
    assert_eq!(configured_cap(&after), PATCH_CAP);
    assert_eq!(
        after["settings"],
        json::json!({}),
        "legacy root overrides remain a separate view"
    );

    // A normal reload replays the Store document layer and leaves an omitted hidden key intact.
    let reload = client
        .post(format!("http://{addr}/api/v1/admin/config/reload"))
        .send()
        .await
        .unwrap();
    let reload_status = reload.status();
    let reload_body = reload.text().await.unwrap();
    assert_eq!(
        reload_status,
        StatusCode::OK,
        "reload response: {reload_body}"
    );
    assert_eq!(configured_cap(&get(&client, &endpoint).await), PATCH_CAP);
    let loaded = busbar_kernel::load_config_from_disk_with_store(
        &config_path,
        Some(&providers_path),
        false,
        busbar_kernel::config::EnvSubst::Strict,
        &*rules,
        handle.load().overlay_path.clone(),
    )
    .await
    .expect("the committed document composes through the normal loader");
    assert_eq!(loaded.deploy.limits.request_body_max_bytes, PATCH_CAP);
    assert_eq!(loaded.deploy.listen, "127.0.0.1:19093");
    assert_eq!(loaded.defs["spare"].base_url, "https://patched.example.com");
    assert_eq!(
        std::fs::read_to_string(&providers_path).unwrap(),
        catalog_base
    );
    let signing = loaded
        .deploy
        .auth
        .as_ref()
        .unwrap()
        .signing_key
        .as_ref()
        .unwrap();
    assert_eq!(
        signing,
        &crate::distribution::config_validation_application::source_path(
            signing_key.to_string_lossy()
        )
    );
    assert!(!json::to_string(&get(&client, &endpoint).await)
        .unwrap()
        .contains("hidden-signing-reference"));

    // Catalog selection follows the effective boot document instead of the old resolved path.
    let alternate_path = directory.join("alternate-providers.yaml");
    std::fs::write(&alternate_path, catalog_base).unwrap();
    let move_catalog = put(
        &client,
        &endpoint,
        &current_etag(&client, &endpoint).await,
        &json::json!({
            "document_patch": {"set": {"/providers_file": "alternate-providers.yaml"}},
            "reset_providers_paths": ["/spare/base_url"],
        }),
    )
    .await;
    assert_eq!(move_catalog.status(), StatusCode::OK);
    assert_eq!(
        handle.load().providers_path.as_deref(),
        Some(alternate_path.as_path())
    );
    assert!(handle.load().providers_override.is_none());
    let reload = client
        .post(format!("http://{addr}/api/v1/admin/config/reload"))
        .send()
        .await
        .unwrap();
    let reload_status = reload.status();
    let reload_body = reload.text().await.unwrap();
    assert_eq!(
        reload_status,
        StatusCode::OK,
        "reload response: {reload_body}"
    );
    assert_eq!(
        handle.load().providers_path.as_deref(),
        Some(alternate_path.as_path())
    );
    let recovered = busbar_kernel::load_config_from_disk_with_store(
        &config_path,
        None,
        false,
        busbar_kernel::config::EnvSubst::Strict,
        &*rules,
        handle.load().overlay_path.clone(),
    )
    .await
    .unwrap();
    assert_eq!(recovered.providers_path, alternate_path);
    assert_eq!(recovered.defs["spare"].base_url, "https://base.example.com");

    // Stale optimistic concurrency and invalid boot values cannot alter either authority.
    let stable = handle.load();
    let stable_bytes = overlay.read_bytes_async().await.unwrap();
    if phase == "persistence" {
        let stale = put(
            &client,
            &endpoint,
            &initial_etag,
            &patch("/limits/request_body_max_bytes", json::json!(7_000_123)),
        )
        .await;
        assert_eq!(stale.status(), StatusCode::CONFLICT);
        assert!(Arc::ptr_eq(&stable, &handle.load()));
        assert_eq!(overlay.read_bytes_async().await.unwrap(), stable_bytes);
        for invalid in [
            patch("/limits/request_body_max_bytes", json::json!("invalid-cap")),
            patch("/unknown-config-section", json::json!(true)),
            json::json!({"document_patch": {"set": {"/routing/default_policy_timeout_ms": 13}},
            "providers_patch": {"remove": ["/spare/protocol"]}}),
        ] {
            let response = put(
                &client,
                &endpoint,
                &current_etag(&client, &endpoint).await,
                &invalid,
            )
            .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert!(Arc::ptr_eq(&stable, &handle.load()));
            assert_eq!(overlay.read_bytes_async().await.unwrap(), stable_bytes);
            assert_eq!(
                busbar_kernel::config::limits::installed()
                    .unwrap()
                    .request_body_max_bytes,
                PATCH_CAP
            );
        }
        // The durable settings door compares effective values with the original boot,
        // including legacy authoring names and nested pointers. /listen remains pending.
        // The operator's Config budget is spent by the writes above; these six go through a
        // second principal (on the operator they answered 429 mutation_budget).
        let door = minted_admin_client(&client, addr, "document-patch-door").await;
        for (request, expected) in [
            (
                patch(
                    "/advanced/response_headers/server_timing",
                    json::json!(true),
                ),
                Some("/telemetry/response_headers"),
            ),
            (
                json::json!({"document_patch": {"set": {}}, "reset_document_paths": ["/advanced/response_headers/server_timing"]}),
                None,
            ),
            (
                patch("/records/user", json::json!("pseudonymous")),
                Some("/records"),
            ),
            (patch("/records/user", json::json!("off")), None),
            (
                json::json!({"advanced": {"response_headers": {"server_timing": true}}}),
                Some("advanced.response_headers"),
            ),
            (
                json::json!({"advanced": {"response_headers": {"server_timing": false}}}),
                None,
            ),
        ] {
            let response = put(
                &door,
                &endpoint,
                &current_etag(&door, &endpoint).await,
                &request,
            )
            .await;
            let status = response.status();
            let body = json::parse_value(&response.bytes().await.unwrap()).unwrap();
            assert_eq!(status, StatusCode::OK, "{body}");
            let paths = body["reload_to_apply"].as_array().unwrap();
            assert!(
                paths.iter().any(|value| value.as_str() == Some("/listen")),
                "{body}"
            );
            assert!(
                !paths.iter().any(|value| matches!(
                    value.as_str(),
                    Some("/advanced/response_headers/server_timing" | "/records/user")
                )),
                "{body}"
            );
            if let Some(expected) = expected {
                assert!(
                    paths.iter().any(|value| value.as_str() == Some(expected)),
                    "{body}"
                );
            } else {
                assert!(
                    !paths.iter().any(|value| matches!(
                        value.as_str(),
                        Some(
                            "/telemetry/response_headers"
                                | "advanced.response_headers"
                                | "/records"
                        )
                    )),
                    "{body}"
                );
            }
        }
    } else {
        // Established typed overrides keep precedence; a generic edit must not report a false apply.
        let typed = put(
            &client,
            &endpoint,
            &current_etag(&client, &endpoint).await,
            &json::json!({
                "limits": {"request_body_max_bytes": TYPED_CAP},
            }),
        )
        .await;
        assert_eq!(typed.status(), StatusCode::OK);
        assert_eq!(configured_cap(&get(&client, &endpoint).await), TYPED_CAP);
        let typed_generation = handle.load();
        let typed_bytes = overlay.read_bytes_async().await.unwrap();
        let conflict = put(
            &client,
            &endpoint,
            &current_etag(&client, &endpoint).await,
            &patch("/limits/request_body_max_bytes", json::json!(8_000_123)),
        )
        .await;
        assert_eq!(conflict.status(), StatusCode::CONFLICT);
        assert!(Arc::ptr_eq(&typed_generation, &handle.load()));
        assert_eq!(overlay.read_bytes_async().await.unwrap(), typed_bytes);
        assert_eq!(configured_cap(&get(&client, &endpoint).await), TYPED_CAP);

        // Locking through the shared boot schema removes the writable Store overlay from the next App.
        let lock = put(
            &client,
            &endpoint,
            &current_etag(&client, &endpoint).await,
            &patch("/config/locked", json::json!(true)),
        )
        .await;
        assert_eq!(lock.status(), StatusCode::OK);
        let locked = handle.load();
        assert!(locked.overlay_path.is_none());
        let locked_bytes = overlay.read_bytes_async().await.unwrap();
        let refused = put(
            &client,
            &endpoint,
            &current_etag(&client, &endpoint).await,
            &patch("/routing/default_policy_timeout_ms", json::json!(3)),
        )
        .await;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        assert!(Arc::ptr_eq(&locked, &handle.load()));
        assert_eq!(overlay.read_bytes_async().await.unwrap(), locked_bytes);
    }
    assert_eq!(std::fs::read(config_path).unwrap(), base_bytes);
    server.abort();
    let _ = server.await;
    println!("{WITNESS}");
}

/// Run the calling test body once, in a fresh child process (each actual node keeps its own
/// production Config budget and process-wide rate history). Returns `true` in the parent, after
/// the child printed `witness` and exited cleanly; the caller then returns.
pub(super) fn ran_in_child(child: &str, witness: &str) -> bool {
    if std::env::var_os(child).is_some() {
        return false;
    }
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let name = std::thread::current().name().unwrap().to_owned();
    let mut process = Child(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--nocapture"])
            .env(child, "1")
            .env_remove("BUSBAR_WORKER_THREADS")
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("start the isolated actual-root test"),
    );
    let until = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = process.0.try_wait().unwrap() {
            use std::io::Read;
            let mut output = String::new();
            process
                .0
                .stdout
                .take()
                .unwrap()
                .read_to_string(&mut output)
                .unwrap();
            assert!(
                status.success(),
                "actual-root child failed: {status}: {output}"
            );
            assert!(
                output.contains(witness)
                    || busbar_plugin_loader::test_host::dropped_in_plugins_skipped(&output),
                "exact child did not complete its assertions: {output}"
            );
            return true;
        }
        assert!(Instant::now() < until, "actual-root child timed out");
        std::thread::park_timeout(Duration::from_millis(5));
    }
}

/// One actual admin application over the actual configured Store, booted in the production order
/// and served on its native listeners (`native_admin`), so every operator request is judged by
/// the native admin authority. The ephemeral variant writes its configuration overlay through a
/// Store that reports `durability: Ephemeral`, as the in-memory Store does (BUSBAR-8016): the
/// fact every admin write reads (`OverlayStore::is_ephemeral`).
pub(super) struct EphemeralAdmin {
    pub(super) addr: std::net::SocketAddr,
    pub(super) handle: Arc<busbar_kernel::state::AppHandle>,
    pub(super) overlay: Arc<OverlayStore>,
    pub(super) config_path: std::path::PathBuf,
    pub(super) directory: std::path::PathBuf,
    pub(super) document: serde_json::Value,
    /// The served deployment, kept for the fixture's lifetime; taken (and stopped) on drop.
    served: Option<crate::distribution::rig::native_admin::ServedAdmin>,
    retain_files: bool,
}

impl EphemeralAdmin {
    /// The parent restart test owns removal after both isolated processes finish.
    pub(super) fn retain_files_for_restart(&mut self) {
        self.retain_files = true;
    }
}

impl Drop for EphemeralAdmin {
    fn drop(&mut self) {
        // Stop serving admin and release the deployment (its listeners, workers and Store)
        // before the files it was started from are removed.
        if let Some(served) = self.served.take() {
            served.handle.abort();
            drop(served);
        }
        if !self.retain_files {
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }
}

pub(super) async fn ephemeral_admin(
    tag: &str,
    rules: impl FnOnce(
            Arc<dyn busbar_kernel::appbuild::RootRules>,
        ) -> Arc<dyn busbar_kernel::appbuild::RootRules>
        + 'static,
) -> EphemeralAdmin {
    configured_admin(tag, rules, true).await
}

/// [`ephemeral_admin`] over a caller-prepared `directory`, so the caller can stage more signed plugin
/// archives before the fixture trusts the directory's archives.
pub(super) async fn ephemeral_admin_in_directory(directory: std::path::PathBuf) -> EphemeralAdmin {
    configured_admin_in_directory(directory, |rules| rules, true).await
}

/// The durable variant: its configured Store is the neutral durable fixture Store
/// (`plugins::fixture_store_library`, its dataset one file in the fixture directory), so a test
/// proves core's behaviour over a durable Store, never a vendor's.
pub(super) async fn durable_admin(tag: &str) -> EphemeralAdmin {
    durable_admin_in_directory(plugins::scratch(tag)).await
}

/// [`durable_admin`] over a caller-prepared `directory`.
pub(super) async fn durable_admin_in_directory(directory: std::path::PathBuf) -> EphemeralAdmin {
    let library_path = plugins::fixture_store_library();
    let settings = plugins::fixture_store_settings(&directory);
    configured_admin_over(directory, |rules| rules, false, library_path, settings).await
}

async fn configured_admin(
    tag: &str,
    rules: impl FnOnce(
            Arc<dyn busbar_kernel::appbuild::RootRules>,
        ) -> Arc<dyn busbar_kernel::appbuild::RootRules>
        + 'static,
    ephemeral: bool,
) -> EphemeralAdmin {
    configured_admin_in_directory(plugins::scratch(tag), rules, ephemeral).await
}

async fn configured_admin_in_directory(
    directory: std::path::PathBuf,
    rules: impl FnOnce(
            Arc<dyn busbar_kernel::appbuild::RootRules>,
        ) -> Arc<dyn busbar_kernel::appbuild::RootRules>
        + 'static,
    ephemeral: bool,
) -> EphemeralAdmin {
    let library_path = plugins::application_store_library();
    let settings = plugins::application_store_settings(&directory);
    configured_admin_over(directory, rules, ephemeral, library_path, settings).await
}

/// The admin fixture over the Store image at `library_path`, configured with `settings`.
async fn configured_admin_over(
    directory: std::path::PathBuf,
    rules: impl FnOnce(
            Arc<dyn busbar_kernel::appbuild::RootRules>,
        ) -> Arc<dyn busbar_kernel::appbuild::RootRules>
        + 'static,
    ephemeral: bool,
    library_path: std::path::PathBuf,
    settings: busbar_contract::json::Value,
) -> EphemeralAdmin {
    crate::dist_root_install::install();
    let module = crate::root::test_plugins::native_image(&library_path).name;
    let manifest = crate::root::test_plugins::native_manifest(
        "store",
        &library_path,
        plugins::FIXTURE_PUBLISHER,
    );
    let archive = plugins::signed(
        &crate::dist_root_install::release_key(),
        manifest,
        &std::fs::read(library_path).unwrap(),
    );
    std::fs::write(directory.join("store.tar.gz"), archive).unwrap();
    let plugin_config = plugins::trusted_config(&directory);
    let operator = crate::distribution::rig::native_admin::bind_operator(&plugin_config);
    // The data chain is the deliberate anonymous posture the native boot asks for (an empty chain
    // is refused): admin requests are judged by `admin_auth` alone. The file states it, so every
    // reload and candidate reads the very document that serves.
    let document = serde_json::json!({
        "providers": {},
        "listen_insecure_transport": {"accept": ["plaintext"], "reason": "test fixture data listener"},
        "identity-providers": {(operator): {"module": operator, "settings": {"sha256": crate::root::test_plugins::operator_sha256()}}},
        "auth": {"chain": ["anonymous"], "admin_auth": [operator]},
        "store": {"module": module, "settings": settings},
        "plugins": plugins::config_document(&plugin_config),
        "limits": {"request_body_max_bytes": BASE_CAP},
        "advanced": {},
    });
    let config_path = directory.join("config.yaml");
    let providers_path = directory.join("providers.yaml");
    let base_bytes = serde_json::to_vec_pretty(&document).unwrap();
    std::fs::write(&config_path, &base_bytes).unwrap();
    let catalog_base = "spare:\n  protocol: openai\n  base_url: https://base.example.com\n";
    std::fs::write(&providers_path, catalog_base).unwrap();
    let mut deploy = busbar_kernel::config::deploy_from_yaml_str(
        std::str::from_utf8(&base_bytes).unwrap(),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the operator file passes the actual boot reader");
    deploy.document_source_fingerprints = Some(
        busbar_kernel::config::document_patch::SourceFingerprints::from_sources(
            std::str::from_utf8(&base_bytes).unwrap(),
            catalog_base,
        ),
    );
    let defs = busbar_kernel::config::providers::catalog_from_str(
        catalog_base,
        &crate::root::boot::axis_test_grammar(),
    )
    .unwrap();
    let serving =
        crate::distribution::rig::native_admin::AdminServing::new(document.clone(), plugin_config)
            .providers(defs.clone())
            .config_paths(Some(config_path.clone()), Some(providers_path))
            .wrap_rules(rules)
            .edit(move |app| {
                // This fixture models the executable with no explicit CLI/environment catalog override.
                app.providers_override = None;
                busbar_kernel::config::readback::ConfiguredView::capture_documents(
                    app, &deploy, &defs,
                );
            });
    // The deployment's own Store is durable (the actual on-disk image): the ephemeral variant
    // writes its configuration overlay through a Store whose backend reports `Ephemeral`, as the
    // in-memory Store does. The App is built over no overlay and then carries that one, exactly as
    // a build handed it would (`App::overlay_path` is the only place a build keeps it), and every
    // reload reopens that same Store (`OverlayStore::reopen_for_reload_async`).
    let serving = if ephemeral {
        let core = crate::root::real_store::core_over(Arc::new(
            crate::root::real_store::EphemeralInfo(crate::root::real_store::native_backend().await),
        ))
        .await;
        let overlay = OverlayStore::from_core(core)
            .expect("the in-memory Store still carries the config overlay");
        serving
            .without_overlay()
            .edit(move |app| app.overlay_path = Some(overlay))
    } else {
        serving
    };
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(serving).await;
    let served = prepared.serve(app).await;
    let overlay = served
        .current()
        .overlay_path
        .clone()
        .expect("the served App writes through its Store overlay");
    if ephemeral {
        assert_eq!(
            overlay.core_store_handle().unwrap().info().durability,
            busbar_contract::persistence::Durability::Ephemeral
        );
    } else {
        assert_ne!(
            overlay.core_store_handle().unwrap().info().durability,
            busbar_contract::persistence::Durability::Ephemeral
        );
    }
    let handle = Arc::clone(served.handle());
    EphemeralAdmin {
        addr: served.addr,
        handle,
        overlay,
        config_path,
        directory,
        document,
        served: Some(served),
        retain_files: false,
    }
}

/// UPG-A30c (F4 guard): an export a config.yaml edit added and a reload installed is reported as
/// restart-pending, but it is not this request's contribution, so a live document edit on an
/// in-memory Store is still admitted.
#[tokio::test]
async fn test_admin_v1_config_document_live_edit_not_blamed_for_config_yaml_export_on_ephemeral_store(
) {
    const CHILD: &str = "BUSBAR_ADMIN_DOCUMENT_EPHEMERAL_EXPORT_CHILD";
    const WITNESS: &str = "ephemeral document export assertions completed";
    if ran_in_child(CHILD, WITNESS) {
        return;
    }
    // The export the config.yaml edit adds is the real file exporter image, staged and signed beside
    // the fixture's Store so the reload admits it like any installed export plugin.
    const EXPORT_IMAGE: &str = "BUSBAR_TEST_EXPORT_FILE_CDYLIB";
    crate::root::exit::needs_dropped_in_plugins(EXPORT_IMAGE);
    let export_image = std::path::PathBuf::from(std::env::var_os(EXPORT_IMAGE).unwrap_or_else(|| {
        panic!("{EXPORT_IMAGE} is unset: it names the Export image under test (busbar-ci-checks test-libs); this test never skips")
    }));
    let directory = plugins::scratch("admin-document-ephemeral-export");
    let export_manifest =
        plugins::native_manifest("export", &export_image, plugins::FIXTURE_PUBLISHER);
    let export_module = export_manifest.name.clone();
    let export_archive = plugins::signed(
        &plugins::key(0x5a),
        export_manifest,
        &std::fs::read(&export_image).unwrap(),
    );
    std::fs::write(
        directory.join(format!("{export_module}.tar.gz")),
        export_archive,
    )
    .unwrap();
    let fixture = ephemeral_admin_in_directory(directory).await;
    let client = crate::root::test_plugins::operator_client();
    let addr = fixture.addr;
    let endpoint = format!("http://{addr}/api/v1/admin/config/settings");
    let mut document = fixture.document.clone();
    document["export"] = serde_json::json!({"x": {
        "module": export_module,
        "settings": {"path": fixture.directory.join("x.jsonl").to_string_lossy()},
    }});
    std::fs::write(
        &fixture.config_path,
        serde_json::to_vec_pretty(&document).unwrap(),
    )
    .unwrap();
    let reload = client
        .post(format!("http://{addr}/api/v1/admin/config/reload"))
        .send()
        .await
        .unwrap();
    let status = reload.status();
    let text = reload.text().await.unwrap();
    assert_eq!(status, StatusCode::OK, "config.yaml export reload: {text}");
    let response = put(
        &client,
        &endpoint,
        &current_etag(&client, &endpoint).await,
        &patch("/limits/request_body_max_bytes", json::json!(1_048_576)),
    )
    .await;
    let status = response.status();
    let body = json::parse_value(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(status, StatusCode::OK, "a live edit is admitted: {body}");
    assert_eq!(body["applied"], json::json!(true), "{body}");
    assert!(
        body["reload_to_apply"]
            .as_array()
            .is_some_and(|paths| paths.contains(&json::json!("export.x"))),
        "the pending config.yaml export is still reported: {body}"
    );
    drop(fixture);
    println!("{WITNESS}");
}

/// The shape `door_steps::Rules` returns for a written, unopened plane section, keyed on a valid
/// live value so a test can make the build report it. Every other rule is the served
/// deployment's own (its native config reader, candidate factory and publication judge).
struct PlaneOnMarker {
    inner: Arc<dyn busbar_kernel::appbuild::RootRules>,
}

const PLANE_MARKER: usize = 2_097_152;

impl busbar_kernel::appbuild::RootRules for PlaneOnMarker {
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
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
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
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<Arc<busbar_kernel::config::secret::SecretResolver>, String>,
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
        self.inner.check_publication(app)
    }
    fn mounted_plugin_paths(
        &self,
        app: &busbar_kernel::state::App,
    ) -> Option<std::collections::HashSet<String>> {
        self.inner.mounted_plugin_paths(app)
    }
    fn planes_awaiting_restart(&self, cfg: &busbar_kernel::config::RootCfg) -> Vec<&'static str> {
        if cfg.limits.request_body_max_bytes == PLANE_MARKER {
            vec!["zz-unopened-plane"]
        } else {
            Vec::new()
        }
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
}

/// UPG-A30c: a write that leaves a door plane awaiting a restart is refused on an in-memory Store,
/// on both the document and the typed form, because the restart that opens the plane erases it.
#[tokio::test]
async fn test_admin_v1_config_settings_unopened_plane_write_refused_on_ephemeral_store() {
    const CHILD: &str = "BUSBAR_ADMIN_SETTINGS_EPHEMERAL_PLANE_CHILD";
    const WITNESS: &str = "ephemeral unopened plane assertions completed";
    if ran_in_child(CHILD, WITNESS) {
        return;
    }
    let fixture = ephemeral_admin("admin-settings-ephemeral-plane", |inner| {
        Arc::new(PlaneOnMarker { inner }) as Arc<dyn busbar_kernel::appbuild::RootRules>
    })
    .await;
    let client = crate::root::test_plugins::operator_client();
    let endpoint = format!("http://{}/api/v1/admin/config/settings", fixture.addr);
    for (form, body) in [
        (
            "document",
            patch("/limits/request_body_max_bytes", json::json!(PLANE_MARKER)),
        ),
        (
            "typed",
            json::json!({"limits": {"request_body_max_bytes": PLANE_MARKER}}),
        ),
    ] {
        let before = fixture.handle.load();
        let response = put(
            &client,
            &endpoint,
            &current_etag(&client, &endpoint).await,
            &body,
        )
        .await;
        let status = response.status();
        let refusal = json::parse_value(&response.bytes().await.unwrap()).unwrap();
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "{form}: an unopened plane write on an in-memory Store is refused: {refusal}"
        );
        assert_eq!(refusal["error"]["code"], "conflict", "{form}: {refusal}");
        assert!(
            refusal["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("zz-unopened-plane")),
            "{form}: the refusal names the plane: {refusal}"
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
    let response = put(
        &client,
        &endpoint,
        &current_etag(&client, &endpoint).await,
        &patch(
            "/limits/request_body_max_bytes",
            json::json!(PLANE_MARKER + 1),
        ),
    )
    .await;
    let status = response.status();
    let body = json::parse_value(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(
        status,
        StatusCode::OK,
        "control: a live edit applies: {body}"
    );
    assert_eq!(body["applied"], json::json!(true), "{body}");
    drop(fixture);
    println!("{WITNESS}");
}

/// CHANGELOG 1.6.0 (plane sections): a configuration apply that writes the section of a plane the
/// process loaded but did not open is accepted on a durable Store, and the plane is listed under
/// `reload_to_apply`, in the apply's own answer and in `GET /config`.
#[tokio::test]
async fn test_admin_v1_config_settings_unopened_plane_write_on_a_durable_store_lists_reload_to_apply(
) {
    const CHILD: &str = "BUSBAR_ADMIN_SETTINGS_DURABLE_PLANE_CHILD";
    const WITNESS: &str = "durable unopened plane assertions completed";
    if ran_in_child(CHILD, WITNESS) {
        return;
    }
    let fixture = configured_admin(
        "admin-settings-durable-plane",
        |inner| Arc::new(PlaneOnMarker { inner }) as Arc<dyn busbar_kernel::appbuild::RootRules>,
        false,
    )
    .await;
    let client = crate::root::test_plugins::operator_client();
    let endpoint = format!("http://{}/api/v1/admin/config/settings", fixture.addr);
    let response = put(
        &client,
        &endpoint,
        &current_etag(&client, &endpoint).await,
        &patch("/limits/request_body_max_bytes", json::json!(PLANE_MARKER)),
    )
    .await;
    let status = response.status();
    let body = json::parse_value(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(
        status,
        StatusCode::OK,
        "a loaded but unopened plane's section is accepted on a durable Store: {body}"
    );
    assert!(
        body["reload_to_apply"]
            .as_array()
            .is_some_and(|paths| paths.contains(&json::json!("zz-unopened-plane"))),
        "the apply lists the plane under reload_to_apply: {body}"
    );
    let config = get(
        &client,
        &format!("http://{}/api/v1/admin/config", fixture.addr),
    )
    .await;
    assert_eq!(
        config["reload_to_apply"],
        json::json!(["zz-unopened-plane"]),
        "GET /config lists the unopened plane: {config}"
    );
    drop(fixture);
    println!("{WITNESS}");
}

/// SEC-01 follow-up (2): a document edit that writes `upstream_credentials: passthrough` on a plane
/// that does not take a caller's own upstream key (the agents plane) is refused by resolve, and the
/// operator is told why: the 4xx names `upstream_credentials: passthrough`, not only generic text.
/// Nothing is installed and nothing is written to the overlay.
#[cfg(linked_section_agents)]
#[tokio::test]
async fn test_admin_v1_config_document_passthrough_refusal_names_its_reason() {
    const CHILD: &str = "BUSBAR_ADMIN_DOCUMENT_PASSTHROUGH_REASON_CHILD";
    const WITNESS: &str = "document passthrough refusal assertions completed";
    if ran_in_child(CHILD, WITNESS) {
        return;
    }
    let fixture = configured_admin("admin-document-passthrough-reason", |rules| rules, false).await;
    let client = crate::root::test_plugins::operator_client();
    let endpoint = format!("http://{}/api/v1/admin/config/settings", fixture.addr);
    let before = fixture.handle.load();
    let response = put(
        &client,
        &endpoint,
        &current_etag(&client, &endpoint).await,
        &patch(
            "/agents",
            json::json!({"format": 2, "upstream_credentials": "passthrough"}),
        ),
    )
    .await;
    let status = response.status();
    let body = response.text().await.unwrap();
    assert!(
        status.is_client_error(),
        "an agents passthrough edit is refused as the operator's error: {status}: {body}"
    );
    assert!(
        body.contains("upstream_credentials: passthrough"),
        "the refusal names its reason, not only generic text: {body}"
    );
    assert!(
        Arc::ptr_eq(&before, &fixture.handle.load()),
        "no generation installed"
    );
    assert!(
        busbar_kernel::config::overlay::read_async(&fixture.overlay)
            .await
            .is_none_or(|doc| doc.document_patch.is_none()),
        "nothing was written to the overlay"
    );
    drop(fixture);
    println!("{WITNESS}");
}
