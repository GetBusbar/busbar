// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonContainerTrait as _;
use busbar_contract::json::{self, JsonValueTrait as _};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[tokio::test]
async fn admin_responses_are_private_and_snapshot_consistent() {
    const CHILD: &str = "BUSBAR_ADMIN_RESPONSE_CONTRACTS_CHILD";
    const WITNESS: &str =
        "actual root case admin_responses_are_private_and_snapshot_consistent completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) =
        crate::distribution::rig::actual_store("admin-response-contracts-actual-store");
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([7u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    // The deployment is started from config files on disk: a group change builds its configuration
    // generation from that disk base (an ephemeral root refuses it, BUSBAR-8105). So the files
    // state what the boot would otherwise fill in: the plaintext `listen` posture, the anonymous
    // data chain (an empty chain is refused when a write rebuilds it) and the plugin policy.
    let mut document = json::json!({
        "providers": {},
        "listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture listener" },
        "auth": { "chain": ["anonymous"], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "plugins": crate::root::test_plugins::config_document(
            &crate::root::test_plugins::trusted_config(&directory),
        ),
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let upstream_key = directory.join("provider-key");
    std::fs::write(&upstream_key, "unused-upstream-credential").expect("write provider input");
    let protocol = crate::dist_root_install::llm_dialects()
        .into_iter()
        .find(|protocol| *protocol == "openai")
        .expect("the actual distribution declares its linked OpenAI provider dialect");
    let definitions = std::collections::HashMap::from([(
        "test-provider".to_string(),
        json::from_value::<busbar_kernel::config::ProviderDef>(&json::json!({
            "protocol": protocol,
            "base_url": "http://127.0.0.1:1",
        }))
        .expect("the actual provider definition parses"),
    )]);
    document["providers"] = json::json!({
        "test-provider": { "api_key": { "file": upstream_key } },
    });
    document["pools"] = json::json!({"models": { "test-model": { "provider": "test-provider" } }, "pa": { "members": [{ "model": "test-model" }] }});
    // The deployment's own request-body limit (the typed body-limit contract below).
    document["limits"] = json::json!({ "request_body_max_bytes": busbar_kernel::config::REQUEST_BODY_MAX_BYTES_FLOOR });
    let config_path = directory.join("config.json");
    std::fs::write(
        &config_path,
        json::to_vec_pretty(&document).expect("serialize the base configuration"),
    )
    .expect("write the base configuration");
    let providers_path = directory.join("providers.json");
    std::fs::write(
        &providers_path,
        json::to_vec_pretty(&json::json!({
            "test-provider": { "protocol": protocol, "base_url": "http://127.0.0.1:1" },
        }))
        .expect("serialize the provider definitions"),
    )
    .expect("write the provider definitions");
    // The desired-overlay fallback reads below go through a named-map section. Core's own `/export`
    // and `/identity-providers` named-map paths are removed in 1.6.0 (ADMIN-API-1.6 §0.2, CON-6): the
    // named-map CRUD serves plane-owned sections only, so the reads go through the fixture plane's
    // section (`admin_served_surface`'s `PROBE`), published before the admin router is built, as
    // `service_named_defs` does.
    crate::dist_root_install::install();
    busbar_kernel::plane_driver::registry::publish_planes(&[
        &super::admin_application_admin_served_surface::PROBE,
    ]);
    assert!(
        busbar_kernel::config::named_map::NamedMapSection::sections().contains(&probe_section()),
        "the published plane's named-definition list is a named-map section"
    );
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .providers(definitions)
        .config_paths(Some(config_path), Some(providers_path)),
    )
    .await;
    // The served App handle, published once the deployment serves: the observer swaps it.
    let published: Arc<std::sync::OnceLock<Arc<busbar_kernel::state::AppHandle>>> = Arc::default();
    let swap_on_capture = Arc::new(AtomicBool::new(false));
    let replace_pending = Arc::new(AtomicBool::new(false));
    let observer: Arc<dyn Fn() -> busbar_kernel::state::ApplyFuture + Send + Sync> = {
        let published = published.clone();
        let swap_on_capture = swap_on_capture.clone();
        let replace_pending = replace_pending.clone();
        Arc::new(move || {
            let published = published.clone();
            let swap_on_capture = swap_on_capture.clone();
            let replace_pending = replace_pending.clone();
            Box::pin(async move {
                if swap_on_capture.swap(false, Ordering::SeqCst) {
                    let handle = published.get().expect("the served App handle").clone();
                    let mut later = (*handle.load()).clone();
                    later.config_version += 1;
                    if replace_pending.swap(false, Ordering::SeqCst) {
                        busbar_kernel::config::overlay::persist_named_map_text_async(
                            later.overlay_path.as_deref(),
                            probe_section(),
                            "pending-entry",
                            Some(r#"{"module":"pending-after", "timeout":[]}"#),
                        )
                        .await
                        .unwrap();
                    }
                    if let Some(group) = later.groups_registry.get_mut("snapshot-group") {
                        group.enabled = false;
                    }
                    handle.swap(Arc::new(later)).await;
                }
            })
        })
    };
    let served = prepared
        .wrap_admin(move |router| {
            router.layer(axum::middleware::from_fn(
                move |request, next: axum::middleware::Next| {
                    let observer = observer.clone();
                    async move {
                        busbar_core_admin::v1::json::with_response_snapshot_observer(
                            observer,
                            next.run(request),
                        )
                        .await
                    }
                },
            ))
        })
        .serve(app)
        .await;
    let handle = Arc::clone(served.handle());
    assert!(
        published.set(Arc::clone(&handle)).is_ok(),
        "the served App handle is published once"
    );
    let (address, server, _served) = served.into_parts();
    let client = reqwest::Client::new();
    let root = format!("http://{address}/api/v1/admin");
    // A config resource is tagged `"<deployment_id>.<config_generation>"` (ADMIN-API-1.6 section
    // 6). The swaps below publish copies that share the serving generation; a committed write
    // publishes the next one.
    let etag_at = |generation: u64| {
        format!(
            "\"{}.{generation}\"",
            busbar_kernel::persistence::boot_identity::live()
                .expect("the served root published its deployment identity")
                .deployment_id()
        )
    };
    let generation_of = |handle: &Arc<busbar_kernel::state::AppHandle>| {
        handle.load().config_generation.load(Ordering::Acquire)
    };

    async fn checked(response: reqwest::Response, status: u16) -> json::Value {
        assert_eq!(response.status().as_u16(), status);
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert_eq!(response.headers()["content-type"], "application/json");
        json::parse_value(&response.bytes().await.unwrap()).unwrap()
    }

    let mint = || {
        client
            .post(format!("{root}/keys"))
            .bearer_auth("admintok")
            .header("idempotency-key", "private-mint")
            .json(&json::json!({"name": "private-key"}))
    };
    let minted = checked(mint().send().await.unwrap(), 201).await;
    assert!(minted["token"]
        .as_str()
        .is_some_and(|token| !token.is_empty()));
    let replayed = checked(mint().send().await.unwrap(), 201).await;
    assert_eq!(replayed, minted);
    let id = minted["id"].as_str().unwrap();
    let rotate = || {
        client
            .post(format!("{root}/keys/{id}/rotate"))
            .bearer_auth("admintok")
            .header("idempotency-key", "private-rotate")
            .json(&json::json!({}))
    };
    let rotated = checked(rotate().send().await.unwrap(), 200).await;
    assert!(rotated["token"]
        .as_str()
        .is_some_and(|token| !token.is_empty()));
    assert_eq!(checked(rotate().send().await.unwrap(), 200).await, rotated);

    for path in ["/keys/%FF", "/hooks/%FF", "/config/versions/%FF"] {
        let body = checked(
            client
                .get(format!("{root}{path}"))
                .bearer_auth("admintok")
                .send()
                .await
                .unwrap(),
            400,
        )
        .await;
        assert_eq!(body["error"]["code"], "invalid_request");
        assert_eq!(body["error"]["message"], "malformed admin request");
    }
    let malformed = checked(
        client
            .post(format!("{root}/groups"))
            .bearer_auth("admintok")
            .json(&json::json!({"name": "g", "config": "PRIVATE_REQUEST_SENTINEL"}))
            .send()
            .await
            .unwrap(),
        400,
    )
    .await;
    assert_eq!(malformed["error"]["code"], "invalid_request");
    assert!(!malformed.to_string().contains("PRIVATE_REQUEST_SENTINEL"));
    // An operation answers the current typed body-limit contract.
    let large_response = client
        .post(format!("{root}/groups"))
        .bearer_auth("admintok")
        .body("x".repeat(busbar_kernel::config::REQUEST_BODY_MAX_BYTES_FLOOR + 1))
        .send()
        .await
        .unwrap();
    // The published admin envelope (docs/admin-api.md error table), with `X-Request-Id`.
    let large_request_id = large_response
        .headers()
        .get("x-request-id")
        .expect("an oversize admin request carries X-Request-Id")
        .to_str()
        .unwrap()
        .to_string();
    let existing_large = checked(large_response, 413).await;
    assert_eq!(existing_large["code"], "BUSBAR-8112");
    assert_eq!(existing_large["error"]["code"], "request_too_large");
    assert_eq!(existing_large["error"]["reason"], "request_too_large");
    assert_eq!(existing_large["error"]["retryable"], false);
    assert_eq!(
        existing_large["error"]["request_id"],
        large_request_id.as_str()
    );
    assert_eq!(existing_large["error"]["details"], json::json!({}));
    let denied = checked(
        client
            .get(format!("{root}/config"))
            .bearer_auth("wrong-token")
            .send()
            .await
            .unwrap(),
        401,
    )
    .await;
    assert_eq!(denied["error"]["code"], "unauthorized");

    // The task-local observer runs after capture but before projection. The real listener sends
    // the old generation even though another publication has already replaced the live handle.
    let before = handle.load().config_version;
    let generation_before = generation_of(&handle);
    swap_on_capture.store(true, Ordering::SeqCst);
    let response = client
        .get(format!("{root}/config"))
        .bearer_auth("admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(response.headers()["etag"], etag_at(generation_before));
    let config = checked(response, 200).await;
    assert_eq!(config["version"], before);
    assert_eq!(handle.load().config_version, before + 1);
    assert!(!swap_on_capture.load(Ordering::SeqCst), "capture hook ran");

    // A second generation changes the committed group's value before its mutation echo renders.
    // The echo must remain a successful receipt of the installed value and installed ETag.
    let before = handle.load().config_version;
    let generation_before = generation_of(&handle);
    swap_on_capture.store(true, Ordering::SeqCst);
    let response = client
        .post(format!("{root}/groups"))
        .bearer_auth("admintok")
        .json(&json::json!({"name": "snapshot-group", "config": {"enabled": true}}))
        .send()
        .await
        .unwrap();
    // Diagnostic: a missing ETag names the status, every header and the body it came with.
    if response.headers().get("etag").is_none() {
        let status = response.status();
        let headers = format!("{:?}", response.headers());
        let body = response.text().await.unwrap_or_default();
        panic!(
            "POST /groups echo carries no ETag (expected {:?}): status {status}, headers \
             {headers}, body {body}",
            etag_at(generation_before + 1)
        );
    }
    assert_eq!(response.headers()["etag"], etag_at(generation_before + 1));
    let installed = checked(response, 201).await;
    assert_eq!(installed["name"], "snapshot-group");
    assert_eq!(installed["enabled"], true);
    assert_eq!(handle.load().config_version, before + 2);
    assert!(!handle.load().groups_registry["snapshot-group"].enabled);
    assert!(!swap_on_capture.load(Ordering::SeqCst));

    // Repeated GETs also retain the captured group definition rather than the later live one.
    for path in ["/groups", "/groups/snapshot-group"] {
        let mut current = (*handle.load()).clone();
        current.config_version += 1;
        current
            .groups_registry
            .get_mut("snapshot-group")
            .unwrap()
            .enabled = true;
        let _before = current.config_version;
        let generation_before = generation_of(&handle);
        handle.swap(Arc::new(current)).await;
        swap_on_capture.store(true, Ordering::SeqCst);
        let response = client
            .get(format!("{root}{path}"))
            .bearer_auth("admintok")
            .send()
            .await
            .unwrap();
        assert_eq!(response.headers()["etag"], etag_at(generation_before));
        let body = checked(response, 200).await;
        let group = if path == "/groups" {
            body["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|group| group["name"] == "snapshot-group")
                .unwrap()
        } else {
            &body
        };
        assert_eq!(group["enabled"], true);
        assert!(!handle.load().groups_registry["snapshot-group"].enabled);
        assert!(!swap_on_capture.load(Ordering::SeqCst));
    }
    // Even the malformed desired-overlay fallback is captured before the response projects. The
    // group write above rebuilt the serving generation from the disk files, which do not name the
    // fixture plane: its section is configured on the live generation here. An entry whose
    // `timeout:` is not a duration is one the section cannot read (`judge_entry_timeout`).
    let section = probe_section();
    let mut configured = (*handle.load()).clone();
    configured
        .plane_sections
        .get_or_insert_with(Default::default)
        .insert(super::admin_application_admin_served_surface::PROBE_SECTION);
    handle.swap(Arc::new(configured)).await;
    for item in [false, true] {
        let current = handle.load();
        busbar_kernel::config::overlay::persist_named_map_text_async(
            current.overlay_path.as_deref(),
            section,
            "pending-entry",
            Some(r#"{"module":"pending-before", "timeout":[]}"#),
        )
        .await
        .unwrap();
        let before = current.config_version;
        let generation_before = generation_of(&handle);
        let path = if item {
            format!("{}/pending-entry", section.path_root())
        } else {
            section.path_root().into_owned()
        };
        replace_pending.store(true, Ordering::SeqCst);
        swap_on_capture.store(true, Ordering::SeqCst);
        let response = client
            .get(format!("{root}{path}"))
            .bearer_auth("admintok")
            .send()
            .await
            .unwrap();
        assert_eq!(response.headers()["etag"], etag_at(generation_before));
        let body = checked(response, 200).await;
        let entry = if item {
            &body
        } else {
            body["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["name"] == "pending-entry")
                .unwrap()
        };
        assert_eq!(entry["module"], "pending-before");
        assert_eq!(handle.load().config_version, before + 1);
        let pending = busbar_kernel::config::overlay::unparseable_named_map_entries_async(
            handle.load().overlay_path.as_deref(),
            section,
            &crate::root::boot::axis_test_grammar(),
        )
        .await
        .unwrap();
        assert_eq!(pending["pending-entry"].raw["module"], "pending-after");
        assert!(!replace_pending.load(Ordering::SeqCst));
    }
    server.abort();
    let _ = server.await;
    println!("{WITNESS}");
}

/// The fixture plane's named-map section (`admin_served_surface`'s `PROBE_SECTION`).
fn probe_section() -> busbar_kernel::config::named_map::NamedMapSection {
    busbar_kernel::config::named_map::NamedMapSection::Plane(
        super::admin_application_admin_served_surface::PROBE_SECTION,
    )
}
