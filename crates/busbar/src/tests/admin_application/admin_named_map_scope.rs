// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json;
use busbar_contract::json::JsonValueTrait as _;

use crate::test_common as common;

const AUDIENCE: &str = "api://admin-namedmap-readonly";

#[tokio::test]
async fn test_admin_v1_named_map_rejects_an_under_scoped_caller() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_0DF96A015ED4";
    const WITNESS: &str =
        "actual root case test_admin_v1_named_map_rejects_an_under_scoped_caller completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_named_map_rejects_an_under_scoped_caller-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    // The OIDC identity provider and the deployment's `prometheus` export are separately installed
    // plugins, staged beside the Store as the fixture publisher.
    let [oidc_module, _prometheus_module] =
        <[String; 2]>::try_from(crate::root::test_plugins::stage(
            &directory,
            &[
                crate::root::test_plugins::OIDC_IMAGE,
                crate::root::test_plugins::PROMETHEUS_IMAGE,
            ],
        ))
        .expect("two staged images");
    let viewer_token = common::credentials::token_for("viewers", &["viewers"], AUDIENCE);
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
        "auth": { "chain": ["anonymous"], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture data listener" },
        "admin_listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture admin listener" },
        "plugins": crate::root::test_plugins::trusted_config_document(&directory),
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    document["identity-providers"]["test-scope-module"] = json::json!({
        "module": oidc_module,
        "settings": common::credentials::settings(AUDIENCE),
        "max_admin_scope": "read-only",
    });
    document["auth"]["admin_auth"] = json::json!(["test-scope-module", operator]);
    document["auth"]["role_bindings"] = json::json!({
        "test-scope-module": { "viewers": { "admin_scope": "read-only" } },
    });
    document["export"] = json::json!({
        "base-metrics": {"module":"prometheus","settings":{"buffer_seconds":60}},
    });
    // Document writes read the same operator files and source binding as a real deployment.
    let config_path = directory.join("config.yaml");
    let providers_path = directory.join("providers.yaml");
    let config_text = json::to_string(&document).unwrap();
    std::fs::write(&config_path, &config_text).unwrap();
    std::fs::write(&providers_path, "{}\n").unwrap();
    let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document.clone(),
            crate::root::test_plugins::trusted_config(&directory),
        )
        .config_paths(Some(config_path), Some(providers_path)),
    )
    .await;
    app.document_source_fingerprints = Some(
        busbar_kernel::config::document_patch::SourceFingerprints::from_sources(
            &config_text,
            "{}\n",
        ),
    );
    assert_eq!(
        app.export_defs["base-metrics"].module, "prometheus",
        "the actual deployment owns its existing export definition"
    );
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let viewer = |r: reqwest::RequestBuilder| {
        r.header("authorization", format!("Bearer {}", &viewer_token))
            .header("content-type", "application/json")
    };

    // ADMIN-API-1.6 removed the core named-map routes. Keep both core-definition reads
    // and all mutation obligations, using the instance views and document write doors.
    for kind in ["auth", "export"] {
        let r = viewer(client.get(format!("http://{addr}/api/v1/admin/kinds/{kind}/instances")))
            .send()
            .await;
        assert!(
            r.is_ok(),
            "the authenticated read-only caller reaches /kinds/{kind}/instances: {r:?}"
        );
        let r = r.unwrap();
        assert_eq!(
            r.status().as_u16(),
            200,
            "read-only CAN read /kinds/{kind}/instances"
        );
    }

    let operator_client = crate::root::test_plugins::operator_client();
    let settings_url = format!("http://{addr}/api/v1/admin/config/settings");
    for (section, base) in [
        ("identity-providers", "test-scope-module"),
        ("export", "base-metrics"),
    ] {
        // The spare identity provider is the built-in `keys` reader: a module that declares no principal
        // format, so adding it changes no tracked identity domain and the principal-continuity guard
        // (fail closed) has nothing to refuse. What the edit exercises is the scope check alone.
        let definition = if section == "identity-providers" {
            json::json!({"module": busbar_kernel::config::auth::KEYS_MODULE, "settings": {}})
        } else {
            document[section][base].clone()
        };
        let mut replacement = definition.clone();
        let edited_settings = if section == "identity-providers" {
            json::json!({"carriers": ["x-api-key"]})
        } else {
            json::json!({"buffer_seconds": 120})
        };
        replacement["settings"] = edited_settings;
        let path = format!("/{section}/scope-spare");
        let settings_path = format!("{path}/settings");
        let module_path = format!("{path}/module");
        for (label, body) in [
            (
                "create",
                json::json!({"document_patch": {"set": {(path.as_str()): definition.clone()}}}),
            ),
            (
                "replace",
                json::json!({"document_patch": {"set": {(path.as_str()): replacement}}}),
            ),
            (
                // Overlapping document edits are refused (the settings door documents it), so the
                // patch of a child of the created entry first resets that entry's own edit and
                // restates its module beside the settings.
                "patch-settings",
                json::json!({"reset_document_paths": [path.as_str()],
                    "document_patch": {"set": {(module_path.as_str()): definition["module"].clone(),
                        (settings_path.as_str()): definition["settings"].clone()}}}),
            ),
            (
                "delete",
                json::json!({"reset_document_paths": [module_path.as_str(), settings_path.as_str()],
                    "document_patch": {"remove": [path]}}),
            ),
        ] {
            let current = operator_client.get(&settings_url).send().await.unwrap();
            assert_eq!(
                current.status().as_u16(),
                200,
                "operator reads the config ETag"
            );
            let etag = current.headers().get("etag").expect("config ETag").clone();
            let r = viewer(client.put(&settings_url))
                .header("If-Match", &etag)
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(
                r.status().as_u16(),
                403,
                "read-only cannot {label} /{section}"
            );
            let refused = json::parse_value(&r.bytes().await.unwrap()).unwrap();
            assert_eq!(refused["error"]["code"], "forbidden", "{label} /{section}");
            // Identical body and precondition: neither a malformed payload nor a missing
            // route (nor a write by the viewer advancing the ETag) can satisfy this proof.
            let accepted = operator_client
                .put(&settings_url)
                .header("If-Match", etag)
                .json(&body)
                .send()
                .await
                .unwrap();
            let status = accepted.status().as_u16();
            let text = accepted.text().await.unwrap();
            assert_eq!(status, 200, "operator CAN {label} /{section}: {text}");
        }
    }

    let apply_url = format!("http://{addr}/api/v1/admin/config/apply");
    let current = operator_client.get(&settings_url).send().await.unwrap();
    assert_eq!(
        current.status().as_u16(),
        200,
        "operator reads the apply ETag"
    );
    let etag = current.headers().get("etag").expect("config ETag").clone();
    let body = json::json!({"config": document});
    let refused = viewer(client.post(&apply_url))
        .header("If-Match", &etag)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(
        refused.status().as_u16(),
        403,
        "read-only cannot apply config"
    );
    let refused = json::parse_value(&refused.bytes().await.unwrap()).unwrap();
    assert_eq!(refused["error"]["code"], "forbidden", "config/apply");
    let accepted = operator_client
        .post(&apply_url)
        .header("If-Match", etag)
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = accepted.status().as_u16();
    let text = accepted.text().await.unwrap();
    assert_eq!(status, 200, "operator CAN apply the same config: {text}");
    handle.abort();
    println!("{WITNESS}");
}
