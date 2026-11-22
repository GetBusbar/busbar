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
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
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
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        ),
    )
    .await;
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

    for section in ["identity-providers", "export"] {
        let r = viewer(client.get(format!("http://{addr}/api/v1/admin/{section}")))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 200, "read-only CAN read /{section}");

        for (label, req) in [
            (
                "put",
                viewer(client.put(format!("http://{addr}/api/v1/admin/{section}/x")))
                    .body(r#"{"module":"keys"}"#),
            ),
            (
                "patch-settings",
                viewer(client.patch(format!(
                    "http://{addr}/api/v1/admin/{section}/base-metrics/settings"
                )))
                .body(r#"{"settings":{}}"#),
            ),
            (
                "delete",
                viewer(client.delete(format!("http://{addr}/api/v1/admin/{section}/base-metrics"))),
            ),
        ] {
            let r = req.send().await.unwrap();
            assert_eq!(
                r.status().as_u16(),
                403,
                "read-only cannot {label} /{section}"
            );
            let body = json::parse_value(&r.bytes().await.unwrap()).unwrap();
            assert_eq!(body["error"]["code"], "forbidden", "{label} /{section}");
        }
    }
    handle.abort();
    println!("{WITNESS}");
}
