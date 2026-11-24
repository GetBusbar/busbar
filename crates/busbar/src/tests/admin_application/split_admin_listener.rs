// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json;
use busbar_contract::json::JsonValueTrait as _;

#[tokio::test]
async fn split_admin_listener_no_double_exposure() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_11B962F86651";
    const WITNESS: &str = "actual root case split_admin_listener_no_double_exposure completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) =
        crate::distribution::rig::actual_store("split-admin-listener-actual-store");
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([7u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let operator = crate::root::test_plugins::bind_operator_with_plugins(&plugin_config);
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
    // Serve through the production native listeners: they supply the operator authority
    // and the admitted request context that a plain axum server does not own.
    let served = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(document, plugin_config)
            .providers(definitions),
    )
    .await;
    let admin_addr = served.addr;
    let data_addr = served.data_addr;

    async fn get(addr: std::net::SocketAddr, path: &str, token: Option<&str>) -> u16 {
        let mut req = reqwest::Client::new().get(format!("http://{addr}{path}"));
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        req.send().await.unwrap().status().as_u16()
    }

    let admin_path = format!("{}/keys", busbar_core_admin::v1::contract::ADMIN_PREFIX);

    assert_eq!(
        get(admin_addr, &admin_path, Some("admintok")).await,
        200,
        "admin router must serve the admin surface"
    );

    assert_eq!(
        get(data_addr, &admin_path, Some("admintok")).await,
        401,
        "data router must NOT serve the admin surface even for an authenticated admin request: \
         the data listener authenticates before it routes (fail closed), and an admin credential \
         is no data credential"
    );

    assert_eq!(get(admin_addr, "/healthz", None).await, 200);
    assert_eq!(get(data_addr, "/healthz", None).await, 200);
    served.stop().await;
    println!("{WITNESS}");
}
