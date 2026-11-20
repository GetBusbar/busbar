// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonValueTrait as _;

use busbar_contract::json;

#[tokio::test(flavor = "current_thread")]
async fn inspect_plugin_still_refuses_a_bad_candidate_in_the_envelope() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_A92E3B6FE44D";
    const WITNESS: &str =
        "actual root case inspect_plugin_still_refuses_a_bad_candidate_in_the_envelope completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) =
        crate::distribution::rig::actual_store("inspect-plugin-envelope-actual-store");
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
    let mut document = json::json!({
        "providers": {},
        "models": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        ),
    )
    .await;
    use busbar_kernel::admission::PluginAdmission as _;
    let expected_refusal = match crate::root::admission::ADMISSION
        .inspect(b"not a tarball at all", &app.plugins_cfg)
    {
        Err(busbar_kernel::admission::Refusal::Validation(reason)) => reason,
        _ => panic!("the real root must refuse the malformed tarball"),
    };
    assert!(expected_refusal.starts_with("invalid plugin tarball:"));
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    use base64::Engine as _;
    let resp = client
        .post(format!("http://{addr}/api/v1/admin/plugins/inspect"))
        .header("authorization", "Bearer admintok")
        .json(&json::json!({
            "file": "candidate.tar.gz",
            "tarball_b64": base64::engine::general_purpose::STANDARD.encode(b"not a tarball at all"),
        }))
        .send().await.unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let ct = resp.headers()[reqwest::header::CONTENT_TYPE]
        .to_str()
        .unwrap()
        .to_string();
    let body = json::parse_value(&resp.bytes().await.unwrap()).unwrap();
    assert!(ct.starts_with("application/json"), "{ct}");
    assert_eq!(body["error"]["code"], "invalid_request");
    assert_eq!(body["error"]["message"], expected_refusal, "{body}");

    let resp = client
        .post(format!("http://{addr}/api/v1/admin/plugins/inspect"))
        .header("authorization", "Bearer admintok")
        .json(&json::json!({"file":"x.tar.gz", "tarball_b64":"%%%"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let body = json::parse_value(&resp.bytes().await.unwrap()).unwrap();
    assert_eq!(body["error"]["code"], "invalid_request");
    handle.abort();
    println!("{WITNESS}");
}
