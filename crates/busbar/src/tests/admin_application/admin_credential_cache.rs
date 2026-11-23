// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonValueTrait as _;

use busbar_contract::json;

use crate::test_common as common;

const AUDIENCE: &str = "api://admin-cache-flush";
/// The omitted instance's own issuer: a token it verifies is not the first position's (another
/// issuer is `NOT_MINE` there), so the admin walk reaches it.
const OMITTED_ISSUER: &str = "https://omitted-cache.e2e.invalid";

/// `POST /auth/cache/flush` is the instant revocation of the credential cache's allow window
/// (docs/admin-api.md): it drops the verified identities core's verdict cache holds for the named
/// identity provider's instance (every instance with no `module`), and answers how many it dropped.
/// The cached identities are the ones the actual admin chain verified over the served listener.
#[tokio::test]
async fn filtered_credential_flush_uses_actual_admin_and_data_caches() {
    const CHILD: &str = "BUSBAR_ADMIN_CACHE_FLUSH_CHILD";
    const WITNESS: &str =
        "actual root case filtered_credential_flush_uses_actual_admin_and_data_caches completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "filtered_credential_flush_uses_actual_admin_and_data_caches-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let oidc_path = common::plugins::token_verifier_cdylib_path()
        .expect("the freshly built actual OIDC product is required");
    let oidc_module = crate::root::test_plugins::native_image(&oidc_path).name;
    common::credentials::install_auth_plugin(&directory, &oidc_module, true);

    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        // The identity providers' key set is a loopback JWKS (docs/configuration.md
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
        "max_admin_scope": "full",
    });
    let mut omitted_settings = common::credentials::settings("api://omitted-cache");
    omitted_settings.insert("issuer".into(), OMITTED_ISSUER.into());
    document["identity-providers"]["omitted"] = json::json!({
        "module": oidc_module,
        "settings": omitted_settings,
        "max_admin_scope": "full",
    });
    document["auth"]["chain"] = json::json!(["test-scope-module"]);
    document["auth"]["admin_auth"] = json::json!(["test-scope-module", "omitted", operator]);
    document["auth"]["role_bindings"] = json::json!({
        "test-scope-module": { "admins": { "admin_scope": "full" }, "viewers": { "admin_scope": "read-only" } },
        "omitted": { "admins": { "admin_scope": "read-only" } },
    });
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        ),
    )
    .await;

    let target_token = common::credentials::token_for("cache-target", &["admins"], AUDIENCE);
    let omitted_token = common::credentials::token_with_claims(
        "cache-omitted",
        &["admins"],
        "api://omitted-cache",
        json::parse_foreign(
            &json::to_vec(&json::json!({ "iss": OMITTED_ISSUER })).expect("the claims are JSON"),
        )
        .expect("the claims read as the signer's"),
    );
    let viewer = common::credentials::token_for("cache-viewer", &["viewers"], AUDIENCE);

    let served = prepared.serve(app).await;
    let (addr, serving, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let flush = |token: &str, body: json::Value| {
        client
            .post(format!("http://{addr}/api/v1/admin/auth/cache/flush"))
            .header("authorization", format!("Bearer {token}"))
            .json(&body)
            .send()
    };
    let flushed = |answer: reqwest::Response| async move {
        assert_eq!(answer.status().as_u16(), 200, "the flush is answered");
        json::parse_value(&answer.bytes().await.unwrap()).unwrap()["flushed"]
            .as_u64()
            .expect("the flush answers how many entries it dropped")
    };

    // The omitted instance verifies its own caller (the first position passes the token on): one
    // identity cached on `omitted`. That caller is read-only, so it is refused the flush.
    let warm_omitted = || flush(&omitted_token, json::json!({"module":"omitted"}));
    assert_eq!(
        warm_omitted().await.unwrap().status().as_u16(),
        403,
        "the omitted instance identified its read-only caller"
    );
    // A read-only caller is verified (cached on `test-scope-module`), then refused the flush.
    assert_eq!(
        flush(&viewer, json::json!({"module":"test-scope-module"}))
            .await
            .unwrap()
            .status()
            .as_u16(),
        403,
        "a read-only caller cannot flush any cache"
    );

    // The caller's own identity is cached by its own request before the flush runs: the named
    // instance drops the viewer's and the caller's.
    assert_eq!(
        flushed(
            flush(&target_token, json::json!({"module":"test-scope-module"}))
                .await
                .unwrap()
        )
        .await,
        2,
        "the filtered flush drops exactly the named instance's cached identities"
    );
    assert_eq!(
        flushed(
            flush(&target_token, json::json!({"module":operator}))
                .await
                .unwrap()
        )
        .await,
        0,
        "the operator instance verified no credential here"
    );
    assert_eq!(
        flushed(
            flush(&target_token, json::json!({"module":"not-configured"}))
                .await
                .unwrap()
        )
        .await,
        0,
        "a module no instance answers flushes nothing"
    );
    assert_eq!(
        flushed(
            flush(&target_token, json::json!({"module":"omitted"}))
                .await
                .unwrap()
        )
        .await,
        1,
        "the filtered flushes did not touch the omitted real admin instance"
    );

    // Cache `omitted`'s caller again; the unfiltered flush reaches every instance.
    assert_eq!(
        warm_omitted().await.unwrap().status().as_u16(),
        403,
        "the omitted instance identified its read-only caller again"
    );
    assert_eq!(
        flushed(flush(&target_token, json::json!({})).await.unwrap()).await,
        2,
        "the unfiltered flush reached both instances (the caller's own and the omitted one)"
    );
    assert_eq!(
        flushed(flush(&target_token, json::json!({})).await.unwrap()).await,
        1,
        "only the caller's own identity, verified again by this request, was cached anew"
    );
    assert_eq!(
        flush(&target_token, json::json!({"module":7}))
            .await
            .unwrap()
            .status()
            .as_u16(),
        400
    );
    serving.abort();
    println!("{WITNESS}");
}
