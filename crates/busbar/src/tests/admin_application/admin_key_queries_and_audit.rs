// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonContainerTrait as _;
use busbar_contract::json::{self, JsonValueTrait as _};

use busbar_kernel::governance::NewKeySpec;

#[tokio::test]
async fn test_admin_v1_list_keys_filters() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_D72F3360F7B7";
    const WITNESS: &str = "actual root case test_admin_v1_list_keys_filters completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) =
        crate::distribution::rig::actual_store("test_admin_v1_list_keys_filters-actual-store");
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
    let gov = app.governance.as_ref().expect("actual governance").clone();
    let (minted, _secret) = gov
        .mint_signed_async(
            NewKeySpec {
                name: "filter-probe".to_string(),
                group: None,
                labels: Default::default(),
                ..Default::default()
            },
            busbar_kernel::store::now() + 86_400,
            busbar_kernel::store::now(),
        )
        .await
        .unwrap();
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let get = |query: String| {
        let url = format!("http://{addr}/api/v1/admin/keys{query}");
        let client = client.clone();
        async move {
            json::parse_value(
                &client
                    .get(url)
                    .header("authorization", "Bearer admintok")
                    .send()
                    .await
                    .unwrap()
                    .bytes()
                    .await
                    .unwrap(),
            )
            .unwrap()
        }
    };

    let by_prefix = get(format!("?prefix={}", minted.id)).await;
    let keys = by_prefix["items"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0]["id"], minted.id);

    let none = get("?prefix=vk_does_not_exist".into()).await;
    assert_eq!(none["items"].as_array().unwrap().len(), 0);

    let enabled = get("?enabled=true".into()).await;
    assert!(enabled["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|k| k["id"] == minted.id));

    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_list_keys_group_filter() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_A2D311314BE4";
    const WITNESS: &str = "actual root case test_admin_v1_list_keys_group_filter completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) =
        crate::distribution::rig::actual_store("test_admin_v1_list_keys_group_filter-actual-store");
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
    let gov = app.governance.as_ref().expect("actual governance").clone();
    let mint = async |name: &str, group: Option<&str>| {
        gov.mint_signed_async(
            NewKeySpec {
                name: name.to_string(),
                group: group.map(String::from),
                labels: Default::default(),
                ..Default::default()
            },
            busbar_kernel::store::now() + 86_400,
            busbar_kernel::store::now(),
        )
        .await
        .unwrap()
        .0
    };

    let alpha = mint("alpha-key", Some("alpha")).await;
    let _beta = mint("beta-key", Some("beta")).await;
    let _loose = mint("groupless-key", None).await;
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let get = |query: String| {
        let url = format!("http://{addr}/api/v1/admin/keys{query}");
        let client = client.clone();
        async move {
            json::parse_value(
                &client
                    .get(url)
                    .header("authorization", "Bearer admintok")
                    .send()
                    .await
                    .unwrap()
                    .bytes()
                    .await
                    .unwrap(),
            )
            .unwrap()
        }
    };

    let by_group = get("?group=alpha".into()).await;
    let items = by_group["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "only the alpha-bound key: {by_group}");
    assert_eq!(items[0]["id"], alpha.id);
    assert_eq!(items[0]["group"], "alpha");

    let ghost = client
        .get(format!("http://{addr}/api/v1/admin/keys?group=ghost"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(
        ghost.status().as_u16(),
        200,
        "a nonexistent group filter is a valid empty read, not an error"
    );
    let ghost = json::parse_value(&ghost.bytes().await.unwrap()).unwrap();
    assert_eq!(ghost["items"].as_array().unwrap().len(), 0);

    let patched = client
        .patch(format!("http://{addr}/api/v1/admin/keys/{}", alpha.id))
        .header("authorization", "Bearer admintok")
        .json(&json::json!({"enabled": false}))
        .send()
        .await
        .unwrap();
    assert_eq!(patched.status().as_u16(), 200, "disable the alpha key");
    let on = get("?group=alpha&enabled=true".into()).await;
    assert_eq!(
        on["items"].as_array().unwrap().len(),
        0,
        "the (disabled) alpha key drops out of enabled=true: {on}"
    );
    let off = get("?group=alpha&enabled=false".into()).await;
    let off_items = off["items"].as_array().unwrap();
    assert_eq!(off_items.len(), 1, "and shows under enabled=false: {off}");
    assert_eq!(off_items[0]["id"], alpha.id);

    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_key_rotate_and_pagination() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_11D7FFF23125";
    const WITNESS: &str = "actual root case test_admin_v1_key_rotate_and_pagination completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_key_rotate_and_pagination-actual-store",
    );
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
    let gov = app.governance.as_ref().expect("actual governance").clone();
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let admin = |req: reqwest::RequestBuilder| {
        req.header("authorization", "Bearer admintok")
            .header("content-type", "application/json")
    };

    let mut ids = Vec::new();
    for n in ["ka", "kb", "kc"] {
        let created = json::parse_value(
            &admin(client.post(format!("http://{addr}/api/v1/admin/keys")))
                .body(json::json!({"name": n}).to_string())
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(
            created["token"]
                .as_str()
                .is_some_and(|t| t.starts_with("bbk_")),
            "mint returns a signed token: {created}"
        );
        ids.push(created["id"].as_str().unwrap().to_string());
    }

    let p1 = json::parse_value(
        &admin(client.get(format!("http://{addr}/api/v1/admin/keys?limit=2")))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(p1["items"].as_array().unwrap().len(), 2);
    let cursor = p1["next_cursor"]
        .as_str()
        .expect("more rows remain -> a next_cursor is present");
    let p2 = json::parse_value(
        &admin(client.get(format!(
            "http://{addr}/api/v1/admin/keys?limit=2&cursor={cursor}"
        )))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(p2["items"].as_array().unwrap().len(), 1);
    assert!(
        p2["next_cursor"].is_null(),
        "last page has no next_cursor: {p2}"
    );
    let mut seen: Vec<String> = p1["items"]
        .as_array()
        .unwrap()
        .iter()
        .chain(p2["items"].as_array().unwrap())
        .map(|k| k["id"].as_str().unwrap().to_string())
        .collect();
    seen.sort();
    let mut expected = ids.clone();
    expected.sort();
    assert_eq!(seen, expected, "pages cover every fixture key exactly once");

    let bad = admin(client.get(format!("http://{addr}/api/v1/admin/keys?cursor=notacursor")))
        .send()
        .await
        .unwrap();
    assert_eq!(
        bad.status().as_u16(),
        400,
        "malformed cursor is invalid_request"
    );
    assert_eq!(
        json::parse_value(&bad.bytes().await.unwrap()).unwrap()["error"]["code"],
        "invalid_request"
    );

    let id = ids[0].clone();
    let rotated = json::parse_value(
        &admin(client.post(format!("http://{addr}/api/v1/admin/keys/{id}/rotate")))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rotated["id"], id.as_str(), "id is stable across rotation");
    let new_token = rotated["token"].as_str().unwrap().to_string();
    assert!(new_token.starts_with("bbk_"), "a re-minted signed token");
    assert!(
        rotated["secret"].is_null(),
        "rotation must not arm a legacy bearer secret on a signed-token key"
    );
    assert!(
        gov.verify_token(&new_token, busbar_kernel::store::now(), None)
            .is_some(),
        "the re-minted token authenticates"
    );

    let missing = admin(client.post(format!("http://{addr}/api/v1/admin/keys/vk_nope/rotate")))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status().as_u16(), 404);

    handle.abort();
    println!("{WITNESS}");
}

/// I26: an audience-bound key stays audience-bound across rotation. The key is minted through the
/// admin API with an audience and rotated through the admin API; the rotated token is refused by
/// the unbound data-plane check (expected audience `None`, what every unbound route and the native
/// data chain verify with) and admitted only at its own audience, exactly as the resource mount
/// verifies (`native_keys.rs`, the route's audience). The old token is refused everywhere. A key
/// minted without an audience still rotates to a plain token.
#[tokio::test]
async fn test_admin_v1_rotate_keeps_the_key_audience() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_KEY_AUD_I26_ROTATE";
    const WITNESS: &str = "actual root case test_admin_v1_rotate_keeps_the_key_audience completed";
    const AUDIENCE: &str = "https://busbar.example.com/rpc";
    const OTHER: &str = "https://busbar.example.com/other";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_rotate_keeps_the_key_audience-actual-store",
    );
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
    let gov = app.governance.as_ref().expect("actual governance").clone();
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let admin = |req: reqwest::RequestBuilder| {
        req.header("authorization", "Bearer admintok")
            .header("content-type", "application/json")
    };
    let call =
        async |req: reqwest::RequestBuilder, body: Option<json::Value>| -> (u16, json::Value) {
            let req = admin(req);
            let req = match body {
                Some(body) => req.body(body.to_string()),
                None => req,
            };
            let response = req.send().await.expect("the admin API answers");
            let status = response.status().as_u16();
            let bytes = response.bytes().await.expect("the admin API body reads");
            (
                status,
                json::parse_value(&bytes).expect("the admin API answers JSON"),
            )
        };
    let token_of = |body: &json::Value| -> String {
        body["token"]
            .as_str()
            .unwrap_or_else(|| panic!("the admin API returns a signed token: {body}"))
            .to_owned()
    };
    // Admission as the gateway decides it: `None` is every unbound data route, `Some` a mount.
    let admits = |token: &str, audience: Option<&str>| {
        gov.verify_token(token, busbar_kernel::store::now(), audience)
            .is_some()
    };

    let (status, bound) = call(
        client.post(format!("http://{addr}/api/v1/admin/keys")),
        Some(json::json!({ "name": "aud-bound", "audience": AUDIENCE })),
    )
    .await;
    assert_eq!(status, 201, "the audience-bound mint succeeds: {bound}");
    let bound_id = bound["id"]
        .as_str()
        .expect("the minted key has an id")
        .to_owned();
    let old = token_of(&bound);
    assert!(
        admits(&old, Some(AUDIENCE)) && !admits(&old, None),
        "precondition: the minted token is bound to its audience"
    );

    let (status, rotated) = call(
        client.post(format!("http://{addr}/api/v1/admin/keys/{bound_id}/rotate")),
        None,
    )
    .await;
    assert_eq!(status, 200, "the rotation succeeds: {rotated}");
    assert_eq!(
        rotated["id"],
        bound_id.as_str(),
        "id is stable across rotation"
    );
    let new = token_of(&rotated);
    assert!(
        !admits(&new, None),
        "the rotated token of an audience-bound key is refused on an unbound data route"
    );
    assert!(
        admits(&new, Some(AUDIENCE)),
        "the rotated token of an audience-bound key is admitted at its own mount"
    );
    assert!(
        !admits(&new, Some(OTHER)),
        "the rotated token is refused at another audience's mount"
    );
    for audience in [None, Some(AUDIENCE), Some(OTHER)] {
        assert!(
            !admits(&old, audience),
            "the pre-rotation token is refused everywhere after rotation ({audience:?})"
        );
    }

    let (status, plain) = call(
        client.post(format!("http://{addr}/api/v1/admin/keys")),
        Some(json::json!({ "name": "aud-free" })),
    )
    .await;
    assert_eq!(status, 201, "the plain mint succeeds: {plain}");
    let plain_id = plain["id"]
        .as_str()
        .expect("the minted key has an id")
        .to_owned();
    let (status, rotated) = call(
        client.post(format!("http://{addr}/api/v1/admin/keys/{plain_id}/rotate")),
        None,
    )
    .await;
    assert_eq!(status, 200, "the plain rotation succeeds: {rotated}");
    let plain_new = token_of(&rotated);
    assert!(
        admits(&plain_new, None),
        "a key minted without an audience rotates to a plain token the data plane admits"
    );
    assert!(
        !admits(&plain_new, Some(AUDIENCE)),
        "a plain key's rotated token carries no audience"
    );

    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_hook_mutation_404_is_audited() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_6BEC2FDFC1D5";
    const WITNESS: &str = "actual root case test_admin_v1_hook_mutation_404_is_audited completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_hook_mutation_404_is_audited-actual-store",
    );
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
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let put_name = "ghost_put_hook_q3";
    let patch_name = "ghost_patch_hook_q3";

    let put_resp = client
        .put(format!("http://{addr}/api/v1/admin/hooks/{put_name}"))
        .header("authorization", "Bearer admintok")
        .header("content-type", "application/json")
        .body(json::json!({"config": {"kind": "tap", "module": "test-hook"}}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(put_resp.status(), 404, "PUT on an unknown hook is a 404");

    let patch_resp = client
        .patch(format!(
            "http://{addr}/api/v1/admin/hooks/{patch_name}/settings"
        ))
        .header("authorization", "Bearer admintok")
        .header("content-type", "application/json")
        .body(json::json!({"settings": {"k": "v"}}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(
        patch_resp.status(),
        404,
        "PATCH on an unknown hook is a 404"
    );

    for (name, action) in [(put_name, "hook.replace"), (patch_name, "hook.settings")] {
        let filtered = json::parse_value(
            &client
                .get(format!(
                    "http://{addr}/api/v1/admin/audit?resource=hook:{name}"
                ))
                .header("authorization", "Bearer admintok")
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap(),
        )
        .unwrap();
        let entry = filtered["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["resource"] == format!("hook:{name}"))
            .unwrap_or_else(|| panic!("the {action} 404 must be recorded in the audit log"));
        assert_eq!(entry["action"], action);
        assert_eq!(
            entry["outcome"], "rejected",
            "the unknown-name 404 is a rejected mutation, audited"
        );
    }

    handle.abort();
    println!("{WITNESS}");
}

/// ADMIN-CURSOR-BOUND: on a served root, a list cursor is bound to its list and its filters, a key
/// walk stays exact while a key is minted between pages, and `limit` has one rule on every list.
#[tokio::test]
async fn test_admin_v1_list_cursors_are_bound_and_limits_strict() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_C0B5A7E1D2F4";
    const WITNESS: &str =
        "actual root case test_admin_v1_list_cursors_are_bound_and_limits_strict completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_list_cursors_are_bound_and_limits_strict-actual-store",
    );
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
        "groups": { "g0": {}, "g2": {}, "g4": {} },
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
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let get = async |path: &str| -> (u16, json::Value) {
        let response = client
            .get(format!("http://{addr}/api/v1/admin{path}"))
            .header("authorization", "Bearer admintok")
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let body = json::parse_value(&response.bytes().await.unwrap()).unwrap_or_default();
        (status, body)
    };
    let post = async |path: &str, body: json::Value| -> (u16, json::Value) {
        let response = client
            .post(format!("http://{addr}/api/v1/admin{path}"))
            .header("authorization", "Bearer admintok")
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let body = json::parse_value(&response.bytes().await.unwrap()).unwrap_or_default();
        (status, body)
    };
    let names = |page: &json::Value, member: &str| -> Vec<String> {
        page["items"]
            .as_array()
            .unwrap_or_else(|| panic!("a page of items: {page}"))
            .iter()
            .map(|row| row[member].as_str().unwrap_or_default().to_string())
            .collect()
    };
    let refused = |answer: &(u16, json::Value), reason: &str, what: &str| {
        assert_eq!(answer.0, 400, "{what}: {}", answer.1);
        assert_eq!(answer.1["error"]["code"], "invalid_request", "{what}");
        assert_eq!(answer.1["error"]["reason"], reason, "{what}: {}", answer.1);
    };

    // Groups: a keyset walk over the base groups. (An API group write needs a disk base, which this
    // root does not have: the walk with rows inserted between pages is the keys walk below.)
    let (status, p1) = get("/groups?limit=2").await;
    assert_eq!(status, 200, "{p1}");
    assert_eq!(names(&p1, "name"), ["g0", "g2"]);
    let c1 = p1["next_cursor"]
        .as_str()
        .expect("more groups remain")
        .to_string();
    assert!(c1.starts_with("k1.groups."), "a keyset cursor: {c1}");
    let (status, p2) = get(&format!("/groups?limit=2&cursor={c1}")).await;
    assert_eq!(status, 200, "{p2}");
    assert_eq!(names(&p2, "name"), ["g4"]);
    assert!(p2["next_cursor"].is_null(), "{p2}");

    // A `/groups` cursor is refused by every other list.
    for list in [
        "/keys",
        "/hooks",
        "/audit",
        "/config/versions",
        "/plugins?type=auth",
        "/kinds",
        "/trust",
    ] {
        let sep = if list.contains('?') { '&' } else { '?' };
        refused(
            &get(&format!("{list}{sep}cursor={c1}")).await,
            "cursor_mismatch",
            &format!("a /groups cursor sent to {list}"),
        );
    }

    // Keys: a walk with a key minted between pages, and a cursor reused under another filter.
    let mut minted = Vec::new();
    for name in ["ka", "kb", "kc"] {
        let (status, body) = post("/keys", json::json!({"name": name})).await;
        assert_eq!(status, 201, "mint {name}: {body}");
        minted.push(body["id"].as_str().unwrap().to_string());
    }
    let (status, k1) = get("/keys?limit=1").await;
    assert_eq!(status, 200, "{k1}");
    let ck = k1["next_cursor"]
        .as_str()
        .expect("more keys remain")
        .to_string();
    refused(
        &get(&format!("/keys?limit=1&enabled=true&cursor={ck}")).await,
        "cursor_mismatch",
        "a /keys cursor reused with another filter",
    );
    refused(
        &get(&format!("/groups?cursor={ck}")).await,
        "cursor_mismatch",
        "a /keys cursor sent to /groups",
    );
    let (status, late) = post("/keys", json::json!({"name": "kd"})).await;
    assert_eq!(status, 201, "mint kd: {late}");
    let mut walked = names(&k1, "id");
    let mut cursor = Some(ck);
    for _ in 0..4 {
        let Some(c) = cursor.take() else { break };
        let (status, page) = get(&format!("/keys?limit=1&cursor={c}")).await;
        assert_eq!(status, 200, "{page}");
        walked.extend(names(&page, "id"));
        cursor = page["next_cursor"].as_str().map(str::to_string);
        assert_ne!(
            cursor.as_deref(),
            Some(c.as_str()),
            "the key cursor advances"
        );
        assert!(
            walked.len() <= 4,
            "the walk visits at most four keys: {walked:?}"
        );
    }
    assert!(
        cursor.is_none(),
        "the walk must end within four continuations"
    );
    let mut unique = walked.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(
        unique.len(),
        walked.len(),
        "no key served twice: {walked:?}"
    );
    for id in &minted {
        assert!(
            walked.contains(id),
            "{id} was there when the walk began: {walked:?}"
        );
    }

    // Audit: a cursor reused under another filter.
    let (status, a1) = get("/audit?limit=1").await;
    assert_eq!(status, 200, "{a1}");
    let ca = a1["next_cursor"]
        .as_str()
        .expect("more audit rows remain")
        .to_string();
    assert_eq!(get(&format!("/audit?limit=1&cursor={ca}")).await.0, 200);
    refused(
        &get(&format!("/audit?limit=1&action=group&cursor={ca}")).await,
        "cursor_mismatch",
        "an /audit cursor reused with another filter",
    );

    // One `limit` rule: a value that is not a decimal integer is refused on every list.
    for list in [
        "/keys",
        "/groups",
        "/hooks",
        "/audit",
        "/config/versions",
        "/plugins?type=auth",
        "/kinds",
        "/trust",
    ] {
        let sep = if list.contains('?') { '&' } else { '?' };
        for bad in ["abc", "-1", "2.5"] {
            refused(
                &get(&format!("{list}{sep}limit={bad}")).await,
                "invalid_query_value",
                &format!("{list} limit={bad}"),
            );
        }
    }
    handle.abort();
    println!("{WITNESS}");
}

/// A2-ADMIN-VIEW: the key view shows `aud`. An audience-bound key's view (mint answer, `GET
/// /keys/{id}`, and its entry of `GET /keys`) carries `aud`; a plain key's view omits the member
/// altogether (absent, not `null`). `PATCH` may neither set nor clear it, and the view is the same
/// after the refused patches. The view carries no delegate field: a delegate is a token, not a key.
#[tokio::test]
async fn test_admin_v1_key_view_shows_the_key_audience() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_A2_ADMIN_VIEW_AUD";
    const WITNESS: &str =
        "actual root case test_admin_v1_key_view_shows_the_key_audience completed";
    const AUDIENCE: &str = "https://busbar.example.com/rpc";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_key_view_shows_the_key_audience-actual-store",
    );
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
    let served = prepared.serve(app).await;
    let (addr, handle, _book) = served.into_parts();
    let client = reqwest::Client::new();
    let call =
        async |req: reqwest::RequestBuilder, body: Option<json::Value>| -> (u16, json::Value) {
            let req = req
                .header("authorization", "Bearer admintok")
                .header("content-type", "application/json");
            let req = match body {
                Some(body) => req.body(body.to_string()),
                None => req,
            };
            let response = req.send().await.expect("the admin API answers");
            let status = response.status().as_u16();
            let bytes = response.bytes().await.expect("the admin API body reads");
            (
                status,
                json::parse_value(&bytes).expect("the admin API answers JSON"),
            )
        };
    let keys = format!("http://{addr}/api/v1/admin/keys");

    let (status, bound) = call(
        client.post(&keys),
        Some(json::json!({ "name": "aud-bound", "audience": AUDIENCE })),
    )
    .await;
    assert_eq!(status, 201, "the audience-bound mint succeeds: {bound}");
    let bound_id = bound["id"].as_str().expect("a minted id").to_owned();
    let (status, plain) = call(
        client.post(&keys),
        Some(json::json!({ "name": "aud-free" })),
    )
    .await;
    assert_eq!(status, 201, "the plain mint succeeds: {plain}");
    let plain_id = plain["id"].as_str().expect("a minted id").to_owned();

    assert_eq!(
        bound["aud"], AUDIENCE,
        "the mint answer carries aud: {bound}"
    );
    assert!(
        plain.get("aud").is_none(),
        "a plain key's mint answer omits aud: {plain}"
    );

    let (status, bound_view) = call(client.get(format!("{keys}/{bound_id}")), None).await;
    assert_eq!(status, 200, "GET of the bound key: {bound_view}");
    assert_eq!(
        bound_view["aud"], AUDIENCE,
        "an audience-bound key's view carries aud: {bound_view}"
    );
    let (status, plain_view) = call(client.get(format!("{keys}/{plain_id}")), None).await;
    assert_eq!(status, 200, "GET of the plain key: {plain_view}");
    assert!(
        plain_view.get("aud").is_none(),
        "a plain key's view omits aud, not null: {plain_view}"
    );

    let (status, listed) = call(client.get(&keys), None).await;
    assert_eq!(status, 200, "GET /keys: {listed}");
    let entry = |id: &str| -> json::Value {
        listed["items"]
            .as_array()
            .unwrap_or_else(|| panic!("the key list has items: {listed}"))
            .iter()
            .find(|k| k["id"] == id)
            .unwrap_or_else(|| panic!("key {id} is listed: {listed}"))
            .clone()
    };
    assert_eq!(
        entry(&bound_id)["aud"],
        AUDIENCE,
        "the list entry carries aud"
    );
    assert!(
        entry(&plain_id).get("aud").is_none(),
        "the plain key's list entry omits aud"
    );

    for (id, body) in [
        (&plain_id, json::json!({ "aud": AUDIENCE })),
        (&bound_id, json::json!({ "aud": null })),
        (
            &bound_id,
            json::json!({ "aud": "https://busbar.example.com/other" }),
        ),
    ] {
        let (status, refused) =
            call(client.patch(format!("{keys}/{id}")), Some(body.clone())).await;
        assert_eq!(status, 400, "PATCH {body} is refused: {refused}");
    }
    let (_, bound_after) = call(client.get(format!("{keys}/{bound_id}")), None).await;
    assert_eq!(
        bound_after.to_string(),
        bound_view.to_string(),
        "the refused patches changed nothing"
    );
    let (_, plain_after) = call(client.get(format!("{keys}/{plain_id}")), None).await;
    assert_eq!(
        plain_after.to_string(),
        plain_view.to_string(),
        "the refused patches changed nothing"
    );

    for view in [&bound_view, &plain_view] {
        for field in ["delegated_from", "depth", "ceiling", "delegate"] {
            assert!(
                view.get(field).is_none(),
                "a key view carries no delegate field `{field}`: {view}"
            );
        }
    }

    handle.abort();
    println!("{WITNESS}");
}
