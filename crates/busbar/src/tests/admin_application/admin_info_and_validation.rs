// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonContainerTrait as _;
use busbar_contract::json::{self, JsonValueTrait as _};

#[tokio::test]
async fn test_admin_v1_info_reports_version_features_and_topology() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_ECF98D34EBFD";
    const WITNESS: &str =
        "actual root case test_admin_v1_info_reports_version_features_and_topology completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_info_reports_version_features_and_topology-actual-store",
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
    let (addr, handle, _book) =
        crate::distribution::rig::actual_root(document, &directory, &module).await;
    let client = reqwest::Client::new();
    let unauth = client
        .get(format!("http://{addr}/api/v1/admin/info"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        unauth.status().as_u16(),
        401,
        "v1/info must be admin-guarded"
    );

    let resp = client
        .get(format!("http://{addr}/api/v1/admin/info"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let body = json::parse_value(&resp.bytes().await.unwrap()).unwrap();
    assert_eq!(
        body["version"].as_str(),
        Some(env!("CARGO_PKG_VERSION")),
        "info must report the build version"
    );

    assert!(
        body.get("config_persistence").is_none(),
        "config_persistence moved to the core/durability state store.persistence (section 10.1): {body:?}"
    );
    let durability = client
        .get(format!(
            "http://{addr}/api/v1/admin/kinds/core/instances/durability"
        ))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    assert_eq!(durability.status().as_u16(), 200);
    let durability = json::parse_value(&durability.bytes().await.unwrap()).unwrap();
    assert_eq!(
        durability["state"],
        json::json!({"store": {"persistence": true}}),
        "whether API config changes survive restart is the core/durability state: {durability:?}"
    );
    assert_eq!(
        durability["state_schema"]["properties"]["store"]["properties"]["persistence"]["type"],
        "boolean",
        "core/durability states its own state schema: {durability:?}"
    );
    assert_eq!(
        body["warnings"],
        json::json!([]),
        "a boot without --config-only carries no overlay_ignored warning"
    );

    let deployment_id = body["deployment_id"].as_str().expect("deployment_id");
    assert!(
        deployment_id
            .strip_prefix("dep_")
            .is_some_and(|h| h.len() == 32
                && h.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))),
        "deployment_id is dep_ + 32 lowercase hex: {deployment_id}"
    );
    let node_id = body["node_id"].as_str().expect("node_id");
    assert!(
        node_id.strip_prefix("node_").is_some_and(|h| h.len() == 16
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))),
        "node_id is node_ + 16 lowercase hex: {node_id}"
    );

    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_auth_read() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_024DA465EEE4";
    const WITNESS: &str = "actual root case test_admin_v1_auth_read completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) =
        crate::distribution::rig::actual_store("test_admin_v1_auth_read-actual-store");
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
    let (addr, handle, _book) =
        crate::distribution::rig::actual_root(document, &directory, &module).await;
    let client = reqwest::Client::new();
    let body = client
        .get(format!("http://{addr}/api/v1/admin/auth"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let body = json::parse_value(&body).unwrap();
    assert_eq!(body["chain"], json::json!([]));
    assert_eq!(body["open"], true, "no explicit chain → open front door");
    assert_eq!(body["upstream_credentials"], "own");

    assert!(body.get("client_tokens").is_none());

    handle.abort();
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_malformed_body_returns_generic_400_no_input_fragment() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_B4C1C47A3742";
    const WITNESS: &str = "actual root case test_admin_malformed_body_returns_generic_400_no_input_fragment completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_malformed_body_returns_generic_400_no_input_fragment-actual-store",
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
    let (addr, handle, _book) =
        crate::distribution::rig::actual_root(document, &directory, &module).await;
    let client = reqwest::Client::new();
    let secret_fragment = "SUPER_SECRET_AWS_KEY_abc123";
    let malformed = format!(r#"{{"name": "k", "secret_access_key": "{secret_fragment}" "#);

    for path in ["/api/v1/admin/keys", "/api/v1/admin/keys/some-id"] {
        let req = if path == "/api/v1/admin/keys" {
            client.post(format!("http://{addr}{path}"))
        } else {
            client.patch(format!("http://{addr}{path}"))
        };
        let resp = req
            .header("authorization", "Bearer admintok")
            .header("content-type", busbar_contract::protocol::APPLICATION_JSON)
            .body(malformed.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            400,
            "malformed body on {path} must be 400"
        );
        let text = resp.text().await.unwrap();
        assert!(
            !text.contains(secret_fragment),
            "the 400 body on {path} must NOT echo any input fragment; got {text}"
        );

        assert!(
            !text.contains("expected")
                && !text.contains("column")
                && !text.contains("EOF")
                && !text.contains("line"),
            "the 400 body on {path} must NOT contain serde error text; got {text}"
        );
        let body = json::parse_value(text.as_bytes()).unwrap();
        assert_eq!(
            body["error"]["message"], "invalid JSON",
            "the 400 body on {path} must be the generic envelope; got {text}"
        );
        assert_eq!(
            body["error"]["code"],
            "invalid_request", // frozen v1 envelope: keys speak the SAME code enum
            "the 400 error code must be invalid_request; got {text}"
        );
    }

    handle.abort();
    println!("{WITNESS}");
}

/// One authenticated admin GET: the status and the parsed body.
async fn admin_read(
    client: &reqwest::Client,
    addr: std::net::SocketAddr,
    path: &str,
) -> (u16, json::Value) {
    let resp = client
        .get(format!("http://{addr}/api/v1/admin{path}"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let body = json::parse_value(&resp.bytes().await.unwrap()).unwrap();
    (status, body)
}

/// ADMIN-API-1.6-ONE-MODEL r2 §10.1 (#317, review B N1): `/info` is node identity (no topology,
/// no process-local counters) plus the admin API revision and the compiled-in `build` proof
/// restored beside it, and the Store's node lease rows are the `core/process` view `nodes`, read
/// with `kinds:read`.
#[tokio::test]
async fn info_is_node_identity_and_nodes_are_a_process_view() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_3F17A0C2D9B4";
    const WITNESS: &str =
        "actual root case info_is_node_identity_and_nodes_are_a_process_view completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "info_is_node_identity_and_nodes_are_a_process_view-actual-store",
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
    let (addr, handle, _book) =
        crate::distribution::rig::actual_root(document, &directory, &module).await;
    let client = reqwest::Client::new();

    let (status, info) = admin_read(&client, addr, "/info").await;
    assert_eq!(status, 200, "{info:?}");
    let mut members: Vec<String> = info
        .as_object()
        .expect("/info is an object")
        .iter()
        .map(|(name, _)| name.to_owned())
        .collect();
    members.sort();
    assert_eq!(
        members,
        [
            "api_revision",
            "build",
            "config_digest",
            "config_generation",
            "crypto",
            "deployment_id",
            "engine_identity",
            "incarnation",
            "node_id",
            "readiness",
            "started_at_ms",
            "version",
            "warnings",
        ],
        "/info is node identity, its proof under the configured signing key, the API revision \
         and the build proof: {info:?}"
    );
    assert_eq!(
        info["api_revision"].as_u64(),
        Some(u64::from(
            busbar_core_admin::v1::contract::ADMIN_API_REVISION
        )),
        "/info states the admin API revision this engine serves: {info:?}"
    );
    let auth_modules: Vec<&str> = info["build"]["auth_modules"]
        .as_array()
        .expect("build.auth_modules is an array")
        .iter()
        .map(|module| {
            module
                .as_str()
                .expect("each build.auth_modules entry is a string")
        })
        .collect();
    assert_eq!(
        auth_modules.first().copied(),
        Some(busbar_kernel::config::KEYS_MODULE),
        "the built-in keys module is always compiled in: {info:?}"
    );
    assert!(
        info["build"]["hook_plugins"].is_array(),
        "build.hook_plugins is the linked hook rows: {info:?}"
    );
    assert_eq!(info["build"]["weighted_floor"], true, "{info:?}");
    assert!(
        info["readiness"]["ready"].is_boolean() && info["readiness"]["reasons"].is_array(),
        "readiness is {{ready, reasons[]}} from the inputs /readyz judges: {info:?}"
    );
    assert_eq!(
        info["warnings"],
        json::json!([]),
        "a normal boot carries no warning"
    );
    let incarnation = info["incarnation"].as_str().expect("incarnation");
    assert!(
        incarnation.len() == 32
            && incarnation
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "incarnation is the 128-bit process generation, 32 lowercase hex: {incarnation}"
    );
    let started_at_ms = info["started_at_ms"].as_u64().expect("started_at_ms");
    assert!(
        started_at_ms >= 1_600_000_000_000,
        "started_at_ms is epoch milliseconds: {started_at_ms}"
    );
    let node_id = info["node_id"].as_str().expect("node_id").to_owned();

    let (status, process) = admin_read(&client, addr, "/kinds/core/instances/process").await;
    assert_eq!(status, 200, "{process:?}");
    assert!(
        process["views"]
            .as_array()
            .is_some_and(|views| views.iter().any(|v| v["view"] == "nodes")),
        "core/process offers the view `nodes`: {process:?}"
    );
    let (status, view) =
        admin_read(&client, addr, "/kinds/core/instances/process/views/nodes").await;
    assert_eq!(status, 200, "{view:?}");
    let fields: Vec<String> = view["fields"]
        .as_array()
        .expect("fields")
        .iter()
        .map(|f| f["name"].as_str().unwrap_or_default().to_owned())
        .collect();
    assert_eq!(
        fields,
        [
            "node_id",
            "role",
            "state",
            "started_at_ms",
            "last_seen_at_ms"
        ],
        "{view:?}"
    );
    let rows = view["rows"].as_array().expect("rows").to_vec();
    let own = rows
        .iter()
        .find(|row| row[0] == node_id.as_str())
        .expect("the view lists this process's own lease row");
    assert_eq!(own[1], "writer");
    assert_eq!(own[2], "live");
    let started = own[3].as_u64().expect("started_at_ms");
    let seen = own[4].as_u64().expect("last_seen_at_ms");
    assert!(
        started >= 1_600_000_000_000 && started <= seen,
        "lease times are epoch milliseconds, start before last seen: {own:?}"
    );

    handle.abort();
    println!("{WITNESS}");
}

/// `/info.build` names the image this process runs and what its plugins directory admitted: on
/// Linux `executable_sha256` is the SHA-256 of `/proc/self/exe`, the very image serving the read (this
/// isolated child), and elsewhere it is absent (a path is no measurement of the running image);
/// `arch` is the compile target's; `plugins_loaded` lists every directory-admitted row sorted by
/// `file`, the staged Store archive once, with the SHA-256 of its exact bytes.
#[tokio::test]
async fn info_build_names_the_running_image_and_the_loaded_plugins() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_7C2E9B41D0A6";
    const WITNESS: &str =
        "actual root case info_build_names_the_running_image_and_the_loaded_plugins completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "info_build_names_the_running_image_and_the_loaded_plugins-actual-store",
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
    let (addr, handle, _book) =
        crate::distribution::rig::actual_root(document, &directory, &module).await;
    let client = reqwest::Client::new();
    let sha256_of = |path: &std::path::Path| {
        hex::encode(busbar_contract::digest::sha256(
            &std::fs::read(path).expect("the hashed file reads"),
        ))
    };

    let (status, info) = admin_read(&client, addr, "/info").await;
    assert_eq!(status, 200, "{info:?}");
    let build = &info["build"];
    let members: Vec<String> = build
        .as_object()
        .expect("/info.build is an object")
        .iter()
        .map(|(name, _)| name.to_owned())
        .collect();
    if cfg!(any(target_os = "linux", target_os = "android")) {
        let running = sha256_of(std::path::Path::new("/proc/self/exe"));
        assert_eq!(
            build["executable_sha256"].as_str(),
            Some(running.as_str()),
            "build.executable_sha256 is the SHA-256 of the running image: {info:?}"
        );
    } else {
        assert!(
            !members.iter().any(|name| name == "executable_sha256"),
            "without /proc/self/exe there is no measurement of the running image: {info:?}"
        );
    }
    assert_eq!(
        build["arch"].as_str(),
        Some(std::env::consts::ARCH),
        "build.arch is the compile target's architecture: {info:?}"
    );
    let loaded = build["plugins_loaded"]
        .as_array()
        .expect("build.plugins_loaded is an array");
    let files: Vec<&str> = loaded
        .iter()
        .map(|plugin| plugin["file"].as_str().expect("each entry names its file"))
        .collect();
    let mut sorted = files.clone();
    sorted.sort_unstable();
    assert_eq!(files, sorted, "plugins_loaded is sorted by file: {info:?}");
    let store: Vec<_> = loaded
        .iter()
        .filter(|plugin| plugin["file"] == "store.tar.gz")
        .collect();
    assert_eq!(
        store.len(),
        1,
        "the staged Store archive is listed once: {info:?}"
    );
    assert_eq!(store[0]["name"], module.as_str(), "{info:?}");
    assert_eq!(store[0]["kind"], "store", "{info:?}");
    assert!(store[0]["version"].is_str(), "{info:?}");
    let archive = sha256_of(&directory.join("store.tar.gz"));
    assert_eq!(
        store[0]["archive_sha256"].as_str(),
        Some(archive.as_str()),
        "archive_sha256 is the SHA-256 of the exact admitted archive: {info:?}"
    );

    handle.abort();
    println!("{WITNESS}");
}

/// ENGINE-IDENTITY-PROOF: `/info.engine_identity` proves an identity the engine holds across a
/// restart and a wiped Store: the Ed25519 key derived from the operator-configured
/// `auth.signing_key` (seed = SHA-256(`busbar/engine-identity/v1` || secret)), never from the
/// Store's `deployment_id`. `identity` is the lowercase hex SHA-256 of the raw public key, and
/// `signature` signs `busbar-engine-identity/v1\n{deployment_id}\n{node_id}\n{incarnation}\n
/// {observed_at_ms}` under that key, so the proof is bound to this process and to the moment it
/// was read: a client pins `identity` and judges a changed `deployment_id` against it.
#[tokio::test]
async fn info_proves_the_engine_identity_pinned_by_its_signing_key() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_E1D3A7B05C29";
    const WITNESS: &str =
        "actual root case info_proves_the_engine_identity_pinned_by_its_signing_key completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "info_proves_the_engine_identity_pinned_by_its_signing_key-actual-store",
    );
    let secret = [9u8; 32];
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode(secret)).expect("write the test signing input");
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
    let (addr, handle, _book) =
        crate::distribution::rig::actual_root(document, &directory, &module).await;
    let client = reqwest::Client::new();

    // The identity the configuration pins, computed from the configured secret alone.
    let mut seed_input = b"busbar/engine-identity/v1".to_vec();
    seed_input.extend_from_slice(&secret);
    let seed = busbar_contract::digest::sha256(&seed_input);
    let pinned_key = busbar_contract::crypto::ed25519::SigningKey::from_seed(&seed)
        .expect("an Ed25519 seed")
        .verifying_key();
    let pinned_public = hex::encode(pinned_key.to_bytes());
    let pinned_identity = hex::encode(busbar_contract::digest::sha256(&pinned_key.to_bytes()));
    let plane_subkey =
        busbar_contract::crypto::ed25519::SigningKey::from_seed(&busbar_contract::digest::sha256(
            &[
                b"busbar/subkey/v1".as_slice(),
                secret.as_slice(),
                b"busbar-engine-identity/v1".as_slice(),
            ]
            .concat(),
        ))
        .expect("an Ed25519 seed")
        .verifying_key();
    assert_ne!(
        plane_subkey.to_bytes(),
        pinned_key.to_bytes(),
        "no plane signing domain derives the engine identity key"
    );

    let mut last_observed = 0u64;
    for read in 0..2 {
        let (status, info) = admin_read(&client, addr, "/info").await;
        assert_eq!(status, 200, "{info:?}");
        let proof = &info["engine_identity"];
        assert!(
            proof.is_object(),
            "read {read}: a configured auth.signing_key gives /info an engine_identity: {info:?}"
        );
        assert_eq!(
            proof["identity"].as_str(),
            Some(pinned_identity.as_str()),
            "read {read}: the identity is the SHA-256 of the key the signing key pins: {info:?}"
        );
        assert_eq!(
            proof["public_key"].as_str(),
            Some(pinned_public.as_str()),
            "read {read}: the proof names the derived public key: {info:?}"
        );
        let observed_at_ms = proof["observed_at_ms"]
            .as_u64()
            .expect("observed_at_ms is epoch milliseconds");
        assert!(
            observed_at_ms >= 1_600_000_000_000 && observed_at_ms >= last_observed,
            "read {read}: observed_at_ms is epoch milliseconds and never goes back: {info:?}"
        );
        last_observed = observed_at_ms;
        let signature: [u8; 64] = hex::decode(proof["signature"].as_str().expect("signature hex"))
            .expect("signature is hex")
            .try_into()
            .expect("an Ed25519 signature is 64 bytes");
        let statement = format!(
            "busbar-engine-identity/v1\n{}\n{}\n{}\n{observed_at_ms}",
            info["deployment_id"].as_str().expect("deployment_id"),
            info["node_id"].as_str().expect("node_id"),
            info["incarnation"].as_str().expect("incarnation"),
        );
        assert!(
            pinned_key
                .verify_strict(statement.as_bytes(), &signature)
                .is_ok(),
            "read {read}: the signature binds deployment, node, incarnation and time: {info:?}"
        );
        let foreign = format!(
            "busbar-engine-identity/v1\n{}\n{}\n{}\n{observed_at_ms}",
            info["deployment_id"].as_str().expect("deployment_id"),
            info["node_id"].as_str().expect("node_id"),
            "0".repeat(32),
        );
        assert!(
            pinned_key
                .verify_strict(foreign.as_bytes(), &signature)
                .is_err(),
            "read {read}: the proof does not carry over to another process generation"
        );
    }

    handle.abort();
    println!("{WITNESS}");
}

/// ADMIN-API-1.6-ONE-MODEL r3.3 §10.1 (E-17, CA-16, CA-17): the `core/process` instance states the
/// linked crypto backend as `state.crypto`, exactly `{backend, module, api, validated_mode,
/// validation}`: `backend` is the backend's `NAME`, `module` its `module_version()`, `api` its
/// contract `API` (3 in 1.6.0), and `validated_mode`/`validation` the values `/info.crypto` serves,
/// from the one computation (`validated_mode` only from `VALIDATION.is_some()`). The Console's FIPS
/// CI reads `state.crypto.backend` here with its read-only key.
#[tokio::test]
async fn process_state_crypto_members() {
    const CHILD: &str = "BUSBAR_ADMIN_BOOT_7C3E19A04B6D";
    const WITNESS: &str = "actual root case process_state_crypto_members completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) =
        crate::distribution::rig::actual_store("process_state_crypto_members-actual-store");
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
    let (addr, handle, _book) =
        crate::distribution::rig::actual_root(document, &directory, &module).await;
    let client = reqwest::Client::new();

    let (status, process) = admin_read(&client, addr, "/kinds/core/instances/process").await;
    assert_eq!(status, 200, "{process:?}");
    let crypto = &process["state"]["crypto"];
    let mut members: Vec<String> = crypto
        .as_object()
        .unwrap_or_else(|| panic!("core/process states state.crypto as an object: {process:?}"))
        .iter()
        .map(|(name, _)| name.to_owned())
        .collect();
    members.sort();
    assert_eq!(
        members,
        ["api", "backend", "module", "validated_mode", "validation"],
        "state.crypto is exactly the five members: {crypto:?}"
    );
    assert_eq!(
        crypto["backend"].as_str(),
        Some(busbar_contract::crypto::BACKEND),
        "backend is the linked backend's NAME: {crypto:?}"
    );
    assert_eq!(
        crypto["module"].as_str(),
        Some(busbar_contract::crypto::module_version()),
        "module is the linked backend's module_version(): {crypto:?}"
    );
    assert_eq!(
        crypto["api"].as_u64(),
        Some(5),
        "api is the backend contract's API, 5 in 1.6.0 (rc.2 HOSTDIGEST: incremental SHA-384/512): {crypto:?}"
    );
    assert_eq!(
        crypto["api"].as_u64(),
        Some(u64::from(busbar_contract::crypto::API)),
        "api is the linked backend's API: {crypto:?}"
    );
    assert_eq!(
        crypto["validation"].as_str(),
        busbar_contract::crypto::VALIDATION,
        "validation is the linked backend's VALIDATION: {crypto:?}"
    );
    assert_eq!(
        crypto["validated_mode"].as_bool(),
        Some(busbar_contract::crypto::VALIDATED_MODE),
        "validated_mode is the facade's one computation: {crypto:?}"
    );
    let validation = &crypto["validation"];
    assert!(
        validation.is_null() || validation.as_str().is_some_and(|v| !v.is_empty()),
        "validation is the backend's statement or null: {crypto:?}"
    );
    assert_eq!(
        crypto["validated_mode"].as_bool(),
        Some(!validation.is_null()),
        "validated_mode is derived only from the backend's VALIDATION: {crypto:?}"
    );
    let schema = &process["state_schema"];
    let mut stated: Vec<String> = schema["properties"]["crypto"]["required"]
        .as_array()
        .unwrap_or_else(|| panic!("core/process states its own state schema: {schema:?}"))
        .iter()
        .map(|m| m.as_str().unwrap_or_default().to_owned())
        .collect();
    stated.sort();
    assert_eq!(
        stated, members,
        "the state schema names the same five: {schema:?}"
    );

    let (status, info) = admin_read(&client, addr, "/info").await;
    assert_eq!(status, 200, "{info:?}");
    let mut info_members: Vec<String> = info["crypto"]
        .as_object()
        .unwrap_or_else(|| panic!("/info states crypto as an object: {info:?}"))
        .iter()
        .map(|(name, _)| name.to_owned())
        .collect();
    info_members.sort();
    assert_eq!(
        info_members,
        ["validated_mode", "validation"],
        "/info.crypto is exactly {{validated_mode, validation}}: {info:?}"
    );
    assert_eq!(
        info["crypto"]["validated_mode"], crypto["validated_mode"],
        "/info.crypto.validated_mode is the same one computation as state.crypto: {info:?}"
    );
    assert_eq!(
        info["crypto"]["validation"], *validation,
        "/info.crypto.validation is the same one computation as state.crypto: {info:?}"
    );

    handle.abort();
    println!("{WITNESS}");
}
