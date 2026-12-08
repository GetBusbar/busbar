// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonContainerTrait as _;
use std::sync::Arc;

use busbar_contract::json::{self, JsonValueTrait};
const TOKEN: &str = "admintok";

struct Scratch(std::path::PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn isolated() -> bool {
    const CHILD: &str = "BUSBAR_TELEMETRY_ROOT_CHILD";
    if std::env::var_os(CHILD).is_some() {
        return false;
    }
    let name = std::thread::current().name().unwrap().to_owned();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &name, "--nocapture"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed")
            || busbar_plugin_loader::test_host::dropped_in_plugins_skipped(
                &String::from_utf8_lossy(&output.stdout)
            )
    );
    true
}

/// The actual root served on its native listeners over the actual Store: every admin request is
/// judged by the native admin authority, as the admin listener judges it in production.
async fn served() -> (
    std::net::SocketAddr,
    tokio::task::JoinHandle<()>,
    crate::distribution::rig::native_admin::Kept,
    Scratch,
) {
    let (served, scratch) = served_admin(false).await;
    let (addr, server, kept) = served.into_parts();
    assert!(
        !server.is_finished(),
        "the native admin listener keeps serving after boot"
    );
    (addr, server, kept, scratch)
}

/// [`served`] with both listeners kept: the deployment admits the operator credential and, when
/// `native_keys`, the keys the Store mints (`admin_auth: [operator, "keys"]`).
async fn served_admin(
    native_keys: bool,
) -> (crate::distribution::rig::native_admin::ServedAdmin, Scratch) {
    let (module, directory, settings) =
        crate::distribution::rig::actual_store("telemetry-admin-actual-store");
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([7u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let plugins = crate::root::test_plugins::trusted_config(&directory);
    let operator = crate::distribution::rig::native_admin::bind_operator(&plugins);
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        // The plugin policy the deployment boots under, stated in the document itself: the file a
        // reload rebuilds from must admit the same modules, or its plugins: block names the default
        // directory, which admits nothing this process staged, and the reload is refused 400
        // `invalid_config` ("the modules this configuration's plugins: block admits cannot be judged").
        "plugins": crate::root::test_plugins::config_document(&plugins),
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    if native_keys {
        document["auth"]["admin_auth"] = json::json!([operator, "keys"]);
    }
    // The file is the whole configuration a reload rebuilds from, so it carries the deliberate
    // plaintext acceptance every fixture listener carries (BUSBAR-3172).
    let mut file_document = document.clone();
    file_document["listen_insecure_transport"] =
        json::json!({ "accept": ["plaintext"], "reason": "test fixture listener" });
    // The fixture serves the empty data chain as the anonymous caller with no grant (the boot
    // refuses an empty chain); the file a rebuild reads states that same posture.
    file_document["auth"]["chain"] = json::json!(["anonymous"]);
    let config_path = directory.join("config.yaml");
    std::fs::write(
        &config_path,
        json::to_vec_pretty(&file_document).expect("the document serializes"),
    )
    .expect("write the served configuration");
    // A process started from a config file always has its provider catalog's location (the boot
    // reads it beside config.yaml, absent = empty); a reload rebuilds from both, and a node with no
    // catalog location is the ephemeral one, refused `no_disk_base`. The deployment configures no
    // provider, so its catalog is the empty one.
    let providers_path = directory.join("providers.json");
    std::fs::write(&providers_path, "{}").expect("write the served provider catalog");
    let served = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(document, plugins)
            .config_paths(Some(config_path), Some(providers_path)),
    )
    .await;
    (served, Scratch(directory))
}

#[path = "metrics_authorization.rs"]
mod metrics_authorization;

#[path = "admin_credential_reasons.rs"]
mod admin_credential_reasons;

#[tokio::test]
async fn info_process_generation_is_available_without_metrics_and_changes_on_restart() {
    const CHILD: &str = "BUSBAR_TEST_INFO_PROCESS_GENERATION";
    const MARKER: &str = "BUSBAR_INFO_PROCESS_NONCE=";
    if std::env::var_os(CHILD).is_none() {
        let full = concat!(
            module_path!(),
            "::info_process_generation_is_available_without_metrics_and_changes_on_restart"
        );
        let (_, name) = full.split_once("::").unwrap();
        let mut nonces = Vec::new();
        for _ in 0..2 {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name, "--nocapture"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8(output.stdout).unwrap();
            if busbar_plugin_loader::test_host::dropped_in_plugins_skipped(&stdout) {
                return;
            }
            nonces.push(
                stdout
                    .split_whitespace()
                    .find_map(|word| word.strip_prefix(MARKER))
                    .expect("the real child completed its assertions")
                    .to_string(),
            );
        }
        assert_ne!(
            nonces[0], nonces[1],
            "two actual processes must not reuse their generation"
        );
        return;
    }
    assert!(!busbar_kernel::snapshot::recorder_installed());
    let (addr, server, kept, _scratch) = served().await;
    let handle = kept.handle().clone();
    assert!(!busbar_kernel::snapshot::recorder_installed());
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    let info_url = format!("http://{addr}/api/v1/admin/info");
    let info = client
        .get(&info_url)
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(info.status(), 200);
    let info = json::parse_value(&info.bytes().await.unwrap()).unwrap();
    let nonce = info["incarnation"]
        .as_str()
        .expect("native OS randomness is available")
        .to_string();
    assert_eq!(nonce.len(), 32);
    assert!(nonce
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    assert!(
        !busbar_kernel::snapshot::recorder_installed(),
        "info must not enable metrics"
    );
    assert!(busbar_kernel::snapshot::request_snapshot(32).is_none());
    let before = handle.load();
    let reload = client
        .post(format!("http://{addr}/api/v1/admin/config/reload"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    let reload_status = reload.status();
    assert_eq!(
        reload_status,
        200,
        "a real reload publishes the next generation: {:?}",
        reload.text().await
    );
    assert!(
        !Arc::ptr_eq(&before, &handle.load()),
        "the reload published a new App"
    );
    let reloaded = json::parse_value(
        &client
            .get(&info_url)
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(reloaded["incarnation"], nonce);
    assert!(!busbar_kernel::snapshot::recorder_installed());
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(60));
    let again = json::parse_value(
        &client
            .get(&info_url)
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(again["incarnation"], nonce);
    server.abort();
    let _ = server.await;
    kept.stop().await;
    println!("{MARKER}{nonce}");
}

#[tokio::test]
async fn admin_metrics_without_export() {
    if isolated() {
        return;
    }
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(60));
    let (addr, server, kept, _scratch) = served().await;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    let get = |accept: Option<&str>, bearer: Option<&str>, path: &str| {
        let mut request = client.get(format!("http://{addr}{path}"));
        if let Some(accept) = accept {
            request = request.header("accept", accept);
        }
        if let Some(token) = bearer {
            request = request.bearer_auth(token);
        }
        request.send()
    };
    for path in ["/metrics", "/metrics/hooks"] {
        let response = get(None, None, path).await.unwrap();
        assert_eq!(response.status(), 401, "{path} is behind the admin door");
    }

    let response = get(None, Some(TOKEN), "/metrics").await.unwrap();
    assert_eq!(response.status(), 200);
    assert!(response.headers()["content-type"]
        .to_str()
        .unwrap()
        .starts_with("text/plain; version=0.0.4"));
    let text = response.text().await.unwrap();
    assert!(
        text.contains("# TYPE busbar_build_info gauge\n"),
        "no export plugin is configured and the registry is still on:\n{text}"
    );
    assert!(text.contains(&format!(
        "busbar_build_info{{version=\"{}\"}} 1\n",
        env!("CARGO_PKG_VERSION")
    )));

    let response = get(
        Some("application/openmetrics-text"),
        Some(TOKEN),
        "/metrics",
    )
    .await
    .unwrap();
    let bytes = response.bytes().await.unwrap();
    assert!(bytes.ends_with(b"# EOF\n"));

    let response = get(Some("application/json"), Some(TOKEN), "/metrics")
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let body = json::parse_value(&response.bytes().await.unwrap()).unwrap();
    assert!(body["families"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["name"] == "busbar_build_info" && f["type"] == "gauge"));
    server.abort();
    let _ = server.await;
    kept.stop().await;
}
