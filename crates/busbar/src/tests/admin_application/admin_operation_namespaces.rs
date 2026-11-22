// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::{self, JsonValueTrait as _};
use std::collections::HashSet;
use std::sync::Arc;

#[tokio::test]
async fn create_and_rotate_operation_namespaces_survive_cache_loss() {
    for create_first in [true, false] {
        for lose_cache in [false, true] {
            const CHILD: &str = "BUSBAR_ADMIN_OPERATION_NAMESPACE_ROW";
            let row = format!("{create_first}-{lose_cache}");
            let witness = format!("actual namespace row {row} completed");
            if let Ok(selected) = std::env::var(CHILD) {
                if selected != row {
                    continue;
                }
            } else {
                struct Child(std::process::Child);
                impl Drop for Child {
                    fn drop(&mut self) {
                        let _ = self.0.kill();
                        let _ = self.0.wait();
                    }
                }
                let name = std::thread::current()
                    .name()
                    .expect("exact test name")
                    .to_string();
                let mut child = Child(
                    std::process::Command::new(std::env::current_exe().unwrap())
                        .args(["--exact", &name, "--nocapture"])
                        .env(CHILD, &row)
                        .stdout(std::process::Stdio::piped())
                        .spawn()
                        .expect("start the isolated actual-root matrix row"),
                );
                let until = std::time::Instant::now() + std::time::Duration::from_secs(90);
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
                            "namespace row {row} failed: {status}: {output}"
                        );
                        assert!(
                            output.contains(&witness),
                            "namespace row {row} did not complete its assertions: {output}"
                        );
                        break;
                    }
                    assert!(
                        std::time::Instant::now() < until,
                        "namespace row {row} timed out"
                    );
                    std::thread::park_timeout(std::time::Duration::from_millis(5));
                }
                continue;
            }
            busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
            // The admin application and the process start stamp, installed as main installs
            // them before the admin surface can answer.
            crate::dist_root_install::install();
            busbar_core_admin::install();
            busbar_core_admin::mark_start();
            crate::root::connector::install_io_reactor();
            let (module, directory, settings) = crate::distribution::rig::actual_store(&format!(
                "operation-namespaces-{create_first}-{lose_cache}"
            ));
            assert!(
                settings.is_object(),
                "the actual Store settings are an object"
            );
            let signing_key = directory.join("signing-key");
            let operator_token = directory.join("operator-token");
            std::fs::write(&signing_key, hex::encode([9u8; 32]))
                .expect("write the test signing input");
            std::fs::write(&operator_token, "admintok").expect("write the test operator input");
            let operator = crate::root::test_plugins::bind_operator();
            let mut document = json::json!({
                "providers": {},
                "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
                "store": { "module": module, "settings": settings },
                "advanced": {  },
                "identity-providers": {},
            });
            document["plugins"] = crate::root::test_plugins::config_document(
                &crate::root::test_plugins::trusted_config(&directory),
            );
            document["identity-providers"][operator] = json::json!({
                "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
            });
            let deploy = busbar_kernel::config::deploy_from_deserializer(
                &document,
                &crate::root::boot::axis_test_grammar(),
            )
            .expect("the actual admin deployment parses");
            let config = busbar_kernel::config::resolve(&deploy, &Default::default())
                .expect("the actual admin deployment resolves");
            let rules = Arc::new(crate::root::door_steps::Rules::default())
                as Arc<dyn busbar_kernel::appbuild::RootRules>;
            let plugin_config = crate::root::test_plugins::trusted_config(&directory);
            let crate::root::min3_boot::fixture::Admitted {
                core: anchor,
                rules,
            } = crate::root::min3_boot::fixture::open(&config, &plugin_config, rules.clone())
                .await
                .expect("the actual Store opens the configuration authority")
                .admit()
                .await;
            let overlay = busbar_kernel::config::overlay::OverlayStore::from_core(anchor.clone())
                .expect("the actual Store supports conditional configuration records");
            let (app, rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
                crate::root::test_plugins::plaintext_listeners(config),
                plugin_config,
                Some(overlay),
                HashSet::new(),
                HashSet::new(),
                (None, None),
                None,
                &rules,
                Some(anchor),
                true,
            )
            .await
            .expect("the real root composes the configured Store and admin application");
            limits.stage_boot();
            let _book = crate::root::boot::book(&app, &module)
                .await
                .expect("the actual row Store binds its rate history and usage recovery");
            limits.keep().await.expect("the actual limits commit");
            if let Some(rotate) = rotate {
                rotate.await;
            }
            let app = Arc::new(app);
            busbar_kernel::admin::seam::record_boot(&app);
            let app = crate::root::real_store::hydrated(app).await;
            let gov = app.governance.as_ref().expect("actual governance").clone();
            let router = busbar_kernel::build_router(app.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut addr = listener.local_addr().unwrap();
            let mut server =
                tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
            let client = reqwest::Client::new();
            let created = json::parse_value(
                &client
                    .post(format!("http://{addr}/api/v1/admin/keys"))
                    .header("authorization", "Bearer admintok")
                    .json(&json::json!({"name": "rotate-target"}))
                    .send()
                    .await
                    .unwrap()
                    .bytes()
                    .await
                    .unwrap(),
            )
            .unwrap();
            let target = created["id"]
                .as_str()
                .expect("the target was minted")
                .to_string();
            let original_token = created["token"]
                .as_str()
                .expect("mint returned a token")
                .to_string();
            let rotate_header = "operation-collision";
            let create_header = format!(
                "rotate:{}:{}:{}:{}",
                target.len(),
                target,
                rotate_header.len(),
                rotate_header
            );
            for first in [true, false] {
                if !first && lose_cache {
                    server.abort();
                    let _ = server.await;
                    let router = busbar_kernel::build_router(app.clone());
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    addr = listener.local_addr().unwrap();
                    server =
                        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
                }
                let create = first == create_first;
                let request = if create {
                    client
                        .post(format!("http://{addr}/api/v1/admin/keys"))
                        .header("idempotency-key", &create_header)
                        .json(&json::json!({"name": "independent-create"}))
                } else {
                    client
                        .post(format!("http://{addr}/api/v1/admin/keys/{target}/rotate"))
                        .header("idempotency-key", rotate_header)
                };
                let response = request
                    .header("authorization", "Bearer admintok")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status().as_u16(), if create { 201 } else { 200 });
                let body = json::parse_value(&response.bytes().await.unwrap()).unwrap();
                let id = body["id"].as_str().expect("the operation returns a key id");
                let token = body["token"]
                    .as_str()
                    .filter(|t| !t.is_empty())
                    .expect("a real token");
                if create {
                    assert!(
                        id != target,
                        "create must mint its own key, never replay the rotation"
                    );
                } else {
                    assert!(id == target, "rotate must answer for its actual target");
                    assert!(
                        token != original_token,
                        "rotate must retire the original token"
                    );
                }
            }
            assert_eq!(
                gov.all_keys_async().await.unwrap().len(),
                2,
                "one target and one independent create"
            );
            server.abort();
            let _ = server.await;
            println!("{witness}");
        }
    }
}
