// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::{self, JsonValueTrait as _};
use busbar_contract::secure::{SecureString, SecureVec, Tail};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::root::test_plugins as plugins;

const DIRECTORY: &str = "BUSBAR_ADMIN_RESTART_DIRECTORY";
const WITNESS: &str = "actual durable admin restart phase completed";
const KEY_HANDOFF: &str = "BUSBAR_RESTART_KEY:";
const TOKEN_HANDOFF: &str = "BUSBAR_RESTART_TOKEN:";

/// Each boot owns its process globals and reopens the same actual store namespace.
/// The rotate token crosses only the captured stdout/stdin pipes, never a file or env var.
fn restart_phases(child_env: &str, with_token: bool) {
    struct Directory(PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let directory = Directory(plugins::scratch(child_env));
    let name = std::thread::current()
        .name()
        .expect("the test runner names its exact test thread")
        .to_string();
    let mut handoff = SecureString::new();
    for phase in ["first", "restart"] {
        let mut child = Child(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &name, "--nocapture"])
                .env(child_env, phase)
                .env(DIRECTORY, &directory.0)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("start the isolated actual-root restart phase"),
        );
        {
            let mut stdin = child.0.stdin.take().unwrap();
            stdin.write_all(handoff.as_bytes()).unwrap();
        }
        let until = std::time::Instant::now() + std::time::Duration::from_secs(90);
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                let output = read_secure(child.0.stdout.take().unwrap());
                // Child stdout can contain the private token handoff. Its stderr already
                // carries assertion failures; never include the captured bytes in a panic.
                assert!(
                    status.success(),
                    "the {phase} restart phase failed: {status}"
                );
                let output = std::str::from_utf8(&output).unwrap();
                if busbar_plugin_loader::test_host::dropped_in_plugins_skipped(output) {
                    return;
                }
                assert!(
                    output.contains(WITNESS),
                    "the {phase} phase did not finish its assertions"
                );
                if phase == "first" {
                    let id = output
                        .lines()
                        .find_map(|line| line.strip_prefix(KEY_HANDOFF))
                        .expect("the first phase returns its public key id");
                    let token = if with_token {
                        output
                            .lines()
                            .find_map(|line| line.strip_prefix(TOKEN_HANDOFF))
                            .expect("the first rotate returns its token through the private pipe")
                    } else {
                        ""
                    };
                    handoff = SecureString::from_args(format_args!("{id}\n{token}\n"));
                }
                break;
            }
            assert!(
                std::time::Instant::now() < until,
                "the {phase} restart phase timed out"
            );
            std::thread::park_timeout(std::time::Duration::from_millis(5));
        }
    }
}

fn send_handoff(id: &str, token: Option<&str>) {
    assert!(!id.contains(['\n', '\r']));
    let mut pipe = std::io::stdout().lock();
    writeln!(pipe, "{KEY_HANDOFF}{id}").unwrap();
    if let Some(token) = token {
        assert!(!token.contains(['\n', '\r']));
        writeln!(pipe, "{TOKEN_HANDOFF}{token}").unwrap();
    }
    pipe.flush().unwrap();
}

fn read_secure(mut reader: impl Read) -> SecureVec {
    let mut bytes = SecureVec::new();
    loop {
        let read = bytes
            .read_into(4096, Tail::Wipe, |region| reader.read(region))
            .expect("room for the read")
            .unwrap();
        if read == 0 {
            return bytes;
        }
    }
}

fn receive_handoff() -> SecureString {
    let bytes = read_secure(std::io::stdin());
    SecureString::from(std::str::from_utf8(&bytes).unwrap())
}

/// One served process: its admin address, serving task, kept deployment, Store and governance.
struct Served {
    addr: std::net::SocketAddr,
    handle: tokio::task::JoinHandle<()>,
    kept: crate::distribution::rig::native_admin::Kept,
    store: Arc<busbar_kernel::persistence::facade::CoreStore>,
    gov: Arc<busbar_kernel::governance::GovState>,
}

async fn application(directory: &Path, first: bool) -> Served {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    crate::dist_root_install::install();
    let store_library = plugins::application_store_library();
    let module = crate::root::test_plugins::native_image(&store_library).name;
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    if first {
        let manifest = crate::root::test_plugins::native_manifest(
            "store",
            &store_library,
            plugins::FIXTURE_PUBLISHER,
        );
        let archive = plugins::signed(
            &crate::dist_root_install::release_key(),
            manifest,
            &std::fs::read(store_library).expect("the actual Store artifact reads"),
        );
        std::fs::write(directory.join("store.tar.gz"), archive).expect("stage the actual Store");
        std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
        std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    }
    let settings = plugins::application_store_settings(directory);
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let plugin_config = plugins::trusted_config(directory);
    let operator = crate::root::test_plugins::bind_operator_with_plugins(&plugin_config);
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  }, "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    // The deployment boots in the production order through the shared admin fixture: it admits
    // the Store (provisioning a new namespace once, reopening a retained one), prepares every
    // configured instance (the operator's native admin authority among them) and serves.
    let (app, prepared) = crate::distribution::rig::native_admin::prepare(
        crate::distribution::rig::native_admin::AdminServing::new(document, plugin_config),
    )
    .await;
    assert_eq!(
        app.config_version, 0,
        "each process constructs a cold App, not a retained reload"
    );
    let gov = app
        .governance
        .as_ref()
        .expect("the actual governance exists")
        .clone();
    let store = prepared.core();
    // Right after Store admission, as `main` does: a process that owns this namespace's first
    // start arms the one exit path, so leaving on purpose hands it over (FIRST-START-TAKEOVER
    // §2.7) and the next process of this namespace takes over at once, not after the stall window.
    crate::root::exit::arm(&store);
    let (addr, handle, kept) = prepared.serve(app).await.into_parts();
    Served {
        addr,
        handle,
        kept,
        store,
        gov,
    }
}

impl Served {
    /// Leave the process on purpose, as `main` leaves: the listener stops, the armed first start
    /// is handed over while the Store is still open, then the deployment stops.
    async fn leave(self) {
        self.handle.abort();
        crate::root::exit::hand_over_before_return();
        self.kept.stop().await;
    }
}

#[tokio::test]
async fn an_idempotent_mint_retried_after_a_restart_is_refused_not_minted_twice() {
    const CHILD: &str = "BUSBAR_ADMIN_RESTART_B1759167CF80";
    let Ok(phase) = std::env::var(CHILD) else {
        restart_phases(CHILD, false);
        return;
    };
    assert!(matches!(phase.as_str(), "first" | "restart"));
    let first = phase == "first";
    let directory = PathBuf::from(std::env::var_os(DIRECTORY).unwrap());
    let handoff = if first {
        SecureString::new()
    } else {
        receive_handoff()
    };
    let served = application(&directory, first).await;
    let (addr, store) = (served.addr, served.store.clone());
    let response = reqwest::Client::new()
        .post(format!("http://{addr}/api/v1/admin/keys"))
        .header("authorization", "Bearer admintok")
        .header("content-type", "application/json")
        .header("idempotency-key", "restart-mint")
        .body(json::json!({"name": "once"}).to_string())
        .send()
        .await
        .unwrap();
    if first {
        assert_eq!(response.status().as_u16(), 201);
        let minted = json::parse_value(&response.bytes().await.unwrap()).unwrap();
        send_handoff(minted["id"].as_str().expect("the mint names its key"), None);
    } else {
        assert_eq!(
            response.status().as_u16(),
            409,
            "a retry after a process restart must not mint again"
        );
        let retry = json::parse_value(&response.bytes().await.unwrap()).unwrap();
        let id = handoff
            .lines()
            .next()
            .expect("the first process returned its minted key id");
        assert!(!id.is_empty());
        assert!(
            retry.to_string().contains(id),
            "the refusal names the key the first request made: {retry}"
        );
        let minted = store
            .identity()
            .list_keys()
            .await
            .unwrap()
            .into_iter()
            .filter(|key| key.name == "once")
            .count();
        assert_eq!(minted, 1, "exactly one key exists for one Idempotency-Key");
    }
    served.leave().await;
    println!("{WITNESS}");
}

#[tokio::test]
async fn an_idempotent_rotate_retried_after_a_restart_is_refused_not_rotated_twice() {
    const CHILD: &str = "BUSBAR_ADMIN_RESTART_2B7BD9ED5994";
    let Ok(phase) = std::env::var(CHILD) else {
        restart_phases(CHILD, true);
        return;
    };
    assert!(matches!(phase.as_str(), "first" | "restart"));
    let first = phase == "first";
    let directory = PathBuf::from(std::env::var_os(DIRECTORY).unwrap());
    let handoff = if first {
        SecureString::new()
    } else {
        receive_handoff()
    };
    let served = application(&directory, first).await;
    let (addr, gov) = (served.addr, served.gov.clone());
    let client = reqwest::Client::new();
    let id = if first {
        let response = client
            .post(format!("http://{addr}/api/v1/admin/keys"))
            .header("authorization", "Bearer admintok")
            .json(&json::json!({"name": "rotated"}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 201);
        let created = json::parse_value(&response.bytes().await.unwrap()).unwrap();
        created["id"].as_str().unwrap().to_string()
    } else {
        handoff
            .lines()
            .next()
            .expect("the first process returned its key id")
            .to_string()
    };
    assert!(!id.is_empty());
    let response = client
        .post(format!("http://{addr}/api/v1/admin/keys/{id}/rotate"))
        .header("authorization", "Bearer admintok")
        .header("idempotency-key", "restart-rotate")
        .send()
        .await
        .unwrap();
    if first {
        assert_eq!(response.status().as_u16(), 200);
        let rotated = json::parse_value(&response.bytes().await.unwrap()).unwrap();
        send_handoff(
            &id,
            Some(
                rotated["token"]
                    .as_str()
                    .expect("the rotate hands out a token"),
            ),
        );
    } else {
        assert_eq!(
            response.status().as_u16(),
            409,
            "a retry after a process restart must not rotate again"
        );
        let token = handoff
            .lines()
            .nth(1)
            .expect("the first rotate returned its token through the private pipe");
        assert!(!token.is_empty());
        let got = client
            .get(format!("http://{addr}/api/v1/admin/keys/{id}"))
            .header("authorization", "Bearer admintok")
            .send()
            .await
            .unwrap();
        assert_eq!(got.status().as_u16(), 200);
        assert!(
            gov.verify_token(token, busbar_kernel::store::now(), None)
                .is_some(),
            "the first rotate's token still authenticates: no second rotate ran"
        );
    }
    served.leave().await;
    println!("{WITNESS}");
}
