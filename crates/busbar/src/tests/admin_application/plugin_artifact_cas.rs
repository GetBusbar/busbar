// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::root::test_plugins as plugins;
use busbar_contract::json::JsonContainerTrait as _;
use busbar_contract::json::{self, JsonValueTrait};
use std::sync::Arc;
const TOKEN: &str = "admintok";

struct Scratch(std::path::PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn isolated() -> bool {
    const CHILD: &str = "BUSBAR_ARTIFACT_CAS_ROOT_CHILD";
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
    let (module, directory, settings) =
        crate::distribution::rig::actual_store("artifact-cas-actual-store");
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([7u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let plugins =
        crate::root::test_plugins::trusted_config_admitting(&directory, &["artifact-cas-target"]);
    let operator = crate::distribution::rig::native_admin::bind_operator(&plugins);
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
    let (addr, server, kept) = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(document, plugins),
    )
    .await
    .into_parts();
    (addr, server, kept, Scratch(directory))
}

async fn body(response: reqwest::Response, status: u16) -> json::Value {
    let actual = response.status().as_u16();
    let bytes = response.bytes().await.unwrap();
    assert_eq!(actual, status, "{}", String::from_utf8_lossy(&bytes));
    if bytes.is_empty() {
        json::Value::new()
    } else {
        json::parse_value(&bytes).unwrap()
    }
}

fn candidate() -> Vec<u8> {
    let manifest = plugins::manifest("store", "artifact-cas-target", plugins::FIXTURE_PUBLISHER);
    plugins::signed(
        &crate::dist_root_install::release_key(),
        manifest,
        b"not loaded by this admission fixture",
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plugin_archive_preconditions_fence_replacement_delete_and_rollback() {
    if isolated() {
        return;
    }
    let (addr, server, kept, scratch) = served().await;
    let handle = kept.handle().clone();
    let overlay = kept.current().overlay_path.clone().unwrap();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();
    let base = format!("http://{addr}/api/v1/admin");
    let archive = candidate();
    let digest = busbar_contract::redacted::sha256_hex(&archive);
    use base64::Engine as _;
    let installed = body(client.post(format!("{base}/plugins")).bearer_auth(TOKEN)
        .json(&json::json!({"file":"reviewed.tar.gz","tarball_b64":base64::engine::general_purpose::STANDARD.encode(&archive)}))
        .send().await.unwrap(), 201).await;
    assert_eq!(installed["file"], "reviewed.tar.gz");
    let listing = body(
        client
            .get(format!("{base}/plugins?type=store"))
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap(),
        200,
    )
    .await;
    let row = listing["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| artifact_file(row) == Some("reviewed.tar.gz"))
        .unwrap();
    assert_eq!(row["archive_sha256"], digest);
    let version = handle.load().config_version;
    let before_overlay = json::to_value(&overlay.read_required_async().await.unwrap().map(|doc| {
        json::to_value(&doc.authoring(&busbar_kernel::seal::acquire()))
            .expect("the overlay authoring view serializes")
    }))
    .unwrap();
    let mut replacement = archive.clone();
    // Gzip mtime belongs to the archive, outside the signed member. Same library, different archive.
    replacement[4..8].copy_from_slice(&42_u32.to_le_bytes());
    let next_digest = busbar_contract::redacted::sha256_hex(&replacement);
    assert_ne!(digest, next_digest);
    // Exercise the real install route: replacing archive bytes does not publish a config generation.
    body(client.post(format!("{base}/plugins")).bearer_auth(TOKEN)
        .json(&json::json!({"file":"reviewed.tar.gz","tarball_b64":base64::engine::general_purpose::STANDARD.encode(&replacement)}))
        .send().await.unwrap(),201).await;
    assert_eq!(handle.load().config_version, version);
    let listed = body(
        client
            .get(format!("{base}/plugins?type=store"))
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap(),
        200,
    )
    .await;
    assert_eq!(
        listed["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| artifact_file(row) == Some("reviewed.tar.gz"))
            .unwrap()["archive_sha256"],
        next_digest
    );
    let path = scratch.0.join("reviewed.tar.gz");
    // An actual disk write deferred by the same transaction must finish before the conditional delete can inspect it.
    busbar_kernel::durable::write(&path, &archive).unwrap();
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let writer_handle = handle.clone();
    let writer_path = path.clone();
    let writer_bytes = replacement.clone();
    let writer = tokio::spawn(async move {
        busbar_kernel::config::transaction::config_transaction(&writer_handle, move |txn| {
            Ok::<_, busbar_core_admin::v1::contract::AdminError>(txn.store_write(move || {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                busbar_kernel::durable::write(&writer_path, &writer_bytes).unwrap();
                Ok(busbar_kernel::config::transaction::Outcome::Value(()))
            }))
        })
        .await
        .unwrap();
    });
    entered_rx.await.unwrap();
    let delete = client
        .delete(format!("{base}/plugins/reviewed.tar.gz"))
        .bearer_auth(TOKEN)
        .query(&[("expected_archive_sha256", &digest)])
        .send();
    tokio::pin!(delete);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), &mut delete)
            .await
            .is_err(),
        "delete must wait for the mutation transaction"
    );
    release_tx.send(()).unwrap();
    writer.await.unwrap();
    body(delete.await.unwrap(), 409).await;
    let stale = body(
        client
            .post(format!("{base}/plugins/rollback"))
            .bearer_auth(TOKEN)
            .header("If-Match", format!("\"{version}\""))
            .json(&json::json!({"file":"reviewed.tar.gz","expected_archive_sha256":digest}))
            .send()
            .await
            .unwrap(),
        409,
    )
    .await;
    assert_eq!(stale["error"]["code"], "conflict");
    assert_eq!(std::fs::read(&path).unwrap(), replacement);
    assert_eq!(handle.load().config_version, version);
    assert_eq!(
        json::to_value(&overlay.read_required_async().await.unwrap().map(|doc| {
            json::to_value(&doc.authoring(&busbar_kernel::seal::acquire()))
                .expect("the overlay authoring view serializes")
        }))
        .unwrap(),
        before_overlay
    );
    body(
        client
            .delete(format!(
                "{base}/plugins/reviewed.tar.gz?expected_archive_sha256=bad"
            ))
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap(),
        400,
    )
    .await;
    body(
        client
            .post(format!("{base}/plugins/rollback"))
            .bearer_auth(TOKEN)
            .json(&json::json!({"file":"reviewed.tar.gz","expected_archive_sha256":null}))
            .send()
            .await
            .unwrap(),
        400,
    )
    .await;
    body(
        client
            .delete(format!("{base}/plugins/reviewed.tar.gz"))
            .bearer_auth(TOKEN)
            .query(&[("expected_archive_sha256", &next_digest)])
            .send()
            .await
            .unwrap(),
        204,
    )
    .await;
    assert!(!path.exists());
    body(
        client
            .delete(format!("{base}/plugins/reviewed.tar.gz"))
            .bearer_auth(TOKEN)
            .query(&[("expected_archive_sha256", &next_digest)])
            .send()
            .await
            .unwrap(),
        409,
    )
    .await;
    body(
        client
            .delete(format!("{base}/plugins/reviewed.tar.gz"))
            .bearer_auth(TOKEN)
            .send()
            .await
            .unwrap(),
        404,
    )
    .await;
    body(
        client
            .post(format!("{base}/plugins/rollback"))
            .bearer_auth(TOKEN)
            .json(&json::json!({"file":"reviewed.tar.gz","expected_archive_sha256":next_digest}))
            .send()
            .await
            .unwrap(),
        409,
    )
    .await;
    server.abort();
    let _ = server.await;
    kept.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_if_match_is_checked_at_serialized_admission_without_stale_drain() {
    if isolated() {
        return;
    }
    let (addr, server, kept, _scratch) = served().await;
    let handle = kept.handle().clone();
    use busbar_kernel::governance::drain::{ShutdownIntent, ShutdownRequest};
    let shutdown = ShutdownRequest::default();
    let mut receiver = shutdown.subscribe();
    busbar_core_admin::restart::publish_shutdown(shutdown);
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();
    let url = format!("http://{addr}/api/v1/admin/restart");
    let version = handle.load().config_version;
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    // The served deployment's next generation, built as an admin apply builds it; its commit
    // holds the configuration transaction open until the test releases it.
    let publish = kept.publish_variant_persisting(|_| {}, async move {
        entered_tx
            .send(())
            .map_err(|()| "the test went away".to_owned())?;
        release_rx.await.map_err(|error| error.to_string())
    });
    let held = async {
        entered_rx.await.unwrap();
        let mut request = tokio::spawn(
            client
                .post(&url)
                .bearer_auth(TOKEN)
                .header("If-Match", format!("\"{version}\""))
                .json(&json::json!({"confirm":true}))
                .send(),
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut request)
                .await
                .is_err()
        );
        release_tx.send(()).unwrap();
        request
    };
    let (_published, request) = tokio::join!(publish, held);
    let stale = body(request.await.unwrap().unwrap(), 409).await;
    assert_eq!(stale["error"]["code"], "version_conflict");
    assert_eq!(*receiver.borrow(), ShutdownIntent::Serving);
    assert!(!receiver.has_changed().unwrap());
    body(
        client
            .post(&url)
            .bearer_auth(TOKEN)
            .header("If-Match", "malformed")
            .json(&json::json!({"confirm":true}))
            .send()
            .await
            .unwrap(),
        400,
    )
    .await;
    assert_eq!(*receiver.borrow(), ShutdownIntent::Serving);
    assert!(!receiver.has_changed().unwrap());
    body(
        client
            .post(&url)
            .bearer_auth(TOKEN)
            .header("If-Match", format!("\"{}\"", handle.load().config_version))
            .json(&json::json!({"confirm":true}))
            .send()
            .await
            .unwrap(),
        202,
    )
    .await;
    tokio::time::timeout(std::time::Duration::from_secs(1), receiver.changed())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(*receiver.borrow_and_update(), ShutdownIntent::Operator);
    body(
        client
            .post(&url)
            .bearer_auth(TOKEN)
            .json(&json::json!({"confirm":true}))
            .send()
            .await
            .unwrap(),
        202,
    )
    .await;
    assert_eq!(*receiver.borrow(), ShutdownIntent::Operator);
    assert!(
        !receiver.has_changed().unwrap(),
        "repeated operator requests do not restart deregistration"
    );
    server.abort();
    let _ = server.await;
    kept.stop().await;
}

// Decode the listing row's field schema; the field name is not a provider selector. A
// compiled-in row has no backing artifact, so the listing contract omits its `file`; every
// other row is an archive row and must name its file.
fn artifact_file(row: &json::Value) -> Option<&str> {
    #[derive(serde::Deserialize)]
    struct Artifact<'a> {
        loader: &'a str,
        #[serde(borrow)]
        file: Option<&'a str>,
    }
    let row = <Artifact<'_> as serde::Deserialize>::deserialize(row)
        .expect("the plugin listing row decodes");
    match row.loader {
        "compiled-in" => None,
        _ => Some(
            row.file
                .expect("the archive listing supplies its file field"),
        ),
    }
}
