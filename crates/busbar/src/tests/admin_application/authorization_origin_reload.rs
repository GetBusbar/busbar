// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! INTERFACE-MOVE row 26, designer 2B-features' join binding (2A-move 19:09, 19:47): the authorization-origin
//! memory and its `plugin.authorization_origin_changed` audit row belong to the INSTALLED generation. Through
//! the actual root: a reload refused at commit (its candidate built whole, its auth instances opened and their
//! stated origins staged) writes no row and moves no memory, and the installed generation keeps serving; the
//! next committed reload publishes once.

use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _};
use busbar_plugin_loader::instance::authorization::{OriginChange, StagedOrigins};
use std::sync::Arc;

const TOKEN: &str = "admintok";
const ACTION: &str =
    busbar_kernel::config_validate::authorization_origin::AUTHORIZATION_ORIGIN_CHANGED;
/// An origin no generation of this deployment states: what the memory is set to between generations.
const SEED: &str = "https://seed.example";

/// Stage `stated` for `instance` as an installed generation would and publish it into the process memory the
/// root publishes into; the changes the memory reported, as (instance, before, after).
fn publish_one(
    instance: &str,
    stated: Option<&str>,
) -> Vec<(String, Option<String>, Option<String>)> {
    let staged = StagedOrigins::default();
    staged.stage(instance, "row26-probe", stated);
    let mut seen = Vec::new();
    staged.publish(&mut |name: &str, _module: &str, change: &OriginChange| {
        seen.push((
            name.to_owned(),
            change.before.as_deref().map(str::to_owned),
            change.after.as_deref().map(str::to_owned),
        ));
    });
    seen
}

/// The admin audit log's `plugin.authorization_origin_changed` rows for `instance`.
async fn origin_rows(
    client: &reqwest::Client,
    addr: std::net::SocketAddr,
    instance: &str,
) -> Vec<json::Value> {
    let answer = client
        .get(format!(
            "http://{addr}/api/v1/admin/audit?resource=plugin:{instance}&action={ACTION}"
        ))
        .header("authorization", format!("Bearer {TOKEN}"))
        .send()
        .await
        .expect("the audit read answers");
    assert_eq!(answer.status().as_u16(), 200, "the audit read is served");
    let body = json::parse_value(&answer.bytes().await.expect("the audit body"))
        .expect("the audit page is JSON");
    body["items"]
        .as_array()
        .expect("the audit page lists items")
        .iter()
        .filter(|row| row["action"].as_str() == Some(ACTION))
        .cloned()
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_reload_writes_no_origin_row_and_moves_no_memory_and_the_installed_generation_serves(
) {
    const CHILD: &str = "BUSBAR_ROW26_REFUSED_RELOAD_ORIGIN";
    const WITNESS: &str =
        "row 26 refused reload: no origin row, memory unchanged, installed generation serving";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) =
        crate::distribution::rig::actual_store("row26-refused-reload-actual-store");
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([5u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, TOKEN).expect("write the test operator input");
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
    let (addr, server, kept) =
        crate::distribution::rig::actual_root(document, &directory, &module).await;
    let client = reqwest::Client::new();

    // The boot generation is installed: its auth open (the operator instance) staged the origin it stated
    // (none) and `install_initial` published it. Setting the memory to SEED now shows it: the memory knew the
    // instance (a change none -> SEED), so the root published the installed generation's open.
    assert_eq!(
        publish_one(operator, Some(SEED)),
        vec![(operator.to_owned(), None, Some(SEED.to_owned()))],
        "the installed boot generation published the operator instance's stated origin"
    );
    assert!(
        origin_rows(&client, addr, operator).await.is_empty(),
        "the boot wrote no change row (first generation)"
    );

    // A reload refused at commit: the candidate is built whole through the native candidate factory (its
    // operator instance opened, stating none, staged), then its publication is refused.
    let before = kept.current();
    let refused = kept
        .try_publish_document_persisting(|_| {}, |_| {}, async {
            Err::<(), String>("the row 26 test refuses this reload at commit".to_owned())
        })
        .await;
    assert!(refused.is_err(), "the reload is refused");

    // The installed generation still serves.
    assert!(
        Arc::ptr_eq(&kept.current(), &before),
        "the refused reload installed nothing: the boot generation is still the published one"
    );
    assert_eq!(kept.current().config_version, before.config_version);
    let config = client
        .get(format!("http://{addr}/api/v1/admin/config"))
        .header("authorization", format!("Bearer {TOKEN}"))
        .send()
        .await
        .expect("the installed generation answers");
    assert_eq!(
        config.status().as_u16(),
        200,
        "the installed generation still serves"
    );

    // The memory did not move: the refused candidate (stating none) published nothing, so SEED is still held.
    assert_eq!(
        publish_one(operator, Some(SEED)),
        Vec::new(),
        "the refused candidate moved no memory"
    );
    // And it wrote no row.
    assert!(
        origin_rows(&client, addr, operator).await.is_empty(),
        "the refused candidate wrote no origin-change row"
    );

    // Control: the next COMMITTED reload is installed and publishes once (SEED -> none), one row.
    kept.publish_variant(|_| {}).await;
    let mut rows = Vec::new();
    for _ in 0..100 {
        rows = origin_rows(&client, addr, operator).await;
        if !rows.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(
        rows.len(),
        1,
        "the installed reload writes one row: {rows:?}"
    );
    let message = rows[0]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains(&format!("from {SEED} to none")),
        "the row names the installed change: {message}"
    );
    assert_eq!(
        publish_one(operator, None),
        Vec::new(),
        "the installed reload moved the memory to its stated origin (none)"
    );

    server.abort();
    let _ = server.await;
    kept.stop().await;
    println!("{WITNESS}");
}
