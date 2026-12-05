// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-ABSENT-STORE (ABI-MIN3-INTERFACE §14), the booted arm: a 1.5.5 config with no `store:` block boots on
//! the FB_EPHEMERAL store. The first boot's upgrade names the one linked store image that declares
//! `store::FB_EPHEMERAL` (busbar-migrate absent_store.rs, `Registry::ephemeral_stores`), the node serves on it,
//! and what it held is gone after a restart, as 1.5.5's built-in RAM store was.

#![cfg(unix)]
#![cfg(linked_section_pools)]

use crate::common;

use std::path::PathBuf;

use busbar_plugin_sdk::yaml::prelude::{Value, ValueExt as _};

fn workdir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-absent-store-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    dir
}

/// A 1.5.5 document (no `config_version`) with no `store:` block at all.
fn config_1_5_5(data: u16, admin: u16, signing: &str) -> String {
    format!(
        "listen: \"127.0.0.1:{data}\"
admin_listen: \"127.0.0.1:{admin}\"
listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}
admin_listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}
admin_require_mtls: false
identity-providers:
  admin-tokens:
    module: admin-tokens
    token: {{ env: BUSBAR_ADMIN_TOKEN }}
auth:
  chain: [keys]
  signing_key: {{ file: \"{signing}\" }}
  admin_auth: [admin-tokens]
providers:
  mock:
    api_key: none
"
    )
}

fn mint(gateway: &common::chat_spend::Gateway) -> String {
    let (status, minted) = gateway.admin(
        "POST",
        "/api/v1/admin/keys",
        Some(r#"{"name":"absent-store","allowed_pools":["*"]}"#),
    );
    assert!(status < 300, "mint a key: {status} {minted}");
    minted
        .split("\"token\":\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("the admin API mints a key: {minted}"))
        .to_owned()
}

#[test]
fn no_store_block_boots_on_the_ephemeral_store() {
    let dir = workdir();
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let signing = common::chat_spend::signing_key(&dir);
    let config = dir.join("config.yaml");
    std::fs::write(
        &config,
        config_1_5_5(data, admin, &signing.display().to_string()),
    )
    .expect("write config.yaml");
    let providers = dir.join("providers.yaml");
    std::fs::write(
        &providers,
        "mock:\n  protocol: openai\n  base_url: \"http://127.0.0.1:9\"\n  error_map: {}\n",
    )
    .expect("write providers.yaml");

    let _ = common::boot::migrate(&config);
    let mut gateway = common::chat_spend::Gateway::spawn(
        &dir,
        &config,
        &providers,
        data,
        admin,
        &[("RUST_LOG", "info")],
    );
    gateway
        .ready()
        .unwrap_or_else(|log| panic!("a store-less 1.5.5 document boots; log:\n{log}"));

    let migrated = std::fs::read_to_string(&config).expect("config.yaml");
    let doc: Value = busbar_plugin_sdk::yaml::from_str(&migrated).expect("the migrated YAML");
    assert!(
        doc.get("config_version").is_some(),
        "the first boot stamped the document:\n{migrated}"
    );
    assert_eq!(
        doc.get("store")
            .and_then(|store| store.get("module"))
            .and_then(Value::as_str),
        Some("memory"),
        "the upgrade names the one linked FB_EPHEMERAL store:\n{migrated}"
    );

    let token = mint(&gateway);
    let (status, listing) =
        common::chat_spend::http(gateway.data, "GET", "/v1/models", Some(&token), None);
    assert_eq!(
        status,
        200,
        "the node serves a key held by the ephemeral store: {listing}\nlog:\n{}",
        gateway.log()
    );
    drop(gateway);

    // The restart boots the now-stamped document on the same store: what the store held is gone.
    let mut restarted = common::chat_spend::Gateway::spawn(
        &dir,
        &config,
        &providers,
        data,
        admin,
        &[("RUST_LOG", "info")],
    );
    restarted
        .ready()
        .unwrap_or_else(|log| panic!("the stamped document boots again; log:\n{log}"));
    let (status, refused) =
        common::chat_spend::http(restarted.data, "GET", "/v1/models", Some(&token), None);
    assert_eq!(
        status,
        401,
        "a key the ephemeral store held does not survive a restart: {refused}\nlog:\n{}",
        restarted.log()
    );
    drop(restarted);
    let _ = std::fs::remove_dir_all(&dir);
}
