// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-ALIAS (ABI-MIN3-INTERFACE §14, rounds 9, 11, 12), the booted arm: every word a linked image answers to (its
//! identity and each of its `former_names`) resolves `module:` in a 1.5.5 config and in a current (stamped) one.
//! The words are the default store's: the linked store-memory image is `busbar-store-memory`, admitted under its
//! former name `memory` (the 1.5.5 module word). A 1.5.5 document naming either word boots through the first
//! boot's upgrade; the stamped document it wrote boots again naming either word.

#![cfg(unix)]
#![cfg(linked_section_pools)]

use crate::common;

use std::path::{Path, PathBuf};

use busbar_plugin_sdk::yaml::prelude::{Value, ValueExt as _};
use busbar_plugin_sdk::yaml::{MappingExt as _, Value as Yaml};

/// The linked store image's identity and its one former name.
const WORDS: [&str; 2] = ["busbar-store-memory", "memory"];

fn workdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-c-alias-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    dir
}

/// A 1.5.5 document (no `config_version`) naming its store by `word`.
fn config_1_5_5(data: u16, admin: u16, signing: &str, word: &str) -> String {
    format!(
        "listen: \"127.0.0.1:{data}\"
admin_listen: \"127.0.0.1:{admin}\"
listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}
admin_listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}
admin_require_mtls: false
store: {{ module: {word} }}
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

fn boot(dir: &Path, data: u16, admin: u16, what: &str) {
    let config = dir.join("config.yaml");
    let providers = dir.join("providers.yaml");
    let mut gateway = common::chat_spend::Gateway::spawn(
        dir,
        &config,
        &providers,
        data,
        admin,
        &[("RUST_LOG", "info")],
    );
    gateway
        .ready()
        .unwrap_or_else(|log| panic!("{what} boots; log:\n{log}"));
    let (status, body) = gateway.admin("GET", "/api/v1/admin/keys", None);
    assert_eq!(status, 200, "{what} serves its admin API: {body}");
    drop(gateway);
}

fn store_module(config: &Path) -> String {
    let text = std::fs::read_to_string(config).expect("config.yaml");
    let doc: Value = busbar_plugin_sdk::yaml::from_str(&text).expect("the YAML");
    assert!(
        doc.get("config_version").is_some(),
        "the first boot stamped the document:\n{text}"
    );
    doc.get("store")
        .and_then(|store| store.get("module"))
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("the stamped document names its store:\n{text}"))
        .to_owned()
}

/// Rewrite the stamped document's `store.module` to `word`, nothing else.
fn rename_store(config: &Path, word: &str) {
    let text = std::fs::read_to_string(config).expect("config.yaml");
    let mut doc: Yaml = busbar_plugin_sdk::yaml::from_str(&text).expect("the YAML");
    let store = doc
        .as_mapping_mut()
        .expect("the document is a mapping")
        .get_key_mut("store")
        .and_then(Yaml::as_mapping_mut)
        .expect("the stamped document has a store block");
    store.insert_key(Yaml::from("module"), Yaml::from(word));
    std::fs::write(
        config,
        busbar_plugin_sdk::yaml::to_string(&doc).expect("the YAML writes"),
    )
    .expect("write config.yaml");
}

#[test]
fn every_word_resolves_module_in_old_and_current_configs() {
    for word in WORDS {
        let dir = workdir(word);
        let (data, admin) = (common::boot::free_port(), common::boot::free_port());
        let signing = common::chat_spend::signing_key(&dir);
        std::fs::write(
            dir.join("config.yaml"),
            config_1_5_5(data, admin, &signing.display().to_string(), word),
        )
        .expect("write config.yaml");
        std::fs::write(
            dir.join("providers.yaml"),
            "mock:\n  protocol: openai\n  base_url: \"http://127.0.0.1:9\"\n  error_map: {}\n",
        )
        .expect("write providers.yaml");

        let _ = common::boot::migrate(&dir.join("config.yaml"));
        boot(
            &dir,
            data,
            admin,
            &format!("a 1.5.5 document naming `module: {word}`"),
        );
        let written = store_module(&dir.join("config.yaml"));
        assert!(
            WORDS.contains(&written.as_str()),
            "the upgrade names the store by one of its words, not {written}"
        );

        for current in WORDS {
            rename_store(&dir.join("config.yaml"), current);
            boot(
                &dir,
                data,
                admin,
                &format!("a stamped document naming `module: {current}`"),
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
