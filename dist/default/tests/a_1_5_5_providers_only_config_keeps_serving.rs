// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! RULES A6 under LAW 7 (MIGRATE-EMPTY-POOLS): a plane whose section the document does not write is
//! not opened, and 1.5.5 served its LLM surface for every document. A 1.5.5 document that names a
//! provider and no `models:` or `pools:` boots through the first boot's upgrade, which writes the
//! LLM plane's `pools:` section empty, and the upgraded node keeps serving that surface: the
//! catalog route lists, and a chat call is answered by the plane as 1.5.5 answered it (a model no
//! pool and no configured model names does not exist), never as a route the node does not have.

#![cfg(unix)]
#![cfg(linked_section_pools)]

mod common;

use std::path::PathBuf;

use busbar_contract::yaml::prelude::{Value, ValueExt as _};

fn workdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-providers-only-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    dir
}

/// A 1.5.5 document (no `config_version`): the operator token by reference, one provider, and no
/// `models:` and no `pools:`.
fn config_1_5_5(data: u16, admin: u16, signing: &str) -> String {
    format!(
        "listen: \"127.0.0.1:{data}\"
admin_listen: \"127.0.0.1:{admin}\"
listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}
admin_listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}
admin_require_mtls: false
store: {{ module: memory }}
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

#[test]
fn a_1_5_5_providers_only_config_boots_and_serves_chat() {
    let dir = workdir("serves");
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let signing = common::chat_spend::signing_key(&dir);
    let config = dir.join("config.yaml");
    std::fs::write(
        &config,
        config_1_5_5(data, admin, &signing.display().to_string()),
    )
    .expect("write config.yaml");
    let upstream = common::chat_spend::chat_upstream(serde_json::json!({
        "prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2
    }));
    let providers = dir.join("providers.yaml");
    // `error_map` is required on a written catalog entry (the plane's provider schema).
    std::fs::write(
        &providers,
        format!(
            "mock:\n  protocol: openai\n  base_url: \"http://127.0.0.1:{upstream}\"\n  \
             error_map: {{}}\n"
        ),
    )
    .expect("write providers.yaml");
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
        .unwrap_or_else(|log| panic!("the 1.5.5 document boots migrated; log:\n{log}"));

    let migrated = std::fs::read_to_string(&config).expect("config.yaml");
    let doc: Value = busbar_contract::yaml::from_str(&migrated).expect("the migrated YAML");
    assert!(
        doc.get("config_version").is_some(),
        "the first boot stamped the migrated document:\n{migrated}"
    );
    assert!(
        matches!(doc.get("pools"), Some(Value::Map(_))),
        "the upgrade wrote the LLM plane's section, so LAW 7 opens it:\n{migrated}"
    );

    let (status, minted) = gateway.admin(
        "POST",
        "/api/v1/admin/keys",
        Some(r#"{"name":"providers-only","allowed_pools":["*"]}"#),
    );
    assert!(status < 300, "mint a key: {status} {minted}");
    let token = minted
        .split("\"token\":\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("the admin API mints a key: {minted}"))
        .to_owned();

    let (status, listing) =
        common::chat_spend::http(gateway.data, "GET", "/v1/models", Some(&token), None);
    assert_eq!(
        status,
        200,
        "the LLM plane's catalog route is served: {listing}\nlog:\n{}",
        gateway.log()
    );

    let (status, answer) = common::chat_spend::http(
        gateway.data,
        "POST",
        "/v1/chat/completions",
        Some(&token),
        Some(r#"{"model":"mock-model","messages":[{"role":"user","content":"hi"}]}"#),
    );
    assert!(
        answer.contains("does not exist"),
        "the chat route is the plane's, answering as 1.5.5 did ({status}): {answer}\nlog:\n{}",
        gateway.log()
    );
    drop(gateway);
    let _ = std::fs::remove_dir_all(&dir);
}
