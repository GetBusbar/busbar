// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! LAW 7 on the real default binary (ONE-PATH.md:26-28, DESIGN-REFINE section 16; P095-44 G:172,
//! G:174): the default build links every plane, and a 1.5.5 document configures only the LLM
//! surface (root `providers:` and `models:`). It boots through the first boot's upgrade,
//! which moves the adopted roots under the LLM plane's `pools:`, and serves the 1.5.5 surface; each
//! linked plane whose section the document does not write is not opened: its routes are no route,
//! and the boot says nothing of it.

#![cfg(unix)]
#![cfg(linked_section_pools)]

use crate::common;

use std::path::PathBuf;

/// The instance name and one route of each linked plane a 1.5.5 document does not configure.
const UNCONFIGURED: [(&str, &str); 4] = [
    ("mcp", "/mcp"),
    ("a2a", "/a2a"),
    ("decisions", "/v1/systemone"),
    ("streaming", "/v1/realtime/client_secrets"),
];

fn workdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-law7-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    dir
}

/// A 1.5.5 document (no `config_version`): the operator token by reference, one keyless provider,
/// and its model at the root, and nothing of any other plane.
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
    allow_private: true
models:
  test-model:
    provider: mock
"
    )
}

/// The node booted on the 1.5.5 document, ready.
fn boot_1_5_5(name: &str) -> (PathBuf, common::chat_spend::Gateway) {
    let dir = workdir(name);
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let signing = common::chat_spend::signing_key(&dir);
    let config = dir.join("config.yaml");
    std::fs::write(
        &config,
        config_1_5_5(data, admin, &signing.display().to_string()),
    )
    .expect("write config.yaml");
    let upstream = common::chat_spend::chat_upstream(
        busbar_plugin_sdk::json::parse_foreign(
            &busbar_plugin_sdk::json::to_vec(&busbar_plugin_sdk::json::json!({
                "prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2
            }))
            .expect("the usage is JSON"),
        )
        .expect("the usage reads as the upstream's"),
    );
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
    let _ = common::boot::migrate(&config);
    let mut gateway =
        common::chat_spend::Gateway::spawn(&dir, &config, &providers, data, admin, &[]);
    gateway
        .ready()
        .unwrap_or_else(|log| panic!("the 1.5.5 document boots migrated; log:\n{log}"));
    (dir, gateway)
}

/// A key the operator minted, granted every pool.
fn mint(gateway: &common::chat_spend::Gateway) -> String {
    let (status, minted) = gateway.admin(
        "POST",
        "/api/v1/admin/keys",
        Some(r#"{"name":"law7","allowed_pools":["*"]}"#),
    );
    assert!(status < 300, "mint a key: {status} {minted}");
    minted
        .split("\"token\":\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("the admin API mints a key: {minted}"))
        .to_owned()
}

/// G:172: the 1.5.5 surface is served (a chat call to the migrated model answers 200), the
/// one configured plane is the one plane served, and no unconfigured plane's route is a route.
#[test]
fn a_1_5_5_config_serves_the_1_5_5_surface_and_each_configured_plane_serves_its_own() {
    let (dir, gateway) = boot_1_5_5("surface");
    let token = mint(&gateway);
    let (status, answer) = common::chat_spend::http(
        gateway.data,
        "POST",
        "/v1/chat/completions",
        Some(&token),
        Some(r#"{"model":"test-model","messages":[{"role":"user","content":"hi"}]}"#),
    );
    assert_eq!(
        status,
        200,
        "the 1.5.5 chat call: {answer}\nlog:\n{}",
        gateway.log()
    );
    let log = gateway.log();
    assert!(
        log.contains("MIN-3 boot: 1 planes served through ports"),
        "the LLM plane is the one plane served; log:\n{log}"
    );
    for (plane, path) in UNCONFIGURED {
        let (status, answer) = common::chat_spend::http(
            gateway.data,
            "POST",
            path,
            Some(&token),
            Some(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#),
        );
        assert_eq!(
            status, 404,
            "{plane} is not configured, so POST {path} is no route: {answer}"
        );
    }
    drop(gateway);
    let _ = std::fs::remove_dir_all(&dir);
}

/// G:174: the boot prints no line from a linked plane the document does not configure: no route
/// line names its routes, and no line is tagged with its instance.
#[test]
fn a_1_5_5_config_boot_prints_nothing_from_an_unconfigured_plane() {
    let (dir, gateway) = boot_1_5_5("quiet");
    let log = gateway.log();
    for (plane, path) in UNCONFIGURED {
        let marks = [
            format!("'{plane}/"),
            format!("instance={plane}"),
            format!("plane.{plane} "),
            format!("({path})"),
        ];
        let said: Vec<&str> = log
            .lines()
            .filter(|line| marks.iter().any(|mark| line.contains(mark.as_str())))
            .collect();
        assert!(
            said.is_empty(),
            "the boot says nothing of the unconfigured {plane} plane, yet:\n{}\nlog:\n{log}",
            said.join("\n")
        );
    }
    assert!(
        log.contains("MIN-3 boot: 1 planes served through ports"),
        "only the configured plane is served; log:\n{log}"
    );
    drop(gateway);
    let _ = std::fs::remove_dir_all(&dir);
}
