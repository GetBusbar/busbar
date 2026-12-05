// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BYOK-MODEL, owed (designer 2A-sec T7): the 1.5.5 BYOK recipe, an open front door (`auth.chain: []`) with
//! `pools.upstream_credentials: passthrough`, UPGRADES (the first boot writes `auth.chain: [anonymous]` and the
//! anonymous binding carrying `allow_caller_credential: ["*"]`), BOOTS, and RELAYS: a caller's own provider key,
//! presented on the carrier the provider's protocol declares, reaches the upstream exactly, and the provider's
//! configured key never does. Until now only the upgrade was tested.
//!
//! Red until the shipped llm plane declares its caller carriers (INTERFACE-MOVE row 15,
//! D_PROTOCOL_CALLER_CARRIER): before that a passthrough member is refused at boot (BUSBAR-3413).

#![cfg(unix)]
#![cfg(linked_section_pools)]

use crate::common;

use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use busbar_plugin_sdk::yaml::prelude::{Value, ValueExt as _};

/// The caller's own provider key, and the provider key the operator configured (never sent for a caller).
const CALLER_KEY: &str = "sk-byok-caller-own-key-0123456789";
const LANE_KEY: &str = "sk-byok-operator-lane-key-9876543210";

fn workdir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-1-5-5-byok-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    dir
}

/// A mock OpenAI Chat upstream answering every chat completion 200; it keeps every request head it was sent.
fn recording_upstream() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the mock upstream");
    let port = listener.local_addr().expect("its address").port();
    let heads = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&heads);
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let kept = Arc::clone(&kept);
            std::thread::spawn(move || {
                let Some((head, _)) = common::upstream::read_request(&mut conn) else {
                    return;
                };
                kept.lock().unwrap().push(head);
                common::upstream::respond(
                    &mut conn,
                    200,
                    &busbar_plugin_sdk::json::json!({
                        "id": "chatcmpl-byok", "object": "chat.completion", "created": 1,
                        "model": "test-model",
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"},
                                     "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
                    }),
                );
            });
        }
    });
    (port, heads)
}

/// The 1.5.5 BYOK recipe (no `config_version`): the open relay, `passthrough` for every pool, one model of a
/// provider whose configured key is `LANE_KEY`, and one pool over it.
fn config_1_5_5(data: u16, admin: u16, lane_key: &str) -> String {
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
  chain: []
  admin_auth: [admin-tokens]
providers:
  mock:
    api_key: {{ file: \"{lane_key}\" }}
    insecure_transport: {{ accept: [plaintext], reason: \"loopback test\" }}
models:
  test-model:
    provider: mock
pools:
  upstream_credentials: passthrough
  byok:
    members: [test-model]
"
    )
}

#[test]
fn the_1_5_5_byok_recipe_upgrades_boots_and_relays_the_callers_own_key() {
    let dir = workdir();
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let lane_key = dir.join("provider-api-key");
    std::fs::write(&lane_key, LANE_KEY).expect("write the provider key");
    let config = dir.join("config.yaml");
    std::fs::write(
        &config,
        config_1_5_5(data, admin, &lane_key.display().to_string()),
    )
    .expect("write config.yaml");
    let (upstream, heads) = recording_upstream();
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
    // Unstamped 1.5.5 config is refused by `busbar --validate` with BUSBAR-9007 naming
    // `busbar-migrate` without touching disk.
    let validated = std::process::Command::new(common::boot::exe())
        .args(["--validate", "--config"])
        .arg(&config)
        .output()
        .expect("run busbar --validate on unstamped 1.5.5 config");
    let validated_log = format!(
        "{}{}",
        String::from_utf8_lossy(&validated.stdout),
        String::from_utf8_lossy(&validated.stderr)
    );
    assert!(
        !validated.status.success(),
        "unstamped 1.5.5 config must be refused before busbar-migrate:\n{validated_log}"
    );
    assert!(
        validated_log.contains("BUSBAR-9007") && validated_log.contains("busbar-migrate"),
        "validate refusal must name BUSBAR-9007 and busbar-migrate:\n{validated_log}"
    );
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
        .unwrap_or_else(|log| panic!("the 1.5.5 BYOK recipe boots upgraded; log:\n{log}"));

    // UPGRADES: the open relay is written `[anonymous]`, its binding carrying the caller-credential grant.
    let migrated = std::fs::read_to_string(&config).expect("config.yaml");
    let doc: Value = busbar_plugin_sdk::yaml::from_str(&migrated).expect("the migrated YAML");
    let auth = doc.get("auth").expect("the auth block");
    assert_eq!(
        auth.get("chain")
            .and_then(|chain| chain.as_sequence())
            .map(|chain| chain
                .iter()
                .filter_map(|member| member.as_str())
                .collect::<Vec<_>>()),
        Some(vec!["anonymous"]),
        "the upgrade writes the open relay as `[anonymous]`:\n{migrated}"
    );
    assert!(
        migrated.contains("allow_caller_credential"),
        "the anonymous binding carries the caller-credential grant:\n{migrated}"
    );
    assert!(
        gateway.log().contains("BUSBAR-8014"),
        "the open relay holding the grant is said at boot; log:\n{}",
        gateway.log()
    );

    // RELAYS: the caller's own key, on the carrier the protocol declares (its bearer field), reaches the upstream.
    let (status, answer) = common::chat_spend::http(
        gateway.data,
        "POST",
        "/v1/chat/completions",
        Some(CALLER_KEY),
        Some(r#"{"model":"byok","messages":[{"role":"user","content":"hi"}]}"#),
    );
    assert_eq!(
        status,
        200,
        "the caller is served on its own key: {answer}\nlog:\n{}",
        gateway.log()
    );
    let sent: Vec<String> = heads
        .lock()
        .unwrap()
        .iter()
        .filter(|head| head.contains("chat/completions"))
        .cloned()
        .collect();
    assert_eq!(sent.len(), 1, "one upstream call: {sent:?}");
    assert!(
        sent[0].contains(CALLER_KEY),
        "the caller's own key reaches the upstream: {}",
        sent[0]
    );
    assert!(
        !sent[0].contains(LANE_KEY),
        "the provider's configured key is never sent for a caller: {}",
        sent[0]
    );
    assert!(
        !answer.contains(CALLER_KEY) && !gateway.log().contains(CALLER_KEY),
        "the caller's key is never echoed or logged"
    );

    // BY NAME: the model called directly takes the caller's key too, and with none is refused before any upstream call.
    let by_name = |key| {
        common::chat_spend::http(
            gateway.data,
            "POST",
            "/v1/chat/completions",
            key,
            Some(r#"{"model":"test-model","messages":[{"role":"user","content":"hi"}]}"#),
        )
    };
    let (status, answer) = by_name(None);
    assert_eq!(status, 401, "no key of the caller's own: {answer}");
    assert_eq!(by_name(Some(CALLER_KEY)).0, 200);
    let heads = heads.lock().unwrap();
    let chats = heads
        .iter()
        .filter(|head| head.contains("chat/completions"));
    assert_eq!(
        chats.count(),
        2,
        "the refused call never reached the upstream"
    );
    assert!(!heads.iter().any(|head| head.contains(LANE_KEY)));
    drop(heads);
    drop(gateway);
    let _ = std::fs::remove_dir_all(&dir);
}
