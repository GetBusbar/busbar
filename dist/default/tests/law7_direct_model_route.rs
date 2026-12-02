// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#![cfg(unix)]
#![cfg(linked_section_pools)]

use crate::common;

use busbar_plugin_sdk::json;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const ADMIN_TOKEN: &str = "law7-direct-model-route-admin";
/// Its SHA-256, as the admin-tokens plugin's `settings` state it.
const ADMIN_TOKEN_SHA256: &str = "603cf955a65f5826acbade8e53b7b1378f7bbd1b9707d184eb61a4bf401f2e3b";

fn upstream_answer() -> json::Value {
    json::json!({
        "id": "msg_law7_direct",
        "type": "message",
        "role": "assistant",
        "model": "test-model",
        "content": [{"type": "text", "text": "served"}],
        "stop_reason": "end_turn",
        "stop_sequence": null,
        "usage": {"input_tokens": 3, "output_tokens": 1}
    })
}

fn upstream() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the far end");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            std::thread::spawn(move || {
                if common::upstream::read_request(&mut conn).is_some() {
                    common::upstream::respond(&mut conn, 200, &upstream_answer());
                }
            });
        }
    });
    port
}

fn fixture_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "busbar-law7-direct-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn write_configs(dir: &Path, upstream: u16, data: u16, admin: u16, pools: &str) {
    let catalog = include_str!("fixtures/mock_provider.yaml");
    assert!(
        catalog.contains("\"http://127.0.0.1:9\""),
        "mock_provider.yaml states the base URL this test repoints"
    );
    std::fs::write(
        dir.join("providers.yaml"),
        catalog.replace(
            "\"http://127.0.0.1:9\"",
            &format!("\"http://127.0.0.1:{upstream}\""),
        ),
    )
    .unwrap();
    let signing_key = Command::new(common::boot::exe())
        .arg("--generate-signing-key")
        .output()
        .expect("generate a signing key");
    assert!(signing_key.status.success(), "--generate-signing-key");
    std::fs::write(dir.join("signing.key"), &signing_key.stdout).unwrap();
    let pools_block = if let Some(rest) = pools.strip_prefix("pools:\n") {
        format!("pools:\n  models:\n    test-model:\n      provider: mock\n{rest}")
    } else if pools.trim().is_empty() {
        "pools:\n  models:\n    test-model:\n      provider: mock\n".to_owned()
    } else {
        format!("pools:\n  models:\n    test-model:\n      provider: mock\n{pools}")
    };
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            r#"config_version: 1
listen: "127.0.0.1:{data}"
listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test" }}
admin_listen: "127.0.0.1:{admin}"
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test" }}
store: {{module: memory}}
admin_require_mtls: false
identity-providers:
  admin-tokens:
    module: admin-tokens
    settings: {{ sha256: "{ADMIN_TOKEN_SHA256}" }}
auth:
  chain:
    - keys
  signing_key: {{ file: "{signing}" }}
  admin_auth:
    - admin-tokens
providers:
  mock:
    api_key: {{ env: MOCK_KEY }}
    allow_private: true
    insecure_transport: {{ accept: [plaintext], reason: "loopback test" }}
{pools_block}"#,
            signing = dir.join("signing.key").display()
        ),
    )
    .unwrap();
}

fn http_request(
    addr: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    token: Option<&str>,
) -> (u16, String) {
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    rt.block_on(async {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .expect("client");
        let mut req = match method {
            "POST" => client.post(format!("http://{addr}{path}")),
            _ => client.get(format!("http://{addr}{path}")),
        };
        if let Some(t) = token {
            req = req.header(reqwest::header::AUTHORIZATION, format!("Bearer {t}"));
        }
        if let Some(b) = body {
            req = req
                .header("content-type", "application/json")
                .body(b.to_string());
        }
        let resp = req.send().await.expect("request");
        let status = resp.status().as_u16();
        (status, resp.text().await.unwrap_or_default())
    })
}

fn wait_for(budget: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + budget;
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    cond()
}

fn direct_route_answer(tag: &str, upstream: u16, pools: &str) -> (u16, String) {
    let dir = fixture_dir(tag);
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    write_configs(&dir, upstream, data, admin, pools);
    let log_path = dir.join("out.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let log_err = log.try_clone().unwrap();
    let mut child = Command::new(common::boot::exe())
        .env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env_remove("BUSBAR_PROVIDERS")
        .env("MOCK_KEY", "x")
        .stdout(log)
        .stderr(log_err)
        .spawn()
        .expect("spawn busbar");
    let _dump = common::boot::DumpOnPanic(&log_path);
    let read = || std::fs::read_to_string(&log_path).unwrap_or_default();
    let booted = wait_for(Duration::from_secs(30), || {
        if let Some(status) = child.try_wait().expect("try_wait") {
            panic!(
                "busbar exited before listening ({status:?}); log:\n{}",
                read()
            );
        }
        common::boot::healthz_answers(data)
    });
    assert!(
        booted,
        "busbar did not reach 'listening' in 30s; log:\n{}",
        read()
    );
    let (_, minted) = http_request(
        &format!("127.0.0.1:{admin}"),
        "POST",
        "/api/v1/admin/keys",
        // Key access is deny by default (ARCH-DECISIONS 7): a mint that states no grant reaches
        // nothing. The 1.5.5 unrestricted key this route served is `allowed_pools: ["*"]`.
        Some(r#"{"name":"law7-direct","allowed_pools":["*"]}"#),
        Some(ADMIN_TOKEN),
    );
    let token = minted
        .split("\"token\":\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_else(|| panic!("the admin API must mint a key: {minted}"))
        .to_string();
    let answer = http_request(
        &format!("127.0.0.1:{data}"),
        "POST",
        "/test-model/v1/messages",
        Some(
            r#"{"model":"test-model","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}"#,
        ),
        Some(&token),
    );
    let _ = Command::new("kill")
        .arg("-TERM")
        .arg(child.id().to_string())
        .status();
    if !wait_for(Duration::from_secs(15), || {
        child.try_wait().expect("try_wait").is_some()
    }) {
        let _ = child.kill();
    }
    let _ = std::fs::remove_dir_all(&dir);
    answer
}

#[test]
fn a_direct_routing_config_is_served_as_one_naming_the_planes_verb() {
    let far = upstream();
    let direct = direct_route_answer("direct", far, "");
    let pooled = direct_route_answer(
        "pooled",
        far,
        "pools:\n  everyone:\n    members:\n      - model: test-model\n",
    );
    assert_eq!(
        direct.0, 200,
        "the direct route is served by the plane its `models:` selects: {direct:?}"
    );
    assert_eq!(
        json::parse_value(direct.1.as_bytes()).ok(),
        Some(upstream_answer()),
        "the far end's message, as 1.5.5 relayed it: {direct:?}"
    );
    assert_eq!(
        direct, pooled,
        "byte for byte what the same route answers when config also names the plane's verb"
    );
}
