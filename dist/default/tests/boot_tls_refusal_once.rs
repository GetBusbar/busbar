// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#![cfg(all(unix, linked_section_pools))]

use crate::common;

use std::path::PathBuf;
use std::process::Command;

fn fixture_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("busbar-boot-tls-once-{}-{}", std::process::id(), {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        format!(
            "{}-{}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos()),
            line!(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        )
    }));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn a_tls_material_refusal_names_the_listener_once() {
    let dir = fixture_dir();
    let port = common::boot::free_port();
    std::fs::write(
        dir.join("providers.yaml"),
        "mock:\n  protocol: anthropic\n  base_url: \"http://127.0.0.1:9\"\n  error_map: {}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            r#"config_version: 1
listen: "127.0.0.1:{port}"
admin_listen: "127.0.0.1:0"
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test" }}
store: {{module: memory}}
auth:
  chain: [anonymous]
  role_bindings:
    anonymous:
      "*": {{ allowed_pools: ["*"] }}
tls:
  cert: {{ env: BOOT_TLS_ONCE_CERT }}
  key: {{ env: BOOT_TLS_ONCE_KEY }}
providers:
  mock:
    api_key: {{ env: MOCK_KEY }}
pools:
  models:
    test-model:
      provider: mock
  op:
    members:
      - model: test-model
"#
        ),
    )
    .unwrap();

    let out = Command::new(common::boot::exe())
        .env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env_remove("BUSBAR_PROVIDERS")
        .env("MOCK_KEY", "x")
        .env("BOOT_TLS_ONCE_CERT", "not-a-pem-certificate")
        .env("BOOT_TLS_ONCE_KEY", "not-a-pem-key")
        .output()
        .expect("run busbar");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "boot must refuse; stderr:\n{stderr}"
    );
    let line = stderr
        .lines()
        .find(|l| l.contains("TLS configuration error for '"))
        .unwrap_or_else(|| panic!("no TLS refusal line; stderr:\n{stderr}"));
    assert_eq!(
        line.matches("TLS configuration error for '").count(),
        1,
        "the refusal names the listener once, as 1.5.5 does: {line}"
    );
    assert!(
        line.contains(&format!(
            "TLS configuration error for '127.0.0.1:{port}': TLS cert"
        )),
        "the reason follows the listener directly: {line}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
