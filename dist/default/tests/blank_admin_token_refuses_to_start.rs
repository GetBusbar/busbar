// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A BLANK OPERATOR CREDENTIAL REFUSES TO START (LEDGER S-R19; restored from the deleted root test
//! `blank_admin_token_refuses_to_start` as a native start test over the linked `admin-tokens` image).
//!
//! The real default binary is started with the operator credential (`identity-providers.admin-tokens`, the
//! `auth.admin_auth` gate) blank in every way an operator can write it: the 1.6 `settings.sha256` holding the
//! digest of an empty token or a template whose variable is empty or whitespace-only, and the 1.5 `token:` form
//! whose reference resolves to an empty, a whitespace-only or a tab-and-newline value, or written inline as
//! whitespace. Each start exits refused, binds no listener, and names the operator credential's instance. The
//! control: the same configuration with a real token starts and serves both listeners, so each refusal is the
//! blank credential's and no other's.

#![cfg(unix)]

#[path = "common/boot.rs"]
mod boot;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// The SHA-256 of the empty string: the digest a blank admin token hashes to.
const EMPTY_DIGEST: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// The control's operator token.
const REAL_TOKEN: &str = "blank-admin-token-control-operator-token";

fn workdir(tag: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "busbar-blank-admin-token-{}-{tag}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the test's work directory");
    dir
}

/// The configuration with the operator credential's instance written as `operator` (its YAML after
/// `admin-tokens: `).
fn write_configs(dir: &Path, data: u16, admin: u16, operator: &str) {
    std::fs::write(
        dir.join("providers.yaml"),
        "mock:\n  protocol: openai\n  base_url: \"http://127.0.0.1:9\"\n  error_map: {}\n",
    )
    .expect("providers.yaml");
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            r#"config_version: 1
listen: "127.0.0.1:{data}"
listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test listener" }}
admin_listen: "127.0.0.1:{admin}"
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test admin listener" }}
store: {{ module: memory }}
identity-providers:
  admin-tokens: {operator}
auth:
  chain: []
  admin_auth: [admin-tokens]
providers:
  mock:
    api_key: {{ env: MOCK_KEY }}
models:
  test-model:
    provider: mock
"#
        ),
    )
    .expect("config.yaml");
}

/// Start the binary on `operator` with `BUSBAR_ADMIN_TOKEN` and `BUSBAR_ADMIN_TOKEN_SHA256` set to `env`.
fn start(dir: &Path, operator: &str, env: &str) -> (boot::Reap, u16, u16) {
    let (data, admin) = (boot::free_port(), boot::free_port());
    write_configs(dir, data, admin, operator);
    let log = std::fs::File::create(dir.join("out.log")).expect("the boot log");
    let node = boot::Reap(
        Command::new(boot::exe())
            .current_dir(dir)
            .env("BUSBAR_CONFIG", dir.join("config.yaml"))
            .env_remove("BUSBAR_PROVIDERS")
            .env("MOCK_KEY", "x")
            .env("BUSBAR_ADMIN_TOKEN", env)
            .env("BUSBAR_ADMIN_TOKEN_SHA256", env)
            .stdout(log.try_clone().expect("the boot log"))
            .stderr(log)
            .spawn()
            .expect("start the default binary"),
    );
    (node, data, admin)
}

fn log(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("out.log")).unwrap_or_default()
}

#[test]
fn blank_admin_token_refuses_to_start() {
    let digest_of_empty =
        format!("{{ module: admin-tokens, settings: {{ sha256: \"{EMPTY_DIGEST}\" }} }}");
    let template =
        "{ module: admin-tokens, settings: { sha256: \"${BUSBAR_ADMIN_TOKEN_SHA256}\" } }";
    let referenced = "{ module: admin-tokens, token: { env: BUSBAR_ADMIN_TOKEN } }";
    let inline = "{ module: admin-tokens, token: \"   \" }";
    let cases: [(&str, &str, &str); 7] = [
        ("the digest of an empty token", &digest_of_empty, "unused"),
        ("a template over an empty variable", template, ""),
        (
            "a template over a whitespace-only variable",
            template,
            "   ",
        ),
        ("a reference resolving to an empty token", referenced, ""),
        (
            "a reference resolving to a whitespace-only token",
            referenced,
            "   ",
        ),
        (
            "a reference resolving to tabs and newlines",
            referenced,
            "\n\t ",
        ),
        ("a whitespace-only token written inline", inline, "unused"),
    ];
    for (what, operator, env) in cases {
        let dir = workdir("blank");
        let (mut node, data, _) = start(&dir, operator, env);
        let deadline = Instant::now() + Duration::from_secs(60);
        let status = loop {
            if let Some(status) = node.try_wait().expect("poll the binary") {
                break status;
            }
            if Instant::now() > deadline || boot::healthz_answers(data) {
                panic!(
                    "the binary started with {what} as its operator credential; log:\n{}",
                    log(&dir)
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let out = log(&dir);
        assert!(
            !status.success(),
            "{what}: the start is refused; log:\n{out}"
        );
        assert!(
            !out.contains("busbar listening"),
            "{what}: nothing is bound; log:\n{out}"
        );
        assert!(
            out.contains("admin-tokens"),
            "{what}: the refusal names the operator credential's instance; log:\n{out}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // The control: the same configuration over a real token starts and serves both listeners.
    let dir = workdir("control");
    let digest = busbar_contract::redacted::sha256_hex(REAL_TOKEN.as_bytes());
    let (mut node, data, admin) = start(&dir, template, &digest);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = node.try_wait().expect("poll the binary") {
            panic!(
                "the control exited ({status:?}) over a real token; log:\n{}",
                log(&dir)
            );
        }
        assert!(
            Instant::now() < deadline,
            "the control never served; log:\n{}",
            log(&dir)
        );
        if boot::healthz_answers(data)
            && std::net::TcpStream::connect(("127.0.0.1", admin)).is_ok()
            && boot::log_shows_data_and_admin_listening(&log(&dir))
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(node);
    let _ = std::fs::remove_dir_all(&dir);
}
