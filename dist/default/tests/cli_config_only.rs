// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! UD-08: `--config-only` is the one flag that boots from the config file alone. `--ignore-overlay`
//! and `--safe-mode` are removed: each is a usage error naming `--config-only`, before any listener
//! is bound. Drives the REAL binary.

#![cfg(unix)]
#![cfg(linked_section_pools)]

use crate::common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const ADMIN_TOKEN: &str = "cli-config-only-admin-token";
const EXIT_USAGE: i32 = 2;

fn fixture_dir(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "cli-config-only-{name}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_configs(dir: &Path, data_port: u16, admin_port: u16) {
    std::fs::write(
        dir.join("providers.yaml"),
        "mock:\n  protocol: openai\n  base_url: \"http://127.0.0.1:9\"\n  error_map: {}\n  auth: bearer\n",
    )
    .unwrap();
    let digest = busbar_contract::redacted::sha256_hex(ADMIN_TOKEN.as_bytes());
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            r#"config_version: 1
listen: "127.0.0.1:{data_port}"
listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test listener" }}
admin_listen: "127.0.0.1:{admin_port}"
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback test admin listener" }}
store: {{ module: memory }}
identity-providers:
  admin-tokens: {{ module: admin-tokens, settings: {{ sha256: "{digest}" }} }}
auth:
  chain: [anonymous]
  admin_auth: [admin-tokens]
  role_bindings:
    anonymous:
      "*": {{ allowed_pools: [test-model] }}
providers:
  mock:
    api_key: {{ env: MOCK_KEY }}
pools:
  models:
    test-model-backend:
      provider: mock
  test-model:
    members:
      - {{ model: test-model-backend }}
  insecure_transport: {{ accept: plaintext, reason: "loopback test upstream" }}
"#
        ),
    )
    .unwrap();
}

fn command(dir: &Path) -> Command {
    let mut command = Command::new(common::boot::exe());
    command
        .current_dir(dir)
        .env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env_remove("BUSBAR_PROVIDERS")
        .env("MOCK_KEY", "x")
        .env("BUSBAR_ADMIN_TOKEN", ADMIN_TOKEN);
    command
}

fn get(port: u16, path: &str, header: &str) -> Result<String, String> {
    let mut stream =
        TcpStream::connect(("127.0.0.1", port)).map_err(|e| format!("connect: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{header}Connection: close\r\n\r\n")
                .as_bytes(),
        )
        .map_err(|e| format!("write: {e}"))?;
    let mut buf = String::new();
    stream
        .read_to_string(&mut buf)
        .map_err(|e| format!("read: {e}"))?;
    Ok(buf)
}

#[test]
fn config_only_boots_and_serves_the_files_configuration() {
    let dir = fixture_dir("boots");
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    write_configs(&dir, data, admin);
    let log_path = dir.join("out.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let mut node = common::boot::Reap(
        command(&dir)
            .arg("--config-only")
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .expect("spawn the server"),
    );
    let _dump = common::boot::DumpOnPanic(&log_path);
    let deadline = Instant::now() + Duration::from_secs(60);
    while !common::boot::healthz_answers(data) {
        if let Some(status) = node.try_wait().expect("try_wait") {
            panic!("--config-only must boot, but the server exited ({status:?})");
        }
        assert!(Instant::now() < deadline, "/healthz never answered");
        std::thread::sleep(Duration::from_millis(20));
    }
    let info = loop {
        match get(
            admin,
            "/api/v1/admin/info",
            &format!("Authorization: Bearer {ADMIN_TOKEN}\r\n"),
        ) {
            Ok(info) => break info,
            Err(e) => {
                assert!(Instant::now() < deadline, "admin info: {e}");
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    };
    assert!(info.contains("overlay_ignored"), "{info}");
    let models = get(
        admin,
        "/api/v1/admin/config",
        &format!("Authorization: Bearer {ADMIN_TOKEN}\r\n"),
    )
    .expect("admin config");
    assert!(models.contains("test-model"), "{models}");
    drop(node);
    let log = std::fs::read_to_string(&log_path).unwrap_or_default();
    assert!(log.contains("CONFIG ONLY"), "{log}");
    assert!(!log.contains("IGNORE OVERLAY"), "{log}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fix1_a_non_utf8_argument_is_a_usage_error() {
    use std::os::unix::ffi::OsStrExt as _;
    let dir = fixture_dir("non-utf8");
    let out = command(&dir)
        .arg("--config")
        .arg(std::ffi::OsStr::from_bytes(b"/tmp/busbar-fix1-\xff.yaml"))
        .output()
        .expect("run busbar");
    let error = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(EXIT_USAGE), "{error}");
    assert!(error.contains("not valid UTF-8"), "{error}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_removed_flags_are_usage_errors_naming_config_only_before_any_listener() {
    let dir = fixture_dir("removed");
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    write_configs(&dir, data, admin);
    for flag in ["--ignore-overlay", "--safe-mode"] {
        let out = command(&dir).arg(flag).output().expect("run busbar");
        let error = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(EXIT_USAGE), "{flag}: {error}");
        assert!(error.contains("--config-only"), "{flag}: {error}");
        assert!(error.contains(flag), "{flag}: {error}");
        assert!(
            TcpStream::connect(("127.0.0.1", data)).is_err()
                && TcpStream::connect(("127.0.0.1", admin)).is_err(),
            "{flag}: no listener may be bound"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
