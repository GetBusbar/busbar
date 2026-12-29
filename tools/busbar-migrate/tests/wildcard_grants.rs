// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Regression tests for 1.5.5 -> 1.6.0 wildcard grant migration on non-empty auth chains.

use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use busbar_migrate::stamp::RECOVERY_KEY_ENV;
use busbar_plugin_sdk::yaml::{self, prelude::*};

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-migrate-grants-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn migrate_yaml(tag: &str, raw: &str) -> (Value, Vec<String>) {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let dir = temp_dir(tag);
    let key_dir = temp_dir(&format!("{tag}-key"));
    let cfg = dir.join("config.yaml");
    let key = key_dir.join("recovery.key");
    fs::write(&cfg, raw).expect("write config.yaml");
    fs::write(&key, [0x42u8; 32]).expect("write recovery key");
    let prior = std::env::var_os(RECOVERY_KEY_ENV);
    std::env::set_var(RECOVERY_KEY_ENV, &key);
    let result = busbar_migrate::migrate_file(&cfg, false);
    match prior {
        Some(v) => std::env::set_var(RECOVERY_KEY_ENV, v),
        None => std::env::remove_var(RECOVERY_KEY_ENV),
    }
    let (wrote, report) = result.expect("migrate_file should succeed");
    assert_eq!(wrote, busbar_migrate::stamp::Wrote::Stamped);
    let migrated = fs::read_to_string(&cfg).expect("read migrated config");
    let doc: Value = yaml::from_str(&migrated).expect("parse migrated yaml");
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&key_dir);
    (doc, report)
}

#[test]
fn oidc_chain_fills_omitted_allowed_pools_and_adds_wildcard_binding() {
    let raw = "\
listen: \"127.0.0.1:8080\"
auth:
  chain: [oidc]
  role_bindings:
    oidc:
      dev:
        group: eng
      restricted:
        allowed_pools: [fast]
providers:
  mock:
    api_key: { env: MOCK_KEY }
models:
  m:
    provider: mock
";
    let (doc, report) = migrate_yaml("oidc", raw);
    let bindings = doc
        .get("auth")
        .and_then(|a| a.get("role_bindings"))
        .and_then(|b| b.get("oidc"))
        .expect("auth.role_bindings.oidc present");

    let dev_pools: Vec<&str> = bindings
        .get("dev")
        .and_then(|b| b.get("allowed_pools"))
        .and_then(Value::as_sequence)
        .expect("oidc.dev.allowed_pools filled")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(dev_pools, vec!["*"]);

    let restricted_pools: Vec<&str> = bindings
        .get("restricted")
        .and_then(|b| b.get("allowed_pools"))
        .and_then(Value::as_sequence)
        .expect("oidc.restricted.allowed_pools kept")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(restricted_pools, vec!["fast"]);

    let wildcard_pools: Vec<&str> = bindings
        .get("*")
        .and_then(|b| b.get("allowed_pools"))
        .and_then(Value::as_sequence)
        .expect("oidc.\"*\" wildcard binding added")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(wildcard_pools, vec!["*"]);

    assert!(
        report
            .iter()
            .any(|l| l.contains("allowed_pools") && l.contains("oidc")),
        "report should note filled allowed_pools: {report:?}"
    );
    assert!(
        report
            .iter()
            .any(|l| l.contains("auth.role_bindings.oidc.\"*\"")),
        "report should note added oidc wildcard binding: {report:?}"
    );
}

#[test]
fn ldap_and_keys_chain_adds_wildcard_only_for_non_key_provider() {
    let raw = "\
listen: \"127.0.0.1:8080\"
auth:
  chain: [keys, ldap]
providers:
  mock:
    api_key: { env: MOCK_KEY }
models:
  m:
    provider: mock
";
    let (doc, report) = migrate_yaml("ldap-keys", raw);
    let bindings = doc
        .get("auth")
        .and_then(|a| a.get("role_bindings"))
        .expect("auth.role_bindings present");

    assert!(
        bindings.get("keys").is_none(),
        "keys provider should not gain a wildcard role_binding"
    );
    let ldap_pools: Vec<&str> = bindings
        .get("ldap")
        .and_then(|p| p.get("*"))
        .and_then(|b| b.get("allowed_pools"))
        .and_then(Value::as_sequence)
        .expect("ldap.\"*\" wildcard binding added")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(ldap_pools, vec!["*"]);
    assert!(
        report
            .iter()
            .any(|l| l.contains("auth.role_bindings.ldap.\"*\"")),
        "report should note added ldap wildcard binding: {report:?}"
    );
}

#[test]
fn existing_wildcard_binding_preserves_explicit_allowed_pools() {
    let raw = "\
listen: \"127.0.0.1:8080\"
auth:
  chain: [oidc]
  role_bindings:
    oidc:
      \"*\":
        allowed_pools: [narrow]
providers:
  mock:
    api_key: { env: MOCK_KEY }
models:
  m:
    provider: mock
";
    let (doc, report) = migrate_yaml("existing-star", raw);
    let pools: Vec<&str> = doc
        .get("auth")
        .and_then(|a| a.get("role_bindings"))
        .and_then(|b| b.get("oidc"))
        .and_then(|p| p.get("*"))
        .and_then(|b| b.get("allowed_pools"))
        .and_then(Value::as_sequence)
        .expect("existing wildcard allowed_pools preserved")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(pools, vec!["narrow"]);
    assert!(
        !report
            .iter()
            .any(|l| l.contains("auth.role_bindings.oidc.\"*\"")),
        "report should not claim a new wildcard binding was added: {report:?}"
    );
}

#[test]
fn fix1_a_second_config_path_is_refused() {
    let dir = temp_dir("two-paths");
    let (a, b) = (dir.join("a.yaml"), dir.join("b.yaml"));
    let raw = "listen: 127.0.0.1:0\n";
    fs::write(&a, raw).expect("write a");
    fs::write(&b, raw).expect("write b");
    let runs: [&[&str]; 3] = [&[], &["--restore"], &["--config"]];
    for flags in runs {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_busbar-migrate"))
            .args(flags)
            .args([&a, &b])
            .env_remove(RECOVERY_KEY_ENV)
            .output()
            .expect("run busbar-migrate");
        assert_eq!(out.status.code(), Some(2), "{flags:?}: {out:?}");
    }
    let kept = [&a, &b].map(|path| fs::read_to_string(path).expect("read"));
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(kept, [raw, raw]);
}

#[cfg(target_os = "linux")]
#[test]
fn fix1_a_path_that_is_not_utf8_is_an_error_not_a_panic() {
    use std::os::unix::ffi::OsStrExt as _;
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_busbar-migrate"))
        .arg(std::ffi::OsStr::from_bytes(b"/nonexistent/\xff.yaml"))
        .output()
        .expect("run busbar-migrate");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("[error]"),
        "{out:?}"
    );
}
