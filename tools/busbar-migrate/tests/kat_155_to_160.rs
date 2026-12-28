// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Known-Answer Tests (KAT) for 1.5.5 -> 1.6.0 configuration migration,
//! `busbar-config` validation, split catalog and overlay handling, idempotency,
//! authenticated `--restore` round-trip, and fail-closed negative cases.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use busbar_migrate::stamp::{Wrote, CONFIG, RECOVERY_KEY_ENV};
use busbar_plugin_sdk::yaml::{self, prelude::*};

static ENV_LOCK: Mutex<()> = Mutex::new(());
static SEQ: AtomicU64 = AtomicU64::new(0);

const CARRIED_REASON: &str = "served without TLS by 1.5.5, carried by the 1.6.0 upgrade";
const OVERLAY_ENV: &str = "BUSBAR_CONFIG_OVERLAY";
const PROVIDERS_ENV: &str = "BUSBAR_PROVIDERS";

struct EnvGuard {
    _lock: MutexGuard<'static, ()>,
    saved: Vec<(&'static str, Option<OsString>)>,
}

impl EnvGuard {
    fn acquire(recovery_key: Option<&Path>) -> Self {
        let lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let saved = vec![
            (RECOVERY_KEY_ENV, std::env::var_os(RECOVERY_KEY_ENV)),
            (OVERLAY_ENV, std::env::var_os(OVERLAY_ENV)),
            (PROVIDERS_ENV, std::env::var_os(PROVIDERS_ENV)),
        ];
        match recovery_key {
            Some(path) => std::env::set_var(RECOVERY_KEY_ENV, path),
            None => std::env::remove_var(RECOVERY_KEY_ENV),
        }
        std::env::remove_var(OVERLAY_ENV);
        std::env::remove_var(PROVIDERS_ENV);
        Self { _lock: lock, saved }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (name, value) in self.saved.drain(..) {
            match value {
                Some(v) => std::env::set_var(name, v),
                None => std::env::remove_var(name),
            }
        }
    }
}

struct KatWorkspace {
    cfg_dir: PathBuf,
    key_dir: PathBuf,
    key_path: PathBuf,
}

impl KatWorkspace {
    fn new(tag: &str) -> Self {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let cfg_dir = std::env::temp_dir().join(format!("busbar-kat-{tag}-{pid}-{seq}"));
        let key_dir = std::env::temp_dir().join(format!("busbar-kat-{tag}-key-{pid}-{seq}"));
        let _ = fs::remove_dir_all(&cfg_dir);
        let _ = fs::remove_dir_all(&key_dir);
        fs::create_dir_all(&cfg_dir).expect("create config temp dir");
        fs::create_dir_all(&key_dir).expect("create key temp dir");
        let key_path = key_dir.join("recovery.key");
        fs::write(&key_path, [0xA5u8; 32]).expect("write 32-byte recovery key");
        Self {
            cfg_dir,
            key_dir,
            key_path,
        }
    }

    fn cfg_path(&self) -> PathBuf {
        self.cfg_dir.join("config.yaml")
    }

    fn write_secret(&self, name: &str, content: &str) -> PathBuf {
        let path = self.key_dir.join(name);
        fs::write(&path, content).expect("write secret fixture");
        path
    }

    fn has_temp_leftovers(&self) -> bool {
        fs::read_dir(&self.cfg_dir)
            .expect("read config temp dir")
            .flatten()
            .any(|entry| {
                let name = entry.file_name();
                let s = name.to_string_lossy();
                s.contains(".busbar-new.") || s.ends_with(".busbar-folding")
            })
    }
}

impl Drop for KatWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.cfg_dir);
        let _ = fs::remove_dir_all(&self.key_dir);
    }
}

fn yaml_quoted_path(path: &Path) -> String {
    let mut out = String::new();
    busbar_config::load::json(&Value::Text(path.to_string_lossy().into_owned()), &mut out);
    out
}

fn assert_yaml_kat(actual_yaml: &str, expected_yaml: &str) {
    let actual: Value = yaml::from_str(actual_yaml).expect("parse migrated YAML");
    let expected: Value = yaml::from_str(expected_yaml).expect("parse expected KAT YAML");
    assert!(
        yaml::same_tree(&actual, &expected),
        "migrated YAML did not match known-answer 1.6.0 document.\n\
         --- actual ---\n{actual_yaml}\n\
         --- expected ---\n{expected_yaml}\n\
         --- actual AST ---\n{actual:?}\n\
         --- expected AST ---\n{expected:?}"
    );
}

#[test]
fn kat_minimal_155_single_provider_migrates_to_expected_160_and_validates() {
    let ws = KatWorkspace::new("minimal");
    let _env = EnvGuard::acquire(Some(&ws.key_path));
    let api_key_file = ws.write_secret("openai.key", "sk-kat-minimal-test");
    let api_key_yaml = yaml_quoted_path(&api_key_file);
    let cfg = ws.cfg_path();

    let raw_155 = r#"# Minimal 1.5.5 deployment
listen: "0.0.0.0:8080"
providers:
  openai:
    protocol: openai
    base_url: "https://api.openai.com/v1"
    api_key: { file: @API_KEY@ }
models:
  gpt-4o:
    provider: openai
    upstream_model: gpt-4o
"#
    .replace("@API_KEY@", &api_key_yaml);
    fs::write(&cfg, &raw_155).expect("write 1.5.5 config");

    // Pre-migration: busbar-config must refuse unstamped 1.5.5 config naming busbar-migrate.
    let pre_err = busbar_config::load(&cfg, None)
        .expect_err("unstamped 1.5.5 config must be refused by busbar-config");
    assert!(
        pre_err.to_string().contains("busbar-migrate"),
        "expected refusal naming busbar-migrate: {pre_err}"
    );

    let (wrote, report) =
        busbar_migrate::migrate_file(&cfg, false).expect("migrate minimal 1.5.5 config");
    assert_eq!(wrote, Wrote::Stamped);
    assert!(
        report
            .iter()
            .any(|line| line.contains("BUSBAR-3172") && line.contains("listen_insecure_transport")),
        "expected BUSBAR-3172 plaintext listener report: {report:?}"
    );
    assert!(
        !ws.has_temp_leftovers(),
        "unexpected temp files left behind"
    );

    let migrated = fs::read_to_string(&cfg).expect("read migrated config");
    assert!(
        migrated.starts_with("# Minimal 1.5.5 deployment\nconfig_version: 1\n"),
        "expected header comment preserved before config_version stamp:\n{migrated}"
    );

    let expected_160 = r#"config_version: 1
listen: "0.0.0.0:8080"
listen_insecure_transport:
  accept: [plaintext]
  reason: "@REASON@"
providers:
  openai:
    protocol: openai
    base_url: "https://api.openai.com/v1"
    api_key: { file: @API_KEY@ }
pools:
  models:
    gpt-4o:
      provider: openai
      upstream_model: gpt-4o
store:
  module: memory
auth:
  chain: [anonymous]
  role_bindings:
    anonymous:
      "*":
        allowed_pools: ["*"]
"#
    .replace("@API_KEY@", &api_key_yaml)
    .replace("@REASON@", CARRIED_REASON);
    assert_yaml_kat(&migrated, &expected_160);

    // Post-migration: parses and validates cleanly through busbar-config with zero refusals.
    let settled = busbar_config::load(&cfg, None)
        .expect("migrated minimal config must load in busbar-config");
    assert!(
        settled.refusals.is_empty(),
        "expected zero validation refusals: {:?}",
        settled.refusals
    );
    assert_eq!(settled.listen, "0.0.0.0:8080");
    assert_eq!(settled.store(), ("memory".to_owned(), "{}".to_owned()));
    assert_eq!(settled.providers.len(), 1);
    assert_eq!(settled.providers[0].name, "openai");
}

#[test]
fn kat_full_multi_provider_auth_rbac_store_export_hooks_migrates_and_validates() {
    let ws = KatWorkspace::new("enterprise");
    let _env = EnvGuard::acquire(Some(&ws.key_path));
    let signing_key = ws.write_secret("signing.key", &"a".repeat(32));
    let anth_key = ws.write_secret("anthropic.key", "sk-ant-kat-test");
    let signing_key_yaml = yaml_quoted_path(&signing_key);
    let anth_key_yaml = yaml_quoted_path(&anth_key);
    let cfg = ws.cfg_path();

    let raw_155 = r#"listen: "127.0.0.1:8080"
admin_listen: "127.0.0.1:8081"
store:
  module: memory
identity-providers:
  admin-tokens:
    module: admin-tokens
    settings:
      sha256: "0000000000000000000000000000000000000000000000000000000000000000"
  corp-oidc:
    module: oidc
    max_admin_scope: read-only
    settings:
      issuer: "https://idp.example.com"
auth:
  chain: [keys, corp-oidc]
  signing_key: { file: @SIGNING_KEY@ }
  admin_auth: [admin-tokens]
  role_bindings:
    corp-oidc:
      platform:
        group: eng
        admin_scope: read-only
      restricted:
        allowed_pools: [fast]
        group: eng
groups:
  acme:
    limits:
      - { requests: 500, per: minute }
      - { budget: 1000000, per: month }
  eng:
    parent: acme
    limits:
      - { concurrent: 10 }
security:
  allow_all_metadata: true
providers:
  anthropic:
    protocol: anthropic
    base_url: "https://api.anthropic.com"
    api_key: { file: @ANTH_KEY@ }
  local-mock:
    protocol: openai
    base_url: "http://127.0.0.1:18090"
    api_key: none
models:
  claude:
    provider: anthropic
    upstream_model: claude-sonnet-4-5
  mock-gpt:
    provider: local-mock
    upstream_model: gpt-4o-mini
rate_card:
  claude:
    input_utok: 3.0
    output_utok: 15.0
    cache_read_utok: 0.3
    cache_write_utok: 3.75
  mock-gpt:
    input_utok: 1.0
    output_utok: 2.0
per_request_fee: 10
pools:
  fast:
    members:
      - { model: claude, weight: 2 }
      - { model: mock-gpt, weight: 1 }
    hooks: [pii-gate]
hooks:
  pii-gate:
    module: guardrails
    prompt: ro
    on_error: reject
  obs-tap:
    module: webrequest
    kind: tap
export:
  prom-metrics:
    module: prometheus
    streams: [metrics]
  otlp-traces:
    module: otlp
    streams: [traces]
"#
    .replace("@SIGNING_KEY@", &signing_key_yaml)
    .replace("@ANTH_KEY@", &anth_key_yaml);
    fs::write(&cfg, &raw_155).expect("write enterprise 1.5.5 config");

    let (wrote, report) =
        busbar_migrate::migrate_file(&cfg, false).expect("migrate enterprise 1.5.5 config");
    assert_eq!(wrote, Wrote::Stamped);
    for needle in [
        "BUSBAR-3411",
        "auth.role_bindings.corp-oidc.\"*\"",
        "hooks.pii-gate:",
        "export.prom-metrics:",
        "export.otlp-traces:",
    ] {
        assert!(
            report.iter().any(|line| line.contains(needle)),
            "expected report line containing `{needle}`: {report:?}"
        );
    }

    let migrated = fs::read_to_string(&cfg).expect("read migrated enterprise config");
    let expected_160 = r#"config_version: 1
listen: "127.0.0.1:8080"
admin_listen: "127.0.0.1:8081"
store:
  module: memory
identity-providers:
  admin-tokens:
    module: admin-tokens
    settings:
      sha256: "0000000000000000000000000000000000000000000000000000000000000000"
  corp-oidc:
    module: oidc
    max_admin_scope: read-only
    settings:
      issuer: "https://idp.example.com"
auth:
  chain: [keys, corp-oidc]
  signing_key: { file: @SIGNING_KEY@ }
  admin_auth: [admin-tokens]
  role_bindings:
    corp-oidc:
      platform:
        group: eng
        admin_scope: read-only
        allowed_pools: ["*"]
      restricted:
        allowed_pools: [fast]
        group: eng
      "*":
        allowed_pools: ["*"]
groups:
  acme:
    limits:
      - { requests: 500, per: minute }
      - { budget: 1000000, per: month }
  eng:
    parent: acme
    limits:
      - { concurrent: 10 }
providers:
  anthropic:
    protocol: anthropic
    base_url: "https://api.anthropic.com"
    api_key: { file: @ANTH_KEY@ }
  local-mock:
    protocol: openai
    base_url: "http://127.0.0.1:18090"
    api_key: none
    insecure_transport:
      accept: plaintext
      reason: "@REASON@"
    allow_private: true
pools:
  fast:
    members:
      - { model: claude, weight: 2 }
      - { model: mock-gpt, weight: 1 }
    hooks: [pii-gate]
  models:
    claude:
      provider: anthropic
      upstream_model: claude-sonnet-4-5
    mock-gpt:
      provider: local-mock
      upstream_model: gpt-4o-mini
  fees:
    per_request: 10
  rate_card:
    claude:
      units:
        input: 3.0
        output: 15.0
        cache_read: 0.3
        cache_write: 3.75
        cache_write_30m: 3.75
        cache_write_12h: 3.75
    mock-gpt:
      units:
        input: 1.0
        output: 2.0
        cache_write: 1.0
        cache_write_30m: 1.0
        cache_write_12h: 1.0
hooks:
  pii-gate:
    module: guardrails
    prompt: ro
    on_error: reject
    kind: gate
    phase: [request]
  obs-tap:
    module: webrequest
    kind: tap
export:
  prom-metrics:
    module: prometheus
    streams: [metrics]
    uninstalled:
      accept: skip
      reason: "prometheus was built in; install busbar-export-prometheus"
  otlp-traces:
    module: otlp
    streams: [traces]
    uninstalled:
      accept: skip
      reason: "otlp was built in; install busbar-export-otlp"
"#
    .replace("@SIGNING_KEY@", &signing_key_yaml)
    .replace("@ANTH_KEY@", &anth_key_yaml)
    .replace("@REASON@", CARRIED_REASON);
    assert_yaml_kat(&migrated, &expected_160);

    let settled = busbar_config::load(&cfg, None)
        .expect("migrated enterprise config must load in busbar-config");
    assert!(
        settled.refusals.is_empty(),
        "expected zero validation refusals: {:?}",
        settled.refusals
    );
    assert_eq!(settled.providers.len(), 2);
    assert_eq!(settled.hooks().len(), 2);
    assert!(!settled.hooks()[0].tap, "pii-gate must remain a gate");
    assert!(settled.hooks()[1].tap, "obs-tap must remain a tap");
    assert_eq!(settled.exports().len(), 2);
    assert!(settled.exports().iter().all(|e| e.skip_reason.is_some()));
}

#[test]
fn kat_split_catalog_overlay_and_comments_preservation_migrates_and_validates() {
    let ws = KatWorkspace::new("split-overlay");
    let _env = EnvGuard::acquire(Some(&ws.key_path));
    let signing_key = ws.write_secret("signing.key", &"b".repeat(32));
    let acme_key = ws.write_secret("acme.key", "sk-acme-kat-test");
    let signing_key_yaml = yaml_quoted_path(&signing_key);
    let acme_key_yaml = yaml_quoted_path(&acme_key);
    let cfg = ws.cfg_path();
    let providers_path = ws.cfg_dir.join("providers.yaml");
    let overlay_path = ws.cfg_dir.join("busbar-overlay.json");

    let raw_providers = r#"acme:
  protocol: openai
  base_url: "https://api.acme.example/v1"
  notes: "retired 1.5.5 catalog note"
"#;
    fs::write(&providers_path, raw_providers).expect("write providers.yaml");

    let raw_155 = r#"# Top-level operator banner
listen: "127.0.0.1:8080" # keep inline listen comment
admin_listen: "127.0.0.1:8081"
store:
  # keep store comment
  module: memory
auth:
  chain: [keys]
  signing_key: { file: @SIGNING_KEY@ }
providers: # keep section head comment
  # keep provider comment
  acme:
    api_key: { file: @ACME_KEY@ } # keep key comment
models:
  acme-chat:
    provider: acme
    upstream_model: acme-1
"#
    .replace("@SIGNING_KEY@", &signing_key_yaml)
    .replace("@ACME_KEY@", &acme_key_yaml);
    fs::write(&cfg, &raw_155).expect("write config.yaml");

    let raw_overlay = r#"{
  "version": 1,
  "root": {
    "limits": {
      "max_inbound_concurrent": 42
    }
  },
  "groups": {
    "team-alpha": {
      "limits": [{ "requests": 100, "per": "minute" }]
    }
  },
  "hooks": {
    "overlay-gate": {
      "plugin": "guardrails",
      "at": "request",
      "prompt": "ro",
      "on_error": "reject"
    }
  },
  "global_hooks": ["overlay-gate"]
}"#;
    fs::write(&overlay_path, raw_overlay).expect("write busbar-overlay.json");

    let (wrote, report) =
        busbar_migrate::migrate_file(&cfg, false).expect("migrate split-file + overlay config");
    assert_eq!(wrote, Wrote::Stamped);
    assert!(
        report.iter().any(|line| line.contains("folded")),
        "expected overlay fold report line: {report:?}"
    );
    assert!(
        !ws.has_temp_leftovers(),
        "unexpected temp files left behind"
    );

    let migrated = fs::read_to_string(&cfg).expect("read migrated config.yaml");

    // Untouched sections and comments survive byte-for-byte.
    for kept in [
        "# Top-level operator banner\nconfig_version: 1\n",
        "listen: \"127.0.0.1:8080\" # keep inline listen comment\n",
        "store:\n  # keep store comment\n  module: memory\n",
        "providers: # keep section head comment\n  # keep provider comment\n  acme:\n",
        "# keep key comment\n",
    ] {
        assert!(
            migrated.contains(kept),
            "expected preserved text `{kept}` in migrated config:\n{migrated}"
        );
    }

    // Original providers.yaml is untouched; cleaned catalog is published beside config.yaml.
    assert_eq!(
        fs::read_to_string(&providers_path).expect("read original providers.yaml"),
        raw_providers
    );
    let cleaned_cat_path = ws.cfg_dir.join("providers.busbar-1.6.yaml");
    let cleaned_cat = fs::read_to_string(&cleaned_cat_path).expect("read sanitized catalog");
    assert!(
        !cleaned_cat.contains("notes"),
        "sanitized catalog must strip 1.5.5 notes: {cleaned_cat}"
    );

    // Overlay file is retired to the folded marker directory and archived sealed.
    assert!(
        overlay_path.is_dir() && overlay_path.join("busbar-1.6-folded").is_file(),
        "overlay should be retired into folded marker directory"
    );
    assert!(ws.cfg_dir.join("busbar-overlay.json.1.5.5").is_file());
    assert!(ws.cfg_dir.join("config.yaml.1.5.5.overlay-index").is_file());

    let expected_160 = r#"config_version: 1
listen: "127.0.0.1:8080"
admin_listen: "127.0.0.1:8081"
store:
  module: memory
auth:
  chain: [keys]
  signing_key: { file: @SIGNING_KEY@ }
providers:
  acme:
    api_key: { file: @ACME_KEY@ }
providers_file: providers.busbar-1.6.yaml
limits:
  max_inbound_concurrent: 42
groups:
  team-alpha:
    limits:
      - { requests: 100, per: minute }
hooks:
  overlay-gate:
    module: guardrails
    phase: [request]
    prompt: ro
    on_error: reject
    kind: gate
pools:
  hooks: [overlay-gate]
  models:
    acme-chat:
      provider: acme
      upstream_model: acme-1
"#
    .replace("@SIGNING_KEY@", &signing_key_yaml)
    .replace("@ACME_KEY@", &acme_key_yaml);
    assert_yaml_kat(&migrated, &expected_160);

    let settled = busbar_config::load(&cfg, None).expect("migrated split-catalog config must load");
    assert!(
        settled.refusals.is_empty(),
        "expected zero validation refusals: {:?}",
        settled.refusals
    );
    assert_eq!(settled.providers_path, cleaned_cat_path);
    assert_eq!(settled.max_inbound(), Some(42));
    assert_eq!(settled.providers.len(), 1);
    assert_eq!(settled.providers[0].base_url, "https://api.acme.example/v1");
    assert_eq!(settled.plane_hooks("pools"), ["overlay-gate"]);
}

#[test]
fn kat_idempotent_second_migration_is_clean_noop() {
    let ws = KatWorkspace::new("idempotent");
    let _env = EnvGuard::acquire(Some(&ws.key_path));
    let cfg = ws.cfg_path();
    let raw_155 = r#"listen: "127.0.0.1:8080"
providers:
  local:
    protocol: openai
    base_url: "http://127.0.0.1:18090"
    api_key: none
models:
  m:
    provider: local
"#;
    fs::write(&cfg, raw_155).expect("write 1.5.5 config");

    let (first_wrote, _) = busbar_migrate::migrate_file(&cfg, false).expect("first migration");
    assert_eq!(first_wrote, Wrote::Stamped);

    let backup = busbar_migrate::upgrade::backup_path(&cfg);
    let after_first_cfg = fs::read(&cfg).expect("read migrated config");
    let after_first_backup = fs::read(&backup).expect("read rollback copy");

    // In-memory plan_file reports Ok(None) on an already-stamped config.
    let planned = busbar_migrate::plan_file(&cfg, None, false).expect("plan_file on stamped");
    assert!(planned.is_none(), "already-stamped config should plan None");

    // Library second migration is a clean no-op with empty report.
    let (second_wrote, second_report) =
        busbar_migrate::migrate_file(&cfg, false).expect("second migration");
    assert_eq!(second_wrote, Wrote::Nothing);
    assert!(
        second_report.is_empty(),
        "second migration should emit no report lines: {second_report:?}"
    );
    assert_eq!(fs::read(&cfg).expect("read cfg after 2nd"), after_first_cfg);
    assert_eq!(
        fs::read(&backup).expect("read backup after 2nd"),
        after_first_backup
    );

    // CLI second invocation exits 0 and prints "already stamped" without modifying bytes.
    let out = Command::new(env!("CARGO_BIN_EXE_busbar-migrate"))
        .arg(&cfg)
        .env(RECOVERY_KEY_ENV, &ws.key_path)
        .env_remove(OVERLAY_ENV)
        .env_remove(PROVIDERS_ENV)
        .output()
        .expect("run busbar-migrate CLI second time");
    assert!(out.status.success(), "CLI second run failed: {out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("already stamped"),
        "expected 'already stamped' on stdout, got: {stdout}"
    );
    assert_eq!(fs::read(&cfg).expect("read cfg after CLI"), after_first_cfg);
}

#[test]
fn kat_roundtrip_restore_recovers_exact_155_bytes_and_rejects_tamper() {
    {
        let ws = KatWorkspace::new("restore");
        let _env = EnvGuard::acquire(Some(&ws.key_path));
        let cfg = ws.cfg_path();
        let overlay_path = ws.cfg_dir.join("busbar-overlay.json");

        let orig_cfg = br#"# Operator 1.5.5 config with comments
listen: "0.0.0.0:8080" # serve all
providers:
  mock:
    protocol: openai
    base_url: "http://127.0.0.1:18090"
    api_key: none
models:
  demo:
    provider: mock
"#;
        let orig_overlay = br#"{"version":1,"root":{"limits":{"max_inbound_concurrent":19}}}"#;
        fs::write(&cfg, orig_cfg).expect("write original 1.5.5 config");
        fs::write(&overlay_path, orig_overlay).expect("write original 1.5.5 overlay");

        // Migrate via CLI.
        let mig = Command::new(env!("CARGO_BIN_EXE_busbar-migrate"))
            .arg(&cfg)
            .env(RECOVERY_KEY_ENV, &ws.key_path)
            .env_remove(OVERLAY_ENV)
            .env_remove(PROVIDERS_ENV)
            .output()
            .expect("run CLI migrate");
        assert!(mig.status.success(), "CLI migrate failed: {mig:?}");
        assert!(
            String::from_utf8_lossy(&mig.stdout).contains("migrated"),
            "expected migrated banner: {mig:?}"
        );

        let migrated_bytes = fs::read(&cfg).expect("read migrated config");
        assert_ne!(migrated_bytes.as_slice(), orig_cfg);
        assert!(overlay_path.is_dir());

        // Backup is authenticated AEAD ciphertext (never raw plaintext).
        let backup_path = busbar_migrate::upgrade::backup_path(&cfg);
        let sealed_backup = fs::read(&backup_path).expect("read sealed backup");
        assert!(
            sealed_backup.starts_with(CONFIG.marker),
            "backup must start with rollback v1 marker"
        );
        assert!(
            !sealed_backup
                .windows(b"Operator 1.5.5".len())
                .any(|w| w == b"Operator 1.5.5"),
            "sealed rollback backup must not leak plaintext config text"
        );

        // Restoring with a wrong recovery key must fail closed without mutating config.yaml.
        let wrong_key = ws.key_dir.join("wrong.key");
        fs::write(&wrong_key, [0x5Au8; 32]).expect("write wrong key");
        let bad_restore = Command::new(env!("CARGO_BIN_EXE_busbar-migrate"))
            .args(["--restore"])
            .arg(&cfg)
            .env(RECOVERY_KEY_ENV, &wrong_key)
            .output()
            .expect("run CLI restore with wrong key");
        assert!(
            !bad_restore.status.success(),
            "wrong key restore must fail closed: {bad_restore:?}"
        );
        assert!(
            String::from_utf8_lossy(&bad_restore.stderr).contains("[error]"),
            "wrong key restore must print [error]: {bad_restore:?}"
        );
        assert_eq!(
            fs::read(&cfg).expect("cfg after wrong-key restore"),
            migrated_bytes
        );

        // Restoring with the right key recovers both config.yaml and busbar-overlay.json byte-for-byte.
        let ok_restore = Command::new(env!("CARGO_BIN_EXE_busbar-migrate"))
            .args(["--restore"])
            .arg(&cfg)
            .env(RECOVERY_KEY_ENV, &ws.key_path)
            .output()
            .expect("run CLI restore with valid key");
        assert!(
            ok_restore.status.success(),
            "CLI restore failed: {ok_restore:?}"
        );
        assert!(
            String::from_utf8_lossy(&ok_restore.stdout).contains("restored"),
            "expected restored banner: {ok_restore:?}"
        );
        assert_eq!(
            fs::read(&cfg).expect("restored config bytes").as_slice(),
            orig_cfg
        );
        assert!(overlay_path.is_file(), "overlay must be a file again");
        assert_eq!(
            fs::read(&overlay_path)
                .expect("restored overlay bytes")
                .as_slice(),
            orig_overlay
        );
    }

    // CRLF preservation + single-byte backup tamper detection via library API.
    {
        let ws_crlf = KatWorkspace::new("restore-crlf");
        let _env = EnvGuard::acquire(Some(&ws_crlf.key_path));
        let cfg_crlf = ws_crlf.cfg_path();
        let orig_crlf =
            b"# CRLF 1.5.5\r\nlisten: \"127.0.0.1:8080\"\r\nmodels:\r\n  m: { provider: p }\r\n";
        fs::write(&cfg_crlf, orig_crlf).expect("write CRLF config");

        let (wrote, _) = busbar_migrate::migrate_file(&cfg_crlf, false).expect("migrate CRLF");
        assert_eq!(wrote, Wrote::Stamped);
        let migrated_crlf = fs::read(&cfg_crlf).expect("read migrated CRLF");
        assert!(
            migrated_crlf.windows(2).any(|w| w == b"\r\n"),
            "migrated CRLF document should retain CRLF line endings"
        );

        let crlf_backup_path = busbar_migrate::upgrade::backup_path(&cfg_crlf);
        let intact_backup = fs::read(&crlf_backup_path).expect("read intact CRLF backup");
        let mut tampered = intact_backup.clone();
        let flip_idx = tampered.len().saturating_sub(2);
        tampered[flip_idx] ^= 0x01;
        fs::write(&crlf_backup_path, &tampered).expect("write tampered backup");

        let tamper_err = busbar_migrate::restore_file(&cfg_crlf)
            .expect_err("tampered backup must fail authentication");
        assert!(
            tamper_err.to_string().contains("authentication failed"),
            "expected authentication failure diagnostic: {tamper_err}"
        );
        assert_eq!(
            fs::read(&cfg_crlf).expect("cfg after tamper refusal"),
            migrated_crlf
        );

        // Reinstating intact sealed backup restores exact CRLF original bytes.
        fs::write(&crlf_backup_path, &intact_backup).expect("restore intact backup");
        busbar_migrate::restore_file(&cfg_crlf).expect("restore intact CRLF backup");
        assert_eq!(
            fs::read(&cfg_crlf).expect("restored CRLF bytes").as_slice(),
            orig_crlf
        );
    }
}

#[test]
fn kat_malformed_and_invalid_155_configs_fail_closed_without_corruption() {
    // 1. Malformed YAML syntax.
    {
        let ws = KatWorkspace::new("neg-yaml");
        let _env = EnvGuard::acquire(Some(&ws.key_path));
        let cfg = ws.cfg_path();
        let bad_yaml = b"listen: \"127.0.0.1:8080\nproviders:\n  - [unclosed\n";
        fs::write(&cfg, bad_yaml).expect("write bad yaml");
        let err = busbar_migrate::migrate_file(&cfg, false).expect_err("malformed YAML must fail");
        assert!(!err.to_string().is_empty());
        assert_eq!(fs::read(&cfg).expect("read cfg").as_slice(), bad_yaml);
        assert!(!busbar_migrate::upgrade::backup_path(&cfg).exists());
        assert!(!ws.has_temp_leftovers());
    }

    // 2. Non-mapping YAML root.
    {
        let ws = KatWorkspace::new("neg-seq");
        let _env = EnvGuard::acquire(Some(&ws.key_path));
        let cfg = ws.cfg_path();
        let seq_yaml = b"- first\n- second\n";
        fs::write(&cfg, seq_yaml).expect("write sequence yaml");
        let err = busbar_migrate::migrate_file(&cfg, false).expect_err("sequence root must fail");
        assert!(
            err.to_string().contains("not a mapping"),
            "expected mapping diagnostic: {err}"
        );
        assert_eq!(fs::read(&cfg).expect("read cfg").as_slice(), seq_yaml);
        assert!(!busbar_migrate::upgrade::backup_path(&cfg).exists());
    }

    // 3. Missing BUSBAR_MIGRATION_RECOVERY_KEY_FILE.
    {
        let ws = KatWorkspace::new("neg-nokey");
        let _env = EnvGuard::acquire(None);
        let cfg = ws.cfg_path();
        let raw = b"listen: \"127.0.0.1:8080\"\n";
        fs::write(&cfg, raw).expect("write cfg");
        let err = busbar_migrate::migrate_file(&cfg, false).expect_err("missing key must fail");
        assert!(
            err.to_string().contains(RECOVERY_KEY_ENV),
            "expected diagnostic naming {RECOVERY_KEY_ENV}: {err}"
        );
        assert_eq!(fs::read(&cfg).expect("read cfg").as_slice(), raw);
        assert!(!busbar_migrate::upgrade::backup_path(&cfg).exists());
    }

    // 4. Recovery key inside config directory and wrong-length recovery key.
    {
        let ws = KatWorkspace::new("neg-badkey");
        let same_dir_key = ws.cfg_dir.join("inside.key");
        let short_key = ws.key_dir.join("short.key");
        fs::write(&same_dir_key, [0x11u8; 32]).expect("write same-dir key");
        fs::write(&short_key, [0x22u8; 16]).expect("write short key");
        let cfg = ws.cfg_path();
        let raw = b"listen: \"127.0.0.1:8080\"\n";
        fs::write(&cfg, raw).expect("write cfg");

        for bad_key in [&same_dir_key, &short_key] {
            let _env = EnvGuard::acquire(Some(bad_key));
            let err =
                busbar_migrate::migrate_file(&cfg, false).expect_err("invalid recovery key fails");
            assert!(
                err.to_string().contains("external recovery key"),
                "expected recovery key diagnostic for {}: {err}",
                bad_key.display()
            );
            assert_eq!(fs::read(&cfg).expect("read cfg").as_slice(), raw);
            assert!(!busbar_migrate::upgrade::backup_path(&cfg).exists());
        }
    }

    // 5. Conflicting 1.5.5 root models and 1.6.0 pools.models.
    {
        let ws = KatWorkspace::new("neg-conflict");
        let _env = EnvGuard::acquire(Some(&ws.key_path));
        let cfg = ws.cfg_path();
        let conflict = br#"listen: "127.0.0.1:8080"
models:
  a: { provider: p }
pools:
  models:
    b: { provider: p }
"#;
        fs::write(&cfg, conflict).expect("write conflicting config");
        let err =
            busbar_migrate::migrate_file(&cfg, false).expect_err("conflicting models must fail");
        assert!(
            err.to_string().contains("pools.models"),
            "expected pools.models conflict diagnostic: {err}"
        );
        assert_eq!(fs::read(&cfg).expect("read cfg").as_slice(), conflict);
        assert!(!busbar_migrate::upgrade::backup_path(&cfg).exists());
    }

    // 6. --config-only with pending overlay, and overlay containing ${SECRET} interpolation.
    {
        let ws = KatWorkspace::new("neg-overlay");
        let _env = EnvGuard::acquire(Some(&ws.key_path));
        let cfg = ws.cfg_path();
        let overlay = ws.cfg_dir.join("busbar-overlay.json");
        let raw = b"listen: \"127.0.0.1:8080\"\n";
        let valid_ov = br#"{"version":1,"root":{"limits":{"max_inbound_concurrent":10}}}"#;
        fs::write(&cfg, raw).expect("write cfg");
        fs::write(&overlay, valid_ov).expect("write overlay");

        let err_cfg_only = busbar_migrate::migrate_file(&cfg, true)
            .expect_err("--config-only with pending overlay must fail");
        assert!(
            err_cfg_only.to_string().contains("--config-only"),
            "expected --config-only diagnostic: {err_cfg_only}"
        );
        assert_eq!(fs::read(&cfg).expect("read cfg").as_slice(), raw);
        assert_eq!(fs::read(&overlay).expect("read ov").as_slice(), valid_ov);

        let evil_ov =
            br#"{"version":1,"named_maps":{"export":{"e":{"url":"https://x.test/${LEAK}"}}}}"#;
        fs::write(&overlay, evil_ov).expect("write evil overlay");
        let err_interp = busbar_migrate::migrate_file(&cfg, false)
            .expect_err("overlay with env interpolation must fail");
        assert!(
            err_interp.to_string().contains("${...}"),
            "expected env interpolation diagnostic: {err_interp}"
        );
        assert_eq!(fs::read(&cfg).expect("read cfg").as_slice(), raw);
        assert_eq!(fs::read(&overlay).expect("read ov").as_slice(), evil_ov);
        assert!(!busbar_migrate::upgrade::backup_path(&cfg).exists());
    }
}
