// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! 1.5.5 -> 1.6.0 config migration parity tests (preserved 12a keys, legacy key migrations, and warnings).

use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use busbar_migrate::stamp::RECOVERY_KEY_ENV;
use busbar_plugin_sdk::yaml::{self, prelude::*};

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-migrate-parity-{tag}-{}-{}",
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
    let settled = busbar_config::load::read(&migrated)
        .expect("migrated config should load cleanly through busbar-config");
    assert!(!settled.source.0.is_empty());
    let doc: Value = yaml::from_str(&migrated).expect("parse migrated yaml");
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&key_dir);
    (doc, report)
}

#[test]
fn preserved_12a_keys_survive_full_migration_unmangled() {
    let raw = "\
listen: \"127.0.0.1:8080\"
auth:
  chain: [keys]
providers:
  acme:
    api_key: { env: ACME_KEY }
    subject: \"svc-acme@example.com\"
    health:
      mode: active
      interval_secs: 30
      timeout_secs: 7
models:
  fast-model:
    provider: acme
    attempt_timeout_ms: 4500
pools:
  upstream_credentials: passthrough
  primary:
    tier: gold
    tags: [prod, us-east]
    attempt_timeout_ms: 9000
    upstream_credentials: passthrough
    members:
      - model: fast-model
        weight: 3
        attempt_timeout_ms: 3200
    breaker:
      trip:
        mode: error_rate
        threshold: 0.25
        window_secs: 60
        min_requests: 20
        consecutive_n: 5
      soft_cooldown: true
    failover:
      max_hops: 2
      timeout_secs: 30
      hedge:
        after_ms: 250
        max_extra: 1
        retry_on_status: [503]
        max_body_bytes: 65536
hooks:
  guard:
    module: pii
    prompt: rw
    on_empty: weighted
    priority: 10
    signals: [request_text_complete]
    timeout_ms: 1500
    on_error: reject
  observer_tap_flag:
    module: audit-tap
    tap: true
  observer_mode_tap:
    module: audit-mode
    mode: tap
";
    let (doc, report) = migrate_yaml("preserved-12a", raw);

    // providers.<name>.subject & providers.<name>.health.timeout_secs
    let acme = doc
        .get("providers")
        .and_then(|p| p.get("acme"))
        .expect("providers.acme");
    assert_eq!(
        acme.get("subject").and_then(Value::as_str),
        Some("svc-acme@example.com")
    );
    assert_eq!(
        acme.get("health")
            .and_then(|h| h.get("timeout_secs"))
            .and_then(Value::as_u64),
        Some(7)
    );

    // models.<m>.attempt_timeout_ms moved under pools.models.<m>
    assert_eq!(
        doc.get("pools")
            .and_then(|p| p.get("models"))
            .and_then(|m| m.get("fast-model"))
            .and_then(|m| m.get("attempt_timeout_ms"))
            .and_then(Value::as_u64),
        Some(4500)
    );

    // member-set keys: tier, tags, attempt_timeout_ms, upstream_credentials, member attempt_timeout_ms
    let pools = doc.get("pools").expect("pools");
    assert_eq!(
        pools.get("upstream_credentials").and_then(Value::as_str),
        Some("passthrough")
    );
    let primary = pools.get("primary").expect("pools.primary");
    assert_eq!(primary.get("tier").and_then(Value::as_str), Some("gold"));
    let tags: Vec<&str> = primary
        .get("tags")
        .and_then(Value::as_sequence)
        .expect("tags")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(tags, vec!["prod", "us-east"]);
    assert_eq!(
        primary.get("attempt_timeout_ms").and_then(Value::as_u64),
        Some(9000)
    );
    assert_eq!(
        primary.get("upstream_credentials").and_then(Value::as_str),
        Some("passthrough")
    );
    let member0 = primary
        .get("members")
        .and_then(Value::as_sequence)
        .and_then(|m| m.first())
        .expect("primary.members[0]");
    assert_eq!(
        member0.get("attempt_timeout_ms").and_then(Value::as_u64),
        Some(3200)
    );

    // breaker.trip.* & breaker.soft_cooldown
    let breaker = primary.get("breaker").expect("breaker");
    let trip = breaker.get("trip").expect("breaker.trip");
    assert_eq!(trip.get("mode").and_then(Value::as_str), Some("error_rate"));
    assert_eq!(trip.get("threshold").and_then(Value::as_f64), Some(0.25));
    assert_eq!(trip.get("window_secs").and_then(Value::as_u64), Some(60));
    assert_eq!(trip.get("min_requests").and_then(Value::as_u64), Some(20));
    assert_eq!(trip.get("consecutive_n").and_then(Value::as_u64), Some(5));
    assert_eq!(
        breaker.get("soft_cooldown").and_then(Value::as_bool),
        Some(true)
    );

    // failover.hedge
    let hedge = primary
        .get("failover")
        .and_then(|f| f.get("hedge"))
        .expect("failover.hedge");
    assert_eq!(hedge.get("after_ms").and_then(Value::as_u64), Some(250));
    assert_eq!(hedge.get("max_extra").and_then(Value::as_u64), Some(1));
    let retry_statuses: Vec<u64> = hedge
        .get("retry_on_status")
        .and_then(Value::as_sequence)
        .expect("retry_on_status")
        .iter()
        .filter_map(Value::as_u64)
        .collect();
    assert_eq!(retry_statuses, vec![503]);
    assert_eq!(
        hedge.get("max_body_bytes").and_then(Value::as_u64),
        Some(65536)
    );

    // hooks.<name>.{on_empty, priority, signals, timeout_ms} + kind: gate stamped on omitted kind
    let guard = doc
        .get("hooks")
        .and_then(|h| h.get("guard"))
        .expect("hooks.guard");
    assert_eq!(guard.get("kind").and_then(Value::as_str), Some("gate"));
    assert_eq!(
        guard.get("on_empty").and_then(Value::as_str),
        Some("weighted")
    );
    assert_eq!(guard.get("priority").and_then(Value::as_u64), Some(10));
    assert_eq!(guard.get("timeout_ms").and_then(Value::as_u64), Some(1500));
    let signals: Vec<&str> = guard
        .get("signals")
        .and_then(Value::as_sequence)
        .expect("signals")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(signals, vec!["request_text_complete"]);
    assert!(
        report
            .iter()
            .any(|l| l.contains("hooks.guard") && l.contains("kind: gate")),
        "expected kind: gate report line for guard: {report:?}"
    );

    // Explicit tap: true and mode: tap must NOT be stamped with kind: gate
    let tap_flag = doc
        .get("hooks")
        .and_then(|h| h.get("observer_tap_flag"))
        .expect("hooks.observer_tap_flag");
    assert!(
        tap_flag.get("kind").is_none(),
        "tap: true hook must not be stamped kind: gate: {tap_flag:?}"
    );
    let mode_tap = doc
        .get("hooks")
        .and_then(|h| h.get("observer_mode_tap"))
        .expect("hooks.observer_mode_tap");
    assert!(
        mode_tap.get("kind").is_none(),
        "mode: tap hook must not be stamped kind: gate: {mode_tap:?}"
    );
}

#[test]
fn rate_card_utok_migration_preserves_explicit_cache_write_ttls_and_extra_classes() {
    let raw = "\
listen: \"127.0.0.1:8080\"
auth:
  chain: [keys]
providers:
  acme:
    api_key: { env: ACME_KEY }
models:
  claude:
    provider: acme
rate_card:
  claude:
    input_utok: 3.0
    output_utok: 15.0
    cache_read_utok: 0.3
    cache_write_utok: 3.75
    reasoning_utok: 4.5
";
    let (doc, _report) = migrate_yaml("rate-card-utok", raw);
    let lane = doc
        .get("pools")
        .and_then(|p| p.get("rate_card"))
        .and_then(|c| c.get("claude"))
        .expect("pools.rate_card.claude");
    assert!(
        lane.get("reasoning_utok").is_none(),
        "extra *_utok key must not remain outside units: {lane:?}"
    );
    let units = lane.get("units").expect("units");
    assert_eq!(units.get("input").and_then(Value::as_f64), Some(3.0));
    assert_eq!(units.get("output").and_then(Value::as_f64), Some(15.0));
    assert_eq!(units.get("cache_read").and_then(Value::as_f64), Some(0.3));
    assert_eq!(units.get("cache_write").and_then(Value::as_f64), Some(3.75));
    assert_eq!(
        units.get("cache_write_30m").and_then(Value::as_f64),
        Some(3.75),
        "cache_write_30m must inherit explicit cache_write, not input: {units:?}"
    );
    assert_eq!(
        units.get("cache_write_12h").and_then(Value::as_f64),
        Some(3.75),
        "cache_write_12h must inherit explicit cache_write, not input: {units:?}"
    );
    assert_eq!(
        units.get("reasoning").and_then(Value::as_f64),
        Some(4.5),
        "extra *_utok class must migrate into units: {units:?}"
    );
}

#[test]
fn legacy_limits_pool_idle_keys_migrate_with_warnings() {
    let raw = "\
listen: \"127.0.0.1:8080\"
auth:
  chain: [keys]
limits:
  pool_idle_timeout_secs: 90
  pool_max_idle_per_host: 64
";
    let (doc, report) = migrate_yaml("limits-pool-idle", raw);
    let limits = doc.get("limits").expect("limits");
    assert!(
        limits.get("pool_idle_timeout_secs").is_none(),
        "pool_idle_timeout_secs should be renamed: {limits:?}"
    );
    assert!(
        limits.get("pool_max_idle_per_host").is_none(),
        "pool_max_idle_per_host should be renamed: {limits:?}"
    );
    assert_eq!(
        limits.get("idle_conn_timeout_secs").and_then(Value::as_u64),
        Some(90)
    );
    assert_eq!(
        limits.get("max_idle_per_host").and_then(Value::as_u64),
        Some(64)
    );
    assert!(
        report
            .iter()
            .any(|l| l.contains("limits.pool_idle_timeout_secs")
                && l.contains("limits.idle_conn_timeout_secs")),
        "missing warning for limits.pool_idle_timeout_secs: {report:?}"
    );
    assert!(
        report
            .iter()
            .any(|l| l.contains("limits.pool_max_idle_per_host")
                && l.contains("limits.max_idle_per_host")),
        "missing warning for limits.pool_max_idle_per_host: {report:?}"
    );
}

#[test]
fn legacy_unimplemented_keys_emit_clear_migration_warnings_without_silent_drop() {
    let raw = "\
listen: \"127.0.0.1:8080\"
auth:
  chain: [keys]
limits:
  max_keys_per_principal: 5
  max_auto_provisioned_groups: 50
providers:
  acme:
    api_key: { env: ACME_KEY }
models:
  m:
    provider: acme
pools:
  queued_pool:
    members: [{ model: m }]
    on_exhausted:
      queue:
        max_ms: 2000
  least_bad_pool:
    members: [{ model: m }]
    on_exhausted: least_bad
export:
  audit:
    module: otlp
    fields: [principal, model, tokens]
";
    let (doc, report) = migrate_yaml("legacy-warnings", raw);

    // Must not silently drop the keys
    assert!(
        doc.get("pools")
            .and_then(|p| p.get("queued_pool"))
            .and_then(|p| p.get("on_exhausted"))
            .and_then(|o| o.get("queue"))
            .is_some(),
        "queued_pool.on_exhausted.queue must not be silently dropped"
    );
    assert_eq!(
        doc.get("pools")
            .and_then(|p| p.get("least_bad_pool"))
            .and_then(|p| p.get("on_exhausted"))
            .and_then(Value::as_str),
        Some("least_bad")
    );
    assert!(
        doc.get("export")
            .and_then(|e| e.get("audit"))
            .and_then(|e| e.get("fields"))
            .is_some(),
        "export.audit.fields must not be silently dropped"
    );

    // Every legacy key must emit a clear migration warning
    for expected in [
        "pools.queued_pool.on_exhausted.queue",
        "pools.least_bad_pool.on_exhausted",
        "export.audit.fields",
        "limits.max_keys_per_principal",
        "limits.max_auto_provisioned_groups",
    ] {
        assert!(
            report.iter().any(|l| l.contains(expected)),
            "expected migration warning containing `{expected}` in report: {report:?}"
        );
    }
}
