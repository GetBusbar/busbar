// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::governance::{GovState, VirtualKey};
use crate::persistence::facade::CoreStore;
use std::sync::Arc;
use tracing::instrument::WithSubscriber as _;

use std::time::Duration;

#[test]
fn test_render_exposes_emitted_counter() {
    crate::snapshot::init_for_test(Duration::from_secs(3600));
    metrics::counter!(
        REQUESTS_TOTAL,
        "ingress_protocol" => "acme",
        "pool" => "default",
        "outcome" => "ok"
    )
    .increment(1);

    let out = snapshot().expect("the actual recorder is installed");
    assert!(
        out.iter().any(|family| family.name == REQUESTS_TOTAL),
        "exposition should contain the emitted counter; got:\n{out:?}"
    );

    assert!(
        out.iter()
            .flat_map(|family| &family.samples)
            .any(|sample| sample
                .labels
                .iter()
                .any(|(label, value)| label == "outcome" && value == "ok")),
        "label should render; got:\n{out:?}"
    );
}

#[test]
fn test_enabled_recorder_installed_retaining_and_describe_after_init() {
    crate::snapshot::init_for_test(Duration::from_secs(3600));
    assert!(
        enabled(),
        "enabled() must be true once init() has run (ENABLED.set(true))"
    );
    assert!(
        recorder_installed(),
        "recorder_installed() must be true once init()'s recorder install completes"
    );
    assert!(
        retaining(),
        "retaining() must be true once the recorder is installed"
    );

    metrics::counter!(
        REQUESTS_TOTAL,
        "ingress_protocol" => "describe_probe",
        "pool" => "describe_probe",
        "outcome" => "describe_probe"
    )
    .increment(1);
    let out = snapshot().expect("the actual recorder is installed");
    assert!(
        out.iter()
            .any(|family| family.name == REQUESTS_TOTAL && family.help.is_some()),
        "describe() must have registered REQUESTS_TOTAL's HELP text; got:\n{out:?}"
    );
}

#[test]
fn test_gauge_idle_timeout_is_exactly_24_hours() {
    assert_eq!(GAUGE_IDLE_TIMEOUT, Duration::from_secs(86_400));
    assert_eq!(GAUGE_IDLE_TIMEOUT, Duration::from_secs(24 * 60 * 60));
}

#[test]
fn test_init_is_idempotent_and_does_not_panic() {
    crate::snapshot::init_for_test(Duration::from_secs(3600));
    crate::snapshot::init_for_test(Duration::from_secs(3600));
    crate::snapshot::init_for_test(Duration::from_secs(3600));

    let _ = snapshot().expect("the actual recorder is installed");
}

async fn gov_with_key(key: VirtualKey) -> Arc<GovState> {
    let store = crate::real_store::core().await;
    store.identity().put_key(&key).await.unwrap();
    Arc::new(GovState::new_with_core(store, None, None).await.unwrap())
}

fn sample_vkey(id: &str) -> VirtualKey {
    VirtualKey {
        id: id.to_string(),
        generation_hash: format!("hash-{id}"),
        name: format!("key-{id}"),
        allowed_scopes: None,
        enabled: true,
        created_at: 1_700_000_000,
        group: None,
        labels: Default::default(),
        expires_at: None,
        deleted_at: None,
        revision: 1,
        ..Default::default()
    }
}

#[tokio::test]
async fn test_scrape_gauges_key_spend_and_remaining() {
    crate::snapshot::init_for_test(Duration::from_secs(3600));

    let key = sample_vkey("vk_spend_test01");
    let gov = gov_with_key(key.clone()).await;

    let usage_store = gov.core_store_handle().unwrap();
    usage_store
        .ledger()
        .put_usage(
            &key.id,
            0,
            &busbar_contract::records::UsageLedger {
                requests: 200,
                billable_requests: 200,
                lanes: vec![busbar_contract::records::LaneTokens {
                    scale: 0,
                    lane: "m".to_string(),
                    usage_units: std::collections::BTreeMap::from([(
                        busbar_contract::test_units::UNIT_INPUT.to_string(),
                        5000i128,
                    )]),
                }],
            },
        )
        .await
        .unwrap();

    let cost = crate::cost::CostBasis::flat(1);

    let (recorder, handle) = local_source(GAUGE_IDLE_TIMEOUT);
    with_recorder(&recorder, async {
        money::refresh_governance_gauges(&gov, &cost, crate::store::now())
            .await
            .unwrap()
    })
    .await;

    let out = handle();

    assert!(
        out.iter()
            .flat_map(|family| &family.samples)
            .any(|sample| sample
                .labels
                .iter()
                .any(|(label, value)| label == "key" && value == "vk_spend_test01")),
        "key id must appear as label in scrape output; got:\n{out:?}"
    );
    assert!(
        out.iter()
            .flat_map(|family| &family.samples)
            .any(|sample| sample.name == KEY_SPEND_CENTS
                && sample.labels == [("key".to_string(), key.id.clone())]
                && sample.value == "200"),
        "the seeded key's spend gauge must carry its actual value; got:\n{out:?}"
    );
    assert!(
        out.iter()
            .flat_map(|family| &family.samples)
            .any(|sample| sample.name == KEY_UNITS_TOTAL
                && sample.labels
                    == [
                        ("key".to_string(), key.id.clone()),
                        ("unit".to_string(), "tokens".to_string())
                    ]
                && sample.value == "5000"),
        "the seeded key's unit gauge must carry its actual value; got:\n{out:?}"
    );

    assert!(
        !out.iter()
            .any(|family| family.name.contains("busbar_key_budget_remaining_cents")),
        "the removed per-key remaining gauge must not resurface; got:\n{out:?}"
    );
}

#[tokio::test]
async fn test_scrape_gauges_uncapped_group_bucket_no_remaining() {
    crate::snapshot::init_for_test(Duration::from_secs(3600));

    let mut key = sample_vkey("vk_uncapped_test01");
    key.group = Some("uncapped-grp".to_string());
    let gov = gov_with_key(key).await;

    let groups: std::collections::BTreeMap<String, crate::config::GroupCfg> =
        std::collections::BTreeMap::from([(
            "uncapped-grp".to_string(),
            crate::config::GroupCfg {
                parent: None,
                enabled: true,
                limits: vec![crate::config::groups::LimitCfg {
                    of: None,
                    metric: crate::config::groups::LimitMetric::Requests,
                    amount: 100,
                    per: Some(crate::config::groups::LimitWindow::Minute),
                    scope: None,
                    on_exhaust: None,
                    downgrade_to: None,
                    on_exhaustion: None,
                }],
                ..Default::default()
            },
        )]);
    let cost = crate::cost::CostBasis::resolve_parts(None, 0, &groups);

    money::refresh_governance_gauges(&gov, &cost, crate::store::now())
        .await
        .unwrap();

    let out = snapshot().expect("the actual recorder is installed");

    let remaining_lines: Vec<_> = out
        .iter()
        .flat_map(|family| &family.samples)
        .filter(|sample| sample.name.contains(BUCKET_BUDGET_REMAINING_CENTS))
        .collect();
    for line in &remaining_lines {
        assert!(
            !line
                .labels
                .iter()
                .any(|(_, value)| value.contains("uncapped-grp")),
            "a budget-less group bucket must not appear in budget_remaining_cents lines; got:\n{line:?}"
        );
    }
    assert!(
        out.iter()
            .flat_map(|family| &family.samples)
            .any(|sample| sample.name == BUCKET_SPEND_CENTS
                && sample.labels.iter().any(
                    |(label, value)| label == "bucket" && value == "group:uncapped-grp@minute"
                )
                && sample
                    .labels
                    .iter()
                    .any(|(label, value)| label == "window" && value == "minute")),
        "the group bucket's spend gauge carries the group/window dimensions; got:\n{out:?}"
    );
}

#[tokio::test]
#[allow(clippy::field_reassign_with_default)]
async fn test_scrape_gauges_bucket_model_tier_and_key_labels() {
    crate::snapshot::init_for_test(Duration::from_secs(3600));
    // The member label is the bound fallback plane's word (D298).
    crate::test_hooks::bind_metric_words_plane();

    let mut key = sample_vkey("vk_bucket_test1");
    key.group = Some("growth".to_string());
    key.labels = std::collections::BTreeMap::from([("team".to_string(), "growth".to_string())]);
    let gov = gov_with_key(key.clone()).await;

    let groups = std::collections::BTreeMap::from([(
        "growth".to_string(),
        crate::config::GroupCfg {
            parent: None,
            enabled: true,
            limits: vec![crate::config::groups::LimitCfg {
                of: None,
                metric: crate::config::groups::LimitMetric::Budget,
                amount: 1_000,
                per: Some(crate::config::groups::LimitWindow::Total),
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: None,
            }],
            ..Default::default()
        },
    )]);
    let cost = crate::cost::CostBasis::resolve_parts(None, 1, &groups);

    gov.record_usage(
        &cost,
        &key,
        "",
        "gpt-5",
        &std::collections::BTreeMap::from([
            (busbar_contract::test_units::UNIT_INPUT.to_string(), 100u64),
            (busbar_contract::test_units::UNIT_OUTPUT.to_string(), 40),
            (busbar_contract::test_units::UNIT_CACHE_READ.to_string(), 7),
            (busbar_contract::test_units::UNIT_CACHE_WRITE.to_string(), 3),
        ]),
        1_700_000_000,
    );

    let cost = crate::cost::CostBasis::resolve_parts(None, 1, &groups);
    money::refresh_governance_gauges(&gov, &cost, crate::store::now())
        .await
        .unwrap();
    let out = snapshot().expect("the actual recorder is installed");

    let key_line = out
        .iter()
        .flat_map(|family| &family.samples)
        .find(|sample| {
            sample.name == BUCKET_UNITS
                && sample
                    .labels
                    .iter()
                    .any(|(label, value)| label == "bucket" && value == "vk_bucket_test1")
                && sample
                    .labels
                    .iter()
                    .any(|(label, value)| label == "model" && value == "gpt-5")
                && sample
                    .labels
                    .iter()
                    .any(|(label, value)| label == "unit" && value == "tokens")
        })
        .unwrap_or_else(|| panic!("key-bucket unit series missing: {out:?}"));
    assert!(
        key_line
            .labels
            .iter()
            .any(|(label, value)| label == "team" && value == "growth"),
        "mint labels echo onto metric series: {key_line:?}"
    );
    assert!(key_line.value == "150", "the sum's value: {key_line:?}");
    assert!(
        out.iter()
            .flat_map(|family| &family.samples)
            .any(|sample| sample.name == BUCKET_UNITS
                && sample
                    .labels
                    .iter()
                    .any(|(label, value)| label == "bucket" && value == "group:growth@total")
                && sample
                    .labels
                    .iter()
                    .any(|(label, value)| label == "group" && value == "growth")
                && sample
                    .labels
                    .iter()
                    .any(|(label, value)| label == "window" && value == "total")
                && sample
                    .labels
                    .iter()
                    .any(|(label, value)| label == "unit" && value == "tokens")),
        "group-bucket unit series missing: {out:?}"
    );
    assert!(
        out.iter()
            .flat_map(|family| &family.samples)
            .any(|sample| sample.name == BUCKET_SPEND_CENTS
                && sample
                    .labels
                    .iter()
                    .any(|(label, value)| label == "bucket" && value == "group:growth@total")),
        "group spend gauge missing"
    );
    assert!(
        out.iter()
            .flat_map(|family| &family.samples)
            .any(|sample| sample.name == BUCKET_BUDGET_REMAINING_CENTS
                && sample.value == "1000"
                && sample
                    .labels
                    .iter()
                    .any(|(label, value)| label == "bucket" && value == "group:growth@total")),
        "group remaining gauge = full cap when token spend derives to 0: {out:?}"
    );
}

static KEY_GAUGE_LATCH: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn key_gauge_latch() -> tokio::sync::MutexGuard<'static, ()> {
    KEY_GAUGE_LATCH.lock().await
}

#[tokio::test]
async fn test_key_gauge_limit_truncation() {
    let _latch = key_gauge_latch().await;
    crate::snapshot::init_for_test(Duration::from_secs(3600));

    const LIMIT: usize = crate::config::DEFAULT_KEY_GAUGE_LIMIT;
    let store = crate::real_store::core().await;

    for i in 0..=(LIMIT) {
        let id = format!("vk_limit_{i:04x}");
        let key = VirtualKey {
            id: id.clone(),
            generation_hash: format!("hash-limit-{i}"),
            name: format!("key-limit-{i}"),
            allowed_scopes: None,
            enabled: true,
            created_at: 1_700_000_000,
            group: None,
            labels: Default::default(),
            expires_at: None,
            deleted_at: None,
            revision: 1,
            ..Default::default()
        };
        store.identity().put_key(&key).await.unwrap();

        store
            .ledger()
            .put_usage(
                &id,
                0,
                &busbar_contract::records::UsageLedger {
                    requests: 1,
                    billable_requests: 1,
                    lanes: vec![busbar_contract::records::LaneTokens {
                        scale: 0,
                        lane: "m".to_string(),
                        usage_units: std::collections::BTreeMap::from([(
                            busbar_contract::test_units::UNIT_INPUT.to_string(),
                            10i128,
                        )]),
                    }],
                },
            )
            .await
            .unwrap();
    }

    let gov = Arc::new(GovState::new_with_core(store, None, None).await.unwrap());
    let cost = crate::cost::CostBasis::flat(1);

    money::refresh_governance_gauges(&gov, &cost, crate::store::now())
        .await
        .unwrap();

    let out = snapshot().expect("the actual recorder is installed");

    let spend_series_count = out
        .iter()
        .flat_map(|family| &family.samples)
        .filter(|sample| sample.name == KEY_SPEND_CENTS)
        .filter(|sample| {
            sample
                .labels
                .iter()
                .any(|(label, value)| label == "key" && value.starts_with("vk_limit_"))
        })
        .count();

    assert_eq!(
        spend_series_count,
        LIMIT,
        "refresh_scrape_gauges must emit EXACTLY key_gauge_limit ({LIMIT}) per-key series when \
         {} keys are present: the cap must bind, and must bind AT its own value",
        LIMIT + 1
    );
}

async fn gov_with_n_keys(n: usize) -> Arc<GovState> {
    let store = crate::real_store::core().await;
    for i in 0..n {
        let id = format!("vk_bound_{i:04x}");
        let key = VirtualKey {
            id: id.clone(),
            generation_hash: format!("hash-bound-{i}"),
            name: format!("key-bound-{i}"),
            allowed_scopes: None,
            enabled: true,
            created_at: 1_700_000_000,
            group: None,
            labels: Default::default(),
            expires_at: None,
            deleted_at: None,
            revision: 1,
            ..Default::default()
        };
        store.identity().put_key(&key).await.unwrap();
        store
            .ledger()
            .put_usage(
                &id,
                0,
                &busbar_contract::records::UsageLedger {
                    requests: 1,
                    billable_requests: 1,
                    lanes: vec![busbar_contract::records::LaneTokens {
                        scale: 0,
                        lane: "m".to_string(),
                        usage_units: std::collections::BTreeMap::from([(
                            busbar_contract::test_units::UNIT_INPUT.to_string(),
                            1i128,
                        )]),
                    }],
                },
            )
            .await
            .unwrap();
    }
    Arc::new(GovState::new_with_core(store, None, None).await.unwrap())
}

#[tokio::test]
async fn test_key_gauge_limit_warning_fires_exactly_past_the_boundary() {
    use std::io::Write;
    #[derive(Clone, Default)]
    struct GaugeLog(Arc<std::sync::Mutex<Vec<u8>>>);
    impl Write for GaugeLog {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let _latch = key_gauge_latch().await;
    crate::snapshot::init_for_test(Duration::from_secs(3600));
    const LIMIT: usize = crate::config::DEFAULT_KEY_GAUGE_LIMIT;

    let app_at_limit = gov_with_n_keys(LIMIT).await;
    let cap = GaugeLog::default();
    let writer = cap.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .without_time()
        .finish();
    async {
        money::refresh_governance_gauges(
            &app_at_limit,
            &crate::cost::CostBasis::flat(1),
            crate::store::now(),
        )
        .await
        .unwrap();
    }
    .with_subscriber(subscriber)
    .await;
    let lines = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
    assert!(
        !lines.lines().any(|m| m.contains("per-key gauge limit")),
        "exactly key_gauge_limit ({LIMIT}) keys must NOT trigger the truncation warning; got: {:?}",
        lines
    );

    let app_over_limit = gov_with_n_keys(LIMIT + 1).await;
    let cap2 = GaugeLog::default();
    let writer = cap2.clone();
    let subscriber2 = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .without_time()
        .finish();
    async {
        money::refresh_governance_gauges(
            &app_over_limit,
            &crate::cost::CostBasis::flat(1),
            crate::store::now(),
        )
        .await
        .unwrap();
    }
    .with_subscriber(subscriber2)
    .await;
    let lines = String::from_utf8(cap2.0.lock().unwrap().clone()).unwrap();
    assert!(
        lines.lines().any(|m| m.contains("per-key gauge limit")),
        "key_gauge_limit + 1 ({}) keys MUST trigger the truncation warning; got: {:?}",
        LIMIT + 1,
        lines
    );
}

#[tokio::test]
async fn test_cardinality_invariant_no_raw_secret_in_labels() {
    crate::snapshot::init_for_test(Duration::from_secs(3600));

    let key = sample_vkey("vk_carinv_test01");
    let gov = gov_with_key(key).await;

    let cost = crate::cost::CostBasis::flat(1);

    money::refresh_governance_gauges(&gov, &cost, crate::store::now())
        .await
        .unwrap();

    let out = snapshot().expect("the actual recorder is installed");
    assert!(
        !out.iter().any(|family| family.name.contains("sk-bb-")
            || family
                .help
                .as_ref()
                .is_some_and(|help| help.contains("sk-bb-"))
            || family
                .samples
                .iter()
                .any(|sample| sample.name.contains("sk-bb-")
                    || sample.value.contains("sk-bb-")
                    || sample.labels.iter().any(
                        |(label, value)| label.contains("sk-bb-") || value.contains("sk-bb-")
                    ))),
        "raw bearer secret prefix must never appear as a label value in the scrape output; got:\n{out:?}"
    );
}

fn local_source(
    idle: Duration,
) -> (
    &'static Source,
    impl Fn() -> Vec<busbar_contract::export_calls::Family>,
) {
    let width = Duration::from_secs(1);
    let source: &'static Source =
        Box::leak(Box::new(Source::isolated(width, SUMMARY_BUCKETS, idle)));
    (source, move || source.snapshot().unwrap())
}

#[test]
fn phase_cells_survive_actual_pending_and_failed_recorder_installation() {
    const CHILD: &str = "BUSBAR_TEST_PHASE_INSTALLATION";
    let Some(mode) = std::env::var_os(CHILD) else {
        let full = concat!(
            module_path!(),
            "::phase_cells_survive_actual_pending_and_failed_recorder_installation"
        );
        let (_, name) = full.split_once("::").unwrap();
        for mode in ["success", "failure"] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name, "--nocapture"])
                .env(CHILD, mode)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        return;
    };
    let failing = mode == "failure";
    if failing {
        metrics::set_global_recorder(metrics::NoopRecorder).unwrap();
    }
    // The member set label is the word of the plane the series names (D287, D298).
    crate::test_hooks::bind_metric_words_plane_as("synthetic");
    let phase = crate::telemetry::histogram_slot(
        crate::telemetry::REQUEST_PHASE_DURATION,
        &[
            ("plane", "synthetic"),
            ("phase", "MountedResponseReady"),
            ("pool", "installation"),
            ("ingress_protocol", "test-wire"),
            ("outcome", "ok"),
        ],
    );
    assert!(phase.is_valid());
    phase.record(0.5); // The effective policy is not enabled yet.
    crate::snapshot::request_store::refused(5);
    assert!(INSTALL_TEST_GATE
        .set((std::sync::Barrier::new(2), std::sync::Barrier::new(2)))
        .is_ok());
    let (entered, release) = INSTALL_TEST_GATE.get().unwrap();
    configure(Some(Duration::from_secs(3600)));
    entered.wait();
    phase.record(0.001);
    assert!(request_snapshot(32).is_none());
    release.wait();
    init_with(Duration::from_secs(3600)); // Wait on the real initialization OnceLock, not a timer.
    phase.record(0.005);
    if failing {
        assert!(!recorder_installed());
        assert!(request_snapshot(32).is_none());
        assert!(snapshot().is_none());
    } else {
        assert!(recorder_installed());
        assert_eq!(request_snapshot(32).unwrap().identities[0].count, 2);
        assert!(snapshot().is_some());
    }
    // Read the real process arena even when public readout is permanently unavailable.
    let source = Source::new(Duration::from_secs(1), SUMMARY_BUCKETS, GAUGE_IDLE_TIMEOUT);
    let captured = source.request_snapshot(32).unwrap();
    assert_eq!(captured.identities[0].count, 2);
    assert_eq!(captured.identities[0].sum_us, 6000);
    assert_eq!(captured.dropped, [0; 6]);
}

#[test]
fn a_gauge_that_stops_being_refreshed_is_expired() {
    let idle = Duration::from_millis(60);
    let (recorder, handle) = local_source(idle);

    metrics::with_local_recorder(&recorder, || {
        metrics::gauge!("busbar_test_deleted_subject").set(1.0);
        metrics::gauge!("busbar_test_live_subject").set(1.0);
    });
    let before = handle();
    assert!(
        before
            .iter()
            .any(|family| family.name == "busbar_test_deleted_subject"),
        "{before:?}"
    );
    assert!(before
        .iter()
        .any(|family| family.name == "busbar_test_live_subject"));

    std::thread::sleep(idle * 3);

    metrics::with_local_recorder(&recorder, || {
        metrics::gauge!("busbar_test_live_subject").set(2.0);
    });

    let after = handle();
    assert!(
        !after
            .iter()
            .any(|family| family.name == "busbar_test_deleted_subject"),
        "a gauge nothing refreshes must stop being exported, got:\n{after:?}"
    );
    assert!(
        after
            .iter()
            .any(|family| family.name == "busbar_test_live_subject"),
        "a refreshed gauge must survive, got:\n{after:?}"
    );
}

#[test]
fn only_gauges_are_expired() {
    let idle = Duration::from_millis(60);
    let (recorder, handle) = local_source(idle);

    metrics::with_local_recorder(&recorder, || {
        metrics::counter!("busbar_test_idle_counter").increment(7);
        metrics::histogram!("busbar_test_idle_histogram").record(1.0);
    });
    std::thread::sleep(idle * 3);

    let after = handle();
    assert!(
        after
            .iter()
            .any(|family| family.name == "busbar_test_idle_counter"),
        "an idle counter must survive — expiring it would reset it and break rate(), got:\n{after:?}"
    );
    assert!(
        after
            .iter()
            .any(|family| family.name == "busbar_test_idle_histogram"),
        "an idle histogram must survive, got:\n{after:?}"
    );
}

#[test]
fn money_gauge_bytes_are_the_1_5_5_bytes() {
    crate::snapshot::init_for_test(Duration::from_secs(3600));
    const P53: i64 = 1 << 53;
    let cents: &[i64] = &[
        0,
        1,
        -1,
        200,
        123_456_789,
        P53 - 1,
        P53,
        -P53,
        P53 + 1,
        i64::MAX,
        i64::MIN,
    ];
    let counts: &[u64] = &[0, 1, 5000, (1u64 << 53) + 1, u64::MAX];

    fn value_of(out: &[busbar_contract::export_calls::Family], family: &str, key: &str) -> String {
        out.iter()
            .flat_map(|family| &family.samples)
            .find(|sample| {
                sample.name == family
                    && sample
                        .labels
                        .iter()
                        .any(|(label, value)| label == "key" && value == key)
            })
            .unwrap_or_else(|| panic!("no `{family}` sample for {key}; got:\n{out:?}"))
            .value
            .clone()
    }

    let mut probes: Vec<(&str, String, String, i128)> = Vec::new();
    for (i, &v) in cents.iter().enumerate() {
        for family in [
            KEY_SPEND_CENTS,
            BUCKET_SPEND_CENTS,
            BUCKET_BUDGET_REMAINING_CENTS,
        ] {
            let old = format!("vk_pin24_old_c{i}");
            let new = format!("vk_pin24_new_c{i}");
            metrics::gauge!(family, "key" => old.clone()).set(v as f64);
            money::set_gauge(metrics::gauge!(family, "key" => new.clone()), v);
            probes.push((family, old, new, i128::from(v)));
        }
    }
    for (i, &v) in counts.iter().enumerate() {
        for family in [KEY_UNITS_TOTAL, BUCKET_UNITS] {
            let old = format!("vk_pin24_old_t{i}");
            let new = format!("vk_pin24_new_t{i}");
            metrics::gauge!(family, "key" => old.clone()).set(v as f64);
            money::set_gauge(metrics::gauge!(family, "key" => new.clone()), v);
            probes.push((family, old, new, i128::from(v)));
        }
    }

    let out = snapshot().expect("the actual recorder is installed");
    for (family, old, new, v) in &probes {
        let was = value_of(&out, family, old);
        let now = value_of(&out, family, new);
        assert_eq!(
            was, now,
            "`{family}` for {v}: 1.5.5 served `{was}`, the money boundary serves `{now}`"
        );
        if v.unsigned_abs() <= 1u128 << 53 {
            assert_eq!(
                now,
                v.to_string(),
                "`{family}` for {v}: below 2^53 the served figure must be the exact integer"
            );
        }
    }
}

async fn seed_viewed_key(store: &CoreStore, id: &str, input: u64) -> VirtualKey {
    let key = VirtualKey {
        id: id.to_string(),
        generation_hash: format!("h:{id}"),
        name: id.to_string(),
        enabled: true,
        created_at: 1_700_000_000,
        revision: 1,
        ..Default::default()
    };
    store.identity().put_key(&key).await.unwrap();
    let ledger = busbar_contract::records::UsageLedger {
        requests: 1,
        billable_requests: 1,
        lanes: vec![busbar_contract::records::LaneTokens {
            scale: 0,
            lane: "m".to_string(),
            usage_units: std::collections::BTreeMap::from([(
                busbar_contract::test_units::UNIT_INPUT.to_string(),
                i128::from(input),
            )]),
        }],
    };
    store.ledger().put_usage(id, 0, &ledger).await.unwrap();
    key
}

/// `input` at `input_nanos` nano-units per unit, `output` and `cache_read` at 0, `cache_write` at the
/// input rate.
fn priced_at(input_nanos: u64, fee: i64) -> crate::cost::CostBasis {
    let card = std::collections::BTreeMap::from([(
        "m".to_string(),
        crate::config::RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, input_nanos),
            (busbar_contract::test_units::UNIT_OUTPUT, 0),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, input_nanos),
        ]),
    )]);
    crate::cost::CostBasis::resolve_parts(Some(&card), fee, &Default::default())
}

fn spend_of(out: &[busbar_contract::export_calls::Family], key: &str) -> String {
    out.iter()
        .flat_map(|family| &family.samples)
        .find(|sample| {
            sample.name == KEY_SPEND_CENTS
                && sample
                    .labels
                    .iter()
                    .any(|(label, value)| label == "key" && value == key)
        })
        .unwrap_or_else(|| panic!("no spend sample for {key}; got:\n{out:?}"))
        .value
        .clone()
}

/// **A SCRAPE NEVER DRIVES THE PRICING PATH BY ITSELF** (#43/#71; the export kind, property 4).
/// Before the money view's memo, every `/metrics` poll repriced every bucket, so a scraper's poll
/// interval was an input to the pricing path.
///
/// (1) N scrapes with no fact moving price each bucket ONCE (the first scrape), then never again.
/// (4) A served request's admission and accrual price nothing through the money view.
/// (2) The next scrape then reprices exactly the one bucket whose facts moved.
/// (3) A card swap reprices every bucket on the next scrape, and the gauge shows the new card's
///     figure.
#[tokio::test]
async fn a_scrape_reprices_only_the_buckets_whose_facts_moved() {
    crate::snapshot::init_for_test(Duration::from_secs(3600));
    let ids = ["vk_view_a", "vk_view_b", "vk_view_c"];
    let gov = gov_with_key(sample_vkey(ids[0])).await;
    let store = gov.core_store_handle().unwrap();
    let mut keys = Vec::with_capacity(ids.len());
    for id in ids {
        keys.push(seed_viewed_key(store.as_ref(), id, 10_000).await);
    }
    let cost = priced_at(100_000, 0);

    money::refresh_governance_gauges(&gov, &cost, crate::store::now())
        .await
        .unwrap();
    let first = gov.money_view_pricings();
    assert_eq!(
        first,
        ids.len() as u64,
        "the first scrape prices each bucket once"
    );
    for _ in 0..5 {
        money::refresh_governance_gauges(&gov, &cost, crate::store::now())
            .await
            .unwrap();
    }
    assert_eq!(
        gov.money_view_pricings(),
        first,
        "scrapes with no fact moving must not price again"
    );

    let now = 1_700_000_000;
    gov.try_admit(&cost, &keys[0], "", now)
        .expect("an uncapped key admits");
    let units = std::collections::BTreeMap::from([(
        busbar_contract::test_units::UNIT_INPUT.to_string(),
        5_000u64,
    )]);
    gov.record_usage(&cost, &keys[0], "", "m", &units, now);
    assert_eq!(
        gov.money_view_pricings(),
        first,
        "the serving path prices nothing through the money view"
    );

    money::refresh_governance_gauges(&gov, &cost, crate::store::now())
        .await
        .unwrap();
    assert_eq!(
        gov.money_view_pricings(),
        first + 1,
        "a write between two scrapes reprices exactly that one bucket"
    );

    let old = spend_of(
        &snapshot().expect("the actual recorder is installed"),
        "vk_view_b",
    );
    let swapped_cost = priced_at(300_000, 0);
    money::refresh_governance_gauges(&gov, &swapped_cost, crate::store::now())
        .await
        .unwrap();
    assert_eq!(
        gov.money_view_pricings(),
        first + 1 + ids.len() as u64,
        "a card swap reprices every bucket once"
    );
    let want = (gov
        .derived_bucket_usage_async(
            &swapped_cost,
            "vk_view_b",
            crate::governance::WINDOW_TOTAL,
            true,
            now,
        )
        .await)
        .expect("the new card prices")
        .spend_cents;
    let new = spend_of(
        &snapshot().expect("the actual recorder is installed"),
        "vk_view_b",
    );
    assert_eq!(
        new,
        want.to_string(),
        "the gauge shows the new card's figure"
    );
    assert_ne!(
        new, old,
        "and the new card's figure differs from the old one's"
    );
}

/// A test plane declaration carrying only `billable_classes` (and the fallback flag): the meter
/// classes the spend gauges read, and nothing else a plane states.
macro_rules! gauge_plane {
    ($name:ident, $key:literal, $fallback:literal, $classes:expr) => {
        static $name: crate::plane_driver::registry::PlaneDecl =
            crate::plane_driver::registry::PlaneDecl {
                declaration: crate::plane_driver::registry::PlaneDeclaration {
                    key: $key,
                    fallback: $fallback,
                    config_section: $key,
                    scope_kinds: &[],
                    subject_noun: "member",
                    admin_noun: "member",
                    audit_kind: "member",
                    signing_domain: None,
                    signing_kid_prefix: None,
                    owned_config_sections: &[],
                    price_optional: &[],
                    billable_classes: $classes,
                    class_parents: &[],
                    fee_units: &[],
                    metric_families: &[],
                    record_kinds: &[],
                    required_config_sections: &[],
                    trust_keys: &[],
                    served_op_classes: &[],
                    record_attributes: &[],
                    caller_credential_refusal: None,
                    // A fallback plane states a fallback plane's metric words (D298).
                    metric_labels: if $fallback {
                        crate::test_hooks::metric_words::FALLBACK
                    } else {
                        &[]
                    },
                    member_paths: &[],
                    member_set_paths: &[],
                    words: busbar_contract::member_set::MemberSetWords::CORE,
                    want_keys: &[],
                },
                wire_format_names: |_| &[],
                provider_protocols: |_| &[],
                claims: |_| Vec::new(),
                admission: |_| None,
                build: |_, _| None,
                routes: None,
                openapi: None,
                hydrate: None,
                start: None,
                config_validate: None,
                named_def_list: None,
                named_def_get: None,
                registry_contains: None,
                openapi_schemas: None,
                on_swap: None,
                parse_section: None,
                parse_endpoint: None,
                lower_endpoint: None,
                build_runtime: None,
                viewer: None,
                retain_verify_gates: None,
                default_section: None,
                door: None,
            };
    };
}

const fn gauge_class(
    class: &'static str,
    family: &'static str,
) -> crate::plane_driver::registry::BillableClass {
    crate::plane_driver::registry::BillableClass { class, family }
}

gauge_plane!(
    GAUGE_FALLBACK_PLANE,
    "gauge-fallback",
    true,
    &[
        gauge_class("input", "token"),
        gauge_class("output", "token"),
        gauge_class("cache_read", "token"),
        gauge_class("cache_write", "token"),
        gauge_class("search_units", "units"),
    ]
);

gauge_plane!(
    GAUGE_AUDIO_PLANE,
    "gauge-audio",
    false,
    &[
        gauge_class("audio_tokens_in", "token"),
        gauge_class("audio_tokens_out", "token"),
        gauge_class("audio_seconds_in", "duration"),
    ]
);

fn samples_of(
    out: &[busbar_contract::export_calls::Family],
    family: &str,
    id: &str,
) -> Vec<busbar_contract::export_calls::Sample> {
    let mut samples: Vec<_> = out
        .iter()
        .flat_map(|family| &family.samples)
        .filter(|sample| {
            sample.name == family && sample.labels.iter().any(|(_, value)| value == id)
        })
        .cloned()
        .collect();
    samples.sort_by(|a, b| a.labels.cmp(&b.labels).then_with(|| a.value.cmp(&b.value)));
    samples
}

#[tokio::test]
async fn bucket_token_and_spend_gauges_are_the_1_5_5_lines() {
    crate::snapshot::init_for_test(Duration::from_secs(3600));
    const CHILD: &str = "BUSBAR_OWNER_REGISTRY_BUCKET_TOKEN_AND_SPEND_GAUGES_ARE_THE_1_5_5_LINES";
    if std::env::var_os(CHILD).is_none() {
        let full = concat!(
            module_path!(),
            "::bucket_token_and_spend_gauges_are_the_1_5_5_lines"
        );
        let (_, name) = full.split_once("::").expect("the crate prefix");
        let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .expect("run the owner registry case in a fresh process");
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    crate::plane_driver::registry::publish_planes(&[&GAUGE_FALLBACK_PLANE, &GAUGE_AUDIO_PLANE]);
    let key = sample_vkey("vk_gauge_bytes");
    let gov = gov_with_key(key.clone()).await;
    let card = std::collections::BTreeMap::from([(
        "m".to_string(),
        crate::config::RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 100_000),
            (busbar_contract::test_units::UNIT_OUTPUT, 0),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 100_000),
            ("search_units", 0),
        ]),
    )]);
    let cost = crate::cost::CostBasis::resolve_parts(Some(&card), 0, &Default::default());
    gov.record_usage(
        &cost,
        &key,
        "",
        "m",
        &std::collections::BTreeMap::from([
            ("input".to_string(), 10_000u64),
            ("output".to_string(), 7),
            ("search_units".to_string(), 3),
        ]),
        1_700_000_000,
    );
    money::refresh_governance_gauges(&gov, &cost, crate::store::now())
        .await
        .unwrap();
    let out = snapshot().expect("the actual recorder is installed");
    let needle = "vk_gauge_bytes";
    // The 1.5.5 per-class `tier` family is retired (BREAKING-RELEASE): the generic family has one
    // series per unit of the one list the lane holds a count of, the plane's sum and its classes
    // alike, each under the name its plane declares.
    let bucket_line = |unit: &str, value: &str| busbar_contract::export_calls::Sample {
        name: "busbar_bucket_units".to_string(),
        labels: vec![
            ("bucket".to_string(), "vk_gauge_bytes".to_string()),
            ("model".to_string(), "m".to_string()),
            ("unit".to_string(), unit.to_string()),
        ],
        value: value.to_string(),
    };
    assert_eq!(
        samples_of(&out, BUCKET_UNITS, needle),
        [
            bucket_line("input", "10000"),
            bucket_line("output", "7"),
            bucket_line("search_units", "3"),
            bucket_line("tokens", "10007"),
        ],
        "every unit the fallback lane holds a count of, line for line; got:\n{out:?}"
    );
    assert_eq!(
        samples_of(&out, KEY_SPEND_CENTS, needle),
        [busbar_contract::export_calls::Sample {
            name: "busbar_key_spend_cents".to_string(),
            labels: vec![("key".to_string(), "vk_gauge_bytes".to_string())],
            value: "100".to_string()
        }],
        "10,000 input tokens at 100 micro-units each is 100 cents; got:\n{out:?}"
    );
    let key_line = |unit: &str, value: &str| busbar_contract::export_calls::Sample {
        name: "busbar_key_units_total".to_string(),
        labels: vec![
            ("key".to_string(), "vk_gauge_bytes".to_string()),
            ("unit".to_string(), unit.to_string()),
        ],
        value: value.to_string(),
    };
    assert_eq!(
        samples_of(&out, KEY_UNITS_TOTAL, needle),
        [
            key_line("input", "10000"),
            key_line("output", "7"),
            key_line("search_units", "3"),
            key_line("tokens", "10007"),
        ],
        "the key's sum counts only the sum's member classes; got:\n{out:?}"
    );
}

#[tokio::test]
async fn bucket_token_gauges_follow_the_lane_planes_declared_token_classes() {
    crate::snapshot::init_for_test(Duration::from_secs(3600));
    const CHILD: &str =
        "BUSBAR_OWNER_REGISTRY_BUCKET_TOKEN_GAUGES_FOLLOW_THE_LANE_PLANES_DECLARED_TOKEN_CLASSES";
    if std::env::var_os(CHILD).is_none() {
        let full = concat!(
            module_path!(),
            "::bucket_token_gauges_follow_the_lane_planes_declared_token_classes"
        );
        let (_, name) = full.split_once("::").expect("the crate prefix");
        let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .expect("run the owner registry case in a fresh process");
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    crate::plane_driver::registry::publish_planes(&[&GAUGE_FALLBACK_PLANE, &GAUGE_AUDIO_PLANE]);
    let key = sample_vkey("vk_gauge_audio");
    let gov = gov_with_key(key.clone()).await;
    let cost = crate::cost::CostBasis::resolve_parts(None, 0, &Default::default());
    gov.record_usage(
        &cost,
        &key,
        "",
        &format!("gauge-audio{}srv", crate::governance::PLANE_LANE_SEP),
        &std::collections::BTreeMap::from([
            ("audio_tokens_in".to_string(), 9u64),
            ("audio_seconds_in".to_string(), 4u64),
        ]),
        1_700_000_000,
    );
    money::refresh_governance_gauges(&gov, &cost, crate::store::now())
        .await
        .unwrap();
    let out = snapshot().expect("the actual recorder is installed");
    let units: Vec<(String, String)> = samples_of(&out, BUCKET_UNITS, "vk_gauge_audio")
        .iter()
        .map(|sample| {
            (
                sample
                    .labels
                    .iter()
                    .find(|(label, _)| label == "unit")
                    .expect("a unit label")
                    .1
                    .clone(),
                sample.value.clone(),
            )
        })
        .collect();
    // The fixed token classification is retired: every unit the lane's plane ledgers is a unit by
    // its own name, and the fallback plane's sum adds nothing on another plane's lane.
    assert_eq!(
        units,
        [
            ("audio_seconds_in".to_string(), "4".to_string()),
            ("audio_tokens_in".to_string(), "9".to_string()),
        ],
        "the units the lane holds, and only those; got:\n{out:?}"
    );
}

async fn with_recorder<F: std::future::Future>(
    recorder: &dyn metrics::Recorder,
    future: F,
) -> F::Output {
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(move |context| {
        metrics::with_local_recorder(recorder, || future.as_mut().poll(context))
    })
    .await
}

/// Counts every store round trip (reads and scans) the scrape makes.
struct CountingReads {
    actual: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
    reads: std::sync::atomic::AtomicUsize,
}
impl busbar_contract::persistence::PersistenceBackend for CountingReads {
    fn info(&self) -> busbar_contract::persistence::BackendInfo {
        self.actual.info()
    }
    fn read(
        &self,
        request: Arc<busbar_contract::persistence::Read>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ReadResult> {
        self.reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.actual.read(request)
    }
    fn scan(
        &self,
        request: Arc<busbar_contract::persistence::Scan>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Page> {
        self.reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.actual.scan(request)
    }
    fn commit(
        &self,
        candidate: busbar_contract::persistence::PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Decision> {
        self.actual.commit(candidate, key)
    }
    fn clock(
        &self,
        dataset: busbar_contract::persistence::DatasetId,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ClockObservation>
    {
        self.actual.clock(dataset)
    }
}
impl CountingReads {
    fn take(&self) -> usize {
        self.reads.swap(0, std::sync::atomic::Ordering::Relaxed)
    }
}

/// W3: a scrape reads each key's usage cell once, reads the accounting marker
/// once and never re-reads a key the key listing just returned.
#[tokio::test]
async fn scrape_reads_once_per_key() {
    crate::snapshot::init_for_test(Duration::from_secs(3600));
    const KEYS: usize = 100;
    let counting = Arc::new(CountingReads {
        actual: crate::real_store::native_backend().await,
        reads: std::sync::atomic::AtomicUsize::new(0),
    });
    let store = crate::real_store::core_over(counting.clone()).await;
    for n in 0..KEYS {
        store
            .identity()
            .put_key(&sample_vkey(&format!("vk_scrape_reads_{n:03}")))
            .await
            .unwrap();
    }
    let gov = Arc::new(GovState::new_with_core(store, None, None).await.unwrap());
    let cost = crate::cost::CostBasis::flat(1);
    counting.take();
    let listed = gov.all_keys_async().await.unwrap();
    assert_eq!(listed.len(), KEYS);
    let listing = counting.take();

    let (recorder, handle) = local_source(GAUGE_IDLE_TIMEOUT);
    with_recorder(&recorder, async {
        money::refresh_governance_gauges(&gov, &cost, crate::store::now())
            .await
            .unwrap()
    })
    .await;
    let scrape = counting.take();
    // The listing, one usage cell per key, the accounting marker and the
    // budgets in batches; nothing per key beyond its cell.
    let bound = listing + KEYS + 1 + KEYS.div_ceil(128);
    assert!(
        scrape <= bound,
        "a scrape of {KEYS} keys made {scrape} store round trips (bound {bound}, listing {listing})"
    );
    let out = handle();
    let spends = out
        .iter()
        .flat_map(|family| &family.samples)
        .filter(|sample| sample.name == KEY_SPEND_CENTS)
        .count();
    assert_eq!(spends, KEYS, "every key still gets its spend gauge");
}

/// SHUTDOWN-HANG F4a: the admission gate's live count is a scrape-time gauge, read from memory
/// before any store read, so a held governed admission shows as one live admission.
#[tokio::test]
async fn the_admission_gate_counts_are_gauges() {
    crate::snapshot::init_for_test(Duration::from_secs(3600));
    let key = sample_vkey("vk_gate_gauges");
    let gov = gov_with_key(key.clone()).await;
    let cost = crate::cost::CostBasis::flat(1);
    let held = gov
        .try_admit(&cost, &key, "", crate::store::now())
        .expect("a governed admission");
    let (recorder, handle) = local_source(GAUGE_IDLE_TIMEOUT);
    with_recorder(&recorder, async {
        money::refresh_governance_gauges(&gov, &cost, crate::store::now())
            .await
            .unwrap()
    })
    .await;
    let out = handle();
    let value = |name: &str| {
        out.iter()
            .flat_map(|family| &family.samples)
            .find(|sample| sample.name == name)
            .map(|sample| sample.value.clone())
    };
    assert_eq!(
        value(GOVERNED_ADMISSIONS_LIVE).as_deref(),
        Some("1"),
        "got:\n{out:?}"
    );
    drop(held);
}

/// ORACLE-F3 §5 (decision D-7, red f3-k): core's recorder install-failure line is its own
/// name-free text. Core runs with no exporter plugin installed, so the line names no word of the
/// dist plugin list (plugins.yaml aliases); 1.5.5's line named its exporter.
#[test]
fn the_recorder_install_failure_line_names_no_plugin() {
    use std::io::Write;
    #[derive(Clone, Default)]
    struct Log(Arc<std::sync::Mutex<Vec<u8>>>);
    impl Write for Log {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    #[derive(serde::Deserialize)]
    struct Registry {
        plugins: Vec<Entry>,
    }
    #[derive(serde::Deserialize)]
    struct Entry {
        alias: String,
    }

    crate::snapshot::init_for_test(Duration::from_secs(3600));
    let source = SOURCE.get().expect("init_for_test sets the source");
    let cap = Log::default();
    let writer = cap.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::ERROR)
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .without_time()
        .finish();
    // The global recorder is already installed, so a second install takes the failure arm.
    let installed =
        tracing::subscriber::with_default(subscriber, || install(source, Duration::from_secs(1)));
    assert!(installed.is_none(), "a second recorder install must fail");

    let lines = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
    let line = lines
        .lines()
        .find(|line| line.contains(&METRICS_RECORDER_INSTALL_FAILED.banner().to_string()))
        .unwrap_or_else(|| panic!("no recorder install-failure line; got: {lines:?}"));
    assert!(
        line.contains("the metrics recorder install failed; the metrics route will be empty: "),
        "the install-failure line is core's name-free text; got: {line:?}"
    );

    let registry: Registry = busbar_contract::yaml::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../plugins.yaml"
    )))
    .expect("plugins.yaml parses");
    assert!(!registry.plugins.is_empty(), "the dist plugin list is read");
    let words: Vec<String> = line
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
        .map(str::to_ascii_lowercase)
        .collect();
    for entry in &registry.plugins {
        assert!(
            !words.contains(&entry.alias.to_ascii_lowercase()),
            "the install-failure line names plugin `{}`: {line:?}",
            entry.alias
        );
    }
}

/// LOADSMOKE-FIX: a recorder histogram (`busbar_plane_request_duration_seconds`, one sample per
/// served request) queues each raw sample until the maintenance thread drains it, and a drained
/// queue keeps its capacity. Drained once a summary bucket, a third of the 300 s default retention,
/// the queue held every request of 100 s: under e2e_load_smoke's load it grew with the request count
/// (a 3 MiB queue in the node's heap profile) and that high-water capacity was never given back.
/// Each sample carries its own instant, so the drain cadence moves no summary window; it only bounds
/// the queue to about a second of requests.
#[test]
fn recorder_histogram_queues_are_drained_every_second_not_once_a_summary_bucket() {
    let default_bucket =
        Duration::from_secs(crate::config::limits::DEFAULT_TELEMETRY_RETENTION_SECONDS)
            / SUMMARY_BUCKETS.get();
    assert!(
        drain_interval(default_bucket) <= Duration::from_secs(1),
        "raw samples wait {:?} for a drain under the default retention, not at most 1 s",
        drain_interval(default_bucket)
    );
    // A bucket narrower than a second is drained at its own width.
    let narrow = Duration::from_millis(250);
    assert_eq!(drain_interval(narrow), narrow);
}

/// CHANGELOG `busbar_lane_state`: 0 while the breaker is closed, 1 in half-open, 2 while tripped (open
/// with its cooldown still running, or a hard-down cooldown that outlasts a closed state).
#[test]
fn the_lane_state_gauge_reads_two_while_tripped_and_one_in_half_open() {
    use crate::store::BreakerState;
    assert_eq!(lane_state_value(BreakerState::Closed, 0, 100), 0.0);
    assert_eq!(lane_state_value(BreakerState::HalfOpen, 0, 100), 1.0);
    assert_eq!(
        lane_state_value(BreakerState::Open { until: 200 }, 0, 100),
        2.0
    );
    assert_eq!(
        lane_state_value(BreakerState::Open { until: 100 }, 0, 100),
        0.0,
        "an open breaker whose cooldown has passed reads closed"
    );
    assert_eq!(
        lane_state_value(BreakerState::Closed, 30, 100),
        2.0,
        "a lane benched by a hard-down cooldown reads tripped"
    );
}

/// The log lines (every level, no colour, no time) a future wrote while `run` polled it.
#[derive(Clone, Default)]
struct DiagLog(Arc<std::sync::Mutex<Vec<u8>>>);
impl std::io::Write for DiagLog {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl DiagLog {
    async fn run<T>(&self, future: impl std::future::Future<Output = T>) -> T {
        let writer = self.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .without_time()
            .finish();
        future.with_subscriber(subscriber).await
    }
    /// The lines that carry `diagnostic`'s banner.
    fn lines_of(&self, diagnostic: &crate::diagnostics::Diagnostic) -> Vec<String> {
        let banner = format!("diag={}", diagnostic.banner());
        String::from_utf8(self.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .filter(|line| line.contains(&banner))
            .map(str::to_owned)
            .collect()
    }
}

/// BUSBAR-5035: a scrape over more virtual keys than the per-key gauge limit logs the code at
/// WARN once (latched), then at debug while the count stays over; a count back at the limit
/// logs nothing and re-arms the warning.
#[tokio::test]
async fn err_busbar_5035_a_key_count_over_the_gauge_limit_warns_its_code_once() {
    use crate::diagnostics::METRICS_KEY_GAUGE_LIMIT_EXCEEDED as CODE;
    let _latch = key_gauge_latch().await;
    crate::snapshot::init_for_test(Duration::from_secs(3600));
    const LIMIT: usize = crate::config::DEFAULT_KEY_GAUGE_LIMIT;
    assert_eq!(CODE.banner().to_string(), "BUSBAR-5035");
    let cost = crate::cost::CostBasis::flat(1);

    // At the limit: nothing logged, and the latch is re-armed.
    let at_limit = gov_with_n_keys(LIMIT).await;
    let log = DiagLog::default();
    log.run(money::refresh_governance_gauges(
        &at_limit,
        &cost,
        crate::store::now(),
    ))
    .await
    .unwrap();
    assert!(log.lines_of(&CODE).is_empty(), "{:?}", log.lines_of(&CODE));

    let over = gov_with_n_keys(LIMIT + 1).await;
    let first = DiagLog::default();
    first
        .run(money::refresh_governance_gauges(
            &over,
            &cost,
            crate::store::now(),
        ))
        .await
        .unwrap();
    let lines = first.lines_of(&CODE);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains("WARN"),
        "first over the limit warns: {lines:?}"
    );

    let again = DiagLog::default();
    again
        .run(money::refresh_governance_gauges(
            &over,
            &cost,
            crate::store::now(),
        ))
        .await
        .unwrap();
    let lines = again.lines_of(&CODE);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].contains("DEBUG") && !lines[0].contains("WARN"),
        "still over the limit logs at debug only: {lines:?}"
    );
}

/// BUSBAR-5034: a scrape whose governance store cannot list the virtual keys logs the code (at
/// debug, benign recurring) and skips the per-key gauges; the rest of the scrape is served (the
/// refresh answers Ok, !4241).
#[tokio::test]
async fn err_busbar_5034_a_failed_key_listing_logs_its_code_and_skips_the_key_gauges() {
    use crate::diagnostics::METRICS_SCRAPE_LIST_KEYS_FAILED as CODE;
    use crate::persistence::test_backend::{attach, Backend};
    crate::snapshot::init_for_test(Duration::from_secs(3600));
    assert_eq!(CODE.banner().to_string(), "BUSBAR-5034");
    let backend = Arc::new(Backend::default());
    let gov = GovState::new_with_core(Arc::new(attach(backend.clone()).await), None, None)
        .await
        .unwrap();
    backend
        .fail_next_scan
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let log = DiagLog::default();
    let refreshed = log
        .run(money::refresh_governance_gauges(
            &gov,
            &crate::cost::CostBasis::flat(1),
            crate::store::now(),
        ))
        .await;
    assert_eq!(
        refreshed,
        Ok(()),
        "a failed key listing skips the per-key gauges, not the scrape"
    );
    let lines = log.lines_of(&CODE);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("DEBUG"), "{lines:?}");
}

/// The `busbar_lane_state` gauge reads the pool's OWN breaker cell: 2 while it is tripped, 1 only
/// during a real half-open probe, 0 otherwise; a sibling pool's cell is its own.
#[test]
fn the_lane_state_gauge_reads_the_pools_own_breaker_cell_and_reports_2_when_tripped() {
    use crate::store::{BreakerState, HealthState, LaneData, LaneRuntime as _};
    let store = HealthState::new(vec![LaneData::for_test("model-0", "provider-0", 4)]);
    let now = crate::store::now();
    let read = |set: &str| {
        lane_state_value(
            store.breaker_state_snapshot_in(set, 0),
            store.cooldown_remaining_in(set, 0, now),
            now,
        )
    };
    assert_eq!(read("pool-a"), 0.0, "an untouched cell reads closed");
    store.force_open_in("pool-a", 0, now + 600);
    assert_eq!(read("pool-a"), 2.0, "a tripped member reads 2");
    assert_eq!(
        read("pool-b"),
        0.0,
        "a sibling in another pool reads its own cell"
    );
    assert_eq!(lane_state_value(BreakerState::HalfOpen, 0, now), 1.0);
    assert_eq!(
        lane_state_value(BreakerState::Open { until: now + 1 }, 0, now),
        2.0
    );
    assert_eq!(
        lane_state_value(BreakerState::Open { until: now }, 0, now),
        0.0,
        "an elapsed trip with no cooldown reads closed"
    );
    assert_eq!(lane_state_value(BreakerState::Closed, 30, now), 2.0);
}

/// The debug lines one scrape logs, kept for the skip tests below.
#[derive(Clone, Default)]
struct SkipLog(Arc<std::sync::Mutex<Vec<u8>>>);
impl std::io::Write for SkipLog {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl SkipLog {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

/// One governance scrape into a fresh recorder: its result, the families it set and what it logged.
async fn scrape_logged(
    gov: &GovState,
    cost: &crate::cost::CostBasis,
) -> (
    Result<(), &'static str>,
    Vec<busbar_contract::export_calls::Family>,
    String,
) {
    let log = SkipLog::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .without_time()
        .finish();
    let (recorder, handle) = local_source(GAUGE_IDLE_TIMEOUT);
    let result = with_recorder(
        &recorder,
        money::refresh_governance_gauges(gov, cost, crate::store::now())
            .with_subscriber(subscriber),
    )
    .await;
    (result, handle(), log.text())
}

/// A rate card pricing lane `m` only: usage on any other lane refuses its derivation.
fn card_pricing_m(
    groups: &std::collections::BTreeMap<String, crate::config::GroupCfg>,
) -> crate::cost::CostBasis {
    use busbar_contract::test_units::{UNIT_CACHE_READ, UNIT_CACHE_WRITE, UNIT_INPUT, UNIT_OUTPUT};
    let card = std::collections::BTreeMap::from([(
        "m".to_string(),
        crate::config::RateEntryCfg::of([
            (UNIT_INPUT, 1_000),
            (UNIT_OUTPUT, 0),
            (UNIT_CACHE_READ, 0),
            (UNIT_CACHE_WRITE, 0),
        ]),
    )]);
    crate::cost::CostBasis::resolve_parts(Some(&card), 0, groups)
}

fn usage_on(lane: &str) -> busbar_contract::records::UsageLedger {
    busbar_contract::records::UsageLedger {
        requests: 1,
        billable_requests: 1,
        lanes: vec![busbar_contract::records::LaneTokens {
            scale: 0,
            lane: lane.to_string(),
            usage_units: std::collections::BTreeMap::from([(
                busbar_contract::test_units::UNIT_INPUT.to_string(),
                5i128,
            )]),
        }],
    }
}

fn spends(out: &[busbar_contract::export_calls::Family], name: &str, bucket: &str) -> bool {
    out.iter().flat_map(|family| &family.samples).any(|sample| {
        sample.name == name
            && sample
                .labels
                .iter()
                .any(|(label, value)| (label == "key" || label == "bucket") && value == bucket)
    })
}

/// A group whose one limit is a budget over all time: its bucket is `group:<name>@total`.
fn total_budget_group() -> crate::config::GroupCfg {
    crate::config::GroupCfg {
        parent: None,
        enabled: true,
        limits: vec![crate::config::groups::LimitCfg {
            of: None,
            metric: crate::config::groups::LimitMetric::Budget,
            amount: 1_000,
            per: Some(crate::config::groups::LimitWindow::Total),
            scope: None,
            on_exhaust: None,
            downgrade_to: None,
            on_exhaustion: None,
        }],
        ..Default::default()
    }
}

/// BUSBAR-5036: one key whose usage cannot be read skips that key's gauges for this scrape and the
/// scrape continues with the rest: the other key's gauges refresh and the scrape is served.
#[tokio::test]
async fn a_key_whose_usage_read_fails_is_skipped_and_the_rest_refresh() {
    crate::snapshot::init_for_test(Duration::from_secs(3600));
    let store = crate::real_store::core().await;
    for id in ["vk_skip_good", "vk_skip_bad"] {
        store.identity().put_key(&sample_vkey(id)).await.unwrap();
    }
    store
        .ledger()
        .put_usage("vk_skip_good", 0, &usage_on("m"))
        .await
        .unwrap();
    store
        .ledger()
        .put_usage("vk_skip_bad", 0, &usage_on("unpriced"))
        .await
        .unwrap();
    let gov = Arc::new(GovState::new_with_core(store, None, None).await.unwrap());
    let cost = card_pricing_m(&Default::default());

    let (result, out, logged) = scrape_logged(&gov, &cost).await;
    assert_eq!(
        result,
        Ok(()),
        "one unreadable key does not refuse the scrape"
    );
    assert!(
        spends(&out, KEY_SPEND_CENTS, "vk_skip_good"),
        "the readable key's gauges refresh; got:\n{out:?}"
    );
    assert!(
        !spends(&out, KEY_SPEND_CENTS, "vk_skip_bad"),
        "the unreadable key's gauges are skipped; got:\n{out:?}"
    );
    let code = crate::diagnostics::METRICS_SCRAPE_KEY_USAGE_READ_FAILED
        .banner()
        .to_string();
    assert!(
        logged
            .lines()
            .any(|line| line.contains(&code) && line.contains("vk_skip_bad")),
        "{code} names the skipped key; got:\n{logged}"
    );
}

/// BUSBAR-5037: one group bucket whose ledger cannot be read skips that bucket's gauges for this
/// scrape and the scrape continues: the other bucket's gauges refresh and the scrape is served.
#[tokio::test]
async fn a_group_bucket_whose_ledger_read_fails_is_skipped_and_the_rest_refresh() {
    crate::snapshot::init_for_test(Duration::from_secs(3600));
    let store = crate::real_store::core().await;
    store
        .ledger()
        .put_usage("group:good@total", 0, &usage_on("m"))
        .await
        .unwrap();
    store
        .ledger()
        .put_usage("group:bad@total", 0, &usage_on("unpriced"))
        .await
        .unwrap();
    let gov = Arc::new(GovState::new_with_core(store, None, None).await.unwrap());
    let groups = std::collections::BTreeMap::from([
        ("good".to_string(), total_budget_group()),
        ("bad".to_string(), total_budget_group()),
    ]);
    let cost = card_pricing_m(&groups);
    assert!(
        cost.groups()
            .iter()
            .flat_map(|group| &group.buckets)
            .any(|bucket| bucket.bucket_id == "group:bad@total"),
        "the bucket ids this test seeds are the ones the scrape reads"
    );

    let (result, out, logged) = scrape_logged(&gov, &cost).await;
    assert_eq!(
        result,
        Ok(()),
        "one unreadable bucket does not refuse the scrape"
    );
    assert!(
        spends(&out, BUCKET_SPEND_CENTS, "group:good@total"),
        "the readable bucket's gauges refresh; got:\n{out:?}"
    );
    assert!(
        !spends(&out, BUCKET_SPEND_CENTS, "group:bad@total"),
        "the unreadable bucket's gauges are skipped; got:\n{out:?}"
    );
    let code = crate::diagnostics::METRICS_SCRAPE_GROUP_LEDGER_READ_FAILED
        .banner()
        .to_string();
    assert!(
        logged
            .lines()
            .any(|line| line.contains(&code) && line.contains("group:bad@total")),
        "{code} names the skipped bucket; got:\n{logged}"
    );
}

/// A store whose next scan fails once `failing` is set (it clears itself): the scrape's first scan
/// is its key listing, while the group buckets' ledger cells are read through scans of their own
/// (node and correction rows), so only the listing fails.
struct FailingScans {
    actual: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
    failing: std::sync::atomic::AtomicBool,
}
impl busbar_contract::persistence::PersistenceBackend for FailingScans {
    fn info(&self) -> busbar_contract::persistence::BackendInfo {
        self.actual.info()
    }
    fn read(
        &self,
        request: Arc<busbar_contract::persistence::Read>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ReadResult> {
        self.actual.read(request)
    }
    fn scan(
        &self,
        request: Arc<busbar_contract::persistence::Scan>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Page> {
        if self
            .failing
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Box::pin(async {
                Err::<busbar_contract::persistence::Page, _>(
                    busbar_contract::persistence::Failure::Unavailable,
                )
            });
        }
        self.actual.scan(request)
    }
    fn commit(
        &self,
        candidate: busbar_contract::persistence::PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Decision> {
        self.actual.commit(candidate, key)
    }
    fn clock(
        &self,
        dataset: busbar_contract::persistence::DatasetId,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ClockObservation>
    {
        self.actual.clock(dataset)
    }
}

/// BUSBAR-5034: a scrape that cannot list the virtual keys skips the per-key gauges for this
/// scrape; the other gauges (the group buckets') still refresh and the scrape is served.
#[tokio::test]
async fn a_failed_key_listing_skips_only_the_per_key_gauges() {
    crate::snapshot::init_for_test(Duration::from_secs(3600));
    let failing = Arc::new(FailingScans {
        actual: crate::real_store::native_backend().await,
        failing: std::sync::atomic::AtomicBool::new(false),
    });
    let store = crate::real_store::core_over(failing.clone()).await;
    store
        .identity()
        .put_key(&sample_vkey("vk_unlisted"))
        .await
        .unwrap();
    store
        .ledger()
        .put_usage("group:listed@total", 0, &usage_on("m"))
        .await
        .unwrap();
    let gov = Arc::new(GovState::new_with_core(store, None, None).await.unwrap());
    let groups = std::collections::BTreeMap::from([("listed".to_string(), total_budget_group())]);
    let cost = card_pricing_m(&groups);

    failing
        .failing
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (result, out, logged) = scrape_logged(&gov, &cost).await;
    failing
        .failing
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        result,
        Ok(()),
        "a failed key listing does not refuse the scrape"
    );
    assert!(
        !spends(&out, KEY_SPEND_CENTS, "vk_unlisted"),
        "the per-key gauges are skipped; got:\n{out:?}"
    );
    assert!(
        spends(&out, BUCKET_SPEND_CENTS, "group:listed@total"),
        "the group bucket's gauges still refresh; got:\n{out:?}"
    );
    let code = crate::diagnostics::METRICS_SCRAPE_LIST_KEYS_FAILED
        .banner()
        .to_string();
    assert!(logged.contains(&code), "{code} is logged; got:\n{logged}");
}

/// LIM-GAUGE_IDLE_TIMEOUT: a gauge nothing has set for 24 h is still exported at exactly 24 h
/// (idle is strictly longer than the timeout) and is gone one second later. The scrape is read at
/// stated instants (`Source::snapshot_at`), so no test waits a day or needs a day-old clock.
#[test]
fn gauge_idle_timeout_keeps_a_gauge_24_hours_and_expires_it_after() {
    assert_eq!(GAUGE_IDLE_TIMEOUT, Duration::from_secs(24 * 60 * 60));
    let (recorder, _) = local_source(GAUGE_IDLE_TIMEOUT);
    metrics::with_local_recorder(&recorder, || {
        metrics::gauge!("busbar_test_gauge_idle_day").set(1.0);
    });
    let exported = |at: std::time::Instant| {
        recorder
            .snapshot_at(at)
            .expect("the isolated source reads")
            .iter()
            .any(|family| family.name == "busbar_test_gauge_idle_day")
    };
    let base = std::time::Instant::now();
    assert!(exported(base), "first seen now");
    assert!(
        exported(base + GAUGE_IDLE_TIMEOUT - Duration::from_secs(1)),
        "24 h less 1 s idle: still exported"
    );
    assert!(
        exported(base + GAUGE_IDLE_TIMEOUT),
        "exactly 24 h idle: still exported"
    );
    assert!(
        !exported(base + GAUGE_IDLE_TIMEOUT + Duration::from_secs(1)),
        "24 h and 1 s idle: expired"
    );
    assert!(
        !exported(base + GAUGE_IDLE_TIMEOUT + Duration::from_secs(2)),
        "an expired gauge stays gone until it is set again"
    );
}
